/**
 * SiYuan Vault — encrypt individual notes or whole notebooks with a password.
 *
 * Every document is in exactly one of three states:
 *   plain     – not protected
 *   unlocked  – protected, currently decrypted (plain text on disk)
 *   locked    – protected, body replaced by AES-256-GCM ciphertext
 * A document is protected either by its own "note" password or by its
 * notebook's password ("notebook" scope).
 */
import {getActiveEditor, getAllEditor, hideMessage, IMenu, IProtyle, Menu, Plugin, Setting, showMessage} from "siyuan";
import * as api from "./api";
import {createKey, KdfParams, unlockKey, VaultKey} from "./crypto";
import {promptNewPassword, promptPassword, showHowItWorks} from "./dialogs";
import {
    DocState, ensureButton, focusMask, hideBanner, hideMask, removeAllEditorUI, setMaskProgress, showBanner,
    showMask, updateBannerTimers,
} from "./editor-ui";
import {TreeBadges} from "./tree";
import {ATTR_KDF, clearDocAttrs, docStatus, DocStatus, lockDoc, readBlob, Scope, unlockDoc} from "./vault";

const CONFIG_FILE = "vault-config.json";
const PROGRESS_ID = "vault-progress";
const ACTIVITY_EVENTS = ["keydown", "mousedown", "wheel", "touchstart"];

interface Config {
    autoLockMinutes: number;
    lockOnHide: boolean;
    /** Notebooks protected by a notebook password. `locked` is a summary flag. */
    notebooks: Record<string, {kdf: KdfParams, locked: boolean}>;
}

interface Effective {
    scope: Scope | null;
    state: DocState;
}

const errMsg = (e: any) => String(e?.message ?? e);

export default class VaultPlugin extends Plugin {
    private config: Config = {autoLockMinutes: 10, lockOnHide: false, notebooks: {}};
    /** In-memory derived keys: "note:<docId>" or "box:<notebookId>". Never persisted. */
    private keys = new Map<string, VaultKey>();
    /** Doc ids / "box:<id>" with a running encrypt/decrypt job. */
    private busy = new Set<string>();
    /** docId → vault attributes, mirrored from the SQL index and our own writes. */
    private status = new Map<string, {scope: Scope | null, state: "locked" | "unlocked" | null}>();
    private boxNames = new Map<string, string>();
    private tree = new TreeBadges(
        (doc, box) => {
            const e = this.effective(doc, box);
            return e.state === "plain" ? null : e.state;
        },
        (box) => {
            const r = this.config.notebooks[box];
            return r ? (r.locked ? "locked" : "unlocked") : null;
        },
    );
    private lastActivity = Date.now();
    private tick = 0;
    private reindexTimer = 0;

    // ================================================================= lifecycle

    async onload() {
        const saved = await this.loadData(CONFIG_FILE);
        if (saved && typeof saved === "object") {
            this.config = {...this.config, ...saved, notebooks: {...(saved.notebooks || {})}};
        }

        this.eventBus.on("loaded-protyle-static", this.onProtyle);
        this.eventBus.on("switch-protyle", this.onProtyle);
        this.eventBus.on("open-menu-doctree", this.onDocTreeMenu);
        this.eventBus.on("click-editortitleicon", this.onTitleMenu);
        this.eventBus.on("lock-screen", this.onLockScreen);
        this.eventBus.on("sync-end", this.onSyncEnd);

        this.addCommand({
            langKey: "vaultToggle",
            langText: "Vault: lock / unlock current note",
            hotkey: "⌥⌘L",
            editorCallback: (p: IProtyle) => this.onButton(p.block.rootID!, p.notebookId!),
            callback: () => this.toggleActive(),
        });
        this.addCommand({
            langKey: "vaultLockAll",
            langText: "Vault: lock everything now",
            hotkey: "⇧⌥⌘L",
            callback: () => this.lockAll("manual"),
        });

        this.setupSettings();
        for (const ev of ACTIVITY_EVENTS) window.addEventListener(ev, this.onActivity, {passive: true, capture: true});
        document.addEventListener("visibilitychange", this.onVisibility);
        this.tick = window.setInterval(this.onTick, 1000);
    }

    async onLayoutReady() {
        this.addTopBar({icon: "iconLock", title: "Vault", position: "right", callback: (e) => this.openTopBarMenu(e)});
        await this.reindex();
        this.tree.start();
        this.refreshAll();
        this.warnLeftUnlocked();
        this.reindexTimer = window.setInterval(() => this.reindex(), 60_000);
    }

    onunload() {
        this.lockAll("unload"); // best effort
        this.eventBus.off("loaded-protyle-static", this.onProtyle);
        this.eventBus.off("switch-protyle", this.onProtyle);
        this.eventBus.off("open-menu-doctree", this.onDocTreeMenu);
        this.eventBus.off("click-editortitleicon", this.onTitleMenu);
        this.eventBus.off("lock-screen", this.onLockScreen);
        this.eventBus.off("sync-end", this.onSyncEnd);
        for (const ev of ACTIVITY_EVENTS) window.removeEventListener(ev, this.onActivity, {capture: true});
        document.removeEventListener("visibilitychange", this.onVisibility);
        clearInterval(this.tick);
        clearInterval(this.reindexTimer);
        this.tree.stop();
        removeAllEditorUI();
    }

    // ================================================================= state

    private async reindex() {
        try {
            const rows = await api.sql(`SELECT block_id, name, value FROM attributes
                WHERE name IN ('custom-vault', 'custom-vault-state') LIMIT 1000000`);
            const m = new Map<string, {scope: Scope | null, state: "locked" | "unlocked" | null}>();
            for (const r of rows) {
                const e = m.get(r.block_id) ?? {scope: null, state: null};
                if (r.name === "custom-vault") e.scope = r.value;
                else e.state = r.value;
                m.set(r.block_id, e);
            }
            // Keep fresher local knowledge for docs we touched (the index can lag a moment).
            for (const [id, v] of this.status) if (this.busy.has(id)) m.set(id, v);
            this.status = m;
            for (const nb of await api.listNotebooks()) this.boxNames.set(nb.id, nb.name);
        } catch (e) {
            console.warn("[vault] reindex failed", e);
        }
        this.tree.schedule();
    }

    private mark(docId: string, st: Pick<DocStatus, "scope" | "state">) {
        if (st.scope || st.state) this.status.set(docId, {scope: st.scope, state: st.state});
        else this.status.delete(docId);
        this.tree.schedule();
    }

    private effective(docId: string, box: string): Effective {
        const s = this.status.get(docId);
        if (s?.scope) return {scope: s.scope, state: s.state === "locked" ? "locked" : "unlocked"};
        if (this.config.notebooks[box]) return {scope: "notebook", state: "unlocked"};
        return {scope: null, state: "plain"};
    }

    private async freshEffective(docId: string, box: string): Promise<Effective> {
        this.mark(docId, await docStatus(docId));
        return this.effective(docId, box);
    }

    private boxName(box: string) {
        return this.boxNames.get(box) ?? "notebook";
    }

    private boxLabel(box: string) {
        return this.esc(this.boxName(box));
    }

    private async saveConfig() {
        await this.saveData(CONFIG_FILE, this.config);
        this.tree.schedule();
    }

    // ================================================================= events

    private onProtyle = (e: CustomEvent<{protyle: IProtyle}>) => this.refreshProtyle(e.detail.protyle);
    private onLockScreen = () => this.lockAll("lock-screen");
    private onSyncEnd = async () => {
        await this.reindex();
        this.refreshAll();
    };
    private onActivity = () => {
        this.lastActivity = Date.now();
    };
    private onVisibility = () => {
        if (document.hidden && this.config.lockOnHide) this.lockAll("hidden");
    };

    private idleRemainingMs() {
        return this.config.autoLockMinutes * 60_000 - (Date.now() - this.lastActivity);
    }

    private onTick = () => {
        const m = this.config.autoLockMinutes;
        if (m > 0 && this.keys.size > 0 && this.idleRemainingMs() <= 0) {
            this.lastActivity = Date.now();
            this.lockAll("idle");
        }
        updateBannerTimers((protyleEl) => {
            const p = this.editors().find((x) => x.element === protyleEl);
            if (!p) return "";
            const e = this.effective(p.block.rootID!, p.notebookId!);
            const hasKey = this.keys.has(e.scope === "notebook" ? "box:" + p.notebookId : "note:" + p.block.rootID);
            if (!hasKey) return "Unlocked in an earlier session · password needed to lock";
            if (m <= 0) return "Auto-lock off";
            const left = this.idleRemainingMs();
            return left < 60_000 ? `Locking in ${Math.max(0, Math.ceil(left / 1000))}s…` : `Auto-locks after ${m} min idle`;
        });
    };

    // ================================================================= editor UI

    private editors(docId?: string, box?: string): IProtyle[] {
        return getAllEditor()
            .map((e) => e.protyle)
            .filter((p) => p?.element?.isConnected && (!docId || p.block?.rootID === docId) && (!box || p.notebookId === box));
    }

    private refreshAll() {
        this.editors().forEach((p) => this.refreshProtyle(p));
    }

    private async refreshProtyle(p: IProtyle) {
        const docId = p.block?.rootID;
        const box = p.notebookId!;
        if (!api.isId(docId) || !p.element) return;
        if (this.busy.has(docId) || this.busy.has("box:" + box)) {
            hideBanner(p);
            showMask(p, {kind: "busy", text: "Working…"});
            return;
        }
        let e: Effective;
        try {
            e = await this.freshEffective(docId, box);
        } catch {
            return;
        }
        ensureButton(p, e.state, () => this.onButton(p.block.rootID!, p.notebookId!));
        if (e.state === "locked") {
            hideBanner(p);
            showMask(p, {
                kind: "locked",
                scope: e.scope ?? "note",
                title: p.title?.editElement?.textContent?.trim() || "Locked note",
                notebookName: this.boxName(box),
                onUnlock: (pw) => e.scope === "notebook" ? this.unlockNotebook(box, pw) : this.unlockNote(docId, pw),
            });
        } else if (e.state === "unlocked") {
            hideMask(p);
            showBanner(p, {
                scope: e.scope!,
                notebookName: this.boxName(box),
                onLock: () => e.scope === "notebook" ? this.lockNotebook(box) : this.lockNote(docId),
            });
        } else {
            hideMask(p);
            hideBanner(p);
        }
    }

    /** Run an encrypt/decrypt job with a busy guard, busy screens and progress. */
    private async run(
        busyKey: string,
        target: {docs?: string[], box?: string},
        fn: (progress: (text: string, done: number, total: number) => void) => Promise<void>,
    ): Promise<boolean> {
        if (this.busy.has(busyKey)) {
            showMessage("Vault is already working on this…");
            return false;
        }
        this.busy.add(busyKey);
        const targets = () => target.box ? this.editors(undefined, target.box) : (target.docs ?? []).flatMap((d) => this.editors(d));
        targets().forEach((p) => {
            hideBanner(p);
            showMask(p, {kind: "busy", text: "Working…"});
        });
        const progress = (text: string, done: number, total: number) => {
            targets().forEach((p) => setMaskProgress(p, text, total ? done / total : 0));
            if (total > 1) showMessage(`Vault: ${text}`, 0, "info", PROGRESS_ID);
        };
        try {
            await fn(progress);
            return true;
        } catch (e) {
            console.error("[vault]", e);
            showMessage(`Vault: ${errMsg(e)}`, 8000, "error");
            return false;
        } finally {
            this.busy.delete(busyKey);
            hideMessage(PROGRESS_ID);
            targets().forEach((p) => {
                const ov = p.element.querySelector(":scope > .vault-mask") as HTMLElement | null;
                if (ov) delete ov.dataset.sig;
            });
            this.refreshAll();
        }
    }

    // ================================================================= key helpers

    /** Cached key, or ask for the existing password. */
    private async obtainKey(cacheKey: string, kdf: KdfParams, title: string, message: string): Promise<VaultKey | null> {
        const cached = this.keys.get(cacheKey);
        if (cached) return cached;
        return this.askKey(cacheKey, kdf, title, message, "Continue");
    }

    /** Always ask for the current password (used for sensitive actions). */
    private async askKey(cacheKey: string, kdf: KdfParams, title: string, message: string, okLabel: string): Promise<VaultKey | null> {
        let vk: VaultKey | null = null;
        const ok = await promptPassword({
            title, message, okLabel,
            verify: async (pw) => (vk = await unlockKey(pw, kdf)) ? null : "Wrong password.",
        });
        if (!ok || !vk) return null;
        this.keys.set(cacheKey, vk);
        return vk;
    }

    private async noteKdf(docId: string): Promise<KdfParams | null> {
        return (await docStatus(docId)).kdf ?? (await readBlob(docId))?.blob.kdf ?? null;
    }

    private async notebookKdf(box: string): Promise<KdfParams | null> {
        const rec = this.config.notebooks[box];
        if (rec) return rec.kdf;
        // Plugin storage lost: recover parameters from any encrypted doc of the notebook.
        if (!api.isId(box)) return null;
        const rows = await api.sql(`SELECT block_id FROM attributes WHERE box = '${box}'
            AND name = 'custom-vault' AND value = 'notebook' LIMIT 50`);
        for (const r of rows) {
            if (!api.isId(r.block_id)) continue;
            const b = await readBlob(r.block_id);
            if (b) return b.blob.kdf;
        }
        return null;
    }

    private docTitle(docId: string) {
        return this.editors(docId)[0]?.title?.editElement?.textContent?.trim() || "this note";
    }

    // ================================================================= entry points

    private toggleActive() {
        const p = getActiveEditor()?.protyle;
        if (p?.block?.rootID) this.onButton(p.block.rootID, p.notebookId!);
        else showMessage("Vault: open a note first.");
    }

    /** The one-button behaviour: protect → lock → unlock, depending on state. */
    async onButton(docId: string, box: string) {
        if (!api.isId(docId)) return;
        const e = await this.freshEffective(docId, box);
        if (e.state === "locked") {
            const p = this.editors(docId)[0];
            if (p && focusMask(p)) return;
            if (e.scope === "notebook") return this.promptUnlockNotebook(box);
            await promptPassword({title: "Unlock note", verify: (pw) => this.unlockNote(docId, pw)});
        } else if (e.state === "unlocked") {
            if (e.scope === "notebook") await this.lockNotebook(box);
            else await this.lockNote(docId);
        } else {
            await this.protectNote(docId);
        }
    }

    // ================================================================= notes

    async protectNote(docId: string) {
        const pw = await promptNewPassword({
            title: "Protect note",
            lead: `Choose a password for <b>${this.esc(this.docTitle(docId))}</b>. The note is encrypted as soon as you confirm.`,
            okLabel: "Protect & lock",
            explain: true,
        });
        if (!pw) return;
        const vk = await createKey(pw);
        if (await this.run(docId, {docs: [docId]}, () => lockDoc(docId, vk, "note"))) {
            this.keys.set("note:" + docId, vk);
            this.mark(docId, {scope: "note", state: "locked"});
            showMessage("Vault: note protected and locked.");
        }
    }

    async lockNote(docId: string) {
        const kdf = await this.noteKdf(docId);
        if (!kdf) {
            showMessage("Vault: this note's password data is missing. Remove protection and protect it again.", 8000, "error");
            return;
        }
        const vk = await this.obtainKey("note:" + docId, kdf, "Lock note",
            "This note was unlocked in an earlier session. Enter its password to lock it again.");
        if (!vk) return;
        if (await this.run(docId, {docs: [docId]}, () => lockDoc(docId, vk, "note"))) {
            this.mark(docId, {scope: "note", state: "locked"});
        }
    }

    /** Returns an error message, or null on success. */
    async unlockNote(docId: string, password: string): Promise<string | null> {
        try {
            const kdf = await this.noteKdf(docId);
            if (!kdf) return "No encrypted data found in this note.";
            const vk = await unlockKey(password, kdf);
            if (!vk) return "Wrong password.";
            if (!await this.run(docId, {docs: [docId]}, () => unlockDoc(docId, vk))) return "Could not decrypt the note.";
            this.keys.set("note:" + docId, vk);
            this.mark(docId, {scope: "note", state: "unlocked"});
            this.lastActivity = Date.now();
            return null;
        } catch (e) {
            return errMsg(e);
        }
    }

    async changeNotePassword(docId: string) {
        const kdf = await this.noteKdf(docId);
        if (!kdf) return;
        const old = await this.askKey("note:" + docId, kdf, "Change note password", "Enter the <b>current</b> password.", "Next");
        if (!old) return;
        const pw = await promptNewPassword({title: "Change note password", lead: "Choose the new password.", okLabel: "Change password"});
        if (!pw) return;
        const nk = await createKey(pw);
        const wasLocked = (await docStatus(docId)).state === "locked";
        const ok = await this.run(docId, {docs: [docId]}, async () => {
            if (wasLocked) {
                await unlockDoc(docId, old);
                await lockDoc(docId, nk, "note");
            } else {
                await api.setAttrs(docId, {[ATTR_KDF]: JSON.stringify(nk.kdf)});
            }
        });
        if (ok) {
            this.keys.set("note:" + docId, nk);
            showMessage("Vault: password changed.");
        }
    }

    async removeNoteProtection(docId: string) {
        const st = await docStatus(docId);
        if (st.scope !== "note") return;
        const ok = await promptPassword({
            title: "Remove protection",
            message: "The note will be decrypted and stored as a normal, unencrypted note.",
            okLabel: "Remove protection",
            danger: true,
            verify: async (pw) => {
                if (st.state === "locked") return this.unlockNote(docId, pw);
                const kdf = await this.noteKdf(docId);
                return kdf && await unlockKey(pw, kdf) ? null : "Wrong password.";
            },
        });
        if (!ok) return;
        await clearDocAttrs(docId);
        this.keys.delete("note:" + docId);
        this.mark(docId, {scope: null, state: null});
        this.refreshAll();
        showMessage("Vault: protection removed.");
    }

    // ================================================================= notebooks

    async protectNotebook(box: string) {
        const pw = await promptNewPassword({
            title: `Protect notebook “${this.boxLabel(box)}”`,
            lead: "Every note in this notebook will be encrypted with this one password. Unlocking any of them unlocks the whole notebook.",
            okLabel: "Protect & lock",
            explain: true,
        });
        if (!pw) return;
        const vk = await createKey(pw);
        this.config.notebooks[box] = {kdf: vk.kdf, locked: false};
        this.keys.set("box:" + box, vk);
        await this.saveConfig();
        await this.encryptNotebook(box, vk);
    }

    async lockNotebook(box: string) {
        const kdf = await this.notebookKdf(box);
        if (!kdf) return this.protectNotebook(box);
        const vk = await this.obtainKey("box:" + box, kdf, `Lock “${this.boxLabel(box)}”`,
            "This notebook was unlocked in an earlier session. Enter its password to lock it again.");
        if (!vk) return;
        if (!this.config.notebooks[box]) this.config.notebooks[box] = {kdf, locked: false};
        await this.encryptNotebook(box, vk);
    }

    private async encryptNotebook(box: string, vk: VaultKey, quiet = false) {
        const name = this.boxLabel(box);
        let failed = 0;
        let skipped = 0;
        const ok = await this.run("box:" + box, {box}, async (progress) => {
            await api.flushTransaction();
            const ids = await api.listDocIds(box);
            for (let i = 0; i < ids.length; i++) {
                progress(`Encrypting “${name}” · ${i + 1} of ${ids.length}`, i, ids.length);
                const id = ids[i];
                try {
                    const st = await docStatus(id);
                    if (st.state === "locked") continue;
                    if (st.scope === "note") { // has its own password
                        const nk = this.keys.get("note:" + id);
                        if (nk) {
                            await lockDoc(id, nk, "note");
                            this.mark(id, {scope: "note", state: "locked"});
                        } else skipped++;
                        continue;
                    }
                    await lockDoc(id, vk, "notebook");
                    this.mark(id, {scope: "notebook", state: "locked"});
                } catch (e) {
                    failed++;
                    console.error("[vault] lock failed for", id, e);
                }
            }
        });
        this.config.notebooks[box].locked = ok && failed === 0;
        await this.saveConfig();
        if (!ok || quiet) return;
        let msg = `Vault: “${name}” is locked.`;
        if (skipped) msg += ` ${skipped} note(s) with their own password stayed unlocked; lock them separately.`;
        if (failed) msg += ` ${failed} note(s) failed; see the developer console.`;
        showMessage(msg, failed || skipped ? 10000 : 3000, failed ? "error" : "info");
    }

    private async promptUnlockNotebook(box: string) {
        await promptPassword({title: `Unlock “${this.boxLabel(box)}”`, verify: (pw) => this.unlockNotebook(box, pw)});
    }

    /** Returns an error message, or null on success. */
    async unlockNotebook(box: string, password: string): Promise<string | null> {
        try {
            const kdf = await this.notebookKdf(box);
            if (!kdf) return "No password is set for this notebook.";
            const vk = await unlockKey(password, kdf);
            if (!vk) return "Wrong password.";
            if (!this.config.notebooks[box]) this.config.notebooks[box] = {kdf, locked: true};
            this.keys.set("box:" + box, vk);
            this.lastActivity = Date.now();
            return await this.decryptNotebook(box, vk) ? null : "Decryption failed.";
        } catch (e) {
            return errMsg(e);
        }
    }

    private async decryptNotebook(box: string, vk: VaultKey): Promise<boolean> {
        const name = this.boxLabel(box);
        let failed = 0;
        const ok = await this.run("box:" + box, {box}, async (progress) => {
            const ids = await api.listDocIds(box);
            for (let i = 0; i < ids.length; i++) {
                progress(`Decrypting “${name}” · ${i + 1} of ${ids.length}`, i, ids.length);
                try {
                    const st = await docStatus(ids[i]);
                    if (st.scope === "notebook" && st.state === "locked") {
                        await unlockDoc(ids[i], vk);
                        this.mark(ids[i], {scope: "notebook", state: "unlocked"});
                    }
                } catch (e) {
                    failed++;
                    console.error("[vault] unlock failed for", ids[i], e);
                }
            }
        });
        this.config.notebooks[box].locked = !ok || failed > 0;
        await this.saveConfig();
        if (failed) showMessage(`Vault: ${failed} note(s) could not be decrypted; see the developer console.`, 8000, "error");
        return ok;
    }

    async changeNotebookPassword(box: string) {
        const kdf = await this.notebookKdf(box);
        if (!kdf) return;
        const name = this.boxLabel(box);
        const old = await this.askKey("box:" + box, kdf, `Change password of “${name}”`, "Enter the <b>current</b> password.", "Next");
        if (!old) return;
        const pw = await promptNewPassword({title: `Change password of “${name}”`, lead: "Choose the new password.", okLabel: "Change password"});
        if (!pw) return;
        const nk = await createKey(pw);
        const wasLocked = this.config.notebooks[box]?.locked ?? true;
        // Decrypt with the old key first, so that no note is ever left under an unknown key.
        if (wasLocked && !await this.decryptNotebook(box, old)) return;
        if (this.config.notebooks[box]?.locked) {
            showMessage("Vault: some notes could not be decrypted, so the password was not changed.", 8000, "error");
            return;
        }
        this.config.notebooks[box] = {kdf: nk.kdf, locked: false};
        this.keys.set("box:" + box, nk);
        await this.saveConfig();
        if (wasLocked) await this.encryptNotebook(box, nk, true);
        showMessage("Vault: notebook password changed.");
    }

    async removeNotebookProtection(box: string) {
        if (!this.config.notebooks[box]) return;
        const name = this.boxLabel(box);
        const ok = await promptPassword({
            title: `Remove protection from “${name}”`,
            message: "All notes in this notebook will be decrypted and stored as normal, unencrypted notes.",
            okLabel: "Remove protection",
            danger: true,
            verify: (pw) => this.unlockNotebook(box, pw),
        });
        if (!ok || this.config.notebooks[box]?.locked) return;
        for (const id of await api.listDocIds(box)) {
            if ((await docStatus(id)).scope === "notebook") {
                await clearDocAttrs(id);
                this.mark(id, {scope: null, state: null});
            }
        }
        delete this.config.notebooks[box];
        this.keys.delete("box:" + box);
        await this.saveConfig();
        this.refreshAll();
        showMessage(`Vault: protection removed from “${name}”.`);
    }

    // ================================================================= lock all

    /** Re-encrypt everything we hold a key for (never prompts). */
    async lockAll(reason: "manual" | "idle" | "hidden" | "lock-screen" | "unload") {
        let n = 0;
        for (const [k, vk] of [...this.keys]) {
            const i = k.indexOf(":");
            const kind = k.slice(0, i);
            const id = k.slice(i + 1);
            try {
                if (kind === "note") {
                    const st = await docStatus(id);
                    if (st.scope === "note" && st.state === "unlocked") {
                        if (await this.run(id, {docs: [id]}, () => lockDoc(id, vk, "note"))) {
                            this.mark(id, {scope: "note", state: "locked"});
                            n++;
                        }
                    }
                } else if (this.config.notebooks[id] && !this.config.notebooks[id].locked) {
                    await this.encryptNotebook(id, vk, true);
                    n++;
                }
            } catch (e) {
                console.error("[vault] lock failed for", k, e);
            }
        }
        if (reason === "unload") return;
        const why = {manual: "", idle: " after inactivity", hidden: " because SiYuan was hidden", "lock-screen": ""}[reason];
        if (n) showMessage(`Vault: locked ${n} item(s)${why}.`);
        else if (reason === "manual") {
            const left = await this.unlockedSummary().catch(() => null);
            showMessage(left && (left.notes.length || left.boxes.length)
                ? "Vault: some items were unlocked in an earlier session; lock them from the Vault menu (password needed)."
                : "Vault: nothing is unlocked.");
        }
    }

    // ================================================================= menus

    private esc(s: string) {
        return s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
    }

    private noteMenu(docId: string, box: string): IMenu[] {
        const e = this.effective(docId, box);
        if (e.scope === "notebook") return this.notebookMenu(box);
        if (e.scope === "note") {
            return [
                e.state === "locked"
                    ? {icon: "iconUnlock", label: "Unlock note…", click: () => this.onButton(docId, box)}
                    : {icon: "iconLock", label: "Lock note", click: () => this.lockNote(docId)},
                {icon: "iconKey", label: "Change password…", click: () => this.changeNotePassword(docId)},
                {icon: "iconTrashcan", label: "Remove protection…", click: () => this.removeNoteProtection(docId)},
            ];
        }
        return [
            {icon: "iconLock", label: "Protect note with password…", click: () => this.protectNote(docId)},
            {icon: "iconFiles", label: `Protect whole notebook “${this.boxLabel(box)}”…`, click: () => this.protectNotebook(box)},
        ];
    }

    private notebookMenu(box: string): IMenu[] {
        const r = this.config.notebooks[box];
        if (!r) return [{icon: "iconLock", label: "Protect notebook with password…", click: () => this.protectNotebook(box)}];
        return [
            r.locked
                ? {icon: "iconUnlock", label: "Unlock notebook…", click: () => this.promptUnlockNotebook(box)}
                : {icon: "iconLock", label: "Lock notebook", click: () => this.lockNotebook(box)},
            {icon: "iconKey", label: "Change notebook password…", click: () => this.changeNotebookPassword(box)},
            {icon: "iconTrashcan", label: "Remove notebook protection…", click: () => this.removeNotebookProtection(box)},
        ];
    }

    private addVaultSubmenu(menu: any, items: IMenu[]) {
        menu.addSeparator();
        menu.addItem({
            icon: "iconLock",
            label: "Vault",
            type: "submenu",
            submenu: [...items, {type: "separator"}, {icon: "iconHelp", label: "How Vault works", click: showHowItWorks}],
        });
    }

    private onDocTreeMenu = (e: CustomEvent<any>) => {
        const {menu, type, items} = e.detail;
        const it = items?.[0];
        if (!it) return;
        if (type === "notebook") {
            const box = it.notebookId || it.id;
            if (api.isId(box)) this.addVaultSubmenu(menu, this.notebookMenu(box));
        } else if (type === "doc" && api.isId(it.id)) {
            this.addVaultSubmenu(menu, this.noteMenu(it.id, it.notebookId));
        }
    };

    private onTitleMenu = (e: CustomEvent<any>) => {
        const {menu, protyle} = e.detail;
        const docId = protyle?.block?.rootID;
        if (api.isId(docId)) this.addVaultSubmenu(menu, this.noteMenu(docId, protyle.notebookId));
    };

    private async unlockedSummary() {
        const rows = await api.sql(`SELECT b.id AS id, b.box AS box, b.content AS title,
                (SELECT x.value FROM attributes x WHERE x.block_id = b.id AND x.name = 'custom-vault') AS scope
            FROM blocks b JOIN attributes a ON a.block_id = b.id
            WHERE b.type = 'd' AND a.name = 'custom-vault-state' AND a.value = 'unlocked' LIMIT 5000`);
        const notes = rows.filter((r) => r.scope === "note" && api.isId(r.id));
        const boxes = new Set<string>(rows.filter((r) => r.scope === "notebook").map((r) => r.box));
        for (const [box, rec] of Object.entries(this.config.notebooks)) if (!rec.locked) boxes.add(box);
        return {notes, boxes: [...boxes].filter(api.isId)};
    }

    private async warnLeftUnlocked() {
        try {
            const {notes, boxes} = await this.unlockedSummary();
            const parts = [notes.length && `${notes.length} note(s)`, boxes.length && `${boxes.length} notebook(s)`].filter(Boolean);
            if (parts.length) {
                showMessage(`Vault: ${parts.join(" and ")} are still unlocked from an earlier session (plain text on disk). Use the 🔒 Vault menu in the top bar to lock them.`, 12000);
            }
        } catch { /* index not ready yet */ }
    }

    private async openTopBarMenu(event: MouseEvent) {
        const rect = ((event.currentTarget || event.target) as HTMLElement).getBoundingClientRect();
        await this.reindex();
        const {notes, boxes} = await this.unlockedSummary().catch(() => ({notes: [] as any[], boxes: [] as string[]}));
        const menu = new Menu("vault-topbar");
        const p = getActiveEditor()?.protyle;
        if (p?.block?.rootID) {
            const e = this.effective(p.block.rootID, p.notebookId!);
            const label = {plain: "Protect current note…", unlocked: "Lock current note", locked: "Unlock current note…"}[e.state];
            menu.addItem({icon: e.state === "locked" ? "iconUnlock" : "iconLock", label, accelerator: "⌥⌘L",
                click: () => this.onButton(p.block.rootID!, p.notebookId!)});
        }
        const unlockedCount = notes.length + boxes.length;
        menu.addItem({
            icon: "iconLock",
            label: unlockedCount ? `Lock everything (${unlockedCount} unlocked)` : "Lock everything",
            accelerator: "⇧⌥⌘L",
            disabled: unlockedCount === 0,
            click: async () => {
                await this.lockAll("manual");
                // Items unlocked in an earlier session need their password.
                const rest = await this.unlockedSummary();
                for (const box of rest.boxes) await this.lockNotebook(box);
                for (const n of rest.notes) await this.lockNote(n.id);
            },
        });

        if (unlockedCount) {
            menu.addItem({type: "separator"});
            menu.addItem({type: "readonly", label: "Unlocked now — click to lock"});
            for (const box of boxes) {
                menu.addItem({icon: "iconFiles", label: this.boxLabel(box), click: () => this.lockNotebook(box)});
            }
            for (const n of notes.slice(0, 25)) {
                menu.addItem({icon: "iconFile", label: n.title || n.id, click: () => this.lockNote(n.id)});
            }
        }
        const locked = Object.entries(this.config.notebooks).filter(([, r]) => r.locked);
        if (locked.length) {
            menu.addItem({type: "separator"});
            menu.addItem({type: "readonly", label: "Locked notebooks — click to unlock"});
            for (const [box] of locked) {
                menu.addItem({icon: "iconLock", label: this.boxLabel(box), click: () => this.promptUnlockNotebook(box)});
            }
        }
        menu.addItem({type: "separator"});
        menu.addItem({icon: "iconHelp", label: "How Vault works", click: showHowItWorks});
        menu.addItem({icon: "iconSettings", label: "Settings", click: () => this.openSetting()});
        menu.open({x: rect.right, y: rect.bottom, isLeft: true});
    }

    // ================================================================= settings

    private setupSettings() {
        const minutes = document.createElement("input");
        minutes.type = "number";
        minutes.min = "0";
        minutes.className = "b3-text-field fn__flex-center fn__size200";
        const hide = document.createElement("input");
        hide.type = "checkbox";
        hide.className = "b3-switch fn__flex-center";
        const help = document.createElement("button");
        help.className = "b3-button b3-button--outline fn__flex-center fn__size200";
        help.textContent = "How Vault works";
        help.addEventListener("click", showHowItWorks);

        this.setting = new Setting({
            confirmCallback: async () => {
                this.config.autoLockMinutes = Math.max(0, Math.floor(Number(minutes.value) || 0));
                this.config.lockOnHide = hide.checked;
                await this.saveConfig();
            },
        });
        this.setting.addItem({
            title: "Auto-lock after inactivity",
            description: "Minutes without typing or clicking before everything unlocked is encrypted again. 0 turns auto-lock off.",
            createActionElement: () => {
                minutes.value = String(this.config.autoLockMinutes);
                return minutes;
            },
        });
        this.setting.addItem({
            title: "Lock when SiYuan is hidden",
            description: "Lock everything when the window is minimized or hidden.",
            createActionElement: () => {
                hide.checked = this.config.lockOnHide;
                return hide;
            },
        });
        this.setting.addItem({
            title: "How it works",
            description: "A short explanation of locking, unlocking and what is protected.",
            actionElement: help,
        });
    }
}
