/**
 * SiYuan Vault — encrypt notes, notebooks and single secrets with a password.
 *
 * Document states:  plain → (protect) → locked ⇄ unlocked
 *   locked:   body replaced by an encrypted blob (see vault.ts)
 *   unlocked: decrypted for editing (plain text on disk until locked again)
 *   view:     decrypted in memory only, shown read-only over a locked note
 *
 * Security model: opening locked content ALWAYS requires the password. Password keys and
 * notebook private keys are derived for one operation and then dropped; they are never cached.
 * The only key material kept in memory is a per-note relock key (a fresh content key sealed
 * for that note's password), which can encrypt that one note again but cannot decrypt
 * anything that is currently locked.
 */
import {
    confirm, getActiveEditor, getAllEditor, hideMessage, IMenu, IProtyle, Menu, openTab, Plugin, showMessage,
} from "siyuan";
import * as api from "./api";
import {
    createKey, KdfParams, newDek, newNotebookKeyPair, open, openDek, openDekRaw, openPrivateKey, recoverPassword,
    resealPrivateKey, seal, Sealed, sealDek, unlockKey, unwrapNotebookDek, VaultKey, wrapDekForNotebook,
} from "./crypto";
import {
    esc, promptCreateSecret, promptNewPassword, promptPassword, promptRecoveryKey, RECOVERY, showHowItWorks,
    showRecoveryKey, showSecret,
} from "./dialogs";
import {
    BannerKind, DocState, ensureButton, focusLockCard, hideBanner, hideMask, isViewing, removeAllEditorUI, setBusyProgress,
    showBanner, showBusy, showLockCard, showView, UnlockMode, updateBannerTimers,
} from "./editor-ui";
import {buildSettings} from "./settings";
import {TreeBadges} from "./tree";
import {
    assetUrls, ATTR_KDF, Blob, clearDocAttrs, docStatus, DocStatus, Header, lockDoc, LockOptions, NotebookHeader, NoteHeader,
    openPayload, readBlob, rewriteHeader, Scope, unlockDoc,
} from "./vault";

const CONFIG_FILE = "vault-config.json";
const PROGRESS_ID = "vault-progress";
const ATTR_SECRET = "custom-vault-secret";
const ACTIVITY_EVENTS = ["keydown", "mousedown", "wheel", "touchstart"];

export interface NotebookRecord {
    kdf: KdfParams;
    pub?: string;
    priv?: Sealed;
    locked: boolean;
}

export interface Config {
    autoLockMinutes: number;
    lockOnHide: boolean;
    defaultUnlock: UnlockMode;
    autoEncrypt: boolean;
    hideTitles: boolean;
    encryptAssets: boolean;
    recoveryKeys: boolean;
    cascadeRemove: boolean;
    master?: {kdf: KdfParams};
    notebooks: Record<string, NotebookRecord>;
}

interface SecretData extends Sealed {
    v: 1;
    kdf: KdfParams;
}

interface Effective {
    scope: Scope | null;
    state: DocState;
    banner?: BannerKind;
}

type RecoveryTarget = {kind: "note", docId: string} | {kind: "notebook", box: string} | {kind: "master"};

const errMsg = (e: any) => String(e?.message ?? e);

export default class VaultPlugin extends Plugin {
    config: Config = {
        autoLockMinutes: 10, lockOnHide: false, defaultUnlock: "view", autoEncrypt: true,
        hideTitles: false, encryptAssets: false, recoveryKeys: true, cascadeRemove: false, notebooks: {},
    };
    /**
     * Notes unlocked for editing in this session → a ready-made header + fresh content key to
     * encrypt them again without the password. Never persisted. Cannot open any locked note.
     */
    private relock = new Map<string, {header: NoteHeader, dek: CryptoKey}>();
    private busy = new Set<string>();
    /** protyle id → doc id currently shown in the read-only viewer. */
    private views = new Map<string, string>();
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
    private slowTimer = 0;
    private sweeping = false;

    // ================================================================= lifecycle

    async onload() {
        const saved = await this.loadData(CONFIG_FILE);
        if (saved && typeof saved === "object") {
            this.config = {...this.config, ...saved, notebooks: {...(saved.notebooks || {})}};
        }

        this.eventBus.on("loaded-protyle-static", this.onProtyle);
        this.eventBus.on("switch-protyle", this.onProtyle);
        this.eventBus.on("destroy-protyle", this.onDestroyProtyle);
        this.eventBus.on("open-menu-doctree", this.onDocTreeMenu);
        this.eventBus.on("click-editortitleicon", this.onTitleMenu);
        this.eventBus.on("click-editorcontent", this.onEditorClick);
        this.eventBus.on("lock-screen", this.onLockScreen);
        this.eventBus.on("sync-end", this.onSyncEnd);

        this.protyleSlash = [{
            filter: ["secret", "vault", "password"],
            html: `<div class="b3-list-item__first"><svg class="b3-list-item__graphic"><use xlink:href="#iconLock"></use></svg><span class="b3-list-item__text">Secret (encrypted value)</span></div>`,
            id: "vault-secret",
            callback: (protyle: any, nodeElement: HTMLElement) => this.createSecret(nodeElement),
        }];

        this.addCommand({
            langKey: "vaultToggle",
            langText: "Vault: lock / unlock current note",
            hotkey: "⌥⌘L",
            editorCallback: (p: IProtyle) => this.onButton(p),
            callback: () => this.toggleActive(),
        });
        this.addCommand({
            langKey: "vaultLockAll",
            langText: "Vault: lock everything now",
            hotkey: "⇧⌥⌘L",
            callback: () => this.lockAll("manual"),
        });

        this.setting = buildSettings(this);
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
        this.slowTimer = window.setInterval(async () => {
            await this.reindex();
            this.sweep();
        }, 60_000);
    }

    onunload() {
        this.lockAll("unload");
        this.eventBus.off("loaded-protyle-static", this.onProtyle);
        this.eventBus.off("switch-protyle", this.onProtyle);
        this.eventBus.off("destroy-protyle", this.onDestroyProtyle);
        this.eventBus.off("open-menu-doctree", this.onDocTreeMenu);
        this.eventBus.off("click-editortitleicon", this.onTitleMenu);
        this.eventBus.off("click-editorcontent", this.onEditorClick);
        this.eventBus.off("lock-screen", this.onLockScreen);
        this.eventBus.off("sync-end", this.onSyncEnd);
        for (const ev of ACTIVITY_EVENTS) window.removeEventListener(ev, this.onActivity, {capture: true});
        document.removeEventListener("visibilitychange", this.onVisibility);
        clearInterval(this.tick);
        clearInterval(this.slowTimer);
        this.tree.stop();
        removeAllEditorUI();
    }

    async saveConfig() {
        await this.saveData(CONFIG_FILE, this.config);
        this.tree.schedule();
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
        if (s?.scope === "note") return {scope: "note", state: s.state === "locked" ? "locked" : "unlocked", banner: "note"};
        const rec = this.config.notebooks[box];
        if (s?.scope === "notebook" || rec) {
            if (s?.state === "locked") return {scope: "notebook", state: "locked"};
            const banner: BannerKind = rec?.locked ? (s?.scope ? "single" : "pending") : "notebook";
            return {scope: "notebook", state: "unlocked", banner};
        }
        return {scope: null, state: "plain"};
    }

    private async freshEffective(docId: string, box: string): Promise<Effective> {
        this.mark(docId, await docStatus(docId));
        return this.effective(docId, box);
    }

    boxName(box: string) {
        return this.boxNames.get(box) ?? "notebook";
    }

    private boxLabel(box: string) {
        return esc(this.boxName(box));
    }

    private lockOptions(): LockOptions {
        return {hideTitle: this.config.hideTitles, encryptAssets: this.config.encryptAssets};
    }

    isMaster(kdf?: KdfParams | null) {
        return !!kdf && !!this.config.master && this.config.master.kdf.salt === kdf.salt;
    }

    // ================================================================= events

    private onProtyle = (e: CustomEvent<{protyle: IProtyle}>) => this.refreshProtyle(e.detail.protyle);
    private onDestroyProtyle = (e: CustomEvent<{protyle: IProtyle}>) => {
        this.views.delete(e.detail.protyle?.id);
        setTimeout(() => this.sweep(), 800);
    };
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

    private hasOpenSecrets() {
        if (this.views.size > 0 || this.relock.size > 0) return true;
        if (Object.values(this.config.notebooks).some((r) => !r.locked)) return true;
        for (const s of this.status.values()) if (s.scope === "notebook" && s.state === "unlocked") return true;
        return false;
    }

    private onTick = () => {
        const m = this.config.autoLockMinutes;
        if (m > 0 && this.hasOpenSecrets() && this.idleRemainingMs() <= 0) {
            this.lastActivity = Date.now();
            this.lockAll("idle");
        }
        updateBannerTimers((protyleEl) => {
            const p = this.editors().find((x) => x.element === protyleEl);
            if (!p) return "";
            const e = this.effective(p.block.rootID!, p.notebookId!);
            if (e.banner === "pending" || e.banner === "single") return this.config.autoEncrypt ? "" : "Auto-encrypt is off";
            if (m <= 0) return "Auto-lock off";
            const left = this.idleRemainingMs();
            return left < 60_000 ? `Locking in ${Math.max(0, Math.ceil(left / 1000))}s…` : `Auto-locks after ${m} min idle`;
        });
    };

    private onEditorClick = (e: CustomEvent<{protyle: IProtyle, event: MouseEvent}>) => {
        const el = (e.detail.event.target as HTMLElement)?.closest?.(`[${ATTR_SECRET}]`) as HTMLElement | null;
        if (!el) return;
        this.revealSecret(el.getAttribute(ATTR_SECRET) || "", (el.textContent || "").replace(/^🔒\s*/, "").trim(),
            el.getAttribute("data-node-id"));
    };

    // ================================================================= editor UI

    private editors(docId?: string, box?: string): IProtyle[] {
        return getAllEditor()
            .map((e) => e.protyle)
            .filter((p) => p?.element?.isConnected && (!docId || p.block?.rootID === docId) && (!box || p.notebookId === box));
    }

    refreshAll() {
        this.editors().forEach((p) => this.refreshProtyle(p));
    }

    private async refreshProtyle(p: IProtyle) {
        const docId = p.block?.rootID;
        const box = p.notebookId!;
        if (!api.isId(docId) || !p.element) return;
        if (this.busy.has(docId) || this.busy.has("box:" + box)) {
            hideBanner(p);
            showBusy(p);
            return;
        }
        let e: Effective;
        let st: DocStatus;
        try {
            st = await docStatus(docId);
            this.mark(docId, st);
            e = this.effective(docId, box);
        } catch {
            return;
        }
        ensureButton(p, e.state, () => this.onButton(p));
        if (e.state === "locked") {
            hideBanner(p);
            if (this.views.get(p.id) === docId && isViewing(p)) return;
            this.views.delete(p.id);
            const kdf = e.scope === "notebook" ? (await this.notebookRecord(box))?.kdf : st.kdf;
            showLockCard(p, {
                scope: e.scope ?? "note",
                title: p.title?.editElement?.textContent?.trim() || "Locked note",
                notebookName: this.boxName(box),
                defaultMode: this.config.defaultUnlock,
                singleNoteInNotebook: e.scope === "notebook",
                hasRecovery: !!kdf?.rec,
                onSubmit: (mode, pw) => this.openLocked(p, mode, pw),
                onRecover: () => this.recover(e.scope === "notebook" ? {kind: "notebook", box}
                    : this.isMaster(kdf) ? {kind: "master"} : {kind: "note", docId}),
            });
        } else {
            this.views.delete(p.id);
            hideMask(p);
            if (e.state === "unlocked") {
                showBanner(p, {
                    kind: e.banner!,
                    notebookName: this.boxName(box),
                    onLock: () => e.banner === "notebook" ? this.lockNotebook(box)
                        : e.banner === "note" ? this.lockNote(docId) : this.encryptDocInNotebook(docId, box),
                });
            } else {
                hideBanner(p);
            }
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
            showBusy(p);
        });
        const progress = (text: string, done: number, total: number) => {
            targets().forEach((p) => setBusyProgress(p, text, total ? done / total : 0));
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

    // ================================================================= keys

    /** Ask for the password. Keys are never cached, so every protected action asks. */
    async askKey(kdf: KdfParams, title: string, message?: string, okLabel = "Continue", recoveryTarget?: RecoveryTarget,
        danger = false): Promise<VaultKey | null> {
        return (await this.askKeyAndPassword(kdf, title, message, okLabel, recoveryTarget, danger))?.vk ?? null;
    }

    private async askKeyAndPassword(kdf: KdfParams, title: string, message?: string, okLabel = "Continue",
        recoveryTarget?: RecoveryTarget, danger = false): Promise<{vk: VaultKey, password: string} | null> {
        let vk: VaultKey | null = null;
        const pw = await promptPassword({
            title, message, okLabel, danger,
            recovery: !!kdf.rec && !!recoveryTarget,
            verify: async (p) => (vk = await unlockKey(p, kdf)) ? null : "Wrong password.",
        });
        if (pw === RECOVERY && recoveryTarget) {
            await this.recover(recoveryTarget);
            return null;
        }
        if (!pw || !vk) return null;
        return {vk, password: pw};
    }

    private async noteKdf(docId: string): Promise<KdfParams | null> {
        return (await docStatus(docId)).kdf ?? (await readBlob(docId))?.blob.kdf ?? null;
    }

    /** Notebook record from config, or reconstructed from an encrypted note if the config was lost. */
    private async notebookRecord(box: string): Promise<NotebookRecord | null> {
        const rec = this.config.notebooks[box];
        if (rec) return rec;
        if (!api.isId(box)) return null;
        const rows = await api.sql(`SELECT block_id FROM attributes WHERE box = '${box}'
            AND name = 'custom-vault' AND value = 'notebook' LIMIT 50`);
        for (const r of rows) {
            if (!api.isId(r.block_id)) continue;
            const b = (await readBlob(r.block_id))?.blob;
            if (!b) continue;
            const restored: NotebookRecord = b.v === 2 && b.scope === "notebook"
                ? {kdf: b.kdf, pub: b.pub, priv: b.priv, locked: true} : {kdf: b.kdf, locked: true};
            this.config.notebooks[box] = restored;
            await this.saveConfig();
            return restored;
        }
        return null;
    }

    private async noteHeader(vk: VaultKey): Promise<{header: NoteHeader, dek: CryptoKey}> {
        const {dek, raw} = await newDek();
        return {header: {scope: "note", kdf: vk.kdf, wk: await sealDek(vk.key, raw)}, dek};
    }

    private async notebookHeader(rec: NotebookRecord): Promise<{header: NotebookHeader, dek: CryptoKey}> {
        if (!rec.pub || !rec.priv) throw new Error("notebook keys missing");
        const {dek, raw} = await newDek();
        return {header: {scope: "notebook", kdf: rec.kdf, pub: rec.pub, priv: rec.priv, wk: await wrapDekForNotebook(rec.pub, raw)}, dek};
    }

    private noteDek(vk: VaultKey) {
        return async (blob: Blob) => blob.v === 1 ? vk.key : openDek(vk.key, (blob as NoteHeader).wk);
    }

    /** Content-key resolver for notebook notes. The private key is opened once per call site and never cached. */
    private notebookDek(box: string, vk: VaultKey) {
        let priv: Promise<CryptoKey> | null = null;
        return async (blob: Blob) => {
            if (blob.v === 1) return vk.key;
            priv ??= openPrivateKey(vk.key, this.config.notebooks[box]?.priv ?? (blob as NotebookHeader).priv);
            return unwrapNotebookDek(await priv, (blob as NotebookHeader).wk);
        };
    }

    /** Notebooks from Vault 2.0 have no key pair yet: create one with the password key. */
    private async ensureKeyPair(box: string, vk: VaultKey) {
        const rec = this.config.notebooks[box];
        if (!rec || (rec.pub && rec.priv)) return;
        const kp = await newNotebookKeyPair(vk.key);
        rec.pub = kp.pub;
        rec.priv = kp.priv;
        await this.saveConfig();
    }

    // ================================================================= lock card actions

    /**
     * View or unlock a locked note. The password is mandatory every time: there is no cached
     * key, so neither the lock card nor the read-only view can open or unlock a note without it.
     * Returns an error or null.
     */
    private async openLocked(p: IProtyle, mode: UnlockMode, password: string): Promise<string | null> {
        const docId = p.block.rootID!;
        const box = p.notebookId!;
        if (!password) return "Enter the password.";
        try {
            const st = await docStatus(docId);
            const notebook = st.scope === "notebook" || (!st.scope && !!this.config.notebooks[box]);
            let getDek: (b: Blob) => Promise<CryptoKey>;
            let relock: {header: NoteHeader, dek: CryptoKey} | null = null;
            if (notebook) {
                const rec = await this.notebookRecord(box);
                if (!rec) return "No password is set for this notebook.";
                const vk = await unlockKey(password, rec.kdf);
                if (!vk) return "Wrong password.";
                getDek = this.notebookDek(box, vk);
                await this.ensureKeyPair(box, vk);
            } else {
                const kdf = st.kdf ?? (await readBlob(docId))?.blob.kdf;
                if (!kdf) return "No encrypted data found in this note.";
                const vk = await unlockKey(password, kdf);
                if (!vk) return "Wrong password.";
                getDek = this.noteDek(vk);
                if (mode === "edit") relock = await this.noteHeader(vk);
            }

            if (mode === "view") {
                const found = await readBlob(docId);
                if (!found) return "No encrypted data found in this note.";
                const dek = await getDek(found.blob);
                const payload = await openPayload(found.blob, dek);
                const assets = await assetUrls(payload, dek);
                this.views.set(p.id, docId);
                showView(p, {
                    title: payload.title || p.title?.editElement?.textContent?.trim() || "Note",
                    markdown: payload.md,
                    assets,
                    onEdit: () => this.editFromView(p),
                    onClose: () => this.closeView(p),
                    onSecret: (json, label) => this.revealSecret(json, label, null),
                });
                return null;
            }
            const ok = await this.run(docId, {docs: [docId]}, () => unlockDoc(docId, getDek));
            if (!ok) return "Could not decrypt the note.";
            if (relock) this.relock.set(docId, relock);
            this.views.delete(p.id);
            this.mark(docId, {scope: notebook ? "notebook" : "note", state: "unlocked"});
            return null;
        } catch (e) {
            console.error("[vault]", e);
            return errMsg(e).includes("OperationError") ? "Could not decrypt: wrong key or damaged data." : errMsg(e);
        }
    }

    /** "Unlock to edit" from the read-only view: writing plain text to disk needs the password again. */
    private async editFromView(p: IProtyle) {
        const docId = this.views.get(p.id);
        if (!docId) return;
        const notebook = (await docStatus(docId)).scope === "notebook";
        const ok = await promptPassword({
            title: notebook ? "Unlock this note" : "Unlock to edit",
            message: "Enter the password again to decrypt this note for editing. It is stored as plain text until you lock it.",
            okLabel: "Unlock",
            verify: async (pw) => {
                if (this.views.get(p.id) !== docId) return "The view was closed.";
                return this.openLocked(p, "edit", pw);
            },
        });
        if (!ok && this.views.get(p.id) !== docId) this.refreshProtyle(p);
    }

    private closeView(p: IProtyle) {
        this.views.delete(p.id);
        hideMask(p);
        this.refreshProtyle(p);
    }

    // ================================================================= entry points

    private toggleActive() {
        const p = getActiveEditor()?.protyle;
        if (p?.block?.rootID) this.onButton(p);
        else showMessage("Vault: open a note first.");
    }

    /** One button: protect → lock → unlock, depending on state. */
    async onButton(p: IProtyle) {
        const docId = p.block?.rootID;
        const box = p.notebookId!;
        if (!api.isId(docId)) return;
        const e = await this.freshEffective(docId, box);
        if (e.state === "locked") {
            if (isViewing(p)) return this.closeView(p);
            if (!focusLockCard(p)) showMessage("Vault: enter the password on the lock screen.");
        } else if (e.state === "unlocked") {
            if (e.banner === "notebook") await this.lockNotebook(box);
            else if (e.banner === "note") await this.lockNote(docId);
            else await this.encryptDocInNotebook(docId, box);
        } else {
            await this.protectNote(docId);
        }
    }

    // ================================================================= notes

    private docTitle(docId: string) {
        return this.editors(docId)[0]?.title?.editElement?.textContent?.trim() || "this note";
    }

    /** Create (or reuse) the key for a new protection, showing a recovery key if one was made. */
    private async keyForNewProtection(r: {password: string | null, useMaster: boolean, recovery: boolean}, what: string): Promise<VaultKey | null> {
        if (r.useMaster && this.config.master) {
            return this.askKey(this.config.master.kdf, "Master password", "Enter your master password.", "Continue", {kind: "master"});
        }
        if (!r.password) return null;
        const {vk, recoveryKey} = await createKey(r.password, r.recovery);
        if (recoveryKey) await showRecoveryKey(recoveryKey, what);
        return vk;
    }

    async protectNote(docId: string) {
        const title = this.docTitle(docId);
        const r = await promptNewPassword({
            title: "Protect note",
            lead: `Choose how to protect <b>${esc(title)}</b>. It is encrypted as soon as you confirm.`,
            okLabel: "Protect & lock",
            explain: true,
            masterOption: !!this.config.master,
            recoveryDefault: this.config.recoveryKeys,
        });
        if (!r) return;
        const vk = await this.keyForNewProtection(r, `the note “${title}”`);
        if (!vk) return;
        const {header, dek} = await this.noteHeader(vk);
        if (await this.run(docId, {docs: [docId]}, () => lockDoc(docId, header, dek, this.lockOptions()))) {
            this.mark(docId, {scope: "note", state: "locked"});
            showMessage("Vault: note protected and locked.");
        }
    }

    async lockNote(docId: string) {
        let rl = this.relock.get(docId);
        if (!rl) {
            const kdf = await this.noteKdf(docId);
            if (!kdf) {
                showMessage("Vault: this note's password data is missing. Remove its password and protect it again.", 8000, "error");
                return;
            }
            const vk = await this.askKey(kdf, "Lock note",
                "This note was unlocked in an earlier session. Enter its password to lock it again.", "Lock",
                this.isMaster(kdf) ? {kind: "master"} : {kind: "note", docId});
            if (!vk) return;
            rl = await this.noteHeader(vk);
        }
        const {header, dek} = rl;
        if (await this.run(docId, {docs: [docId]}, () => lockDoc(docId, header, dek, this.lockOptions()))) {
            this.relock.delete(docId);
            this.mark(docId, {scope: "note", state: "locked"});
        }
    }

    /** Change a note's password. `old` is given after a recovery. */
    async changeNotePassword(docId: string, old?: VaultKey) {
        const kdf = await this.noteKdf(docId);
        if (!kdf) return;
        const usesMaster = this.isMaster(kdf);
        old ??= await this.askKey(kdf, "Change password",
            `Enter the <b>current</b> ${usesMaster ? "master " : ""}password of this note.`, "Next") ?? undefined;
        if (!old) return;
        const r = await promptNewPassword({
            title: "Change password",
            lead: usesMaster
                ? "This note uses your master password. Choose a separate password for it below. (To change the master password itself, open Vault settings.)"
                : "Choose the new password for this note.",
            okLabel: "Change password",
            masterOption: !!this.config.master && !usesMaster,
            recoveryDefault: this.config.recoveryKeys,
        });
        if (!r) return;
        const nk = await this.keyForNewProtection(r, `the note “${this.docTitle(docId)}”`);
        if (!nk) return;
        const oldKey = old;
        if (await this.run(docId, {docs: [docId]}, () => this.rekeyNote(docId, oldKey, nk))) {
            showMessage("Vault: password changed.");
        }
    }

    /** Move one note from key `old` to key `nk` without writing its plain text (current format). */
    private async rekeyNote(docId: string, old: VaultKey, nk: VaultKey) {
        const st = await docStatus(docId);
        if (st.state !== "locked") {
            await api.setAttrs(docId, {[ATTR_KDF]: JSON.stringify(nk.kdf)});
            // Re-locking must use the new password, never the old one.
            if (this.relock.has(docId)) this.relock.set(docId, await this.noteHeader(nk));
            return;
        }
        const found = await readBlob(docId);
        if (!found) throw new Error("no encrypted data found");
        if (found.blob.v === 2 && found.blob.scope === "note") {
            const raw = await openDekRaw(old.key, found.blob.wk);
            await rewriteHeader(docId, {scope: "note", kdf: nk.kdf, wk: await sealDek(nk.key, raw)});
        } else {
            await unlockDoc(docId, this.noteDek(old));
            const {header, dek} = await this.noteHeader(nk);
            await lockDoc(docId, header, dek, this.lockOptions());
        }
    }

    /** Remove a note's password (and, if enabled, the same password from its sub-notes). */
    async removeNoteProtection(docId: string) {
        const kdf = await this.noteKdf(docId);
        if (!kdf) return;
        const cascade = this.config.cascadeRemove;
        const subs = cascade ? await api.subDocIds(docId) : [];
        const r = await this.askKeyAndPassword(kdf, "Remove password",
            `The note will be decrypted and stored as a normal, unencrypted note.${cascade && subs.length
                ? ` Sub-notes protected with the same password are included (${subs.length} sub-note(s) found).` : ""}`,
            "Remove password", undefined, true);
        if (!r) return;
        let removed = 0, skipped = 0;
        const ok = await this.run(docId, {docs: [docId, ...subs]}, async (progress) => {
            await this.removeOne(docId, r.vk);
            removed++;
            for (let i = 0; i < subs.length; i++) {
                progress(`Removing passwords · ${i + 1} of ${subs.length}`, i, subs.length);
                const st = await docStatus(subs[i]);
                if (st.scope !== "note") continue;
                const skdf = st.kdf ?? (await readBlob(subs[i]))?.blob.kdf;
                if (!skdf) continue;
                const svk = skdf.salt === r.vk.kdf.salt ? r.vk : await unlockKey(r.password, skdf);
                if (!svk) {
                    skipped++;
                    continue;
                }
                await this.removeOne(subs[i], svk);
                removed++;
            }
        });
        if (!ok) return;
        showMessage(`Vault: password removed from ${removed} note(s).${skipped
            ? ` ${skipped} sub-note(s) use a different password and were left protected.` : ""}`, skipped ? 8000 : 3000);
    }

    private async removeOne(docId: string, vk: VaultKey) {
        const st = await docStatus(docId);
        if (st.state === "locked") await unlockDoc(docId, this.noteDek(vk));
        await clearDocAttrs(docId);
        this.relock.delete(docId);
        this.mark(docId, {scope: null, state: null});
    }

    // ================================================================= notebooks

    async protectNotebook(box: string) {
        const r = await promptNewPassword({
            title: `Protect notebook “${this.boxLabel(box)}”`,
            lead: "Every note in this notebook is encrypted with one password. The notebook stays locked: you can open single notes with the password, and they are encrypted again when you close them.",
            okLabel: "Protect & lock",
            explain: true,
            recoveryDefault: this.config.recoveryKeys,
        });
        if (!r?.password) return;
        const {vk, recoveryKey} = await createKey(r.password, r.recovery);
        if (recoveryKey) await showRecoveryKey(recoveryKey, `the notebook “${this.boxName(box)}”`);
        const kp = await newNotebookKeyPair(vk.key);
        this.config.notebooks[box] = {kdf: vk.kdf, pub: kp.pub, priv: kp.priv, locked: false};
        await this.saveConfig();
        await this.encryptNotebook(box);
    }

    /** Lock a whole notebook. Needs no password (public-key encryption), except once for notebooks from Vault 2.0. */
    async lockNotebook(box: string) {
        const rec = await this.notebookRecord(box);
        if (!rec) return this.protectNotebook(box);
        if (!rec.pub) {
            const vk = await this.askKey(rec.kdf, `Lock “${this.boxLabel(box)}”`, "Enter the notebook password once to upgrade its encryption.");
            if (!vk) return;
            await this.ensureKeyPair(box, vk);
        }
        await this.encryptNotebook(box);
    }

    private async encryptNotebook(box: string, quiet = false) {
        const rec = this.config.notebooks[box];
        if (!rec?.pub) return;
        const name = this.boxName(box);
        let failed = 0, skipped = 0;
        const ok = await this.run("box:" + box, {box}, async (progress) => {
            await api.flushTransaction();
            const ids = await api.listDocIds(box);
            for (let i = 0; i < ids.length; i++) {
                progress(`Encrypting “${name}” · ${i + 1} of ${ids.length}`, i, ids.length);
                const id = ids[i];
                try {
                    const st = await docStatus(id);
                    if (st.state === "locked") continue;
                    if (st.scope === "note") {
                        const rl = this.relock.get(id);
                        if (rl) {
                            await lockDoc(id, rl.header, rl.dek, this.lockOptions());
                            this.relock.delete(id);
                            this.mark(id, {scope: "note", state: "locked"});
                        } else skipped++;
                        continue;
                    }
                    const {header, dek} = await this.notebookHeader(rec);
                    await lockDoc(id, header, dek, this.lockOptions());
                    this.mark(id, {scope: "notebook", state: "locked"});
                } catch (e) {
                    failed++;
                    console.error("[vault] lock failed for", id, e);
                }
            }
        });
        rec.locked = ok && failed === 0;
        await this.saveConfig();
        if (!ok || quiet) return;
        let msg = `Vault: “${name}” is locked.`;
        if (skipped) msg += ` ${skipped} note(s) with their own password stayed unlocked; lock them separately.`;
        if (failed) msg += ` ${failed} note(s) failed; see the developer console.`;
        showMessage(esc(msg), failed || skipped ? 10000 : 3000, failed ? "error" : "info");
    }

    /** Encrypt one note of a protected notebook (no password needed). */
    async encryptDocInNotebook(docId: string, box: string) {
        const rec = await this.notebookRecord(box);
        if (!rec?.pub) return this.lockNotebook(box);
        const {header, dek} = await this.notebookHeader(rec);
        if (await this.run(docId, {docs: [docId]}, () => lockDoc(docId, header, dek, this.lockOptions()))) {
            this.mark(docId, {scope: "notebook", state: "locked"});
        }
    }

    /** Re-encrypt notes of locked notebooks that are not open (new notes, notes opened one at a time). */
    private async sweep() {
        if (!this.config.autoEncrypt || this.sweeping) return;
        this.sweeping = true;
        try {
            const openDocs = new Set(this.editors().map((p) => p.block?.rootID));
            for (const [box, rec] of Object.entries(this.config.notebooks)) {
                if (!rec.locked || !rec.pub || !api.isId(box) || this.busy.has("box:" + box)) continue;
                const rows = await api.sql(`SELECT id FROM blocks WHERE type = 'd' AND box = '${box}' AND id NOT IN
                    (SELECT block_id FROM attributes WHERE box = '${box}' AND name = 'custom-vault-state' AND value = 'locked') LIMIT 10000`);
                for (const {id} of rows) {
                    if (!api.isId(id) || openDocs.has(id) || this.busy.has(id)) continue;
                    const st = await docStatus(id);
                    if (st.state === "locked" || st.scope === "note") continue;
                    const {header, dek} = await this.notebookHeader(rec);
                    try {
                        await lockDoc(id, header, dek, this.lockOptions());
                        this.mark(id, {scope: "notebook", state: "locked"});
                    } catch (e) {
                        console.error("[vault] auto-encrypt failed", id, e);
                    }
                }
            }
        } catch (e) {
            console.warn("[vault] sweep failed", e);
        } finally {
            this.sweeping = false;
        }
    }

    async promptUnlockNotebook(box: string) {
        const rec = await this.notebookRecord(box);
        if (!rec) return;
        const r = await promptPassword({
            title: `Unlock “${this.boxLabel(box)}”`,
            message: "All notes in this notebook will be decrypted until you lock it again.",
            recovery: !!rec.kdf.rec,
            verify: (pw) => this.unlockNotebook(box, pw),
        });
        if (r === RECOVERY) await this.recover({kind: "notebook", box});
    }

    /** Decrypt every note of a notebook. Returns an error message or null. */
    async unlockNotebook(box: string, password: string | null, vkGiven?: VaultKey): Promise<string | null> {
        try {
            const rec = await this.notebookRecord(box);
            if (!rec) return "No password is set for this notebook.";
            const vk = vkGiven ?? (password !== null ? await unlockKey(password, rec.kdf) : null);
            if (!vk) return "Wrong password.";
            const getDek = this.notebookDek(box, vk);
            const name = this.boxName(box);
            let failed = 0;
            const ok = await this.run("box:" + box, {box}, async (progress) => {
                const ids = await api.listDocIds(box);
                for (let i = 0; i < ids.length; i++) {
                    progress(`Decrypting “${name}” · ${i + 1} of ${ids.length}`, i, ids.length);
                    try {
                        const st = await docStatus(ids[i]);
                        if (st.scope === "notebook" && st.state === "locked") {
                            await unlockDoc(ids[i], getDek);
                            this.mark(ids[i], {scope: "notebook", state: "unlocked"});
                        }
                    } catch (e) {
                        failed++;
                        console.error("[vault] unlock failed for", ids[i], e);
                    }
                }
            });
            // Create the key pair only after old-format notes were decrypted with the password key.
            await this.ensureKeyPair(box, vk);
            rec.locked = !ok || failed > 0;
            await this.saveConfig();
            if (failed) showMessage(`Vault: ${failed} note(s) could not be decrypted; see the developer console.`, 8000, "error");
            return ok ? null : "Decryption failed.";
        } catch (e) {
            return errMsg(e);
        }
    }

    async changeNotebookPassword(box: string, old?: VaultKey) {
        const rec = await this.notebookRecord(box);
        if (!rec) return;
        const name = this.boxName(box);
        old ??= await this.askKey(rec.kdf, `Change password of “${this.boxLabel(box)}”`, "Enter the <b>current</b> notebook password.", "Next") ?? undefined;
        if (!old) return;
        const r = await promptNewPassword({
            title: `Change password of “${this.boxLabel(box)}”`,
            lead: "Choose the new notebook password. Notes stay encrypted while the password is changed.",
            okLabel: "Change password",
            recoveryDefault: this.config.recoveryKeys,
        });
        if (!r?.password) return;
        const {vk: nk, recoveryKey} = await createKey(r.password, r.recovery);
        const oldKey = old;
        const hadPair = !!(rec.pub && rec.priv);
        if (!hadPair) {
            const kp = await newNotebookKeyPair(oldKey.key);
            rec.pub = kp.pub;
            rec.priv = kp.priv;
        }
        const priv = await resealPrivateKey(oldKey.key, nk.key, rec.priv!);
        const newRec: NotebookRecord = {kdf: nk.kdf, pub: rec.pub, priv, locked: rec.locked};
        let failed = 0;
        const ok = await this.run("box:" + box, {box}, async (progress) => {
            const ids = await api.listDocIds(box);
            for (let i = 0; i < ids.length; i++) {
                progress(`Updating “${name}” · ${i + 1} of ${ids.length}`, i, ids.length);
                try {
                    const st = await docStatus(ids[i]);
                    if (st.scope !== "notebook" || st.state !== "locked") continue;
                    const found = await readBlob(ids[i]);
                    if (!found) continue;
                    if (found.blob.v === 2 && found.blob.scope === "notebook") {
                        await rewriteHeader(ids[i], {scope: "notebook", kdf: nk.kdf, pub: found.blob.pub, priv, wk: found.blob.wk} as Header);
                    } else {
                        await unlockDoc(ids[i], async () => oldKey.key);
                        const {header, dek} = await this.notebookHeader(newRec);
                        await lockDoc(ids[i], header, dek, this.lockOptions());
                    }
                } catch (e) {
                    failed++;
                    console.error("[vault] rekey failed for", ids[i], e);
                }
            }
        });
        if (!ok || failed) {
            if (!hadPair) {
                delete rec.pub;
                delete rec.priv;
            }
            showMessage(`Vault: ${failed || "some"} note(s) could not be updated, so the password was not changed. Try again; already-updated notes accept the new password.`, 10000, "error");
            return;
        }
        this.config.notebooks[box] = newRec;
        await this.saveConfig();
        if (recoveryKey) await showRecoveryKey(recoveryKey, `the notebook “${name}”`);
        showMessage("Vault: notebook password changed.");
    }

    async removeNotebookProtection(box: string) {
        const rec = await this.notebookRecord(box);
        if (!rec) return;
        const vk = await this.askKey(rec.kdf, `Remove protection from “${this.boxLabel(box)}”`,
            "All notes in this notebook will be decrypted and stored as normal, unencrypted notes.", "Remove protection", undefined, true);
        if (!vk) return;
        const err = await this.unlockNotebook(box, null, vk);
        if (err || this.config.notebooks[box]?.locked) {
            showMessage(`Vault: ${err ?? "some notes could not be decrypted"}; protection was kept.`, 8000, "error");
            return;
        }
        for (const id of await api.listDocIds(box)) {
            if ((await docStatus(id)).scope === "notebook") {
                await clearDocAttrs(id);
                this.mark(id, {scope: null, state: null});
            }
        }
        delete this.config.notebooks[box];
        await this.saveConfig();
        this.refreshAll();
        showMessage(`Vault: protection removed from “${this.boxLabel(box)}”.`);
    }

    // ================================================================= master password

    async setupMaster() {
        const r = await promptNewPassword({
            title: "Set up a master password",
            lead: "One password for all the notes and secrets you choose to protect with it. Any note can still have its own password instead.",
            okLabel: "Set master password",
            recoveryDefault: this.config.recoveryKeys,
        });
        if (!r?.password) return;
        const {vk, recoveryKey} = await createKey(r.password, r.recovery);
        if (recoveryKey) await showRecoveryKey(recoveryKey, "your master password");
        this.config.master = {kdf: vk.kdf};
        await this.saveConfig();
        showMessage("Vault: master password set.");
    }

    /** Notes and secrets that use the master password. */
    async masterUsage(): Promise<{notes: string[], secrets: string[]}> {
        const m = this.config.master;
        if (!m) return {notes: [], secrets: []};
        const salt = m.kdf.salt.replace(/'/g, "''");
        const notes = (await api.sql(`SELECT block_id FROM attributes WHERE name = 'custom-vault-kdf'
            AND value LIKE '%"salt":"${salt}"%' LIMIT 100000`)).map((r) => r.block_id).filter(api.isId);
        const secrets = (await api.sql(`SELECT block_id FROM attributes WHERE name = '${ATTR_SECRET}'
            AND value LIKE '%"salt":"${salt}"%' LIMIT 100000`)).map((r) => r.block_id).filter(api.isId);
        return {notes, secrets};
    }

    async changeMaster(old?: VaultKey) {
        const m = this.config.master;
        if (!m) return;
        old ??= await this.askKey(m.kdf, "Change master password", "Enter your <b>current</b> master password.", "Next") ?? undefined;
        if (!old) return;
        const r = await promptNewPassword({
            title: "Change master password",
            lead: "Choose the new master password. Every note and secret that uses it is updated; notes stay encrypted while this happens.",
            okLabel: "Change master password",
            recoveryDefault: this.config.recoveryKeys,
        });
        if (!r?.password) return;
        const {vk: nk, recoveryKey} = await createKey(r.password, r.recovery);
        const oldKey = old;
        const usage = await this.masterUsage();
        let failed = 0;
        const ok = await this.run("master", {docs: usage.notes}, async (progress) => {
            for (let i = 0; i < usage.notes.length; i++) {
                progress(`Updating notes · ${i + 1} of ${usage.notes.length}`, i, usage.notes.length);
                try {
                    await this.rekeyNote(usage.notes[i], oldKey, nk);
                } catch (e) {
                    failed++;
                    console.error("[vault] master rekey failed", usage.notes[i], e);
                }
            }
            for (const id of usage.secrets) {
                try {
                    const data: SecretData = JSON.parse((await api.getAttrs(id))[ATTR_SECRET]);
                    const value = await open(oldKey.key, data);
                    await api.setAttrs(id, {[ATTR_SECRET]: JSON.stringify({v: 1, kdf: nk.kdf, ...await seal(nk.key, value)})});
                } catch (e) {
                    failed++;
                    console.error("[vault] master rekey failed for secret", id, e);
                }
            }
        });
        if (!ok) return;
        this.config.master = {kdf: nk.kdf};
        await this.saveConfig();
        if (recoveryKey) await showRecoveryKey(recoveryKey, "your master password");
        showMessage(failed
            ? `Vault: master password changed, but ${failed} item(s) failed and still need the old password. See the developer console.`
            : "Vault: master password changed.", failed ? 10000 : 3000, failed ? "error" : "info");
    }

    async removeMaster() {
        const m = this.config.master;
        if (!m) return;
        const usage = await this.masterUsage();
        if (usage.notes.length || usage.secrets.length) {
            showMessage(`Vault: ${usage.notes.length} note(s) and ${usage.secrets.length} secret(s) still use the master password. Give them their own password or remove their protection first.`, 10000, "error");
            return;
        }
        const vk = await this.askKey(m.kdf, "Remove master password", "Nothing uses the master password at the moment.", "Remove", undefined, true);
        if (!vk) return;
        delete this.config.master;
        await this.saveConfig();
        showMessage("Vault: master password removed.");
    }

    // ================================================================= recovery

    async recover(target: RecoveryTarget) {
        let kdf: KdfParams | null;
        let what: string;
        if (target.kind === "master") {
            kdf = this.config.master?.kdf ?? null;
            what = "your master password";
        } else if (target.kind === "note") {
            kdf = await this.noteKdf(target.docId);
            what = `the note “${this.docTitle(target.docId)}”`;
        } else {
            kdf = (await this.notebookRecord(target.box))?.kdf ?? null;
            what = `the notebook “${this.boxName(target.box)}”`;
        }
        if (!kdf?.rec) {
            showMessage("Vault: no recovery key was created for this password.", 6000, "error");
            return;
        }
        const k = kdf;
        let password: string | null = null;
        const ok = await promptRecoveryKey(what, async (key) =>
            (password = await recoverPassword(key, k)) ? null : "This recovery key doesn't match.");
        if (!ok || !password) return;
        const vk = await unlockKey(password, k);
        if (!vk) return;
        showMessage("Vault: recovery key accepted. Now choose a new password.");
        if (target.kind === "master") await this.changeMaster(vk);
        else if (target.kind === "note") await this.changeNotePassword(target.docId, vk);
        else await this.changeNotebookPassword(target.box, vk);
        this.refreshAll();
    }

    // ================================================================= secrets

    private async createSecret(nodeElement: HTMLElement) {
        const blockId = nodeElement?.getAttribute("data-node-id");
        if (!api.isId(blockId)) return;
        const r = await promptCreateSecret({masterAvailable: !!this.config.master, recoveryDefault: false});
        if (!r) return;
        let vk: VaultKey | null;
        if (r.useMaster && this.config.master) {
            vk = await this.askKey(this.config.master.kdf, "Master password", "Enter your master password.", "Continue", {kind: "master"});
        } else {
            vk = r.password ? (await createKey(r.password)).vk : null;
        }
        if (!vk) return;
        try {
            const data: SecretData = {v: 1, kdf: vk.kdf, ...await seal(vk.key, r.value)};
            await api.flushTransaction();
            const label = (r.label || "Secret").replace(/\n/g, " ");
            const newId = await api.insertAfter(blockId, `🔒 ${label}`);
            if (!api.isId(newId)) throw new Error("could not insert the secret block");
            await api.setAttrs(newId, {[ATTR_SECRET]: JSON.stringify(data)});
            if (!(nodeElement.textContent || "").trim()) await api.deleteBlock(blockId).catch(() => undefined);
            showMessage("Vault: secret encrypted. Click it to reveal or copy.");
        } catch (e) {
            showMessage(`Vault: ${errMsg(e)}`, 8000, "error");
        }
    }

    private async revealSecret(json: string, label: string, blockId: string | null) {
        let data: SecretData;
        try {
            data = JSON.parse(json);
        } catch {
            showMessage("Vault: this secret is damaged.", 5000, "error");
            return;
        }
        const master = this.isMaster(data.kdf);
        const vk = await this.askKey(data.kdf, `Reveal “${esc(label || "Secret")}”`,
            master ? "Enter your master password." : "Enter the password of this secret.", "Reveal", master ? {kind: "master"} : undefined);
        if (!vk) return;
        let value: string;
        try {
            value = await open(vk.key, data);
        } catch {
            showMessage("Vault: could not decrypt this secret.", 5000, "error");
            return;
        }
        showSecret({
            label,
            value,
            onEdit: () => blockId ? this.editSecret(blockId, label, value, vk) : showMessage("Vault: unlock the note to edit its secrets."),
            onRemove: () => blockId ? this.removeSecret(blockId, label) : showMessage("Vault: unlock the note to remove its secrets."),
        });
    }

    private async editSecret(blockId: string, label: string, value: string, vk: VaultKey) {
        const r = await promptCreateSecret({masterAvailable: false, recoveryDefault: false, initial: {label, value}});
        if (!r) return;
        try {
            const data: SecretData = {v: 1, kdf: vk.kdf, ...await seal(vk.key, r.value)};
            await api.updateMarkdown(blockId, `🔒 ${(r.label || "Secret").replace(/\n/g, " ")}`);
            await api.setAttrs(blockId, {[ATTR_SECRET]: JSON.stringify(data)});
            showMessage("Vault: secret updated.");
        } catch (e) {
            showMessage(`Vault: ${errMsg(e)}`, 8000, "error");
        }
    }

    private removeSecret(blockId: string, label: string) {
        confirm("Remove secret", `Delete the secret “${esc(label || "Secret")}”? This cannot be undone.`,
            () => api.deleteBlock(blockId).then(() => showMessage("Vault: secret removed.")));
    }

    // ================================================================= lock all

    /** Lock everything possible without asking for a password; close all views; forget all keys. */
    async lockAll(reason: "manual" | "idle" | "hidden" | "lock-screen" | "unload") {
        let n = 0;
        for (const p of this.editors()) {
            if (this.views.has(p.id)) {
                this.views.delete(p.id);
                hideMask(p);
                n++;
            }
        }
        for (const [id, rl] of [...this.relock]) {
            try {
                const st = await docStatus(id);
                if (st.scope !== "note" || st.state !== "unlocked") {
                    this.relock.delete(id);
                    continue;
                }
                if (await this.run(id, {docs: [id]}, () => lockDoc(id, rl.header, rl.dek, this.lockOptions()))) {
                    this.relock.delete(id);
                    this.mark(id, {scope: "note", state: "locked"});
                    n++;
                }
            } catch (e) {
                console.error("[vault] lock failed for", id, e);
            }
        }
        for (const [box, rec] of Object.entries(this.config.notebooks)) {
            if (rec.pub && !rec.locked) {
                await this.encryptNotebook(box, true);
                n++;
            }
        }
        // Single notes opened inside locked notebooks.
        for (const [box, rec] of Object.entries(this.config.notebooks)) {
            if (!rec.locked || !rec.pub) continue;
            for (const p of this.editors(undefined, box)) {
                const docId = p.block?.rootID;
                if (docId && this.effective(docId, box).state === "unlocked") {
                    await this.encryptDocInNotebook(docId, box);
                    n++;
                }
            }
        }
        await this.sweep();
        this.refreshAll();
        if (reason === "unload") return;
        const why = {manual: "", idle: " after inactivity", hidden: " because SiYuan was hidden", "lock-screen": ""}[reason];
        if (n) showMessage(`Vault: locked ${n} item(s)${why}.`);
        else if (reason === "manual") {
            const left = await this.unlockedSummary().catch(() => null);
            showMessage(left?.notes.length
                ? "Vault: some notes were unlocked in an earlier session; lock them from the Vault menu (password needed)."
                : "Vault: everything is locked.");
        }
    }

    // ================================================================= menus

    private noteMenu(docId: string, box: string): IMenu[] {
        const e = this.effective(docId, box);
        if (e.scope === "notebook") {
            const items = this.notebookMenu(box);
            if (e.state === "unlocked" && this.config.notebooks[box]?.locked) {
                items.unshift({icon: "iconLock", label: "Encrypt this note now", click: () => this.encryptDocInNotebook(docId, box)});
            }
            return items;
        }
        if (e.scope === "note") {
            const p = this.editors(docId)[0];
            return [
                e.state === "locked"
                    ? {icon: "iconUnlock", label: "Open lock screen", click: () => p ? focusLockCard(p) : this.openDoc(docId)}
                    : {icon: "iconLock", label: "Lock note", click: () => this.lockNote(docId)},
                {icon: "iconKey", label: "Change password…", click: () => this.changeNotePassword(docId)},
                {icon: "iconTrashcan", label: "Remove password…", click: () => this.removeNoteProtection(docId)},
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
                ? {icon: "iconUnlock", label: "Unlock whole notebook…", click: () => this.promptUnlockNotebook(box)}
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

    async unlockedSummary() {
        const rows = await api.sql(`SELECT b.id AS id, b.box AS box, b.hpath AS title,
                (SELECT x.value FROM attributes x WHERE x.block_id = b.id AND x.name = 'custom-vault') AS scope
            FROM blocks b JOIN attributes a ON a.block_id = b.id
            WHERE b.type = 'd' AND a.name = 'custom-vault-state' AND a.value = 'unlocked' LIMIT 5000`);
        const notes = rows.filter((r) => r.scope === "note" && api.isId(r.id));
        const boxes = Object.entries(this.config.notebooks).filter(([, r]) => !r.locked).map(([b]) => b);
        return {notes, boxes};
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
            menu.addItem({icon: e.state === "locked" ? "iconUnlock" : "iconLock", label, accelerator: "⌥⌘L", click: () => this.onButton(p)});
        }
        const count = notes.length + boxes.length + this.views.size;
        menu.addItem({
            icon: "iconLock",
            label: count ? `Lock everything (${count} open)` : "Lock everything",
            accelerator: "⇧⌥⌘L",
            click: async () => {
                await this.lockAll("manual");
                const rest = await this.unlockedSummary();
                for (const n of rest.notes) await this.lockNote(n.id);
            },
        });
        if (notes.length || boxes.length) {
            menu.addItem({type: "separator"});
            menu.addItem({type: "readonly", label: "Unlocked now — click to lock"});
            for (const box of boxes) menu.addItem({icon: "iconFiles", label: this.boxLabel(box), click: () => this.lockNotebook(box)});
            for (const n of notes.slice(0, 25)) menu.addItem({icon: "iconFile", label: esc(n.title || n.id), click: () => this.lockNote(n.id)});
        }
        const locked = Object.entries(this.config.notebooks).filter(([, r]) => r.locked);
        if (locked.length) {
            menu.addItem({type: "separator"});
            menu.addItem({type: "readonly", label: "Locked notebooks — click to unlock all notes"});
            for (const [box] of locked) menu.addItem({icon: "iconLock", label: this.boxLabel(box), click: () => this.promptUnlockNotebook(box)});
        }
        menu.addItem({type: "separator"});
        menu.addItem({icon: "iconHelp", label: "How Vault works", click: showHowItWorks});
        menu.addItem({icon: "iconSettings", label: "Settings", click: () => this.openSetting()});
        menu.open({x: rect.right, y: rect.bottom, isLeft: true});
    }

    /** Used by the settings list. */
    openDoc(docId: string) {
        openTab({app: this.app, doc: {id: docId}});
    }
}
