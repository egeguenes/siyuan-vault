/**
 * SiYuan Vault — encrypt notes, notebooks and single secrets with a password.
 *
 * Document states:  plain → (protect) → locked ⇄ unlocked
 *   locked:   body replaced by an encrypted blob (see vault.ts)
 *   unlocked: decrypted for editing (plain text on disk until locked again)
 *   view:     decrypted in memory only, shown read-only over a locked note
 *
 * Security model: opening locked content ALWAYS requires the password. Password keys and
 * private keys are derived for one operation and then dropped; they are never cached.
 * No key material is kept in memory at all: every protected note and notebook has a public
 * key, so locking (manual, idle, lock screen, startup) never needs the password, and a note
 * left unlocked by a crash/restart/plugin reload is locked again on the next start — unless
 * "Re-lock what was left unlocked" is turned off in the settings, in which case the unlocked
 * state persists and such a note opens as plain text.
 * A doc is only marked "locked" after it has been read back and holds nothing but ciphertext.
 */
import {
    confirm, getActiveEditor, getAllEditor, getAllTabs, hideMessage, IMenu, IProtyle, Menu, openTab, Plugin, Protyle, showMessage,
} from "siyuan";
import * as api from "./api";
import {sanitizeConfig} from "./config";
import {
    createKey, KdfParams, newDek, newNotebookKeyPair, open, openDek, openDekRaw, openPrivateKey, pubFingerprint, pubMatches,
    recoverPassword, resealPrivateKey, seal, Sealed, unlockKey, unwrapNotebookDek, validKdf, validSealed, VaultKey,
    verifyKeyPair, wrapDekForNotebook,
} from "./crypto";
import {
    esc, promptCreateSecret, promptNewPassword, promptPassword, promptRecoveryKey, RECOVERY, showHowItWorks,
    showRecoveryKey, showSecret,
} from "./dialogs";
import {initI18n} from "./i18n";
import {
    BannerKind, DocState, ensureButton, focusLockCard, hideBanner, hideMask, isViewing, removeAllEditorUI, setBusyProgress,
    showBanner, showBusy, showLockCard, showView, UnlockMode, updateBannerTimers,
} from "./editor-ui";
import {buildSettings} from "./settings";
import {TreeBadges} from "./tree";
import {
    assetUrls, ATTR_KDF, ATTR_RELOCK, Blob, clearDocAttrs, docStatus, DocStatus, hasKeyPair, Header, inspectDoc, lockDoc,
    LockOptions, NotebookHeader, NotePkHeader, NoteSealedHeader, openPayload, readBlob, readRelock, RelockInfo, rewriteHeader,
    Scope, unlockDoc,
} from "./vault";

const CONFIG_FILE = "vault-config.json";
const PROGRESS_ID = "vault-progress";
const ATTR_SECRET = "custom-vault-secret";
const ACTIVITY_EVENTS = ["keydown", "mousedown", "wheel", "touchstart"];
const SLASH_FILTERS = ["secret", "vault", "password"];
const IS_MAC = /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent);
const LOCK_HOTKEY = IS_MAC ? "⌥⌘L" : "Ctrl+Alt+L";
const LOCK_ALL_HOTKEY = IS_MAC ? "⇧⌥⌘L" : "Ctrl+Shift+Alt+L";
/** In-memory state set by mark() wins over the (lagging) SQL index for this long. */
const MARK_TRUST_MS = 30_000;

export interface NotebookRecord {
    kdf: KdfParams;
    pub?: string;
    priv?: Sealed;
    /** Fingerprint of `pub`; checked before wrapping new content keys. */
    pubHash?: string;
    locked: boolean;
    /** Only set when a password change could not be rolled back cleanly. */
    pendingRekey?: boolean;
}

/** Left behind if a master/notebook password change failed and rollback was incomplete. */
export interface RekeyJournal {
    kind: "master" | "notebook";
    oldKdf: KdfParams;
    newKdf: KdfParams;
    box?: string;
    ids: string[];
}

export interface Config {
    autoLockMinutes: number;
    lockOnHide: boolean;
    /**
     * Re-lock on the next start everything that was still unlocked when SiYuan closed
     * (notes with their own password and unlocked notebooks). When false, the unlocked
     * state persists across restarts: such items open as plain text, without a password.
     */
    relockOnStartup: boolean;
    defaultUnlock: UnlockMode;
    autoEncrypt: boolean;
    hideTitles: boolean;
    encryptAssets: boolean;
    recoveryKeys: boolean;
    cascadeRemove: boolean;
    master?: {kdf: KdfParams};
    /** Diagnostic record of an unfinished password change (old password still guards config). */
    pendingRekey?: RekeyJournal;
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

const isSubsequence = (needle: string, hay: string) => {
    let i = 0;
    for (const c of hay) if (c === needle[i]) i++;
    return i === needle.length;
};
/** Does `t` (the text typed after "/") look like it selected our slash item? */
const isSlashToken = (t: string) => {
    const s = t.toLowerCase();
    return SLASH_FILTERS.some((f) => f.includes(s) || isSubsequence(s, f));
};

export default class VaultPlugin extends Plugin {
    config: Config = {
        autoLockMinutes: 10, lockOnHide: false, relockOnStartup: true, defaultUnlock: "view", autoEncrypt: true,
        hideTitles: false, encryptAssets: false, recoveryKeys: true, cascadeRemove: false, notebooks: {},
    };
    private busy = new Set<string>();
    /** protyle id → doc id currently shown in the read-only viewer. */
    private views = new Map<string, string>();
    private status = new Map<string, {scope: Scope | null, state: "locked" | "unlocked" | null}>();
    private markedAt = new Map<string, number>();
    /** Tab header last right-clicked, so the tab menu can be extended for that note. */
    private tabMenuTabId: string | null = null;
    /** Guards against an older async refresh overwriting a newer one for the same editor. */
    private refreshSeq = new Map<IProtyle, number>();
    /** Editors Vault switched to read-only (so we never re-enable one the user made read-only). */
    private disabledByVault = new WeakSet<IProtyle>();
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

    override async onload() {
        initI18n(this.i18n);
        const saved = await this.loadData(CONFIG_FILE);
        this.config = sanitizeConfig(saved, this.config);

        this.eventBus.on("loaded-protyle-static", this.onProtyle);
        this.eventBus.on("switch-protyle", this.onProtyle);
        this.eventBus.on("destroy-protyle", this.onDestroyProtyle);
        this.eventBus.on("open-menu-doctree", this.onDocTreeMenu);
        this.eventBus.on("click-editortitleicon", this.onTitleMenu);
        this.eventBus.on("click-editorcontent", this.onEditorClick);
        this.eventBus.on("common-menu-open", this.onCommonMenu);
        this.eventBus.on("lock-screen", this.onLockScreen);
        this.eventBus.on("sync-end", this.onSyncEnd);

        this.protyleSlash = [{
            filter: SLASH_FILTERS,
            html: `<div class="b3-list-item__first"><svg class="b3-list-item__graphic"><use xlink:href="#iconLock"></use></svg><span class="b3-list-item__text">Secret (encrypted value)</span></div>`,
            id: "vault-secret",
            callback: (protyle: any, nodeElement: HTMLElement) => {
                // Remove the typed "/secret" synchronously, before the dialog takes focus.
                const empty = this.stripSlashCommand(protyle, nodeElement);
                this.createSecret(nodeElement, empty);
            },
        }];

        this.addCommand({
            langKey: "vaultToggle",
            langText: "Vault: lock / unlock current note",
            hotkey: LOCK_HOTKEY,
            editorCallback: (p: IProtyle) => this.onButton(p),
            callback: () => this.toggleActive(),
        });
        this.addCommand({
            langKey: "vaultLockAll",
            langText: "Vault: lock everything now",
            hotkey: LOCK_ALL_HOTKEY,
            callback: () => this.lockAll("manual"),
        });

        this.setting = buildSettings(this);
        for (const ev of ACTIVITY_EVENTS) window.addEventListener(ev, this.onActivity, {passive: true, capture: true});
        document.addEventListener("visibilitychange", this.onVisibility);
        // Capture which tab header is right-clicked before SiYuan builds its menu (see onCommonMenu).
        document.addEventListener("contextmenu", this.onTabContextMenu, true);
        this.tick = window.setInterval(this.onTick, 1000);
    }

    override async onLayoutReady() {
        this.addTopBar({icon: "iconLock", title: "Vault", position: "right", callback: (e) => this.openTopBarMenu(e)});
        await this.reindex();
        this.tree.start();
        this.refreshAll();
        // Warn before re-locking, otherwise the warning describes state that no longer exists.
        await this.warnLeftUnlocked();
        // Anything left unlocked by a crash, restart or plugin reload is locked again right away.
        await this.lockAll("startup");
        this.slowTimer = window.setInterval(async () => {
            await this.reindex();
            this.sweep();
        }, 60_000);
    }

    override async onunload() {
        // Finish any emergency re-locking before tearing down listeners/timers.
        await this.lockAll("unload");
        this.eventBus.off("loaded-protyle-static", this.onProtyle);
        this.eventBus.off("switch-protyle", this.onProtyle);
        this.eventBus.off("destroy-protyle", this.onDestroyProtyle);
        this.eventBus.off("open-menu-doctree", this.onDocTreeMenu);
        this.eventBus.off("click-editortitleicon", this.onTitleMenu);
        this.eventBus.off("click-editorcontent", this.onEditorClick);
        this.eventBus.off("common-menu-open", this.onCommonMenu);
        this.eventBus.off("lock-screen", this.onLockScreen);
        this.eventBus.off("sync-end", this.onSyncEnd);
        for (const ev of ACTIVITY_EVENTS) window.removeEventListener(ev, this.onActivity, {capture: true});
        document.removeEventListener("visibilitychange", this.onVisibility);
        document.removeEventListener("contextmenu", this.onTabContextMenu, true);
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
            await api.flushTransaction(); // make the SQL index catch up with the latest writes
            const rows = await api.sql(`SELECT block_id, name, value FROM attributes
                WHERE name IN ('custom-vault', 'custom-vault-state') LIMIT 1000000`);
            const m = new Map<string, {scope: Scope | null, state: "locked" | "unlocked" | null}>();
            for (const r of rows) {
                const e = m.get(r.block_id) ?? {scope: null, state: null};
                if (r.name === "custom-vault") e.scope = r.value;
                else e.state = r.value;
                m.set(r.block_id, e);
            }
            const now = Date.now();
            for (const [id, v] of this.status) {
                const t = this.markedAt.get(id);
                if (!this.busy.has(id) && (!t || now - t >= MARK_TRUST_MS)) continue;
                const indexed = m.get(id);
                // Drop the override as soon as the SQL index agrees with our write-through
                // state; otherwise keep it until the (lagging) index catches up.
                if (indexed && indexed.scope === v.scope && indexed.state === v.state) continue;
                if (v.scope || v.state) m.set(id, v);
                else m.delete(id);
            }
            for (const [id, t] of this.markedAt) if (now - t >= MARK_TRUST_MS) this.markedAt.delete(id);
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
        this.markedAt.set(docId, Date.now());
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
        if (!kdf) return false;
        const salts = [this.config.master?.kdf.salt];
        if (this.config.pendingRekey?.kind === "master") salts.push(this.config.pendingRekey.newKdf.salt);
        return salts.some((s) => !!s && s === kdf.salt);
    }

    // ================================================================= events

    private onProtyle = (e: CustomEvent<{protyle: IProtyle}>) => this.refreshProtyle(e.detail.protyle);
    private onDestroyProtyle = (e: CustomEvent<{protyle: IProtyle}>) => {
        const p = e.detail.protyle;
        this.views.delete(p?.id);
        if (p?.element) hideMask(p); // revoke decrypted attachment URLs before the editor goes away
        this.refreshSeq.delete(p);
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
        if (this.views.size > 0) return true;
        if (Object.values(this.config.notebooks).some((r) => !r.locked)) return true;
        for (const s of this.status.values()) if (s.scope && s.state === "unlocked") return true;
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
            if (m <= 0) return ""; // unlocked banners are hidden when auto-lock is off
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
        const seq = (this.refreshSeq.get(p) ?? 0) + 1;
        this.refreshSeq.set(p, seq);
        const stale = () => this.refreshSeq.get(p) !== seq || !p.element.isConnected;
        if (this.busy.has(docId) || this.busy.has("box:" + box)) {
            this.freezeEditor(p);
            hideBanner(p);
            showBusy(p);
            return;
        }
        let e: Effective;
        let st: DocStatus;
        try {
            st = await docStatus(docId);
            if (stale()) return;
            this.mark(docId, st);
            e = this.effective(docId, box);
        } catch {
            return;
        }
        ensureButton(p, e.state, () => this.onButton(p));
        if (e.state === "locked") {
            this.freezeEditor(p);
            hideBanner(p);
            if (this.views.get(p.id) === docId && isViewing(p)) return;
            this.views.delete(p.id);
            const kdf = e.scope === "notebook" ? (await this.notebookRecord(box))?.kdf : st.kdf;
            if (stale()) return;
            showLockCard(p, {
                scope: e.scope ?? "note",
                title: p.title?.editElement?.textContent?.trim() || "Locked note",
                notebookName: this.boxName(box),
                defaultMode: this.config.defaultUnlock,
                singleNoteInNotebook: e.scope === "notebook",
                hasRecovery: !!kdf?.rec,
                onSubmit: (mode, pw) => this.openLocked(p, mode, pw),
                onRecover: () => this.recover(e.scope === "notebook" ? {kind: "notebook", box}
                    : this.config.master?.kdf.salt === kdf?.salt ? {kind: "master"} : {kind: "note", docId}),
            });
        } else {
            this.views.delete(p.id);
            hideMask(p);
            this.thawEditor(p);
            if (e.state === "unlocked" && this.config.autoLockMinutes > 0) {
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
        for (const p of targets()) {
            // Send keystrokes still queued in the editor *before* we read the doc, then make the
            // editor read-only so nothing typed during the job can land next to the ciphertext.
            try {
                await this.instance(p)?.flushPendingTransactions?.();
            } catch { /* older SiYuan */ }
            this.freezeEditor(p);
            hideBanner(p);
            showBusy(p);
        }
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
                // The undo stack holds the plain-text HTML of earlier edits: one Ctrl+Z after
                // locking would write it back. Drop it.
                try {
                    this.instance(p)?.clearStack?.();
                } catch { /* older SiYuan */ }
            });
            this.refreshAll();
        }
    }

    /** The Protyle instance (disable/enable/clearStack/…) behind an IProtyle, when SiYuan lists it. */
    private instance(p: IProtyle): Protyle | undefined {
        return getAllEditor().find((e) => e.protyle === p);
    }

    /** Make an editor read-only while it shows a locked note or a running job. */
    private freezeEditor(p: IProtyle) {
        if ((p as any).disabled) return; // already read-only (by Vault or by the user)
        const ed = this.instance(p);
        if (typeof ed?.disable !== "function") return;
        ed.disable();
        this.disabledByVault.add(p);
    }

    private thawEditor(p: IProtyle) {
        if (!this.disabledByVault.has(p)) return;
        this.disabledByVault.delete(p);
        this.instance(p)?.enable?.();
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
            const restored: NotebookRecord = hasKeyPair(b)
                ? {kdf: b.kdf, pub: b.pub, priv: b.priv, pubHash: b.pubHash, locked: true}
                : {kdf: b.kdf, locked: true};
            this.config.notebooks[box] = restored;
            await this.saveConfig();
            return restored;
        }
        return null;
    }

    /** A brand-new key pair for a note; the private key is sealed with the note's password key. */
    private async newRelock(vk: VaultKey): Promise<RelockInfo> {
        const kp = await newNotebookKeyPair(vk.key);
        return {kdf: vk.kdf, pub: kp.pub, priv: kp.priv, pubHash: kp.pubHash};
    }

    /** Never wrap a content key to a public key whose fingerprint does not match its record. */
    private async checkedPub(pub: string | undefined, fingerprint?: string): Promise<string> {
        if (!pub || !await pubMatches(pub, fingerprint)) {
            throw new Error("the stored public key is missing or does not match its fingerprint (possible tampering); nothing was changed");
        }
        return pub;
    }

    /** Lock header for a note from its public key: needs no password. */
    private async noteHeaderFromRelock(r: RelockInfo): Promise<{header: NotePkHeader, dek: CryptoKey}> {
        const pub = await this.checkedPub(r.pub, r.pubHash);
        const pubHash = r.pubHash ?? await pubFingerprint(pub); // upgrade legacy records
        const {dek, raw} = await newDek();
        return {header: {scope: "note", kdf: r.kdf, pub, priv: r.priv, pubHash, wk: await wrapDekForNotebook(pub, raw)}, dek};
    }

    /** Open a sealed private key and make sure the public key next to it really belongs to it. */
    private async openVerifiedPrivateKey(pwKey: CryptoKey, pub: string, priv: Sealed, fingerprint?: string): Promise<CryptoKey> {
        await this.checkedPub(pub, fingerprint);
        const k = await openPrivateKey(pwKey, priv);
        if (!await verifyKeyPair(pub, k)) {
            throw new Error("the stored public key does not belong to this password's private key (possible tampering); nothing was changed");
        }
        return k;
    }

    /** Relock info written while a note is unlocked: its own key pair, or a fresh one for older formats. */
    private noteRelock(vk: VaultKey) {
        return async (blob: Blob): Promise<RelockInfo> =>
            hasKeyPair(blob) && blob.kdf.salt === vk.kdf.salt
                ? {kdf: blob.kdf, pub: blob.pub, priv: blob.priv, pubHash: blob.pubHash} // verified by noteDek() before this runs
                : this.newRelock(vk);
    }

    private async notebookHeader(rec: NotebookRecord): Promise<{header: NotebookHeader, dek: CryptoKey}> {
        if (!rec.pub || !rec.priv) throw new Error("notebook keys missing");
        const pub = await this.checkedPub(rec.pub, rec.pubHash);
        const pubHash = rec.pubHash ?? await pubFingerprint(pub);
        const {dek, raw} = await newDek();
        return {header: {scope: "notebook", kdf: rec.kdf, pub, priv: rec.priv, pubHash,
            wk: await wrapDekForNotebook(pub, raw)}, dek};
    }

    private noteDek(vk: VaultKey) {
        return async (blob: Blob): Promise<CryptoKey> => {
            if (blob.v === 1) return vk.key;
            if (hasKeyPair(blob)) return unwrapNotebookDek(await this.openVerifiedPrivateKey(vk.key, blob.pub, blob.priv, blob.pubHash), blob.wk);
            return openDek(vk.key, (blob as NoteSealedHeader).wk);
        };
    }

    /** Content-key resolver for notebook notes. The private key is opened once per call site and never cached. */
    private notebookDek(box: string, vk: VaultKey) {
        let priv: Promise<CryptoKey> | null = null;
        return async (blob: Blob) => {
            if (blob.v === 1) return vk.key;
            if (!priv) {
                const rec = this.config.notebooks[box];
                const src = rec?.pub && rec.priv ? rec : blob as NotebookHeader;
                priv = this.openVerifiedPrivateKey(vk.key, src.pub!, src.priv!, src.pubHash);
            }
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
        rec.pubHash = kp.pubHash;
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
            let relock: ((b: Blob) => Promise<RelockInfo>) | undefined;
            if (notebook) {
                const rec = await this.notebookRecord(box);
                if (!rec) return "No password is set for this notebook.";
                const vk = await unlockKey(password, rec.kdf);
                if (!vk) return "Wrong password.";
                getDek = this.notebookDek(box, vk);
                await this.ensureKeyPair(box, vk);
            } else {
                // The note's own header is authoritative; the attribute is only a fallback.
                const kdf = (await readBlob(docId))?.blob.kdf ?? st.kdf;
                if (!kdf) return "No encrypted data found in this note.";
                const vk = await unlockKey(password, kdf);
                if (!vk) return "Wrong password.";
                getDek = this.noteDek(vk);
                if (mode === "edit") relock = this.noteRelock(vk);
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
            const ok = await this.run(docId, {docs: [docId]}, () => unlockDoc(docId, getDek, relock));
            if (!ok) return "Could not decrypt the note.";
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
        const {header, dek} = await this.noteHeaderFromRelock(await this.newRelock(vk));
        if (await this.run(docId, {docs: [docId]}, () => lockDoc(docId, header, dek, this.lockOptions()))) {
            this.mark(docId, {scope: "note", state: "locked"});
            showMessage("Vault: note protected and locked.");
        }
    }

    async lockNote(docId: string) {
        let rl = await readRelock(docId);
        if (!rl) {
            // Unlocked by an older Vault version (no public key yet): needs the password once.
            const kdf = await this.noteKdf(docId);
            if (!kdf) {
                showMessage("Vault: this note's password data is missing. Remove its password and protect it again.", 8000, "error");
                return;
            }
            const vk = await this.askKey(kdf, "Lock note",
                "This note was unlocked by an older version of Vault. Enter its password once to lock it.", "Lock",
                this.isMaster(kdf) ? {kind: "master"} : {kind: "note", docId});
            if (!vk) return;
            rl = await this.newRelock(vk);
        }
        const fallback = rl;
        if (await this.lockInteractive(docId, "", async () => this.noteHeaderFromRelock((await readRelock(docId)) ?? fallback))) {
            this.mark(docId, {scope: "note", state: "locked"});
        }
    }

    /**
     * Lock one doc from a user action. If it holds ciphertext *and* plain text (interrupted
     * lock/unlock, sync merge), the password is needed to merge both before it can be locked;
     * it is never marked locked while plain text is left in it.
     */
    private async lockInteractive(docId: string, box: string, makeHeader: () => Promise<{header: Header, dek: CryptoKey}>): Promise<boolean> {
        const insp = await inspectDoc(docId).catch(() => null);
        if (insp?.blob && insp.otherIds.length && !await this.mergeMixed(docId, box, insp.blob)) return false;
        const {header, dek} = await makeHeader();
        return this.run(docId, {docs: [docId]}, () => lockDoc(docId, header, dek, this.lockOptions()));
    }

    private async mergeMixed(docId: string, box: string, blob: Blob): Promise<boolean> {
        const notebook = blob.scope === "notebook";
        const kdf = notebook ? (await this.notebookRecord(box))?.kdf : blob.kdf;
        if (!kdf) {
            showMessage("Vault: this note contains encrypted and unencrypted parts, and its password data is missing.", 8000, "error");
            return false;
        }
        const vk = await this.askKey(kdf, "Repair & lock",
            "This note contains encrypted <b>and</b> unencrypted parts (an earlier lock or unlock was interrupted, or the note was changed by sync). Enter the password to merge them; the note is locked right after.",
            "Merge & lock");
        if (!vk) return false;
        return this.run(docId, {docs: [docId]}, () => unlockDoc(docId,
            notebook ? this.notebookDek(box, vk) : this.noteDek(vk), notebook ? undefined : this.noteRelock(vk)));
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
            // Re-locking must use the new password, never the old one.
            const rl = await readRelock(docId);
            const next: RelockInfo = rl && rl.kdf.salt === old.kdf.salt
                ? {kdf: nk.kdf, pub: rl.pub, priv: await resealPrivateKey(old.key, nk.key, rl.priv)}
                : await this.newRelock(nk);
            await api.setAttrs(docId, {[ATTR_KDF]: JSON.stringify(nk.kdf), [ATTR_RELOCK]: JSON.stringify(next)});
            return;
        }
        const found = await readBlob(docId);
        if (!found) throw new Error("no encrypted data found");
        const b = found.blob;
        if (b.v === 2 && b.scope === "note" && hasKeyPair(b)) {
            await this.openVerifiedPrivateKey(old.key, b.pub, b.priv);
            await rewriteHeader(docId, {scope: "note", kdf: nk.kdf, pub: b.pub, priv: await resealPrivateKey(old.key, nk.key, b.priv), wk: b.wk});
        } else if (b.v === 2 && b.scope === "note") {
            // Older format: move the content key under a new key pair (still no plain text written).
            const raw = await openDekRaw(old.key, (b as NoteSealedHeader).wk);
            const rl = await this.newRelock(nk);
            await rewriteHeader(docId, {scope: "note", kdf: nk.kdf, pub: rl.pub, priv: rl.priv, wk: await wrapDekForNotebook(rl.pub, raw)});
        } else {
            await unlockDoc(docId, this.noteDek(old));
            const {header, dek} = await this.noteHeaderFromRelock(await this.newRelock(nk));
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
        this.config.notebooks[box] = {kdf: vk.kdf, pub: kp.pub, priv: kp.priv, pubHash: kp.pubHash, locked: false};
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

    private async encryptNotebook(box: string, quiet = false): Promise<boolean> {
        const rec = this.config.notebooks[box];
        if (!rec?.pub) return false;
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
                    if (st.state === "locked") {
                        // Trust the content, not the label: a doc marked locked must hold only ciphertext.
                        const insp = await inspectDoc(id);
                        if (insp.blob && !insp.otherIds.length) continue;
                        console.warn("[vault] doc marked locked but holds plain text; encrypting it", id);
                    }
                    if (st.scope === "note") {
                        const rl = await readRelock(id);
                        if (rl) {
                            const {header, dek} = await this.noteHeaderFromRelock(rl);
                            await lockDoc(id, header, dek, this.lockOptions());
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
        if (!ok || quiet) return rec.locked;
        let msg = `Vault: “${name}” is locked.`;
        if (skipped) msg += ` ${skipped} note(s) with their own password stayed unlocked; lock them separately.`;
        if (failed) msg += ` ${failed} note(s) failed; see the developer console.`;
        showMessage(esc(msg), failed || skipped ? 10000 : 3000, failed ? "error" : "info");
        return rec.locked;
    }

    /** Encrypt one note of a protected notebook (no password needed). */
    async encryptDocInNotebook(docId: string, box: string, interactive = true) {
        const rec = await this.notebookRecord(box);
        if (!rec?.pub) return interactive ? this.lockNotebook(box) : undefined;
        const ok = interactive
            ? await this.lockInteractive(docId, box, () => this.notebookHeader(rec))
            : await (async () => {
                const {header, dek} = await this.notebookHeader(rec);
                return this.run(docId, {docs: [docId]}, () => lockDoc(docId, header, dek, this.lockOptions()));
            })();
        if (ok) this.mark(docId, {scope: "notebook", state: "locked"});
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
            rec.pubHash = kp.pubHash;
        }
        const priv = await resealPrivateKey(oldKey.key, nk.key, rec.priv!);
        const newRec: NotebookRecord = {kdf: nk.kdf, pub: rec.pub, priv, pubHash: rec.pubHash, locked: rec.locked};
        let failed = 0;
        // Anything we touch is a rollback candidate: a failure can happen *after*
        // the blob was rewritten but before the attributes were saved.
        const touched: string[] = [];
        const ok = await this.run("box:" + box, {box}, async (progress) => {
            const ids = await api.listDocIds(box);
            for (let i = 0; i < ids.length; i++) {
                progress(`Updating “${name}” · ${i + 1} of ${ids.length}`, i, ids.length);
                try {
                    const st = await docStatus(ids[i]);
                    if (st.scope !== "notebook" || st.state !== "locked") continue;
                    const found = await readBlob(ids[i]);
                    if (!found) continue;
                    touched.push(ids[i]);
                    if (found.blob.v === 2 && found.blob.scope === "notebook" && hasKeyPair(found.blob)) {
                        await rewriteHeader(ids[i], {scope: "notebook", kdf: nk.kdf, pub: found.blob.pub, priv,
                            pubHash: found.blob.pubHash, wk: found.blob.wk});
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
            // Best-effort rollback: config keeps the old password, so every note must be
            // brought back under it. What cannot be rolled back is recorded for support.
            let unrolled = 0;
            for (const id of touched) {
                try {
                    const found = await readBlob(id);
                    if (!found || !hasKeyPair(found.blob) || found.blob.scope !== "notebook") continue;
                    await rewriteHeader(id, {scope: "notebook", kdf: oldKey.kdf, pub: found.blob.pub,
                        priv: await resealPrivateKey(nk.key, oldKey.key, found.blob.priv),
                        pubHash: found.blob.pubHash, wk: found.blob.wk});
                    unrolled++;
                } catch (e) {
                    console.error("[vault] rollback failed for", id, e);
                }
            }
            if (!hadPair) {
                delete rec.pub;
                delete rec.priv;
                delete rec.pubHash;
            }
            const incomplete = unrolled !== touched.length;
            if (incomplete) {
                rec.pendingRekey = true;
                this.config.pendingRekey = {kind: "notebook", box, oldKdf: oldKey.kdf, newKdf: nk.kdf, ids: touched};
                await this.saveConfig();
            }
            showMessage(incomplete
                ? `Vault: the notebook password change was incomplete and could not be fully rolled back. ${touched.length - unrolled} note(s) may still need the new password; see the developer console.`
                : "Vault: the notebook password was not changed; all notes were restored to the old password.",
            12000, "error");
            return;
        }
        this.config.notebooks[box] = newRec;
        if (this.config.pendingRekey?.kind === "notebook" && this.config.pendingRekey.box === box) {
            delete this.config.pendingRekey;
        }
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
        // Include the unfinished new key from a failed password change, so those
        // notes stay visible in settings instead of silently disappearing.
        const salts = [m.kdf.salt, ...(this.config.pendingRekey?.kind === "master" ? [this.config.pendingRekey.newKdf.salt] : [])];
        const clause = salts.map((s) => `value LIKE '%"salt":"${s.replace(/'/g, "''")}"%'`).join(" OR ");
        const notes = (await api.sql(`SELECT block_id FROM attributes WHERE name = 'custom-vault-kdf'
            AND (${clause}) LIMIT 100000`)).map((r) => r.block_id).filter(api.isId);
        const secrets = (await api.sql(`SELECT block_id FROM attributes WHERE name = '${ATTR_SECRET}'
            AND (${clause}) LIMIT 100000`)).map((r) => r.block_id).filter(api.isId);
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
        // Record items before touching them: a failed write may already be half-applied.
        const touchedNotes: string[] = [];
        const touchedSecrets: string[] = [];
        const ok = await this.run("master", {docs: usage.notes}, async (progress) => {
            for (let i = 0; i < usage.notes.length; i++) {
                progress(`Updating notes · ${i + 1} of ${usage.notes.length}`, i, usage.notes.length);
                touchedNotes.push(usage.notes[i]);
                try {
                    await this.rekeyNote(usage.notes[i], oldKey, nk);
                } catch (e) {
                    failed++;
                    console.error("[vault] master rekey failed", usage.notes[i], e);
                }
            }
            for (const id of usage.secrets) {
                touchedSecrets.push(id);
                try {
                    const data: SecretData = JSON.parse((await api.getAttrs(id))[ATTR_SECRET]);
                    const value = await open(oldKey.key, data, "secret");
                    await api.setAttrs(id, {[ATTR_SECRET]: JSON.stringify({v: 1, kdf: nk.kdf, ...await seal(nk.key, value, "secret")})});
                } catch (e) {
                    failed++;
                    console.error("[vault] master rekey failed for secret", id, e);
                }
            }
        });
        if (!ok || failed) {
            // Keep the old master in the config and roll back every touched item,
            // so config and notes never disagree on the password.
            const stuck: string[] = [];
            for (const id of touchedNotes) {
                try {
                    await this.rekeyNote(id, nk, oldKey);
                } catch (e) {
                    stuck.push(id);
                    console.error("[vault] master rollback failed", id, e);
                }
            }
            for (const id of touchedSecrets) {
                try {
                    const data: SecretData = JSON.parse((await api.getAttrs(id))[ATTR_SECRET]);
                    const value = await open(nk.key, data, "secret");
                    await api.setAttrs(id, {[ATTR_SECRET]: JSON.stringify({v: 1, kdf: oldKey.kdf, ...await seal(oldKey.key, value, "secret")})});
                } catch (e) {
                    stuck.push(id);
                    console.error("[vault] master rollback failed for secret", id, e);
                }
            }
            const incomplete = stuck.length > 0;
            if (incomplete) {
                this.config.pendingRekey = {kind: "master", oldKdf: oldKey.kdf, newKdf: nk.kdf, ids: stuck};
                await this.saveConfig();
            }
            showMessage(incomplete
                ? `Vault: the master password change was incomplete and could not be fully rolled back; some items may need the new password. See the developer console.`
                : "Vault: the master password was not changed; all items were restored to the old password.", 12000, "error");
            return;
        }
        this.config.master = {kdf: nk.kdf};
        if (this.config.pendingRekey?.kind === "master") delete this.config.pendingRekey;
        await this.saveConfig();
        if (recoveryKey) await showRecoveryKey(recoveryKey, "your master password");
        showMessage("Vault: master password changed.");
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

    /**
     * Remove the typed slash command ("/secret", "/sec", "、secret"…) from the block and save the
     * block right away, whether or not SiYuan already removed it from the screen. Without the
     * save, "/secret" would come back on the next reload because only the DOM was changed.
     * Returns true when the block is empty afterwards.
     */
    private stripSlashCommand(protyle: any, el: HTMLElement): boolean {
        const editable = (el?.querySelector('[contenteditable="true"]') as HTMLElement | null) ?? el;
        if (!editable) return false;
        const oldHTML = el.outerHTML;
        let changed = false;
        const sel = window.getSelection();
        const r = sel?.rangeCount ? sel.getRangeAt(0) : null;
        // 1) Normal case: the caret sits right after the typed command.
        if (r?.collapsed && r.startContainer.nodeType === Node.TEXT_NODE && editable.contains(r.startContainer)) {
            const t = r.startContainer as Text;
            const m = /[/、]([^\s/、]*)$/.exec(t.data.slice(0, r.startOffset));
            if (m && isSlashToken(m[1])) {
                t.deleteData(r.startOffset - m[0].length, m[0].length);
                changed = true;
            }
        }
        // 2) No usable caret: only touch the block if the command is all it contains.
        if (!changed) {
            const m = /^[\s\u200b]*[/、]([^\s/、]*)[\s\u200b]*$/.exec(editable.textContent || "");
            if (m && isSlashToken(m[1])) {
                editable.textContent = "";
                changed = true;
            }
        }
        const empty = !(editable.textContent || "").replace(/[\s\u200b]/g, "");
        const id = el.getAttribute("data-node-id");
        try {
            if (typeof protyle?.updateTransactionElement === "function") {
                protyle.updateTransactionElement(el, oldHTML);
            } else if (api.isId(id)) {
                const md = protyle?.protyle?.lute?.BlockDOM2Md?.(el.outerHTML);
                if (typeof md === "string") api.updateMarkdown(id, md).catch(() => undefined);
            }
        } catch (e) {
            console.warn("[vault] could not save the block after removing the slash command", e);
        }
        // SiYuan sometimes rewrites the block from its own pending transaction after the
        // dialog opens. Check the saved kramdown and strip the token again if it came back.
        if (changed && api.isId(id)) {
            void api.flushTransaction()
                .then(() => api.getKramdowns([id]))
                .then(async (kram) => {
                    const md = kram[id];
                    if (!md) return;
                    const cleaned = md.replace(/[/、]([^\s/、]*)[\s\u200b]*$/, (whole, token: string) => isSlashToken(token) ? "" : whole);
                    if (cleaned !== md) await api.updateMarkdown(id, cleaned);
                })
                .catch((e) => console.warn("[vault] could not verify slash command removal", e));
        }
        return empty;
    }

    private async createSecret(nodeElement: HTMLElement, blockEmpty: boolean) {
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
            const data: SecretData = {v: 1, kdf: vk.kdf, ...await seal(vk.key, r.value, "secret")};
            await api.flushTransaction();
            const label = (r.label || "Secret").replace(/\n/g, " ");
            const newId = await api.insertAfter(blockId, `🔒 ${label}`);
            if (!api.isId(newId)) throw new Error("could not insert the secret block");
            await api.setAttrs(newId, {[ATTR_SECRET]: JSON.stringify(data)});
            // The block only held "/secret": replace it instead of leaving an empty line behind.
            const stillEmpty = !(nodeElement.textContent || "").replace(/[\s\u200b]/g, "");
            if (blockEmpty && stillEmpty) await api.deleteBlock(blockId).catch(() => undefined);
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
        // The attribute lives on a user-editable block: never hand a hostile or broken
        // shape to the key derivation, and never prompt for a password for it.
        if (!data || typeof data !== "object" || Array.isArray(data)
            || data.v !== 1 || !validKdf(data.kdf) || !validSealed(data)) {
            showMessage("Vault: this secret is damaged.", 5000, "error");
            return;
        }
        const master = this.isMaster(data.kdf);
        const vk = await this.askKey(data.kdf, `Reveal “${esc(label || "Secret")}”`,
            master ? "Enter your master password." : "Enter the password of this secret.", "Reveal", master ? {kind: "master"} : undefined);
        if (!vk) return;
        let value: string;
        try {
            value = await open(vk.key, data, "secret");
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
            const data: SecretData = {v: 1, kdf: vk.kdf, ...await seal(vk.key, r.value, "secret")};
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

    /** Lock everything without asking for a password and close all read-only views. */
    async lockAll(reason: "manual" | "idle" | "hidden" | "lock-screen" | "unload" | "startup") {
        let n = 0, legacy = 0;
        for (const p of this.editors()) {
            if (this.views.has(p.id)) {
                this.views.delete(p.id);
                hideMask(p);
                n++;
            }
        }
        // "Keep the unlocked state across restarts": on a start or a shutdown, leave notes with
        // their own password and unlocked notebooks as they are (plain text on disk).
        const persistUnlocked = !this.config.relockOnStartup && (reason === "startup" || reason === "unload");
        if (!persistUnlocked) {
            // Notes with their own password that are unlocked — from this session or an earlier one.
            const notes = new Set<string>();
            for (const [id, s] of this.status) if (s.scope === "note" && s.state === "unlocked") notes.add(id);
            for (const r of (await this.unlockedSummary().catch(() => null))?.notes ?? []) notes.add(r.id);
            for (const id of notes) {
                try {
                    const st = await docStatus(id);
                    if (st.scope !== "note" || st.state !== "unlocked") continue;
                    const rl = await readRelock(id);
                    if (!rl) {
                        legacy++;
                        continue;
                    }
                    const {header, dek} = await this.noteHeaderFromRelock(rl);
                    if (await this.run(id, {docs: [id]}, () => lockDoc(id, header, dek, this.lockOptions()))) {
                        this.mark(id, {scope: "note", state: "locked"});
                        n++;
                    }
                } catch (e) {
                    console.error("[vault] lock failed for", id, e);
                }
            }
            for (const [box, rec] of Object.entries(this.config.notebooks)) {
                if (rec.pub && !rec.locked) {
                    if (await this.encryptNotebook(box, true)) n++;
                }
            }
        }
        // Single notes opened inside locked notebooks. Closing SiYuan is a "close" like closing
        // the tab is, so with "Keep locked notebooks locked" off they stay unlocked here too;
        // an explicit "lock everything" (manual, idle, hidden, lock screen) still locks them.
        if (this.config.autoEncrypt || (reason !== "unload" && reason !== "startup")) {
            for (const [box, rec] of Object.entries(this.config.notebooks)) {
                if (!rec.locked || !rec.pub) continue;
                for (const p of this.editors(undefined, box)) {
                    const docId = p.block?.rootID;
                    if (docId && (await this.freshEffective(docId, box)).state === "unlocked") {
                        await this.encryptDocInNotebook(docId, box, false);
                        n++;
                    }
                }
            }
        }
        await this.sweep();
        this.refreshAll();
        if (reason === "unload") return;
        const why = {manual: "", idle: " after inactivity", hidden: " because SiYuan was hidden", "lock-screen": "",
            startup: " that were left unlocked last time"}[reason];
        if (n) showMessage(`Vault: locked ${n} item(s)${why}.`);
        if (legacy && reason === "manual") {
            showMessage(`Vault: ${legacy} note(s) were unlocked by an older version of Vault and need their password once; lock them from the 🔒 Vault menu.`, 10000);
        } else if (!n && reason === "manual") {
            showMessage("Vault: everything is locked.");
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

    /** Remember the tab header under the cursor; SiYuan opens the tab menu right after. */
    private onTabContextMenu = (e: MouseEvent) => {
        const el = (e.target as HTMLElement)?.closest?.('[data-type="tab-header"][data-id]') as HTMLElement | null;
        this.tabMenuTabId = el?.getAttribute("data-id") || null;
    };

    /** The doc a tab holds: from its live editor, or from the layout data of a tab that was never opened. */
    private async tabDoc(tabId: string): Promise<{docId: string, box: string} | null> {
        const tabs = typeof getAllTabs === "function" ? (getAllTabs() as any[]) : [];
        const tab = tabs.find((t) => t?.id === tabId);
        if (!tab) return null;
        const p = tab.model?.editor?.protyle;
        if (api.isId(p?.block?.rootID)) return {docId: p.block.rootID, box: p.notebookId || ""};
        try {
            const init = JSON.parse(tab.headElement?.getAttribute?.("data-initdata") || "null");
            const docId = init?.instance === "Editor" ? (init.rootId || init.blockId) : "";
            if (!api.isId(docId)) return null;
            const rows = await api.sql(`SELECT box FROM blocks WHERE id = '${docId}' LIMIT 1`).catch(() => []);
            return {docId, box: rows?.[0]?.box || ""};
        } catch {
            return null;
        }
    }

    /**
     * Add the Vault lock action to SiYuan's tab right-click menu. SiYuan hands the raw menu
     * element to every plugin (event "common-menu-open", name "tab" for the tab menu), so the
     * item's DOM is built here in the same shape the kernel uses for its own items.
     */
    private onCommonMenu = (e: CustomEvent<{menu: HTMLElement, name: string | null}>) => {
        const {menu, name} = e.detail ?? {};
        if (name !== "tab" || !menu) return;
        const tabId = this.tabMenuTabId;
        this.tabMenuTabId = null;
        if (!tabId) return;
        void this.tabDoc(tabId).then((d) => {
            if (!d || !menu.isConnected) return;
            const item = this.noteMenu(d.docId, d.box)[0];
            const items = menu.lastElementChild as HTMLElement | null;
            if (!item || !items) return;
            const sep = document.createElement("button");
            sep.className = "b3-menu__separator";
            const btn = document.createElement("button");
            btn.className = "b3-menu__item";
            btn.innerHTML = `${item.icon ? `<svg class="b3-menu__icon"><use xlink:href="#${item.icon}"></use></svg>` : ""}
<span class="b3-menu__label">${item.label}</span>`;
            btn.addEventListener("click", (ev) => {
                (window as any).siyuan?.menus?.menu?.remove?.(); // close the menu like kernel items do
                item.click?.(btn, ev);
            });
            items.append(sep, btn);
        });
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
        if (this.config.pendingRekey) {
            showMessage("Vault: a previous password change could not be fully rolled back. Some items may need a different password; check the developer console and the Vault menu before changing passwords again.", 15000, "error");
        }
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
            menu.addItem({icon: e.state === "locked" ? "iconUnlock" : "iconLock", label, accelerator: LOCK_HOTKEY, click: () => this.onButton(p)});
        }
        const count = notes.length + boxes.length + this.views.size;
        menu.addItem({
            icon: "iconLock",
            label: count ? `Lock everything (${count} open)` : "Lock everything",
            accelerator: LOCK_ALL_HOTKEY,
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
