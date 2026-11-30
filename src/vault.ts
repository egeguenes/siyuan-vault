/**
 * Document-level encryption: replaces a document's body with a ciphertext
 * blob and restores it again.
 *
 * A locked document contains only:
 *   > 🔒 Locked by Vault …          (notice)
 *   ```siyuan-vault                 (code block with the encrypted JSON blob)
 *   {"v":2,"scope":…,"kdf":…,"wk":…,"iv":…,"ct":…}
 *   ```
 * The blob is self-contained (salt, verifier, wrapped content key, and for
 * notebooks the sealed private key), so a note stays decryptable even if the
 * plugin's own storage is lost.
 *
 * Write order is always "write new, verify, then delete old", so an
 * interruption can leave duplicates but never loses data.
 */
import * as api from "./api";
import {KdfParams, open, openBytes, seal, Sealed, sealBytes, toB64} from "./crypto";

export type Scope = "note" | "notebook";

export const ATTR_SCOPE = "custom-vault";
export const ATTR_STATE = "custom-vault-state";
export const ATTR_KDF = "custom-vault-kdf";
export const ATTR_RELOCK = "custom-vault-relock";

export const HIDDEN_TITLE = "🔒 Locked note";
const ASSET_STORE = "/data/storage/vault-assets";
const NOTICE_MARK = "Locked by Vault";
const FENCE_LANG = "siyuan-vault";
/** The notice blockquote we write in front of the ciphertext (not any block that mentions it). */
const NOTICE_RE = new RegExp("^>[^\\n]*\\*\\*" + NOTICE_MARK + "\\*\\*");
const BLOB_RE = new RegExp("```" + FENCE_LANG + "[^\\n]*\\n([\\s\\S]*?)\\n```");
const ASSET_RE = /assets\/[^\s()"'<>\[\]{}|\\]+/g;

/** Note blob (Vault 3.0): content key sealed with the password key. Read-only legacy format. */
export interface NoteSealedHeader {
    scope: "note";
    kdf: KdfParams;
    wk: Sealed;
}

/**
 * Note blob (current): content key wrapped with the note's own public key; the private key
 * is sealed with the password key. Lets a note be re-locked without the password.
 */
export interface NotePkHeader {
    scope: "note";
    kdf: KdfParams;
    pub: string;
    priv: Sealed;
    wk: string;
}

export type NoteHeader = NoteSealedHeader | NotePkHeader;

/** Notebook blob: content key wrapped with the notebook public key. */
export interface NotebookHeader {
    scope: "notebook";
    kdf: KdfParams;
    pub: string;
    priv: Sealed;
    wk: string;
}

export type Header = NoteHeader | NotebookHeader;

/** Header with a key pair (notebook notes and current-format notes). */
export const hasKeyPair = (h: Header | Blob): h is (NotePkHeader | NotebookHeader) & Partial<Sealed> =>
    typeof (h as any).wk === "string" && typeof (h as any).pub === "string" && !!(h as any).priv;

/**
 * Public data kept on a note while it is unlocked for editing, so it can be locked again
 * without the password: the note's public key and its (password-sealed) private key.
 * Removed when the note is locked; rewritten from the note's own header on every unlock.
 */
export interface RelockInfo {
    kdf: KdfParams;
    pub: string;
    priv: Sealed;
}

/** The doc holds ciphertext AND other blocks (interrupted lock/unlock, late edits, sync merge). */
export class MixedContentError extends Error {
    constructor(public otherIds: string[]) {
        super("this note contains both encrypted and unencrypted parts; unlock it with its password first, then lock it again");
    }
}
export type BlobV2 = Header & Sealed & {v: 2};
/** Format written by Vault 2.0: content encrypted directly with the password key. */
export type BlobV1 = Sealed & {v: 1, scope: Scope, kdf: KdfParams};
export type Blob = BlobV1 | BlobV2;

export interface Payload {
    v: 1 | 2;
    md: string;
    title?: string;
    assets?: Array<{orig: string, stored: string}>;
}

export interface LockOptions {
    hideTitle?: boolean;
    encryptAssets?: boolean;
}

function placeholderMarkdown(blob: Blob): string {
    const what = blob.scope === "notebook" ? "notebook" : "note";
    return `> 🔒 **${NOTICE_MARK}** — this ${what} is encrypted. Use the lock button to unlock it. Do not edit the block below.\n\n` +
        "```" + FENCE_LANG + "\n" + JSON.stringify(blob) + "\n```\n";
}

/**
 * Read the encrypted blob from a locked doc, the ids of the placeholder blocks, and the ids
 * of every other block (which must be empty for a properly locked doc).
 */
export async function readBlob(docId: string): Promise<{blob: Blob, placeholderIds: string[], otherIds: string[]} | null> {
    const r = await inspectDoc(docId);
    return r.blob ? {blob: r.blob, placeholderIds: r.placeholderIds, otherIds: r.otherIds} : null;
}

export async function inspectDoc(docId: string): Promise<{blob: Blob | null, placeholderIds: string[], otherIds: string[], kram: Record<string, string>}> {
    const children = await api.getChildBlocks(docId);
    const kram = await api.getKramdowns(children.map((c) => c.id));
    let blob: Blob | null = null;
    const placeholderIds: string[] = [];
    const otherIds: string[] = [];
    for (const c of children) {
        const k = kram[c.id];
        if (k === undefined) { // unreadable: never assume it's ours
            otherIds.push(c.id);
            continue;
        }
        const m = BLOB_RE.exec(k);
        let parsed: Blob | null = null;
        if (m) {
            try {
                parsed = JSON.parse(m[1]);
            } catch { /* not ours */ }
        }
        if (parsed && typeof parsed === "object" && typeof (parsed as any).ct === "string") {
            blob ??= parsed;
            placeholderIds.push(c.id);
        } else if (NOTICE_RE.test(k.trimStart())) {
            placeholderIds.push(c.id);
        } else {
            otherIds.push(c.id);
        }
    }
    return {blob, placeholderIds, otherIds, kram};
}

/** Decrypt the payload of a blob (no writes). */
export async function openPayload(blob: Blob, dek: CryptoKey): Promise<Payload> {
    return JSON.parse(await open(dek, blob));
}

async function writeBlob(docId: string, blob: Blob, oldIds: string[]) {
    await api.appendMarkdown(docId, placeholderMarkdown(blob));
    await api.flushTransaction();
    // One read pass is enough: readBlob() would re-fetch the same children and kramdowns.
    // Look for our own ciphertext explicitly (old placeholders may still come first).
    const kram = await api.getKramdowns((await api.getChildBlocks(docId)).map((c) => c.id));
    if (!Object.values(kram).some((k) => k.includes(blob.ct.slice(0, 64)))) {
        throw new Error("ciphertext was not written; the note was left untouched");
    }
    for (const id of oldIds) await api.deleteBlock(id);
}

const settle = () => new Promise((r) => setTimeout(r, 150));

/**
 * Encrypt a document body in place.
 *
 * The doc is only marked "locked" once it has been read back and contains nothing but the
 * ciphertext: blocks that show up while locking (late edits from an open editor) are folded
 * into the ciphertext, and if that doesn't converge the doc stays "unlocked" and this throws.
 */
export async function lockDoc(docId: string, header: Header, dek: CryptoKey, opts: LockOptions = {}): Promise<void> {
    await api.flushTransaction();

    const start = await inspectDoc(docId);
    if (start.blob) {
        // Already contains ciphertext (e.g. an earlier run was interrupted). Only accept it as
        // locked if nothing else is in the doc; never mark plain text as locked.
        if (start.otherIds.length) throw new MixedContentError(start.otherIds);
        await setLockedAttrs(docId, header);
        return;
    }

    const ids = start.otherIds;
    const missing = ids.find((id) => start.kram[id] === undefined);
    if (missing) throw new Error(`could not read block ${missing}`);
    const payload: Payload = {v: 2, md: ids.map((id) => start.kram[id]).join("\n\n")};

    if (opts.hideTitle) {
        const title = (await api.getAttrs(docId)).title;
        if (title && title !== HIDDEN_TITLE) payload.title = title;
    }

    // Attachments used only by this note: encrypt into the vault store first.
    if (opts.encryptAssets) {
        payload.assets = [];
        const paths = [...new Set(payload.md.match(ASSET_RE) || [])];
        for (const p of paths) {
            const owners = await api.assetOwners(p);
            if (owners.some((o) => o !== docId)) continue; // shared with another note
            const bytes = await api.getFile("/data/" + p);
            if (!bytes) continue;
            const enc = await sealBytes(dek, bytes);
            const stored = `${ASSET_STORE}/${docId}/${toB64(crypto.getRandomValues(new Uint8Array(9))).replace(/[+/=]/g, "x")}.enc`;
            await api.putFile(stored, enc);
            const check = await api.getFile(stored);
            if (!check || check.length !== enc.length) throw new Error(`could not store encrypted attachment ${p}`);
            payload.assets.push({orig: p, stored});
        }
    }

    const sealPayload = async () => {
        const json = JSON.stringify(payload);
        const sealed = await seal(dek, json);
        if (await open(dek, sealed) !== json) throw new Error("encryption self-check failed");
        return {v: 2, ...header, ...sealed} as BlobV2;
    };

    await writeBlob(docId, await sealPayload(), ids);

    // Verify: the doc must now hold only our placeholder. Anything else (an edit that reached
    // the kernel after we read the doc) is folded into the ciphertext.
    for (let round = 0; ; round++) {
        await settle();
        await api.flushTransaction();
        const now = await inspectDoc(docId);
        if (!now.blob) throw new Error("ciphertext disappeared while locking; the note was left unlocked");
        if (!now.otherIds.length) break;
        if (now.otherIds.some((id) => now.kram[id] === undefined)) throw new Error("could not read a block added while locking; the note was left unlocked");
        if (round >= 3) throw new Error("the note kept changing while it was being locked; it was left unlocked");
        payload.md = [payload.md, ...now.otherIds.map((id) => now.kram[id])].filter((x) => x.trim()).join("\n\n");
        await writeBlob(docId, await sealPayload(), [...now.placeholderIds, ...now.otherIds]);
    }

    for (const a of payload.assets ?? []) await api.removeFile("/data/" + a.orig).catch(() => undefined);
    if (payload.title) await api.renameDoc(docId, HIDDEN_TITLE).catch(() => undefined);
    await setLockedAttrs(docId, header);
}

async function setLockedAttrs(docId: string, header: {scope: Scope, kdf: KdfParams}) {
    await api.setAttrs(docId, {
        [ATTR_SCOPE]: header.scope,
        [ATTR_STATE]: "locked",
        [ATTR_KDF]: header.scope === "note" ? JSON.stringify(header.kdf) : "",
        [ATTR_RELOCK]: "",
    });
}

/** Decrypt a document body in place. `getDek` turns the blob into its content key (throws on a wrong key). */
export async function unlockDoc(docId: string, getDek: (blob: Blob) => Promise<CryptoKey>,
    relock?: (blob: Blob) => Promise<RelockInfo | null>): Promise<void> {
    await api.flushTransaction();
    const found = await readBlob(docId);
    if (!found) {
        // Marked locked but holds no ciphertext: it is plain text, so say so honestly.
        await api.setAttrs(docId, {[ATTR_STATE]: "unlocked"});
        return;
    }
    const dek = await getDek(found.blob);
    const payload = await openPayload(found.blob, dek);

    for (const a of payload.assets ?? []) {
        const enc = await api.getFile(a.stored);
        if (enc) await api.putFile("/data/" + a.orig, await openBytes(dek, enc));
    }
    if (payload.md.trim()) await api.appendMarkdown(docId, payload.md);
    await api.flushTransaction();
    for (const id of found.placeholderIds) await api.deleteBlock(id);
    if (payload.title) await api.renameDoc(docId, payload.title).catch(() => undefined);
    for (const a of payload.assets ?? []) await api.removeFile(a.stored).catch(() => undefined);

    const rl = found.blob.scope === "note" && relock ? await relock(found.blob) : null;
    await api.setAttrs(docId, {
        [ATTR_SCOPE]: found.blob.scope,
        [ATTR_STATE]: "unlocked",
        [ATTR_KDF]: found.blob.scope === "note" ? JSON.stringify(found.blob.kdf) : "",
        [ATTR_RELOCK]: rl ? JSON.stringify(rl) : "",
    });
}

/** Replace only the key header of a locked v2 blob (password change), content untouched. */
export async function rewriteHeader(docId: string, header: Header): Promise<void> {
    await api.flushTransaction();
    const found = await readBlob(docId);
    if (!found || found.blob.v !== 2) throw new Error("note is not locked in the current format");
    const blob = {...found.blob, ...header} as BlobV2;
    await writeBlob(docId, blob, found.placeholderIds);
    await setLockedAttrs(docId, header);
}

/** Decrypt attachments of a payload into object URLs (read-only view). */
export async function assetUrls(payload: Payload, dek: CryptoKey): Promise<Map<string, string>> {
    const m = new Map<string, string>();
    for (const a of payload.assets ?? []) {
        const enc = await api.getFile(a.stored);
        if (enc) m.set(a.orig, URL.createObjectURL(new Blob([await openBytes(dek, enc)])));
    }
    return m;
}

export interface DocStatus {
    scope: Scope | null;
    state: "locked" | "unlocked" | null;
    kdf: KdfParams | null;
}

export async function docStatus(docId: string): Promise<DocStatus> {
    const a = await api.getAttrs(docId);
    let kdf: KdfParams | null = null;
    try {
        kdf = a[ATTR_KDF] ? JSON.parse(a[ATTR_KDF]) : null;
    } catch { /* ignore */ }
    const scope = a[ATTR_SCOPE] === "note" || a[ATTR_SCOPE] === "notebook" ? a[ATTR_SCOPE] as Scope : null;
    const state = a[ATTR_STATE] === "locked" || a[ATTR_STATE] === "unlocked" ? a[ATTR_STATE] as any : null;
    return {scope, state, kdf};
}

/** Remove vault metadata from an unlocked doc (makes it a normal note again). */
export const clearDocAttrs = (docId: string) =>
    api.setAttrs(docId, {[ATTR_SCOPE]: "", [ATTR_STATE]: "", [ATTR_KDF]: "", [ATTR_RELOCK]: ""});

/** Relock info of an unlocked note, or null (none / malformed). */
export async function readRelock(docId: string): Promise<RelockInfo | null> {
    try {
        const r = JSON.parse((await api.getAttrs(docId))[ATTR_RELOCK] || "null");
        if (r && typeof r.pub === "string" && r.priv?.iv && r.priv?.ct && r.kdf?.salt && r.kdf?.check) return r;
    } catch { /* malformed */ }
    return null;
}
