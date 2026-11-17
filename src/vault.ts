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

export const HIDDEN_TITLE = "🔒 Locked note";
const ASSET_STORE = "/data/storage/vault-assets";
const NOTICE_MARK = "Locked by Vault";
const FENCE_LANG = "siyuan-vault";
const BLOB_RE = new RegExp("```" + FENCE_LANG + "[^\\n]*\\n([\\s\\S]*?)\\n```");
const ASSET_RE = /assets\/[^\s()"'<>\[\]{}|\\]+/g;

/** Note blob: content key sealed with the password key. */
export interface NoteHeader {
    scope: "note";
    kdf: KdfParams;
    wk: Sealed;
}

/** Notebook blob: content key wrapped with the notebook public key. */
export interface NotebookHeader {
    scope: "notebook";
    kdf: KdfParams;
    pub: string;
    priv: Sealed;
    wk: string;
}

export type Header = NoteHeader | NotebookHeader;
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

/** Read the encrypted blob from a locked doc, plus the ids of the placeholder blocks. */
export async function readBlob(docId: string): Promise<{blob: Blob, placeholderIds: string[]} | null> {
    const children = await api.getChildBlocks(docId);
    const kram = await api.getKramdowns(children.map((c) => c.id));
    let blob: Blob | null = null;
    const placeholderIds: string[] = [];
    for (const c of children) {
        const k = kram[c.id] ?? "";
        const m = BLOB_RE.exec(k);
        if (m) {
            if (!blob) {
                try {
                    blob = JSON.parse(m[1]);
                } catch { /* not ours */ }
            }
            placeholderIds.push(c.id);
        } else if (k.includes(NOTICE_MARK)) {
            placeholderIds.push(c.id);
        }
    }
    return blob ? {blob, placeholderIds} : null;
}

/** Decrypt the payload of a blob (no writes). */
export async function openPayload(blob: Blob, dek: CryptoKey): Promise<Payload> {
    return JSON.parse(await open(dek, blob));
}

async function writeBlob(docId: string, blob: Blob, oldIds: string[]) {
    await api.appendMarkdown(docId, placeholderMarkdown(blob));
    await api.flushTransaction();
    const written = await readBlob(docId);
    // readBlob returns the first blob; old placeholders come first, so look for ours explicitly.
    const kram = await api.getKramdowns((await api.getChildBlocks(docId)).map((c) => c.id));
    if (!written || !Object.values(kram).some((k) => k.includes(blob.ct.slice(0, 64)))) {
        throw new Error("ciphertext was not written; the note was left untouched");
    }
    for (const id of oldIds) await api.deleteBlock(id);
}

/** Encrypt a document body in place. */
export async function lockDoc(docId: string, header: Header, dek: CryptoKey, opts: LockOptions = {}): Promise<void> {
    await api.flushTransaction();

    if (await readBlob(docId)) {
        // Already contains ciphertext (e.g. an earlier run was interrupted) – just fix the state.
        await setLockedAttrs(docId, header);
        return;
    }

    const children = await api.getChildBlocks(docId);
    const ids = children.map((c) => c.id);
    const kram = await api.getKramdowns(ids);
    const parts = ids.map((id) => {
        const k = kram[id];
        if (k === undefined) throw new Error(`could not read block ${id}`);
        return k;
    });
    const payload: Payload = {v: 2, md: parts.join("\n\n")};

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

    const json = JSON.stringify(payload);
    const sealed = await seal(dek, json);
    if (await open(dek, sealed) !== json) throw new Error("encryption self-check failed");

    await writeBlob(docId, {v: 2, ...header, ...sealed} as BlobV2, ids);

    for (const a of payload.assets ?? []) await api.removeFile("/data/" + a.orig).catch(() => undefined);
    if (payload.title) await api.renameDoc(docId, HIDDEN_TITLE).catch(() => undefined);
    await setLockedAttrs(docId, header);
}

async function setLockedAttrs(docId: string, header: {scope: Scope, kdf: KdfParams}) {
    await api.setAttrs(docId, {
        [ATTR_SCOPE]: header.scope,
        [ATTR_STATE]: "locked",
        [ATTR_KDF]: header.scope === "note" ? JSON.stringify(header.kdf) : "",
    });
}

/** Decrypt a document body in place. `getDek` turns the blob into its content key (throws on a wrong key). */
export async function unlockDoc(docId: string, getDek: (blob: Blob) => Promise<CryptoKey>): Promise<void> {
    await api.flushTransaction();
    const found = await readBlob(docId);
    if (!found) {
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

    await api.setAttrs(docId, {
        [ATTR_SCOPE]: found.blob.scope,
        [ATTR_STATE]: "unlocked",
        [ATTR_KDF]: found.blob.scope === "note" ? JSON.stringify(found.blob.kdf) : "",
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
    api.setAttrs(docId, {[ATTR_SCOPE]: "", [ATTR_STATE]: "", [ATTR_KDF]: ""});
