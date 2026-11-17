/**
 * Document-level encryption: replaces a document's body with a ciphertext
 * blob and restores it again.
 *
 * A locked document contains only:
 *   > 🔒 Locked by Vault …          (notice)
 *   ```siyuan-vault                 (code block holding the encrypted JSON blob)
 *   {"v":1,"scope":…,"kdf":…,"iv":…,"ct":…}
 *   ```
 * The blob is self-contained (it carries salt/iterations/verifier), so the
 * note can still be decrypted if the plugin's own storage is lost.
 *
 * Write order is always "add new content, verify, then delete old content",
 * so an interruption can leave duplicates but never loses data.
 */
import * as api from "./api";
import {KdfParams, open, seal, Sealed, VaultKey} from "./crypto";

export type Scope = "note" | "notebook";

export const ATTR_SCOPE = "custom-vault";
export const ATTR_STATE = "custom-vault-state";
export const ATTR_KDF = "custom-vault-kdf";

const NOTICE_MARK = "Locked by Vault";
const FENCE_LANG = "siyuan-vault";
const BLOB_RE = new RegExp("```" + FENCE_LANG + "[^\\n]*\\n([\\s\\S]*?)\\n```");

export interface Blob extends Sealed {
    v: 1;
    scope: Scope;
    kdf: KdfParams;
}

interface Payload {
    v: 1;
    md: string;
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

/** Encrypt a document body in place. */
export async function lockDoc(docId: string, vk: VaultKey, scope: Scope): Promise<void> {
    await api.flushTransaction();

    if (await readBlob(docId)) {
        // Already contains ciphertext (e.g. an earlier run was interrupted) – just fix the state.
        await setLockedAttrs(docId, vk, scope);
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
    const payload = JSON.stringify({v: 1, md: parts.join("\n\n")} satisfies Payload);

    const sealed = await seal(vk.key, payload);
    // Round-trip check before touching the document.
    if (await open(vk.key, sealed) !== payload) throw new Error("encryption self-check failed");

    const blob: Blob = {v: 1, scope, kdf: vk.kdf, ...sealed};
    await api.appendMarkdown(docId, placeholderMarkdown(blob));

    // Make sure the ciphertext really landed in the document before deleting the plaintext.
    await api.flushTransaction();
    const written = await readBlob(docId);
    if (!written || written.blob.ct !== blob.ct) {
        throw new Error("ciphertext was not written; plaintext left untouched");
    }

    for (const id of ids) await api.deleteBlock(id);
    await setLockedAttrs(docId, vk, scope);
}

async function setLockedAttrs(docId: string, vk: VaultKey, scope: Scope) {
    await api.setAttrs(docId, {
        [ATTR_SCOPE]: scope,
        [ATTR_STATE]: "locked",
        [ATTR_KDF]: scope === "note" ? JSON.stringify(vk.kdf) : "",
    });
}

/** Decrypt a document body in place. Throws on a wrong key. */
export async function unlockDoc(docId: string, vk: VaultKey): Promise<void> {
    await api.flushTransaction();
    const found = await readBlob(docId);
    if (!found) {
        // Nothing encrypted here – only the state attribute was stale.
        await api.setAttrs(docId, {[ATTR_STATE]: "unlocked"});
        return;
    }
    const payload: Payload = JSON.parse(await open(vk.key, found.blob));

    if (payload.md.trim()) await api.appendMarkdown(docId, payload.md);
    await api.flushTransaction();
    for (const id of found.placeholderIds) await api.deleteBlock(id);

    await api.setAttrs(docId, {
        [ATTR_SCOPE]: found.blob.scope,
        [ATTR_STATE]: "unlocked",
        [ATTR_KDF]: found.blob.scope === "note" ? JSON.stringify(vk.kdf) : "",
    });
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
