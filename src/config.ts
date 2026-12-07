/**
 * Validation for the plugin's saved config. `vault-config.json` is a plain file
 * that can be edited, restored from a backup or damaged by a sync conflict; a
 * malformed entry must not crash the plugin or silently disable protection.
 */
import {KdfParams, validKdf, validSealed} from "./crypto";
import type {Config, NotebookRecord, RekeyJournal} from "./index";

const ID_RE = /^\d{14}-[0-9a-z]{7}$/;

const bool = (value: unknown, fallback: boolean) => typeof value === "boolean" ? value : fallback;
const number = (value: unknown, fallback: number, min: number, max: number) =>
    typeof value === "number" && Number.isFinite(value) ? Math.min(max, Math.max(min, Math.round(value))) : fallback;

function sanitizeJournal(value: unknown): RekeyJournal | undefined {
    if (!value || typeof value !== "object") return undefined;
    const j = value as RekeyJournal;
    if ((j.kind !== "master" && j.kind !== "notebook") || !validKdf(j.oldKdf) || !validKdf(j.newKdf)) return undefined;
    if (j.kind === "notebook" && (!j.box || !ID_RE.test(j.box))) return undefined;
    return {kind: j.kind, oldKdf: j.oldKdf, newKdf: j.newKdf, ...(j.box ? {box: j.box} : {}),
        ids: Array.isArray(j.ids) ? j.ids.filter((id) => typeof id === "string" && ID_RE.test(id)) : []};
}

function sanitizeNotebooks(value: unknown): Record<string, NotebookRecord> {
    const out: Record<string, NotebookRecord> = {};
    if (!value || typeof value !== "object") return out;
    for (const [box, raw] of Object.entries(value as Record<string, unknown>)) {
        if (!ID_RE.test(box) || !raw || typeof raw !== "object") continue;
        const r = raw as Partial<NotebookRecord>;
        if (!validKdf(r.kdf)) continue; // a notebook without valid password data cannot be opened
        const rec: NotebookRecord = {kdf: r.kdf as KdfParams, locked: bool(r.locked, true)};
        if (typeof r.pub === "string" && r.pub && validSealed(r.priv)) {
            rec.pub = r.pub;
            rec.priv = r.priv;
            if (typeof r.pubHash === "string" && r.pubHash) rec.pubHash = r.pubHash;
        }
        if (bool(r.pendingRekey, false)) rec.pendingRekey = true;
        out[box] = rec;
    }
    return out;
}

export function sanitizeConfig(value: unknown, base: Config): Config {
    if (!value || typeof value !== "object") return base;
    const s = value as Partial<Config> & Record<string, unknown>;
    const out: Config = {
        ...base,
        autoLockMinutes: number(s.autoLockMinutes, base.autoLockMinutes, 0, 1440),
        lockOnHide: bool(s.lockOnHide, base.lockOnHide),
        relockOnStartup: bool(s.relockOnStartup, base.relockOnStartup),
        defaultUnlock: s.defaultUnlock === "edit" ? "edit" : "view",
        autoEncrypt: bool(s.autoEncrypt, base.autoEncrypt),
        hideTitles: bool(s.hideTitles, base.hideTitles),
        encryptAssets: bool(s.encryptAssets, base.encryptAssets),
        recoveryKeys: bool(s.recoveryKeys, base.recoveryKeys),
        cascadeRemove: bool(s.cascadeRemove, base.cascadeRemove),
        notebooks: sanitizeNotebooks(s.notebooks),
    };
    if (s.master && typeof s.master === "object" && validKdf((s.master as {kdf?: unknown}).kdf)) {
        out.master = {kdf: (s.master as {kdf: KdfParams}).kdf};
    }
    const journal = sanitizeJournal(s.pendingRekey);
    if (journal) out.pendingRekey = journal;
    return out;
}
