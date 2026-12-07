/** In-memory stand-in for src/api.ts, used by the vault format tests. */
interface Block {
    id: string;
    md: string;
}

const blocks = new Map<string, Block>();
const children = new Map<string, string[]>();
const attrs = new Map<string, Record<string, string>>();
const files = new Map<string, Uint8Array<ArrayBuffer>>();
const assetOwnersMap = new Map<string, string[]>();
const docBox = new Map<string, string>();
export const DEFAULT_BOX = "20240101000000-aaaaaaa";
let seq = 0;
let sqlHandler: (stmt: string) => any[] = () => [];
const failSetAttrs = new Set<string>();

export const setSqlHandler = (fn: (stmt: string) => any[]) => { sqlHandler = fn; };
/** Fail the next setAttrs call for this doc only — simulates a half-written rekey. */
export const failAttrsOnceFor = (id: string) => failSetAttrs.add(id);

export let failFileRemoval = false;
export const setFailFileRemoval = (v: boolean) => { failFileRemoval = v; };
let failAppend = false;
/** Simulate a write the kernel acknowledged but never persisted. */
export const setFailAppend = (v: boolean) => { failAppend = v; };
let failRenameCount = 0;
/** Make the next n renameDoc calls fail, simulating a busy file tree. */
export const setFailRename = (n: number) => { failRenameCount = n; };
let flushHook: (() => void) | null = null;
export const setFlushHook = (fn: (() => void) | null) => { flushHook = fn; };

const nextId = () => `2024010100000${String(seq++).padStart(2, "0")}-abcdefg`;

export function reset() {
    blocks.clear();
    children.clear();
    attrs.clear();
    files.clear();
    assetOwnersMap.clear();
    docBox.clear();
    failSetAttrs.clear();
    sqlHandler = () => [];
    failFileRemoval = false;
    failAppend = false;
    failRenameCount = 0;
    flushHook = null;
    seq = 0;
}

export function newDoc(id = nextId(), box = DEFAULT_BOX) {
    children.set(id, []);
    attrs.set(id, {});
    docBox.set(id, box);
    return id;
}

export function addBlock(docId: string, md: string) {
    const id = nextId();
    blocks.set(id, {id, md});
    children.get(docId)!.push(id);
    return id;
}

export function setBlockMd(id: string, md: string) {
    const b = blocks.get(id);
    if (b) b.md = md;
}

export function attrsOf(id: string) {
    return {...(attrs.get(id) ?? {})};
}

export function file(path: string) {
    return files.get(path);
}

export function setAssetOwners(path: string, owners: string[]) {
    assetOwnersMap.set(path, owners);
}

export const isId = (id: unknown): id is string => typeof id === "string";
export const flushTransaction = async () => { flushHook?.(); };
export const getAttrs = async (id: string) => attrsOf(id);
export async function setAttrs(id: string, values: Record<string, string>) {
    if (failSetAttrs.has(id)) {
        failSetAttrs.delete(id);
        throw new Error(`mock attr failure for ${id}`);
    }
    const a = attrs.get(id) ?? (attrs.set(id, {}), attrs.get(id)!);
    for (const [k, v] of Object.entries(values)) {
        if (v === "") delete a[k];
        else a[k] = v;
    }
}
export async function getChildBlocks(id: string) {
    return (children.get(id) ?? []).map((bid) => ({id: bid, type: blocks.get(bid) ? "p" : "d"}));
}
export async function getKramdowns(ids: string[]) {
    const out: Record<string, string> = {};
    for (const id of ids) {
        const b = blocks.get(id);
        if (b) out[id] = b.md;
    }
    return out;
}
export async function appendMarkdown(parentID: string, data: string) {
    if (failAppend) return; // "succeeds" without writing anything
    addBlock(parentID, data);
}
export async function deleteBlock(id: string) {
    blocks.delete(id);
    for (const list of children.values()) {
        const i = list.indexOf(id);
        if (i >= 0) list.splice(i, 1);
    }
}
export async function updateMarkdown(id: string, data: string) { setBlockMd(id, data); }
export async function renameDoc(id: string, title: string) {
    if (failRenameCount > 0) {
        failRenameCount--;
        throw new Error("file tree is busy");
    }
    await setAttrs(id, {title});
}
export async function assetOwners(path: string) { return assetOwnersMap.get(path) ?? []; }
export async function getFile(path: string) { return files.get(path) ?? null; }
export async function putFile(path: string, data: Uint8Array<ArrayBuffer>) { files.set(path, data.slice()); }
export async function removeFile(path: string) {
    if (failFileRemoval) throw new Error("mock removal failure");
    files.delete(path);
}
export async function sql(stmt: string) { return sqlHandler(stmt); }
export async function listNotebooks() { return [{id: DEFAULT_BOX, name: "Test", closed: false}]; }
export async function listDocIds(box: string) { return [...docBox.keys()].filter((id) => docBox.get(id) === box); }
export async function subDocIds() { return []; }
export async function insertAfter() { return null; }
