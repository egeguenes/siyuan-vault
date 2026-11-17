/**
 * Thin wrappers around the SiYuan kernel HTTP API.
 */
import {fetchSyncPost} from "siyuan";

async function call<T = any>(url: string, body: any): Promise<T> {
    const res: any = await fetchSyncPost(url, body);
    if (!res || res.code !== 0) {
        throw new Error(`${url} failed: ${res?.msg ?? "no response"}`);
    }
    return res.data as T;
}

const ID_RE = /^\d{14}-[0-9a-z]{7}$/;
export function isId(id: unknown): id is string {
    return typeof id === "string" && ID_RE.test(id);
}

export const flushTransaction = () => call("/api/sqlite/flushTransaction", {});

export const getAttrs = (id: string) =>
    call<Record<string, string>>("/api/attr/getBlockAttrs", {id});

/** Empty-string values remove the attribute. */
export const setAttrs = (id: string, attrs: Record<string, string>) =>
    call("/api/attr/setBlockAttrs", {id, attrs});

export const getChildBlocks = async (id: string) =>
    ((await call<Array<{id: string, type: string} | null>>("/api/block/getChildBlocks", {id})) || [])
        .filter((b): b is {id: string, type: string} => !!b);

export async function getKramdowns(ids: string[]): Promise<Record<string, string>> {
    if (ids.length === 0) return {};
    return (await call<Record<string, string> | null>("/api/block/getBlockKramdowns", {ids})) || {};
}

export const appendMarkdown = (parentID: string, data: string) =>
    call("/api/block/appendBlock", {parentID, dataType: "markdown", data});

export const deleteBlock = (id: string) => call("/api/block/deleteBlock", {id});

export async function sql(stmt: string): Promise<any[]> {
    return (await call<any[]>("/api/query/sql", {stmt})) || [];
}

export async function listNotebooks(): Promise<Array<{id: string, name: string, closed: boolean}>> {
    const data = await call<{notebooks: any[]}>("/api/notebook/lsNotebooks", {});
    return data?.notebooks || [];
}

/** All document ids in a notebook (box). */
export async function listDocIds(box: string): Promise<string[]> {
    if (!isId(box)) throw new Error("invalid notebook id");
    const rows = await sql(`SELECT id FROM blocks WHERE box = '${box}' AND type = 'd' LIMIT 1000000`);
    return rows.map((r) => r.id).filter(isId);
}

export const updateMarkdown = (id: string, data: string) =>
    call("/api/block/updateBlock", {id, dataType: "markdown", data});

export const renameDoc = (id: string, title: string) => call("/api/filetree/renameDocByID", {id, title});

/** Ids of all documents below `docId` (sub-notes at any depth). */
export async function subDocIds(docId: string): Promise<string[]> {
    if (!isId(docId)) return [];
    const rows = await sql(`SELECT id FROM blocks WHERE type = 'd' AND path LIKE '%/${docId}/%' LIMIT 100000`);
    return rows.map((r) => r.id).filter(isId);
}

/** Document ids that reference an asset path like "assets/foo-2024….png". */
export async function assetOwners(assetPath: string): Promise<string[]> {
    const p = assetPath.replace(/'/g, "''");
    const rows = await sql(`SELECT DISTINCT root_id FROM assets WHERE path = '${p}' LIMIT 1000`);
    return rows.map((r) => r.root_id);
}

/** Read a workspace file (path like "/data/assets/x.png"). Null if it doesn't exist. */
export async function getFile(path: string): Promise<Uint8Array<ArrayBuffer> | null> {
    const res = await fetch("/api/file/getFile", {method: "POST", body: JSON.stringify({path})});
    if (res.status !== 200) return null;
    const type = res.headers.get("content-type") || "";
    const buf = new Uint8Array(await res.arrayBuffer());
    if (type.includes("application/json")) {
        // Errors come back as JSON; a real JSON file would too, so check for the error envelope.
        try {
            const j = JSON.parse(new TextDecoder().decode(buf));
            if (j && typeof j.code === "number" && j.code !== 0 && "msg" in j) return null;
        } catch { /* real file */ }
    }
    return buf;
}

export async function putFile(path: string, data: Uint8Array<ArrayBuffer>): Promise<void> {
    const form = new FormData();
    form.append("path", path);
    form.append("isDir", "false");
    form.append("modTime", String(Date.now()));
    form.append("file", new Blob([data]), path.split("/").pop() || "file");
    const res = await fetch("/api/file/putFile", {method: "POST", body: form});
    const j = await res.json().catch(() => null);
    if (!j || j.code !== 0) throw new Error(`putFile ${path} failed: ${j?.msg ?? res.status}`);
}

export const removeFile = (path: string) => call("/api/file/removeFile", {path});

/** Insert markdown after a block; returns the new block id (if reported). */
export async function insertAfter(previousID: string, data: string): Promise<string | null> {
    const res = await call<any[]>("/api/block/insertBlock", {previousID, dataType: "markdown", data});
    return res?.[0]?.doOperations?.[0]?.id ?? null;
}
