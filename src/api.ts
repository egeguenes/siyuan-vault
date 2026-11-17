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
