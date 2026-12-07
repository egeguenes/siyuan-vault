/** Minimal stand-in for the siyuan module so plugin logic can run under Node. */
export const messages: Array<{text: string, timeout: number, type: string, id?: string}> = [];

export function showMessage(text: string, timeout = 3000, type = "info", id?: string) {
    messages.push({text, timeout, type, id});
}
export function hideMessage(_id?: string) {}
export function getActiveEditor() { return null; }
/** Editors visible to the plugin; tests can push fake {protyle} entries here. */
export const editors: Array<{protyle: any}> = [];
export function getAllEditor() { return editors; }
export function getAllTabs() { return []; }
export function confirm(_title: string, _text: string, _cb?: () => void) {}
export function openTab(_opts: any) {}

export class Menu {
    addItem(_item: any) {}
    addSeparator() {}
    open(_opts: any) {}
}
export class Dialog {
    element = {querySelector: () => null, querySelectorAll: () => []};
    destroy() {}
}
export class Setting {
    items: any[] = [];
    constructor(public options: any) {}
    addItem(item: any) { this.items.push(item); }
}
export class Protyle {}

export class Plugin {
    i18n: Record<string, string> = {};
    app: any = {};
    setting: any;
    protyleSlash: any;
    eventBus = {on: (_e: string, _cb: any) => {}, off: (_e: string, _cb: any) => {}};
    private store = new Map<string, any>();

    async loadData(key: string) { return this.store.get(key) ?? null; }
    async saveData(key: string, value: any) { this.store.set(key, JSON.parse(JSON.stringify(value))); }
    addCommand(_cmd: any) {}
    addTopBar(_opts: any) {}
    openSetting() {}
}
