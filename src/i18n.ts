/**
 * Tiny i18n bridge. SiYuan loads `i18n/<lang>.json` into `plugin.i18n`; keys that
 * are not translated fall back to the English default passed at the call site.
 * This keeps the plugin usable in any language even before a translation exists.
 */
let strings: Record<string, string> = {};

export function initI18n(i18n: Record<string, string> | null | undefined) {
    strings = i18n ?? {};
}

export function t(key: string, fallback: string, ...args: Array<string | number>): string {
    const value = strings[key] || fallback;
    return value.replace(/\{(\d+)\}/g, (match, i: string) => args[Number(i)]?.toString() ?? match);
}
