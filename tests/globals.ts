/** Browser-ish globals needed at module import time by src/index.ts and src/tree.ts. */
Object.defineProperty(globalThis, "navigator", {value: {platform: "Linux", userAgent: "Node"}, configurable: true});
const stubElement = () => {
    const el: any = {
        className: "", innerHTML: "", value: "", style: {}, dataset: {},
        addEventListener: (type: string, fn: any) => { (el._listeners ??= {})[type] = fn; },
        removeEventListener: () => {},
        querySelector: () => null, querySelectorAll: () => [],
        appendChild: () => {}, setAttribute: () => {},
        classList: {add: () => {}, remove: () => {}, toggle: () => {}},
    };
    return el;
};
(globalThis as any).window = {
    setTimeout, clearTimeout, setInterval, clearInterval,
    addEventListener: () => {}, removeEventListener: () => {},
};
(globalThis as any).document = {
    addEventListener: () => {}, removeEventListener: () => {},
    querySelectorAll: () => [],
    createElement: () => stubElement(),
    body: {},
};
