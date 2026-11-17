/**
 * Lock badges in the document tree: 🔒 locked, 🔓 unlocked (protected).
 * Pure CSS via a data attribute, so SiYuan's own tree DOM is never restructured.
 */
export type BadgeState = "locked" | "unlocked" | null;

export class TreeBadges {
    private observer?: MutationObserver;
    private timer = 0;

    constructor(
        private docState: (docId: string, box: string) => BadgeState,
        private boxState: (box: string) => BadgeState,
    ) {}

    start() {
        this.observer = new MutationObserver((muts) => {
            if (muts.some((m) => (m.target as Element).closest?.(".file-tree"))) this.schedule();
        });
        this.observer.observe(document.body, {childList: true, subtree: true});
        this.schedule();
    }

    stop() {
        this.observer?.disconnect();
        clearTimeout(this.timer);
        document.querySelectorAll("[data-vault]").forEach((e) => e.removeAttribute("data-vault"));
    }

    schedule() {
        clearTimeout(this.timer);
        this.timer = window.setTimeout(() => this.apply(), 120);
    }

    private apply() {
        const set = (el: HTMLElement, s: BadgeState) => {
            if (s) {
                if (el.dataset.vault !== s) el.dataset.vault = s;
            } else if (el.dataset.vault) {
                delete el.dataset.vault;
            }
        };
        document.querySelectorAll<HTMLElement>(".file-tree ul[data-url]").forEach((ul) => {
            const box = ul.dataset.url!;
            const root = ul.querySelector<HTMLElement>(':scope > li[data-type="navigation-root"]');
            if (root) set(root, this.boxState(box));
            ul.querySelectorAll<HTMLElement>("li[data-node-id]").forEach((li) => {
                set(li, this.docState(li.dataset.nodeId!, box));
            });
        });
    }
}
