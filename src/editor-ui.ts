/**
 * Everything Vault draws inside an editor (protyle):
 *  - lock screen over a locked note (blurred content + unlock card)
 *  - read-only viewer (decrypted in memory, never written to disk)
 *  - busy screen with progress while encrypting/decrypting
 *  - banner on top of unlocked protected notes
 *  - state button in the breadcrumb bar
 */
import {IProtyle} from "siyuan";
import {bindPasswordFields, esc, passwordFieldHTML} from "./dialogs";
import {t} from "./i18n";
import {Scope} from "./vault";

export type DocState = "plain" | "unlocked" | "locked";
export type UnlockMode = "view" | "edit";

const icon = (name: string, cls = "") => `<svg class="${cls}"><use xlink:href="#${name}"></use></svg>`;

function overlay(p: IProtyle): HTMLElement {
    const el = p.element;
    el.classList.add("vault--masked");
    let ov = el.querySelector(":scope > .vault-mask") as HTMLElement | null;
    if (!ov) {
        ov = document.createElement("div");
        ov.className = "vault-mask";
        ov.addEventListener("keydown", (e) => e.stopPropagation()); // keep editor hotkeys out
        el.appendChild(ov);
    }
    ov.style.top = `${p.contentElement?.offsetTop ?? 0}px`;
    const active = document.activeElement as HTMLElement | null;
    if (active && p.contentElement?.contains(active)) active.blur();
    return ov;
}

const shake = (el: HTMLElement) => {
    el.classList.remove("vault-shake");
    void el.offsetWidth;
    el.classList.add("vault-shake");
};

// ---------------------------------------------------------------- lock card

export interface LockCardOptions {
    scope: Scope;
    title: string;
    notebookName?: string;
    defaultMode: UnlockMode;
    /** For notebook notes: "Unlock" opens only this note. */
    singleNoteInNotebook: boolean;
    hasRecovery: boolean;
    /** The password is always required; there is no "already entered" shortcut. */
    onSubmit: (mode: UnlockMode, password: string) => Promise<string | null>;
    onRecover: () => void;
}

export function showLockCard(p: IProtyle, o: LockCardOptions) {
    const ov = overlay(p);
    const sig = `lock|${o.scope}|${o.title}|${o.notebookName}|${o.defaultMode}|${o.hasRecovery}`;
    if (ov.dataset.sig === sig) return;
    ov.dataset.sig = sig;
    revokeView(ov);

    const scopeLabel = o.scope === "notebook"
        ? `${icon("iconFiles")} ${t("lockCard.notebook", "Notebook · {0}", esc(o.notebookName || "notebook"))}`
        : `${icon("iconFile")} ${t("lockCard.notePassword", "Note password")}`;
    const sub = o.scope === "notebook"
            ? t("lockCard.notebookSub", "This note is in a locked notebook. Enter the notebook password.")
            : t("lockCard.noteSub", "This note is encrypted. Enter its password.");
    const editLabel = o.singleNoteInNotebook
        ? t("lockCard.singleEdit", "Unlock this note") : t("lockCard.edit", "Unlock to edit");
    const [primary, secondary]: UnlockMode[] = o.defaultMode === "view" ? ["view", "edit"] : ["edit", "view"];
    const label = (m: UnlockMode) => m === "view" ? t("lockCard.view", "View read-only") : editLabel;
    const ico = (m: UnlockMode) => m === "view" ? "iconEye" : "iconUnlock";

    ov.innerHTML = `<form class="vault-card" autocomplete="off">
    <div class="vault-card__badge">${icon("iconLock")}</div>
    <div class="vault-card__title">${esc(o.title)}</div>
    <div class="vault-card__scope">${scopeLabel}</div>
    <div class="vault-card__sub">${sub}</div>
    ${passwordFieldHTML("pw", "Password")}
    <button class="b3-button vault-card__btn" type="submit" data-mode="${primary}">${icon(ico(primary))}<span>${label(primary)}</span></button>
    <button class="b3-button b3-button--outline vault-card__btn" type="button" data-mode="${secondary}">${icon(ico(secondary))}<span>${label(secondary)}</span></button>
    <div class="vault-error"></div>
    <div class="vault-card__foot">
        ${o.hasRecovery ? `<a class="vault-link" data-k="rec">${t("lockCard.forgot", "Forgot password?")}</a> · ` : ""}AES-256 · password never stored
    </div>
</form>`;
    const form = ov.querySelector("form")!;
    bindPasswordFields(form);
    const input = form.querySelector("input") as HTMLInputElement;
    const err = form.querySelector(".vault-error") as HTMLElement;
    const buttons = [...form.querySelectorAll<HTMLButtonElement>("button[data-mode]")];

    const go = async (mode: UnlockMode) => {
        if (!input.value) {
            input.focus();
            return;
        }
        buttons.forEach((b) => b.disabled = true);
        const btn = buttons.find((b) => b.dataset.mode === mode)!;
        const html = btn.innerHTML;
        btn.innerHTML = `<span class="vault-spinner"></span><span>${mode === "view"
            ? t("lockCard.decrypting", "Decrypting…") : t("lockCard.unlocking", "Unlocking…")}</span>`;
        err.textContent = "";
        const pw = input.value;
        input.value = ""; // don't leave the password sitting in the DOM
        const fail = await o.onSubmit(mode, pw);
        if (!form.isConnected) return;
        buttons.forEach((b) => b.disabled = false);
        btn.innerHTML = html;
        if (fail) {
            err.textContent = fail;
            input.focus();
            shake(form);
        }
    };
    form.addEventListener("submit", (e) => {
        e.preventDefault();
        go(primary);
    });
    buttons[1].addEventListener("click", () => go(secondary));
    form.querySelector('[data-k="rec"]')?.addEventListener("click", o.onRecover);
}

// ---------------------------------------------------------------- busy

export function showBusy(p: IProtyle, text = t("busy.working", "Working…")) {
    const ov = overlay(p);
    if (ov.dataset.sig === "busy") return;
    ov.dataset.sig = "busy";
    revokeView(ov);
    ov.innerHTML = `<div class="vault-card vault-card--busy">
    <div class="vault-card__badge"><span class="vault-spinner vault-spinner--lg"></span></div>
    <div class="vault-card__title" data-k="text">${esc(text)}</div>
    <div class="vault-progress"><i data-k="bar"></i></div>
</div>`;
}

export function setBusyProgress(p: IProtyle, text: string, fraction: number) {
    const ov = p.element.querySelector(":scope > .vault-mask") as HTMLElement | null;
    if (!ov || ov.dataset.sig !== "busy") return;
    (ov.querySelector('[data-k="text"]') as HTMLElement).textContent = text;
    (ov.querySelector('[data-k="bar"]') as HTMLElement).style.width = `${Math.round(fraction * 100)}%`;
}

// ---------------------------------------------------------------- read-only view

const viewUrls = new WeakMap<HTMLElement, Map<string, string>>();

function revokeView(ov: HTMLElement) {
    viewUrls.get(ov)?.forEach((u) => URL.revokeObjectURL(u));
    viewUrls.delete(ov);
    ov.onkeydown = null;
}

export function isViewing(p: IProtyle) {
    return (p.element.querySelector(":scope > .vault-mask") as HTMLElement | null)?.dataset.sig === "view";
}

export function showView(p: IProtyle, o: {
    title: string,
    markdown: string,
    assets: Map<string, string>,
    onEdit: () => void,
    onClose: () => void,
    onSecret: (json: string, label: string) => void,
}) {
    const ov = overlay(p);
    revokeView(ov);
    ov.dataset.sig = "view";
    viewUrls.set(ov, o.assets);
    let html: string;
    try {
        html = p.lute ? p.lute.Md2BlockDOM(o.markdown) : `<pre>${esc(o.markdown)}</pre>`;
    } catch {
        html = `<pre>${esc(o.markdown)}</pre>`;
    }
    ov.innerHTML = `<div class="vault-view" tabindex="-1">
    <div class="vault-view__bar">
        ${icon("iconEye", "vault-view__icon")}
        <div class="vault-view__text"><b>${t("view.badge", "Read-only view")}</b><span>${t("view.sub", "Decrypted in memory only; nothing is written to disk.")}</span></div>
        <button class="b3-button b3-button--small b3-button--outline" data-k="edit">${icon("iconEdit")}<span>${t("view.edit", "Unlock to edit")}</span></button>
        <button class="b3-button b3-button--small" data-k="close">${icon("iconLock")}<span>${t("view.lock", "Lock")}</span></button>
    </div>
    <div class="vault-view__title">${esc(o.title)}</div>
    <div class="protyle-wysiwyg vault-view__body" contenteditable="false"></div>
</div>`;
    const body = ov.querySelector(".vault-view__body") as HTMLElement;
    body.innerHTML = html;
    body.querySelectorAll("[contenteditable]").forEach((e) => e.setAttribute("contenteditable", "false"));
    body.querySelectorAll<HTMLImageElement>("img").forEach((img) => {
        const src = img.getAttribute("data-src") || img.getAttribute("src") || "";
        const url = o.assets.get(src);
        if (url) {
            img.src = url;
            img.setAttribute("data-src", url);
        }
    });
    body.addEventListener("click", (e) => {
        const s = (e.target as HTMLElement).closest("[custom-vault-secret]");
        if (s) o.onSecret(s.getAttribute("custom-vault-secret") || "", (s.textContent || "").replace(/^🔒\s*/, "").trim());
    });
    ov.querySelector('[data-k="edit"]')!.addEventListener("click", o.onEdit);
    ov.querySelector('[data-k="close"]')!.addEventListener("click", o.onClose);
    // Escape is the natural "put it back under the lock" action. The view itself is
    // focusable so the key lands here instead of in the blurred editor underneath.
    ov.onkeydown = (e) => {
        if (e.key === "Escape") {
            e.preventDefault();
            e.stopPropagation();
            o.onClose();
        }
    };
    (ov.querySelector(".vault-view") as HTMLElement).focus({preventScroll: true});
}

export function focusLockCard(p: IProtyle): boolean {
    const ov = p.element.querySelector(":scope > .vault-mask") as HTMLElement | null;
    if (!ov) return false;
    const input = ov.querySelector("input") as HTMLInputElement | null;
    const card = ov.querySelector(".vault-card") as HTMLElement | null;
    input?.focus();
    if (card) {
        card.classList.remove("vault-pulse");
        void card.offsetWidth;
        card.classList.add("vault-pulse");
    }
    return !!card;
}

export function hideMask(p: IProtyle) {
    const ov = p.element.querySelector(":scope > .vault-mask") as HTMLElement | null;
    if (ov) revokeView(ov);
    ov?.remove();
    p.element.classList.remove("vault--masked");
}

// ---------------------------------------------------------------- banner

export type BannerKind = "note" | "notebook" | "single" | "pending";

export function showBanner(p: IProtyle, o: {kind: BannerKind, notebookName?: string, onLock: () => void}) {
    let b = p.element.querySelector(":scope > .vault-banner") as HTMLElement | null;
    const sig = `${o.kind}|${o.notebookName ?? ""}`;
    if (b && b.dataset.sig === sig) return;
    if (!b) {
        b = document.createElement("div");
        b.className = "vault-banner";
        p.element.insertBefore(b, p.contentElement ?? null);
    }
    b.dataset.sig = sig;
    const nb = esc(o.notebookName || "notebook");
    const text = {
        note: [t("banner.note", "This note is unlocked"), t("banner.noteSub", "Stored as plain text until you lock it.")],
        notebook: [t("banner.notebook", "Notebook “{0}” is unlocked", nb),
            t("banner.notebookSub", "All of its notes are stored as plain text until you lock it.")],
        single: [t("banner.single", "Unlocked for editing"), t("banner.singleSub", "“{0}” stays locked. This note is encrypted again when you close it.", nb)],
        pending: [t("banner.pending", "New note in a locked notebook"), t("banner.pendingSub", "It is encrypted automatically when you close it.")],
    }[o.kind];
    const btn = {note: t("banner.lockNow", "Lock now"), notebook: t("banner.lockNotebook", "Lock notebook"),
        single: t("banner.lockNow", "Lock now"), pending: t("banner.encryptNow", "Encrypt now")}[o.kind];
    b.innerHTML = `${icon("iconUnlock", "vault-banner__icon")}
<div class="vault-banner__text"><b>${text[0]}</b><span>${text[1]}</span></div>
<span class="vault-banner__timer"></span>
<button class="b3-button b3-button--small vault-banner__btn">${icon("iconLock")}<span>${btn}</span></button>`;
    b.querySelector("button")!.addEventListener("click", o.onLock);
}

export function hideBanner(p: IProtyle) {
    p.element.querySelector(":scope > .vault-banner")?.remove();
}

export function updateBannerTimers(textFor: (protyleEl: HTMLElement) => string) {
    document.querySelectorAll<HTMLElement>(".vault-banner").forEach((b) => {
        const t = b.querySelector(".vault-banner__timer") as HTMLElement;
        const txt = textFor(b.parentElement!);
        if (t.textContent !== txt) t.textContent = txt;
        b.classList.toggle("vault-banner--soon", /^Locking in/.test(txt));
    });
}

// ---------------------------------------------------------------- breadcrumb button

export function ensureButton(p: IProtyle, state: DocState, onClick: () => void) {
    const bar = p.breadcrumb?.element?.parentElement;
    if (!bar) return;
    let btn = bar.querySelector(":scope > .vault-btn") as HTMLButtonElement | null;
    if (!btn) {
        btn = document.createElement("button");
        btn.className = "block__icon fn__flex-center ariaLabel vault-btn";
        btn.dataset.position = "north";
        btn.addEventListener("click", (e) => {
            e.stopPropagation();
            onClick();
        });
        bar.insertBefore(btn, bar.querySelector(':scope > [data-type="more"]'));
    }
    if (btn.dataset.state === state) return;
    btn.dataset.state = state;
    const conf = {
        plain: {icon: "iconLock", text: "", tip: "Protect this note with a password"},
        unlocked: {icon: "iconUnlock", text: "Unlocked", tip: "Unlocked — click to lock"},
        locked: {icon: "iconLock", text: "Locked", tip: "Locked — click to enter the password"},
    }[state];
    btn.setAttribute("aria-label", conf.tip);
    btn.innerHTML = `${icon(conf.icon)}${conf.text ? `<span class="vault-btn__text">${conf.text}</span>` : ""}`;
}

export function removeAllEditorUI() {
    document.querySelectorAll<HTMLElement>(".vault-mask").forEach((ov) => revokeView(ov));
    document.querySelectorAll(".vault-mask, .vault-banner, .vault-btn").forEach((e) => e.remove());
    document.querySelectorAll(".vault--masked").forEach((e) => e.classList.remove("vault--masked"));
}
