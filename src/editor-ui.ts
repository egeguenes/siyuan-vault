/**
 * Everything Vault draws inside an editor (protyle):
 *  - lock screen over a locked note (blurred content + unlock card)
 *  - busy screen with progress while encrypting/decrypting
 *  - "Unlocked" banner on top of an unlocked protected note
 *  - state button in the breadcrumb bar
 */
import {IProtyle} from "siyuan";
import {bindPasswordFields, esc, passwordFieldHTML} from "./dialogs";
import {Scope} from "./vault";

export type DocState = "plain" | "unlocked" | "locked";

const icon = (name: string, cls = "") => `<svg class="${cls}"><use xlink:href="#${name}"></use></svg>`;

// ---------------------------------------------------------------- mask

export type MaskView =
    | {kind: "locked", scope: Scope, title: string, notebookName?: string, onUnlock: (pw: string) => Promise<string | null>}
    | {kind: "busy", text: string};

function maskEl(p: IProtyle): HTMLElement {
    const el = p.element;
    el.classList.add("vault--masked");
    let ov = el.querySelector(":scope > .vault-mask") as HTMLElement | null;
    if (!ov) {
        ov = document.createElement("div");
        ov.className = "vault-mask";
        // Keep keystrokes inside the mask away from the editor's hotkeys.
        ov.addEventListener("keydown", (e) => e.stopPropagation());
        el.appendChild(ov);
    }
    ov.style.top = `${p.contentElement?.offsetTop ?? 0}px`;
    const active = document.activeElement as HTMLElement | null;
    if (active && p.contentElement?.contains(active)) active.blur();
    return ov;
}

export function showMask(p: IProtyle, view: MaskView) {
    const ov = maskEl(p);
    const sig = view.kind === "busy" ? "busy" : `locked|${view.scope}|${view.title}|${view.notebookName ?? ""}`;
    if (ov.dataset.sig === sig) return;
    ov.dataset.sig = sig;

    if (view.kind === "busy") {
        ov.innerHTML = `<div class="vault-card vault-card--busy">
    <div class="vault-card__badge"><span class="vault-spinner vault-spinner--lg"></span></div>
    <div class="vault-card__title" data-k="text">${esc(view.text)}</div>
    <div class="vault-progress"><i data-k="bar"></i></div>
</div>`;
        return;
    }

    const scopeLabel = view.scope === "notebook"
        ? `${icon("iconFiles")} Notebook password · ${esc(view.notebookName || "notebook")}`
        : `${icon("iconFile")} Note password`;
    ov.innerHTML = `<form class="vault-card" autocomplete="off">
    <div class="vault-card__badge">${icon("iconLock")}</div>
    <div class="vault-card__title">${esc(view.title)}</div>
    <div class="vault-card__scope">${scopeLabel}</div>
    <div class="vault-card__sub">${view.scope === "notebook"
        ? "This notebook is encrypted. Unlocking decrypts all of its notes."
        : "This note is encrypted. Enter its password to read and edit it."}</div>
    ${passwordFieldHTML("pw", "Password")}
    <button class="b3-button vault-card__btn" type="submit">${icon("iconUnlock")}<span>Unlock</span></button>
    <div class="vault-error"></div>
    <div class="vault-card__foot">AES-256 encrypted · your password is never stored</div>
</form>`;
    const form = ov.querySelector("form")!;
    bindPasswordFields(form);
    const input = form.querySelector("input")!;
    const btn = form.querySelector("button[type=submit]") as HTMLButtonElement;
    const err = form.querySelector(".vault-error") as HTMLElement;
    form.addEventListener("submit", async (e) => {
        e.preventDefault();
        if (!input.value || btn.disabled) {
            input.focus();
            return;
        }
        btn.disabled = true;
        btn.innerHTML = `<span class="vault-spinner"></span><span>Decrypting…</span>`;
        err.textContent = "";
        const fail = await view.onUnlock(input.value);
        if (!form.isConnected) return; // replaced by the busy/unlocked view
        btn.disabled = false;
        btn.innerHTML = `${icon("iconUnlock")}<span>Unlock</span>`;
        if (fail) {
            err.textContent = fail;
            input.select();
            form.classList.remove("vault-shake");
            void form.offsetWidth;
            form.classList.add("vault-shake");
        }
    });
}

export function setMaskProgress(p: IProtyle, text: string, fraction: number) {
    const ov = p.element.querySelector(":scope > .vault-mask") as HTMLElement | null;
    if (!ov || ov.dataset.sig !== "busy") return;
    (ov.querySelector('[data-k="text"]') as HTMLElement).textContent = text;
    (ov.querySelector('[data-k="bar"]') as HTMLElement).style.width = `${Math.round(fraction * 100)}%`;
}

export function focusMask(p: IProtyle): boolean {
    const input = p.element.querySelector(":scope > .vault-mask input") as HTMLInputElement | null;
    if (!input) return false;
    input.focus();
    const card = input.closest(".vault-card") as HTMLElement;
    card.classList.remove("vault-pulse");
    void card.offsetWidth;
    card.classList.add("vault-pulse");
    return true;
}

export function hideMask(p: IProtyle) {
    p.element.classList.remove("vault--masked");
    p.element.querySelector(":scope > .vault-mask")?.remove();
}

// ---------------------------------------------------------------- unlocked banner

export function showBanner(p: IProtyle, opts: {scope: Scope, notebookName?: string, onLock: () => void}) {
    let b = p.element.querySelector(":scope > .vault-banner") as HTMLElement | null;
    const sig = `${opts.scope}|${opts.notebookName ?? ""}`;
    if (b && b.dataset.sig === sig) return;
    if (!b) {
        b = document.createElement("div");
        b.className = "vault-banner";
        p.element.insertBefore(b, p.contentElement ?? null);
    }
    b.dataset.sig = sig;
    const what = opts.scope === "notebook"
        ? `Notebook “${esc(opts.notebookName || "notebook")}” is unlocked`
        : "This note is unlocked";
    b.innerHTML = `${icon("iconUnlock", "vault-banner__icon")}
<div class="vault-banner__text"><b>${what}</b><span>Stored as plain text until you lock it.</span></div>
<span class="vault-banner__timer"></span>
<button class="b3-button b3-button--small vault-banner__btn">${icon("iconLock")}<span>${opts.scope === "notebook" ? "Lock notebook" : "Lock now"}</span></button>`;
    b.querySelector("button")!.addEventListener("click", opts.onLock);
}

export function hideBanner(p: IProtyle) {
    p.element.querySelector(":scope > .vault-banner")?.remove();
}

/** Update the auto-lock hint on every visible banner. */
export function updateBannerTimers(textFor: (p: HTMLElement) => string) {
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
    document.querySelectorAll(".vault-mask, .vault-banner, .vault-btn").forEach((e) => e.remove());
    document.querySelectorAll(".vault--masked").forEach((e) => e.classList.remove("vault--masked"));
}
