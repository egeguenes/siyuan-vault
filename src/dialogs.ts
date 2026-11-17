import {Dialog} from "siyuan";

export const MIN_PASSWORD_LENGTH = 8;

export const esc = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

const icon = (name: string, cls = "") => `<svg class="${cls}"><use xlink:href="#${name}"></use></svg>`;

// ---------------------------------------------------------------- password field

/** Password input with show/hide toggle and a Caps Lock hint. */
export function passwordFieldHTML(key: string, placeholder: string, autocomplete = "current-password") {
    return `<div class="vault-pw" data-pw="${key}">
    <input class="b3-text-field fn__block vault-pw__input" type="password" spellcheck="false"
        autocomplete="${autocomplete}" placeholder="${esc(placeholder)}">
    <button type="button" class="vault-pw__eye" tabindex="-1" aria-label="Show password">${icon("iconEye")}</button>
    <div class="vault-pw__caps">Caps Lock is on</div>
</div>`;
}

export function bindPasswordFields(root: HTMLElement) {
    root.querySelectorAll<HTMLElement>(".vault-pw").forEach((wrap) => {
        const input = wrap.querySelector("input")!;
        const eye = wrap.querySelector(".vault-pw__eye") as HTMLElement;
        eye.addEventListener("click", () => {
            const show = input.type === "password";
            input.type = show ? "text" : "password";
            eye.classList.toggle("vault-pw__eye--on", show);
            eye.setAttribute("aria-label", show ? "Hide password" : "Show password");
            input.focus();
        });
        const caps = (e: KeyboardEvent) => wrap.classList.toggle("vault-pw--caps", !!e.getModifierState?.("CapsLock"));
        input.addEventListener("keydown", caps);
        input.addEventListener("keyup", caps);
        input.addEventListener("blur", () => wrap.classList.remove("vault-pw--caps"));
    });
}

const pwInput = (root: HTMLElement, key: string) =>
    root.querySelector(`[data-pw="${key}"] input`) as HTMLInputElement;

// ---------------------------------------------------------------- strength

export function passwordStrength(pw: string): {score: 0 | 1 | 2 | 3 | 4, label: string} {
    if (!pw) return {score: 0, label: ""};
    let s = 0;
    if (pw.length >= MIN_PASSWORD_LENGTH) s++;
    if (pw.length >= 12) s++;
    if (pw.length >= 16) s++;
    const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^a-zA-Z\d]/].filter((r) => r.test(pw)).length;
    if (classes >= 3) s++;
    if (/^(.)\1+$/.test(pw) || /^(?:password|12345678|qwerty)/i.test(pw)) s = 0;
    if (pw.length < MIN_PASSWORD_LENGTH) s = Math.min(s, 1);
    const score = Math.min(4, Math.max(1, s)) as 1 | 2 | 3 | 4;
    return {score, label: ["", "Weak", "Fair", "Good", "Strong"][score]};
}

// ---------------------------------------------------------------- explainer

export const HOW_IT_WORKS_HTML = `<ol class="vault-steps">
    <li>${icon("iconLock")}<div><b>Lock</b><span>The text is encrypted on your device and replaced by a locked placeholder. Search, sync and backups only ever see unreadable data.</span></div></li>
    <li>${icon("iconUnlock")}<div><b>Unlock</b><span>Enter the password. The note is decrypted and works like a normal note again, so you can read and edit it.</span></div></li>
    <li>${icon("iconClock")}<div><b>Lock again</b><span>Click the lock button when you're done. Vault also locks automatically after a period of inactivity.</span></div></li>
</ol>`;

export function showHowItWorks() {
    const d = new Dialog({
        title: "How Vault works",
        width: "min(520px, 92vw)",
        content: `<div class="b3-dialog__content vault-dialog">
    ${HOW_IT_WORKS_HTML}
    <div class="vault-facts">
        <div><b>Two ways to protect.</b> Give a single <b>note</b> its own password, or protect a whole <b>notebook</b> with one password. Unlocking any note in that notebook unlocks all of them.</div>
        <div><b>Your password is never saved.</b> While something is unlocked, Vault keeps its key in memory only. You can lock again with one click as long as the key is there; after a restart you're asked for the password.</div>
        <div><b>States.</b> ${icon("iconLock", "vault-ico vault-ico--locked")} locked (encrypted) · ${icon("iconUnlock", "vault-ico vault-ico--open")} unlocked (readable, stored as plain text until locked again).</div>
        <div><b>No recovery.</b> If you forget the password, the content cannot be decrypted by anyone.</div>
    </div>
</div>
<div class="b3-dialog__action"><button class="b3-button b3-button--text" data-k="ok">Got it</button></div>`,
    });
    d.element.querySelector('[data-k="ok"]')!.addEventListener("click", () => d.destroy());
}

// ---------------------------------------------------------------- generic shell

function openDialog<T>(opts: {
    title: string,
    width?: string,
    body: string,
    okLabel: string,
    danger?: boolean,
    /** Return a value to close with it, or an error string (via throw) to keep open. */
    onSubmit: (root: HTMLElement) => Promise<T>,
    onInput?: (root: HTMLElement, ok: HTMLButtonElement) => void,
}): Promise<T | null> {
    return new Promise((resolve) => {
        let result: T | null = null;
        const dialog = new Dialog({
            title: opts.title,
            width: opts.width ?? "min(440px, 92vw)",
            content: `<div class="b3-dialog__content vault-dialog">${opts.body}<div class="vault-error"></div></div>
<div class="b3-dialog__action">
    <button class="b3-button b3-button--cancel" data-k="cancel">Cancel</button><div class="fn__space"></div>
    <button class="b3-button ${opts.danger ? "b3-button--remove" : "b3-button--text"}" data-k="ok">${esc(opts.okLabel)}</button>
</div>`,
            destroyCallback: () => resolve(result),
        });
        const root = dialog.element;
        const ok = root.querySelector('[data-k="ok"]') as HTMLButtonElement;
        const err = root.querySelector(".vault-error") as HTMLElement;
        bindPasswordFields(root);
        setTimeout(() => root.querySelector<HTMLInputElement>("input")?.focus(), 60);

        const update = () => opts.onInput?.(root, ok);
        root.addEventListener("input", update);
        update();

        const submit = async () => {
            if (ok.disabled) return;
            err.textContent = "";
            ok.disabled = true;
            const label = ok.textContent;
            ok.innerHTML = `<span class="vault-spinner"></span>${esc(label || "")}`;
            try {
                result = await opts.onSubmit(root);
                dialog.destroy();
            } catch (e: any) {
                err.textContent = String(e?.message ?? e);
                root.querySelector(".vault-dialog")?.classList.remove("vault-shake");
                void (root.querySelector(".vault-dialog") as HTMLElement)?.offsetWidth;
                root.querySelector(".vault-dialog")?.classList.add("vault-shake");
                root.querySelector<HTMLInputElement>(".vault-pw input")?.select();
            } finally {
                ok.textContent = label;
                update();
                if (!opts.onInput) ok.disabled = false;
            }
        };
        ok.addEventListener("click", submit);
        root.querySelector('[data-k="cancel"]')!.addEventListener("click", () => dialog.destroy());
        root.addEventListener("keydown", (e) => {
            if (e.key === "Enter" && !e.isComposing && (e.target as HTMLElement).tagName === "INPUT"
                && (e.target as HTMLInputElement).type !== "checkbox") {
                e.preventDefault();
                e.stopPropagation();
                submit();
            }
        });
    });
}

// ---------------------------------------------------------------- public prompts

/**
 * Ask for an existing password. `verify` returns an error message or null.
 * Resolves with the password, or null if cancelled.
 */
export function promptPassword(opts: {
    title: string,
    message?: string,
    okLabel?: string,
    danger?: boolean,
    verify: (password: string) => Promise<string | null>,
}): Promise<string | null> {
    return openDialog({
        title: opts.title,
        okLabel: opts.okLabel ?? "Unlock",
        danger: opts.danger,
        body: `${opts.message ? `<div class="vault-lead">${opts.message}</div>` : ""}
            ${passwordFieldHTML("pw", "Password")}`,
        onSubmit: async (root) => {
            const pw = pwInput(root, "pw").value;
            if (!pw) throw new Error("Enter the password.");
            const e = await opts.verify(pw);
            if (e) throw new Error(e);
            return pw;
        },
    });
}

/**
 * Choose a new password (protect / change password).
 * Resolves with the new password, or null if cancelled.
 */
export function promptNewPassword(opts: {
    title: string,
    lead: string,
    okLabel: string,
    explain?: boolean,
}): Promise<string | null> {
    return openDialog({
        title: opts.title,
        width: "min(480px, 92vw)",
        okLabel: opts.okLabel,
        body: `<div class="vault-lead">${opts.lead}</div>
            ${opts.explain ? `<details class="vault-details"><summary>What happens when I lock?</summary>${HOW_IT_WORKS_HTML}</details>` : ""}
            ${passwordFieldHTML("pw", "New password", "new-password")}
            <div class="vault-meter" data-score="0"><i></i><i></i><i></i><i></i><span></span></div>
            ${passwordFieldHTML("pw2", "Repeat password", "new-password")}
            <div class="vault-match"></div>
            <label class="vault-check"><input type="checkbox" class="b3-switch" data-k="ack">
                <span>I understand that a forgotten password <b>cannot be recovered</b>.</span></label>`,
        onInput: (root, ok) => {
            const pw = pwInput(root, "pw").value;
            const pw2 = pwInput(root, "pw2").value;
            const {score, label} = passwordStrength(pw);
            const meter = root.querySelector(".vault-meter") as HTMLElement;
            meter.dataset.score = String(score);
            meter.querySelector("span")!.textContent = pw.length && pw.length < MIN_PASSWORD_LENGTH
                ? `${MIN_PASSWORD_LENGTH - pw.length} more character(s) needed` : label;
            const match = root.querySelector(".vault-match") as HTMLElement;
            match.textContent = !pw2 ? "" : pw === pw2 ? "✓ Passwords match" : "Passwords don't match";
            match.classList.toggle("vault-match--bad", !!pw2 && pw !== pw2);
            const ack = (root.querySelector('[data-k="ack"]') as HTMLInputElement).checked;
            ok.disabled = !(pw.length >= MIN_PASSWORD_LENGTH && pw === pw2 && ack);
        },
        onSubmit: async (root) => pwInput(root, "pw").value,
    });
}
