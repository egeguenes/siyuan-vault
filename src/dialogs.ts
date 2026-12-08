import {Dialog, showMessage} from "siyuan";

export const MIN_PASSWORD_LENGTH = 8;
const CLIPBOARD_CLEAR_SECONDS = 30;

export const esc = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const icon = (name: string, cls = "") => `<svg class="${cls}"><use xlink:href="#${name}"></use></svg>`;

// ---------------------------------------------------------------- password field

export function passwordFieldHTML(key: string, placeholder: string, autocomplete = "current-password") {
    return `<div class="vault-pw" data-pw="${key}">
    <input class="b3-text-field fn__block vault-pw__input" type="password" spellcheck="false"
        autocomplete="${autocomplete}" placeholder="${esc(placeholder)}">
    <button type="button" class="vault-pw__eye" tabindex="-1" aria-label="Show">${icon("iconEye")}</button>
    <div class="vault-pw__caps">Caps Lock is on</div>
</div>`;
}

export function bindPasswordFields(root: HTMLElement) {
    root.querySelectorAll<HTMLElement>(".vault-pw").forEach((wrap) => {
        const input = wrap.querySelector("input, textarea") as HTMLInputElement;
        const eye = wrap.querySelector(".vault-pw__eye") as HTMLElement;
        eye.addEventListener("click", () => {
            const show = !wrap.classList.contains("vault-pw--shown");
            wrap.classList.toggle("vault-pw--shown", show);
            if (input.tagName === "INPUT") input.type = show ? "text" : "password";
            eye.classList.toggle("vault-pw__eye--on", show);
            eye.setAttribute("aria-label", show ? "Hide" : "Show");
            input.focus();
        });
        const caps = (e: KeyboardEvent) => wrap.classList.toggle("vault-pw--caps", !!e.getModifierState?.("CapsLock"));
        input.addEventListener("keydown", caps);
        input.addEventListener("keyup", caps);
        input.addEventListener("blur", () => wrap.classList.remove("vault-pw--caps"));
    });
}

const field = (root: HTMLElement, key: string) =>
    root.querySelector(`[data-pw="${key}"] input, [data-pw="${key}"] textarea`) as HTMLInputElement;

// ---------------------------------------------------------------- strength

export function passwordStrength(pw: string): {score: 0 | 1 | 2 | 3 | 4, label: string} {
    if (!pw) return {score: 0, label: ""};
    let s = 0;
    if (pw.length >= MIN_PASSWORD_LENGTH) s++;
    if (pw.length >= 12) s++;
    if (pw.length >= 16) s++;
    if ([/[a-z]/, /[A-Z]/, /\d/, /[^a-zA-Z\d]/].filter((r) => r.test(pw)).length >= 3) s++;
    // Length and character classes alone rate "Password1!" as good. Test for the
    // wordlist patterns that are actually tried first against a stolen vault copy.
    const WEAK = /(password|passw0rd|123456|qwerty|letmein|iloveyou|abc123|admin|welcome|monkey|dragon|111111|000000)/i;
    if (/(.)\1{2,}/.test(pw) || WEAK.test(pw)) s = 0;
    if (pw.length < MIN_PASSWORD_LENGTH) s = Math.min(s, 1);
    const score = Math.min(4, Math.max(1, s)) as 1 | 2 | 3 | 4;
    return {score, label: ["", "Weak", "Fair", "Good", "Strong"][score]};
}

// ---------------------------------------------------------------- clipboard

let clipboardTimer = 0;

/** Copy text and wipe it from the clipboard after 30 s (if it is still there). */
export async function copySecret(text: string) {
    await navigator.clipboard.writeText(text);
    clearTimeout(clipboardTimer);
    clipboardTimer = window.setTimeout(async () => {
        try {
            if (await navigator.clipboard.readText() === text) await navigator.clipboard.writeText("");
        } catch {
            // No read permission: leave the clipboard alone rather than wiping
            // whatever the user copied after this secret.
        }
    }, CLIPBOARD_CLEAR_SECONDS * 1000);
    showMessage(`Copied. The clipboard is cleared in ${CLIPBOARD_CLEAR_SECONDS} seconds.`, 3000);
}

// ---------------------------------------------------------------- explainer

export const HOW_IT_WORKS_HTML = `<ol class="vault-steps">
    <li>${icon("iconLock")}<div><b>Lock</b><span>The text is encrypted on your device and replaced by a locked placeholder. Search, sync and backups only ever see unreadable data.</span></div></li>
    <li>${icon("iconEye")}<div><b>View or unlock</b><span>Enter the password to <b>view</b> the note read-only (nothing is written to disk) or to <b>unlock</b> it for editing.</span></div></li>
    <li>${icon("iconClock")}<div><b>Lock again</b><span>Click the lock button when you're done. Vault also locks automatically after a period of inactivity.</span></div></li>
</ol>`;

export function showHowItWorks() {
    const d = new Dialog({
        title: "How Vault works",
        width: "min(540px, 92vw)",
        content: `<div class="b3-dialog__content vault-dialog">
    ${HOW_IT_WORKS_HTML}
    <div class="vault-facts">
        <div><b>Note or notebook.</b> Give a single <b>note</b> its own password (or your <b>master password</b>), or protect a whole <b>notebook</b>. A locked notebook stays locked: you can open one note at a time, and it is encrypted again when you close it.</div>
        <div><b>Read-only view</b> is the safest way to read: the decrypted text exists only in memory and disappears when you close or lock it.</div>
        <div><b>Secrets.</b> Type <code>/secret</code> in any note to store a single encrypted value, such as a PIN or password, inside a normal note.</div>
        <div><b>Your password is never saved.</b> Keys stay in memory only while something is open, and are cleared when you lock, on auto-lock and on restart.</div>
        <div><b>Recovery key.</b> When you set a password, Vault can create a recovery key. Keep it somewhere safe: it is the only way back if you forget the password.</div>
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
    /** Return the result to close; throw to show an error and stay open. */
    onSubmit: (root: HTMLElement) => Promise<T>,
    onInput?: (root: HTMLElement, ok: HTMLButtonElement) => void,
    onOpen?: (root: HTMLElement) => void,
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
        opts.onOpen?.(root);
        setTimeout(() => root.querySelector<HTMLInputElement>(".vault-dialog input:not([type=radio]):not([type=checkbox]), .vault-dialog textarea")?.focus(), 60);

        const update = () => opts.onInput?.(root, ok);
        root.addEventListener("input", update);
        root.addEventListener("change", update);
        update();

        const submit = async () => {
            if (ok.disabled) return;
            err.textContent = "";
            ok.disabled = true;
            const label = ok.textContent || "";
            ok.innerHTML = `<span class="vault-spinner"></span>${esc(label)}`;
            try {
                result = await opts.onSubmit(root);
                dialog.destroy();
            } catch (e: any) {
                err.textContent = String(e?.message ?? e);
                const box = root.querySelector(".vault-dialog") as HTMLElement;
                box.classList.remove("vault-shake");
                void box.offsetWidth;
                box.classList.add("vault-shake");
                root.querySelector<HTMLInputElement>(".vault-pw input")?.select();
            } finally {
                ok.textContent = label;
                ok.disabled = false;
                update();
            }
        };
        ok.addEventListener("click", submit);
        root.querySelector('[data-k="cancel"]')!.addEventListener("click", () => dialog.destroy());
        root.addEventListener("keydown", (e) => {
            const t = e.target as HTMLElement;
            if (e.key === "Enter" && !e.isComposing && t.tagName === "INPUT" && !["checkbox", "radio"].includes((t as HTMLInputElement).type)) {
                e.preventDefault();
                e.stopPropagation();
                submit();
            }
        });
    });
}

// ---------------------------------------------------------------- password prompts

/** Ask for an existing password. `verify` returns an error message or null. */
export function promptPassword(opts: {
    title: string,
    message?: string,
    okLabel?: string,
    danger?: boolean,
    /** Show a "Use recovery key" link that resolves with RECOVERY. */
    recovery?: boolean,
    verify: (password: string) => Promise<string | null>,
}): Promise<string | null> {
    let wantRecovery = false;
    return openDialog({
        title: opts.title,
        okLabel: opts.okLabel ?? "Unlock",
        danger: opts.danger,
        body: `${opts.message ? `<div class="vault-lead">${opts.message}</div>` : ""}
            ${passwordFieldHTML("pw", "Password")}
            ${opts.recovery ? `<a class="vault-link" data-k="rec">Forgot the password? Use your recovery key</a>` : ""}`,
        onOpen: (root) => root.querySelector('[data-k="rec"]')?.addEventListener("click", () => {
            wantRecovery = true;
            (root.querySelector('[data-k="cancel"]') as HTMLElement).click();
        }),
        onSubmit: async (root) => {
            const pw = field(root, "pw").value;
            if (!pw) throw new Error("Enter the password.");
            const e = await opts.verify(pw);
            if (e) throw new Error(e);
            return pw;
        },
    }).then((r) => wantRecovery ? RECOVERY : r);
}

/** Sentinel returned by promptPassword when the user chose "use recovery key". */
export const RECOVERY = "\u0000recovery";

export interface NewPasswordResult {
    password: string | null; // null when the master password was chosen
    useMaster: boolean;
    recovery: boolean;
}

/** Choose a new password (protect / change). Optionally offers the master password instead. */
export function promptNewPassword(opts: {
    title: string,
    lead: string,
    okLabel: string,
    explain?: boolean,
    masterOption?: boolean,
    /** Show the "create a recovery key" checkbox with this default; undefined hides it. */
    recoveryDefault?: boolean,
}): Promise<NewPasswordResult | null> {
    return openDialog<NewPasswordResult>({
        title: opts.title,
        width: "min(480px, 92vw)",
        okLabel: opts.okLabel,
        body: `<div class="vault-lead">${opts.lead}</div>
            ${opts.explain ? `<details class="vault-details"><summary>What happens when I lock?</summary>${HOW_IT_WORKS_HTML}</details>` : ""}
            ${opts.masterOption ? `<div class="vault-choice">
                <label><input type="radio" name="vault-kind" value="master" checked>
                    <span><b>Use my master password</b><small>One password for all your protected notes.</small></span></label>
                <label><input type="radio" name="vault-kind" value="own">
                    <span><b>Use a separate password</b><small>Only for this note.</small></span></label>
            </div>` : ""}
            <div class="vault-newpw">
                ${passwordFieldHTML("pw", "New password", "new-password")}
                <div class="vault-meter" data-score="0"><i></i><i></i><i></i><i></i><span></span></div>
                ${passwordFieldHTML("pw2", "Repeat password", "new-password")}
                <div class="vault-match"></div>
                ${opts.recoveryDefault !== undefined ? `<label class="vault-check"><input type="checkbox" class="b3-switch" data-k="rec" ${opts.recoveryDefault ? "checked" : ""}>
                    <span>Create a <b>recovery key</b> in case I forget this password</span></label>` : ""}
                <label class="vault-check"><input type="checkbox" class="b3-switch" data-k="ack">
                    <span>I understand that a forgotten password <b>cannot be recovered</b> without a recovery key.</span></label>
            </div>`,
        onInput: (root, ok) => {
            const master = (root.querySelector('input[name="vault-kind"]:checked') as HTMLInputElement | null)?.value === "master";
            (root.querySelector(".vault-newpw") as HTMLElement).style.display = master ? "none" : "";
            if (master) {
                ok.disabled = false;
                return;
            }
            const pw = field(root, "pw").value;
            const pw2 = field(root, "pw2").value;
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
        onSubmit: async (root) => {
            const master = (root.querySelector('input[name="vault-kind"]:checked') as HTMLInputElement | null)?.value === "master";
            return {
                password: master ? null : field(root, "pw").value,
                useMaster: master,
                recovery: !master && !!(root.querySelector('[data-k="rec"]') as HTMLInputElement | null)?.checked,
            };
        },
    });
}

// ---------------------------------------------------------------- recovery keys

/** Show a freshly created recovery key; resolves when the user confirms they saved it. */
export function showRecoveryKey(key: string, what: string): Promise<void> {
    return new Promise((resolve) => {
        const d = new Dialog({
            title: "Save your recovery key",
            width: "min(480px, 92vw)",
            disableClose: true,
            hideCloseIcon: true,
            content: `<div class="b3-dialog__content vault-dialog">
    <div class="vault-lead">This key can open <b>${esc(what)}</b> if you forget the password. It is shown <b>only once</b>, and Vault does not keep a copy.</div>
    <div class="vault-reckey">${esc(key)}</div>
    <div class="vault-row">
        <button class="b3-button b3-button--outline" data-k="copy">${icon("iconCopy")}<span>Copy</span></button>
        <button class="b3-button b3-button--outline" data-k="save">${icon("iconDownload")}<span>Save as file</span></button>
    </div>
    <div class="vault-hint">Store it outside SiYuan, for example in a password manager or printed on paper.</div>
    <label class="vault-check"><input type="checkbox" class="b3-switch" data-k="ack"><span>I have saved my recovery key</span></label>
</div>
<div class="b3-dialog__action"><button class="b3-button b3-button--text" data-k="ok" disabled>Done</button></div>`,
            destroyCallback: () => resolve(),
        });
        const $ = (k: string) => d.element.querySelector(`[data-k="${k}"]`) as HTMLButtonElement;
        // SiYuan's global Escape handler closes the newest dialog without checking
        // "disableClose". This one-time key must not be lost by a stray Escape, so
        // swallow the key before it can reach that handler; only "Done" closes the dialog.
        d.element.addEventListener("keydown", (e) => {
            if (e.key === "Escape") {
                e.preventDefault();
                e.stopPropagation();
                e.stopImmediatePropagation();
            }
        }, true);
        // Recovery keys are as sensitive as the password: use the same 30-second
        // clipboard wipe as secret values instead of leaving a copy on the clipboard.
        $("copy").addEventListener("click", () => copySecret(key));
        $("save").addEventListener("click", () => {
            const a = document.createElement("a");
            a.href = URL.createObjectURL(new Blob([
                `SiYuan Vault recovery key\n\nFor: ${what}\nCreated: ${new Date().toLocaleString()}\n\n${key}\n`,
            ], {type: "text/plain"}));
            a.download = "siyuan-vault-recovery-key.txt";
            a.click();
            setTimeout(() => URL.revokeObjectURL(a.href), 5000);
        });
        $("ack").addEventListener("change", () => $("ok").disabled = !(($("ack") as unknown as HTMLInputElement).checked));
        $("ok").addEventListener("click", () => d.destroy());
    });
}

/** Ask for a recovery key; `recover` returns an error message or null. */
export function promptRecoveryKey(what: string, recover: (key: string) => Promise<string | null>): Promise<string | null> {
    return openDialog({
        title: "Use recovery key",
        okLabel: "Recover",
        body: `<div class="vault-lead">Enter the recovery key for <b>${esc(what)}</b>. Afterwards you'll choose a new password.</div>
            <input class="b3-text-field fn__block vault-reckey-input" data-k="key" spellcheck="false" placeholder="XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX">`,
        onSubmit: async (root) => {
            const key = (root.querySelector('[data-k="key"]') as HTMLInputElement).value;
            if (!key.trim()) throw new Error("Enter the recovery key.");
            const e = await recover(key);
            if (e) throw new Error(e);
            return key;
        },
    });
}

// ---------------------------------------------------------------- secrets

export function promptCreateSecret(opts: {masterAvailable: boolean, recoveryDefault: boolean, initial?: {label: string, value: string}}):
    Promise<{label: string, value: string} & NewPasswordResult | null> {
    const editing = !!opts.initial;
    return openDialog({
        title: editing ? "Edit secret" : "New secret",
        width: "min(480px, 92vw)",
        okLabel: editing ? "Save" : "Encrypt & insert",
        body: `<div class="vault-lead">${editing ? "Change the stored value. It stays encrypted with the same password."
            : "Store one value, such as a PIN, password or recovery code, encrypted inside this note. Only the label stays visible."}</div>
            <input class="b3-text-field fn__block" data-k="label" placeholder="Label, e.g. “Bank PIN”" value="${esc(opts.initial?.label ?? "")}">
            <div class="vault-pw" data-pw="value">
                <textarea class="b3-text-field fn__block vault-secret-input" rows="3" spellcheck="false" placeholder="Secret value">${esc(opts.initial?.value ?? "")}</textarea>
                <button type="button" class="vault-pw__eye" tabindex="-1" aria-label="Show">${icon("iconEye")}</button>
                <div class="vault-pw__caps">Caps Lock is on</div>
            </div>
            ${editing ? "" : opts.masterAvailable ? `<div class="vault-choice">
                <label><input type="radio" name="vault-kind" value="master" checked>
                    <span><b>Use my master password</b><small>Recommended.</small></span></label>
                <label><input type="radio" name="vault-kind" value="own">
                    <span><b>Use a separate password</b><small>Only for this secret.</small></span></label>
            </div>` : ""}
            ${editing ? "" : `<div class="vault-newpw">
                ${passwordFieldHTML("pw", "Password for this secret", "new-password")}
                ${passwordFieldHTML("pw2", "Repeat password", "new-password")}
                <div class="vault-match"></div>
            </div>`}`,
        onInput: (root, ok) => {
            const value = field(root, "value").value;
            if (editing) {
                ok.disabled = !value;
                return;
            }
            const master = (root.querySelector('input[name="vault-kind"]:checked') as HTMLInputElement | null)?.value === "master";
            (root.querySelector(".vault-newpw") as HTMLElement).style.display = master ? "none" : "";
            const pw = field(root, "pw").value;
            const pw2 = field(root, "pw2").value;
            const match = root.querySelector(".vault-match") as HTMLElement;
            match.textContent = master || !pw2 ? "" : pw === pw2 ? "✓ Passwords match" : "Passwords don't match";
            match.classList.toggle("vault-match--bad", !master && !!pw2 && pw !== pw2);
            ok.disabled = !value || (!master && !(pw.length >= MIN_PASSWORD_LENGTH && pw === pw2));
        },
        onSubmit: async (root) => {
            const master = (root.querySelector('input[name="vault-kind"]:checked') as HTMLInputElement | null)?.value === "master";
            return {
                label: (root.querySelector('[data-k="label"]') as HTMLInputElement).value.trim(),
                value: field(root, "value").value,
                password: editing || master ? null : field(root, "pw").value,
                useMaster: master,
                recovery: false,
            };
        },
    });
}

export function showSecret(opts: {label: string, value: string, onEdit: () => void, onRemove: () => void}) {
    const d = new Dialog({
        title: `${opts.label || "Secret"}`,
        width: "min(460px, 92vw)",
        content: `<div class="b3-dialog__content vault-dialog">
    <div class="vault-secret">
        <div class="vault-secret__value vault-secret__value--hidden" data-k="val"></div>
        <div class="vault-row">
            <button class="b3-button b3-button--outline" data-k="show">${icon("iconEye")}<span>Show</span></button>
            <button class="b3-button" data-k="copy">${icon("iconCopy")}<span>Copy</span></button>
        </div>
    </div>
    <div class="vault-hint">Copied values are cleared from the clipboard after ${CLIPBOARD_CLEAR_SECONDS} seconds.</div>
</div>
<div class="b3-dialog__action">
    <button class="b3-button b3-button--remove" data-k="remove">Remove secret</button><div class="fn__flex-1"></div>
    <button class="b3-button b3-button--cancel" data-k="edit">Edit</button><div class="fn__space"></div>
    <button class="b3-button b3-button--text" data-k="close">Close</button>
</div>`,
    });
    const $ = (k: string) => d.element.querySelector(`[data-k="${k}"]`) as HTMLElement;
    const val = $("val");
    val.textContent = "•".repeat(Math.min(24, Math.max(8, opts.value.length)));
    let shown = false;
    $("show").addEventListener("click", () => {
        shown = !shown;
        val.textContent = shown ? opts.value : "•".repeat(Math.min(24, Math.max(8, opts.value.length)));
        val.classList.toggle("vault-secret__value--hidden", !shown);
        $("show").querySelector("span")!.textContent = shown ? "Hide" : "Show";
    });
    $("copy").addEventListener("click", () => copySecret(opts.value));
    $("close").addEventListener("click", () => d.destroy());
    $("edit").addEventListener("click", () => {
        d.destroy();
        opts.onEdit();
    });
    $("remove").addEventListener("click", () => {
        d.destroy();
        opts.onRemove();
    });
}
