/**
 * Plugin settings panel.
 * Simple options are saved on "Save"; the master-password block and the
 * protected-notes list act immediately.
 */
import {Setting} from "siyuan";
import * as api from "./api";
import {esc, showHowItWorks} from "./dialogs";
import type VaultPlugin from "./index";
import type {Config} from "./index";

const icon = (name: string) => `<svg><use xlink:href="#${name}"></use></svg>`;

function el<K extends keyof HTMLElementTagNameMap>(tag: K, cls: string, html = ""): HTMLElementTagNameMap[K] {
    const e = document.createElement(tag);
    e.className = cls;
    if (html) e.innerHTML = html;
    return e;
}

function switchEl(checked: boolean) {
    const s = el("input", "b3-switch fn__flex-center");
    s.type = "checkbox";
    s.checked = checked;
    return s;
}

export function buildSettings(plugin: VaultPlugin): Setting {
    // Draft values, applied on Save. SiYuan builds action elements when the panel
    // opens; the draft is wiped when the panel closes so changes from a cancelled
    // visit can never leak into a later Save.
    const draft: Partial<Config> = {};
    const set = <K extends keyof Config>(k: K, v: Config[K]) => (draft as any)[k] = v;
    let draftStarted = false;
    const clearDraft = () => {
        for (const k of Object.keys(draft)) delete (draft as any)[k];
        draftStarted = false;
    };
    const beginDraft = () => {
        if (draftStarted) return;
        draftStarted = true;
        clearDraft();
    };

    const setting = new Setting({
        width: "min(820px, 94vw)",
        destroyCallback: () => clearDraft(),
        confirmCallback: async () => {
            Object.assign(plugin.config, draft);
            clearDraft();
            await plugin.saveConfig();
            plugin.refreshAll();
        },
    });

    // ------------------------------------------------------------ unlocking

    setting.addItem({
        title: "When I enter a password on the lock screen",
        description: "<b>View read-only</b> is the safest: the decrypted note exists only in memory and nothing is written to disk. <b>Unlock to edit</b> decrypts the note so you can change it. The other choice stays available as a second button.",
        createActionElement: () => {
            beginDraft(); // panel (re)opened: drop unsaved changes
            const s = el("select", "b3-select fn__flex-center fn__size200");
            s.innerHTML = `<option value="view">View read-only</option><option value="edit">Unlock to edit</option>`;
            s.value = plugin.config.defaultUnlock;
            s.addEventListener("change", () => set("defaultUnlock", s.value as any));
            return s;
        },
    });

    setting.addItem({
        title: "Auto-lock after inactivity (minutes)",
        description: "After this many minutes without typing or clicking, everything that is open is locked again. 0 turns auto-lock off.",
        createActionElement: () => {
            const i = el("input", "b3-text-field fn__flex-center fn__size200");
            i.type = "number";
            i.min = "0";
            i.value = String(plugin.config.autoLockMinutes);
            i.addEventListener("input", () => set("autoLockMinutes", Math.max(0, Math.floor(Number(i.value) || 0))));
            return i;
        },
    });

    setting.addItem({
        title: "Lock when SiYuan is minimized or hidden",
        description: "Lock everything as soon as the SiYuan window is minimized or hidden.",
        createActionElement: () => {
            const s = switchEl(plugin.config.lockOnHide);
            s.addEventListener("change", () => set("lockOnHide", s.checked));
            return s;
        },
    });

    setting.addItem({
        title: "Re-lock what was left unlocked when SiYuan closed",
        description: `<b>On (recommended):</b> notes and notebooks that were still unlocked when SiYuan closed are encrypted again the next time it starts — nothing stays as plain text on disk by accident.<br>
            <b>Off:</b> the unlocked state persists across restarts: a note you unlocked opens unlocked (as plain text, without asking for the password) until you lock it yourself.`,
        createActionElement: () => {
            const s = switchEl(plugin.config.relockOnStartup);
            s.addEventListener("change", () => set("relockOnStartup", s.checked));
            return s;
        },
    });

    // ------------------------------------------------------------ notebooks & content

    setting.addItem({
        title: "Keep locked notebooks locked",
        description: "Notes you open one at a time in a locked notebook, and new notes you create in it, are encrypted again automatically when you close them. This only affects notes in <b>locked notebooks</b> — for notes with their own password, see \"Re-lock what was left unlocked\" below.",
        createActionElement: () => {
            const s = switchEl(plugin.config.autoEncrypt);
            s.addEventListener("change", () => set("autoEncrypt", s.checked));
            return s;
        },
    });

    setting.addItem({
        title: "Hide titles of locked notes",
        description: "Locked notes appear as “🔒 Locked note” in the doc tree, tabs and search. The real title is encrypted with the content and comes back when you unlock. Applies to notes locked from now on.",
        createActionElement: () => {
            const s = switchEl(plugin.config.hideTitles);
            s.addEventListener("change", () => set("hideTitles", s.checked));
            return s;
        },
    });

    setting.addItem({
        title: "Encrypt attachments",
        description: "Images and files used <b>only</b> by a locked note are encrypted as well and restored when you unlock it. Attachments that other notes also use are left untouched. Applies to notes locked from now on.",
        createActionElement: () => {
            const s = switchEl(plugin.config.encryptAssets);
            s.addEventListener("change", () => set("encryptAssets", s.checked));
            return s;
        },
    });

    setting.addItem({
        title: "Offer a recovery key for new passwords",
        description: "When you set a password, Vault offers to create a recovery key that can open the note if you forget the password. You can still turn it off in each password dialog.",
        createActionElement: () => {
            const s = switchEl(plugin.config.recoveryKeys);
            s.addEventListener("change", () => set("recoveryKeys", s.checked));
            return s;
        },
    });

    setting.addItem({
        title: "Removing a note's password also removes it from its sub-notes",
        description: `<b>Yes:</b> when you remove the password from a note, the same password is also removed from every note nested beneath it.<br>
            <b>No:</b> only that note is affected; its sub-notes stay protected.<br>
            <span class="vault-example">Example: removing the password from “Finance” also removes it from “Finance › Taxes” and “Finance › Taxes › 2025”.
            Sub-notes that use a different password are always left protected.</span>`,
        createActionElement: () => {
            const s = el("select", "b3-select fn__flex-center fn__size200");
            s.innerHTML = `<option value="no">No</option><option value="yes">Yes</option>`;
            s.value = plugin.config.cascadeRemove ? "yes" : "no";
            s.addEventListener("change", () => set("cascadeRemove", s.value === "yes"));
            return s;
        },
    });

    // ------------------------------------------------------------ master password

    setting.addItem({
        title: "Master password",
        direction: "column",
        description: "One password you can use for any number of notes and secrets instead of a separate password for each. It is still asked for every time you open, view or unlock something protected with it.",
        createActionElement: () => {
            const box = el("div", "vault-set-master");
            const render = async () => {
                const m = plugin.config.master;
                if (!m) {
                    box.innerHTML = `<span class="vault-set-status">Not set</span>
                        <button class="b3-button b3-button--outline" data-k="setup">${icon("iconKey")}<span>Set up master password</span></button>`;
                } else {
                    let usage = "";
                    try {
                        const u = await plugin.masterUsage();
                        usage = ` · used by ${u.notes.length} note(s) and ${u.secrets.length} secret(s)`;
                    } catch { /* ignore */ }
                    box.innerHTML = `<span class="vault-set-status vault-set-status--on">${icon("iconLock")} Set${usage}${m.kdf.rec ? " · recovery key created" : ""}</span>
                        <button class="b3-button b3-button--outline" data-k="change">Change…</button>
                        <button class="b3-button b3-button--remove" data-k="remove">Remove…</button>`;
                }
                box.querySelector('[data-k="setup"]')?.addEventListener("click", () => plugin.setupMaster().then(render));
                box.querySelector('[data-k="change"]')?.addEventListener("click", () => plugin.changeMaster().then(render));
                box.querySelector('[data-k="remove"]')?.addEventListener("click", () => plugin.removeMaster().then(render));
            };
            render();
            return box;
        },
    });

    // ------------------------------------------------------------ protected notes list

    setting.addItem({
        title: "Notes with a password",
        direction: "column",
        description: "Every note that has its own password (or uses the master password). Notebook passwords are managed from the notebook's right-click menu.",
        createActionElement: () => {
            const list = el("div", "vault-set-list");
            const render = async () => {
                list.innerHTML = `<div class="vault-set-empty">Loading…</div>`;
                let rows: any[] = [];
                try {
                    rows = await api.sql(`SELECT b.id AS id, b.hpath AS hpath, b.box AS box,
                            s.value AS state, k.value AS kdf
                        FROM attributes a JOIN blocks b ON b.id = a.block_id
                        LEFT JOIN attributes s ON s.block_id = a.block_id AND s.name = 'custom-vault-state'
                        LEFT JOIN attributes k ON k.block_id = a.block_id AND k.name = 'custom-vault-kdf'
                        WHERE a.name = 'custom-vault' AND a.value = 'note' AND b.type = 'd'
                        ORDER BY b.box, b.hpath LIMIT 2000`);
                } catch { /* ignore */ }
                rows = rows.filter((r) => api.isId(r.id));
                if (!rows.length) {
                    list.innerHTML = `<div class="vault-set-empty">No note has its own password yet. Protect a note with the lock button in its top-right corner.</div>`;
                    return;
                }
                list.innerHTML = "";
                for (const r of rows) {
                    let master = false;
                    try {
                        master = plugin.isMaster(r.kdf ? JSON.parse(r.kdf) : null);
                    } catch { /* ignore */ }
                    const locked = r.state === "locked";
                    const row = el("div", "vault-set-row", `
                        <span class="vault-set-row__state vault-set-row__state--${locked ? "locked" : "open"}"
                            title="${locked ? "Locked" : "Unlocked"}">${icon(locked ? "iconLock" : "iconUnlock")}</span>
                        <a class="vault-set-row__title" data-k="open" title="Open note">
                            <span class="vault-set-row__nb">${esc(plugin.boxName(r.box))}</span>${esc(r.hpath || r.id)}</a>
                        ${master ? `<span class="vault-tag">Master</span>` : ""}
                        <button class="b3-button b3-button--outline b3-button--small" data-k="change">${icon("iconKey")}<span>Change password</span></button>
                        <button class="b3-button b3-button--remove b3-button--small" data-k="remove">${icon("iconTrashcan")}<span>Remove password</span></button>`);
                    row.querySelector('[data-k="open"]')!.addEventListener("click", () => plugin.openDoc(r.id));
                    row.querySelector('[data-k="change"]')!.addEventListener("click", () => plugin.changeNotePassword(r.id).then(render));
                    row.querySelector('[data-k="remove"]')!.addEventListener("click", () => plugin.removeNoteProtection(r.id).then(render));
                    list.appendChild(row);
                }
            };
            render();
            return list;
        },
    });

    // ------------------------------------------------------------ help

    setting.addItem({
        title: "How Vault works",
        description: "A short explanation of locking, read-only viewing, notebooks, secrets and recovery keys.",
        createActionElement: () => {
            const b = el("button", "b3-button b3-button--outline fn__flex-center fn__size200", "Show explanation");
            b.addEventListener("click", showHowItWorks);
            return b;
        },
    });

    return setting;
}
