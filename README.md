# 🔒 Vault

**Password-protect notes and notebooks in SiYuan, with real encryption.**

When a note is locked, its text is encrypted on your device with AES-256 and replaced by an unreadable placeholder.
It isn't hidden or obscured: search, sync, exports and backups only ever contain ciphertext.

---

## Quick start

1. Open a note and click the **lock icon** in the top-right of the editor (or press <kbd>⌥⌘L</kbd>).
2. Choose a password, type it again to confirm, and tick *"I understand a forgotten password cannot be recovered"*.
3. Done. The note is encrypted and shows a lock screen. Enter the password to open it again.

To protect a **whole notebook**, right-click it in the doc tree → **Vault → Protect notebook with password…**

---

## The three states

Every note is always in exactly one of these states. You can tell which one at a glance:

| State | What you see | What's stored on disk | Lock button does |
|---|---|---|---|
| **Not protected** | Normal note, grey 🔒 button | Plain text | *Protect…* (sets a password, then locks) |
| **🔓 Unlocked** | Yellow *"This note is unlocked"* banner, 🔓 in the doc tree | Plain text, until you lock it | *Lock now*, without asking for the password again* |
| **🔒 Locked** | Blurred note with a password card, 🔒 in the doc tree | Encrypted blob only | Moves the cursor to the password field |

\* Vault keeps the key in memory while a note is unlocked, so locking takes one click. After a SiYuan restart
that key is gone, and you need to enter the password once to lock the note again.

```
 Not protected ──Protect (new password)──▶ 🔒 Locked ◀──Lock / auto-lock── 🔓 Unlocked
                                              └──────────Unlock (password)─────────▶┘
```

## Note password vs. notebook password

- **Note password:** protects one note. Every protected note can have a different password.
- **Notebook password:** protects every note in a notebook with one password. Opening any note of a locked
  notebook shows the lock screen, and unlocking it decrypts the whole notebook. While a notebook is protected,
  the lock button on any of its notes locks the whole notebook.

A note that already has its own password keeps it inside a protected notebook.

---

## Everything you can do

| Where | What |
|---|---|
| Lock button in the editor's top-right | Protect · Lock · Unlock, whichever fits the note's current state |
| Banner on unlocked notes | **Lock now**, plus a live auto-lock countdown |
| Right-click a note or notebook → **Vault** | Protect · Lock · Unlock · **Change password** · **Remove protection** |
| Note title icon menu → **Vault** | Same as above |
| 🔒 **Vault** icon in the top bar | Lock everything · see what's unlocked right now · unlock locked notebooks · settings |
| <kbd>⌥⌘L</kbd> | Lock / unlock the current note |
| <kbd>⇧⌥⌘L</kbd> | Lock everything now |

### Auto-lock

Vault locks again automatically:

- after **10 minutes** without typing or clicking (configurable; 0 turns it off). In the last minute the banner shows a countdown.
- when SiYuan's **lock screen** comes on.
- optionally, when the SiYuan window is **minimized or hidden** (turn it on in settings).

At startup, Vault warns you about anything that was left unlocked in an earlier session.

---

## Security model

| | |
|---|---|
| Cipher | AES-256-GCM (authenticated: tampering is detected) |
| Key derivation | PBKDF2-SHA256, 600 000 iterations, random 16-byte salt per note or notebook |
| Password storage | **None.** Only the salt and an encrypted check value are stored |
| Keys in memory | Only while unlocked; cleared when you lock, on auto-lock and on reload |
| Where the ciphertext lives | Inside the note itself, so it syncs, moves and exports with the note and survives reinstalling the plugin |

**Safe by design:** when locking, Vault writes the encrypted copy, reads it back and checks it, and only *then*
deletes the plain text. A crash can at worst leave a duplicate, never a lost note.

### What Vault does **not** protect

- **Unlocked notes.** Unlocking writes the plain text back so you can edit it. Lock when you're done
  (auto-lock helps with this).
- **SiYuan's file history and snapshots** may keep plain-text copies from times a note was unlocked.
  For really sensitive notes, lower or turn off *Settings → Editor → File history* and
  *Settings → About → Data snapshots*, and clean up old entries after you first protect a note.
- **Titles**, **attachments** (images and files in `assets/`), and **sub-documents** (each document is locked on its own).
- **Block references** into a protected note may break, because block IDs can change after a lock/unlock cycle.
- New notes created **inside a locked notebook** stay plain until you unlock and lock the notebook again.

> ⚠️ **There is no password recovery.** If you forget the password, nobody can decrypt the content, including you.

---

## FAQ

**I see a code block named `siyuan-vault` full of gibberish.**
That's the encrypted note. Don't edit it, or the note can't be decrypted. Normally the lock screen hides it.

**Can I read a locked note on my phone?**
Yes, if Vault is installed there too. The encrypted data syncs with the note.

**I reinstalled the plugin. Are my notes lost?**
No. Everything needed to decrypt (except your password) is stored inside each note.

**How do I change a password?**
Right-click the note or notebook → **Vault → Change password…**

---

## Install from source

```bash
npm install
npm run typecheck
npm run build                        # → dist/
npm run build -- /path/to/workspace  # also installs into <workspace>/data/plugins/siyuan-vault
```

Then enable **Vault** under *Settings → Marketplace → Downloaded* and reload SiYuan (requires SiYuan ≥ 3.0).
