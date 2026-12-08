# 🔒 Vault

**Password-protect notes, notebooks and single secrets in SiYuan, with real encryption.**

A locked note isn't hidden or obscured: its text is encrypted on your device (AES-256) and replaced by an unreadable placeholder.
Search, sync, exports and backups only ever contain ciphertext.

---

## Quick start

1. Open a note and click the **lock icon** in the top-right of the editor (or press <kbd>⌥⌘L</kbd>).
2. Choose a password (or your master password), confirm it, and save the **recovery key** Vault offers you.
3. Done. The note shows a lock screen. Enter the password and choose **View read-only** or **Unlock to edit**.

Protect a **whole notebook**: right-click it → **Vault → Protect notebook with password…**
Store a **single secret** (PIN, password, recovery code) inside a normal note: type **`/secret`**.

---

## The three states

| State | What you see | Stored on disk |
|---|---|---|
| **Not protected** | Normal note, grey 🔒 button | Plain text |
| **🔒 Locked** | Blurred note with a password card, 🔒 in the doc tree | Encrypted data only |
| **🔓 Unlocked** | Yellow *"unlocked"* banner, 🔓 in the doc tree | Plain text, until you lock it |

There's also a fourth, temporary view of a locked note:

| | | |
|---|---|---|
| **👁 Read-only view** | Blue *"Read-only view"* bar over the note | **Still encrypted.** The decrypted text exists only in memory |

**Read-only view is the safest way to read.** Nothing is written to disk, so nothing ends up in file history or snapshots.
Choose which button comes first on the lock screen in the settings.

```
 Not protected ──Protect──▶ 🔒 Locked ──View──▶ 👁 Read-only (memory only)
                               ▲  │
                Lock/auto-lock │  │ Unlock to edit
                               │  ▼
                            🔓 Unlocked
```

---

## Screenshots

**A locked note — its text is replaced by AES-256 ciphertext.**

![Locked note](docs/locked-note.png)

**Read-only view — decrypted in memory only, nothing is written to disk.**

![Read-only view](docs/read-only-view.png)

### Secrets inside a note

Type **`/secret`** to store a PIN, password or recovery code inside any note:

![Store a secret](docs/secret-store.png)

Clicking the 🔒 block asks for the secret's password, then shows it masked with show/copy options:

![Reveal a secret](docs/secret-reveal-prompt.png)
![Revealed secret](docs/secret-revealed.png)

### Master password & recovery keys

Set one master password for all your notes, and keep a one-time recovery key as a safety net:

![Master password setup](docs/master-password-setup.png)
![Recovery key](docs/recovery-key.png)

---

## Ways to protect

### Note password
Protects one note. Every note can have its own password.

### Master password
One password for as many notes and secrets as you like. Set it up in **Settings → Master password**; after that,
"Protect note" and `/secret` offer *Use my master password*. The master password is still asked for **every time** you view or unlock a note that uses it.
Vault never remembers it.

### Notebook password
Protects every note in a notebook. A locked notebook **stays locked**:

- Open any note in it, enter the notebook password, and view or edit **just that note**.
- When you close the note, it's encrypted again automatically.
- New notes you create in a locked notebook are encrypted automatically when you close them.
- Locking the notebook never asks for the password (it uses public-key encryption).

Use **Unlock whole notebook…** from the notebook's menu if you want every note decrypted at once.

### Secrets inside a note
Type **`/secret`** to add a single encrypted value to any note. The note stays normal; only the secret's label is visible.
Click the secret to **reveal**, **copy** (the clipboard clears itself after 30 seconds), **edit** or **remove** it.

---

## Recovery keys

When you set a password, Vault can create a **recovery key** (e.g. `7K3Q-M9XD-…`). It's shown **once**, and you can copy it or save it as a file.
If you forget the password, click **Forgot password?** on the lock screen, enter the recovery key, and choose a new password.

> Keep recovery keys outside SiYuan, for example in a password manager or printed on paper. Without the password *or* the recovery key, nobody can decrypt the note.

---

## Settings

| Setting | What it does |
|---|---|
| When I enter a password on the lock screen | **View read-only** (default) or **Unlock to edit** as the main button |
| Auto-lock after inactivity | Locks everything after *N* idle minutes (default 10, 0 = off) |
| Lock when SiYuan is minimized or hidden | Locks everything when the window goes away |
| Re-lock what was left unlocked when SiYuan closed | **On** (default): notes and notebooks still unlocked at shutdown are encrypted again on the next start. **Off**: the unlocked state persists across restarts — such notes open as plain text, without the password |
| Keep locked notebooks locked | Re-encrypts notes opened one at a time, and new notes, when you close them |
| Hide titles of locked notes | Locked notes show as "🔒 Locked note"; the real title is encrypted with the content |
| Encrypt attachments | Images and files used only by a locked note are encrypted too (shared ones are left alone) |
| Offer a recovery key for new passwords | Pre-ticks "create a recovery key" in password dialogs |
| Removing a note's password also removes it from its sub-notes | **Yes / No**. Example: removing the password from *Finance* also removes it from *Finance › Taxes* and *Finance › Taxes › 2025*. Sub-notes with a different password are always left protected |
| Master password | Set up, change or remove your master password |
| Notes with a password | Every note with its own (or the master) password, each with **Change password** and **Remove password** |

---

## Everywhere you can find Vault

| Where | What |
|---|---|
| Lock button in the editor's top-right | Protect · Lock · go to the lock screen, depending on the state |
| Lock screen | View read-only · Unlock to edit · Forgot password? |
| Banner on unlocked notes | Lock now, plus a live auto-lock countdown (hidden while auto-lock is off) |
| Right-click a note or notebook → **Vault** | Protect · Lock · Unlock · Change password · Remove password |
| Right-click a note's tab | Lock / unlock the note in that tab |
| 🔒 **Vault** in the top bar | Lock everything · what's unlocked right now · locked notebooks · settings |
| <kbd>⌥⌘L</kbd> / <kbd>⇧⌥⌘L</kbd> (macOS) or <kbd>Ctrl+Alt+L</kbd> / <kbd>Ctrl+Shift+Alt+L</kbd> | Lock or unlock the current note / lock everything |
| `/secret` | Insert an encrypted secret |

---

## Security model

| | |
|---|---|
| Content encryption | AES-256-GCM with a random key per locked note (authenticated, so tampering is detected) |
| Note password | PBKDF2-SHA256, 600 000 iterations, random salt; it protects the note's content key |
| Notebook password | The notebook's RSA-3072 private key is sealed with the password; each note's content key is wrapped with the public key |
| Recovery key | 160-bit random code; it unseals a copy of the password |
| Password storage | **None.** Only salts, encrypted check values and wrapped keys are stored |
| Note password | Each note also has its own RSA-3072 key pair (private key sealed with the password), so an unlocked note can be locked again **without the password**: by hand, on idle, on lock screen, and automatically on the next start if SiYuan quit or crashed while it was unlocked (unless *Re-lock what was left unlocked* is turned off) |
| Keys in memory | **No cached keys.** Every view, unlock or reveal asks for the password, including *Unlock to edit* from the read-only view. Key material exists only for the duration of one operation and is never written to disk or to Vault's config. In read-only view the decrypted text lives only in memory / the DOM until you close it |
| Lock verification | A note is only marked locked after it has been read back and contains nothing but ciphertext. Edits that arrive while locking are folded into the ciphertext; the editor is read-only and its undo history is cleared once locked |
| Public-key integrity | Every note/notebook public key carries a SHA-256 fingerprint. Before a passwordless lock wraps a content key, the fingerprint is checked; when a password is available the public key is verified against the private key too |
| Stored KDF data | Iteration counts and salt/verifier shapes are validated and clamped before use (50 000–5 000 000 for passwords), so a damaged or hostile note cannot freeze or weaken key derivation |
| Password changes | A failed change is rolled back item by item so config and notes never disagree about the password; anything that cannot be rolled back is recorded and reported |
| Where the encrypted data lives | Inside the note itself, so it syncs, moves and exports with the note and survives reinstalling the plugin |

Changing a password **never decrypts your notes to disk**: Vault only re-wraps each note's content key.
When locking, Vault writes the encrypted copy, reads it back and checks it, and only then deletes the plain text.

### What Vault does **not** protect

- **Offline password guessing**: the salt, iteration count and verifier needed to *test* a guessed password are stored with the note. Anyone who gets a copy of your vault can guess passwords offline, with no rate limit (tens of guesses per second per CPU core with 600 000 PBKDF2 iterations, and more with a GPU). The stretching slows this down but cannot fix a weak password — use a long, unique one, and keep recovery keys outside SiYuan.
- **Notes while they're unlocked for editing**: they're plain text on disk until locked again. Use read-only view for reading.
- **SiYuan's file history and snapshots** can keep copies from times a note was unlocked for editing.
  For sensitive notes, lower or turn off *Settings → Editor → File history*, and clean up old entries after you first protect a note.
- **Sub-documents** are separate notes: protect them too (or protect the whole notebook).
- **Titles and attachments**, unless you turn on the matching settings. If an original attachment cannot be deleted after encryption, Vault reports it: a plaintext copy is still on disk.
- **Block references** into a protected note may break, because block IDs can change after a lock/unlock cycle.
- **Deliberate tampering with both a public key and its fingerprint** in `vault-config.json` or a note's attributes. The fingerprint protects against accidental corruption and one-sided edits; it is not a signature. Keep your vault files trustworthy.
- **Attachment sharing** is detected from SiYuan's SQL index. If that index is stale, an attachment shared with another note may be treated as exclusive.

---

## FAQ

**I see a code block named `siyuan-vault` full of gibberish.**
That's the encrypted note. Don't edit it; normally the lock screen covers it.

**Can I read a locked note on another device?** Yes, if Vault is installed there too. The encrypted data syncs with the note.

**I reinstalled the plugin. Are my notes lost?** No. Everything needed to decrypt (except your password or recovery key) is stored inside each note.

**Does Vault support Touch ID?** Not yet. See the note in the changelog.

---

## Install from source

```bash
npm install
npm run check                        # typecheck + tests + build
npm run test                         # crypto and document-format tests (no SiYuan needed)
npm run build                        # → dist/
npm run build -- /path/to/workspace  # also installs into <workspace>/data/plugins/siyuan-vault
# or: SIYUAN_WORKSPACE=/path/to/workspace npm run dev
```

Translations live in `i18n/<lang>.json`. Untranslated strings fall back to English.

Enable **Vault** under *Settings → Marketplace → Downloaded* and reload SiYuan (requires SiYuan ≥ 3.0).

## Changelog

**1.0.0** — first release.

Real AES-256 encryption for notes and notebooks · lock screen and read-only view (decrypted in memory only) · `/secret` blocks ·
master password · one-time recovery keys · locked notebooks that re-encrypt closed and new notes automatically ·
optional title and attachment encryption · per-note password list in the settings · password changes without decrypting ·
public-key fingerprints, clamped KDF parameters and transactional password changes with rollback ·
automated tests and CI · i18n scaffolding.

Touch ID was left out: plugins can't reach macOS Touch ID or the Keychain from inside SiYuan without unsupported workarounds.
