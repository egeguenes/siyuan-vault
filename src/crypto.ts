/**
 * Crypto primitives (WebCrypto only).
 *
 *  password ──PBKDF2-SHA256──▶ password key (AES-256-GCM, never stored)
 *  each locked document gets a random content key (DEK, AES-256-GCM):
 *    - note password:     DEK sealed with the password key
 *    - notebook password: DEK wrapped with the notebook's RSA-OAEP public key,
 *                         whose private key is sealed with the password key.
 *                         → a notebook can be (re)locked without the password.
 *    - note password (current format): same as a notebook, with a key pair per note,
 *                         so a note unlocked for editing can be locked again at any
 *                         time (idle, startup, lock screen) without the password.
 *  recovery key: high-entropy code that unseals a copy of the password.
 *
 * Two hardening rules apply everywhere:
 *  1. Stored KDF parameters are untrusted input: iteration counts are clamped and
 *     salt/verifier shapes are checked before any derivation happens.
 *  2. Every AEAD use has its own AAD domain ("purpose"), so a value from one
 *     purpose cannot be replayed into another. Legacy data (a single AAD string)
 *     is still accepted via a fallback decrypt.
 */

/** Legacy data used one AAD for everything; new writes are domain-separated. */
export type Purpose = "legacy" | "check" | "rec" | "dek" | "priv" | "payload" | "asset" | "secret";

export const KDF_ITERATIONS = 600_000;
const RECOVERY_ITERATIONS = 10_000; // recovery keys are 160-bit random, no stretching needed

const enc = (s: string) => new TextEncoder().encode(s);
const AAD_LEGACY = enc("siyuan-vault:v1");
const AAD: Record<Exclude<Purpose, "legacy">, Uint8Array<ArrayBuffer>> = {
    check: enc("siyuan-vault:v2/check"),
    rec: enc("siyuan-vault:v2/recovery"),
    dek: enc("siyuan-vault:v2/content-key"),
    priv: enc("siyuan-vault:v2/private-key"),
    payload: enc("siyuan-vault:v2/payload"),
    asset: enc("siyuan-vault:v2/asset"),
    secret: enc("siyuan-vault:v2/secret"),
};
const aadFor = (purpose: Purpose) => purpose === "legacy" ? AAD_LEGACY : AAD[purpose];
const CHECK_PLAINTEXT = "siyuan-vault-check";

/** Iteration counts read from a note are bounded: too small weakens, too large freezes the UI. */
const MIN_PASSWORD_ITER = 50_000;
const MAX_PASSWORD_ITER = 5_000_000;
const MIN_RECOVERY_ITER = 1_000;
const MAX_RECOVERY_ITER = 1_000_000;

export interface Sealed {
    iv: string; // base64
    ct: string; // base64
}

/** Public key-derivation parameters + password verifier. Safe to store. */
export interface KdfParams {
    salt: string;
    iter: number;
    check: Sealed;
    /** Password sealed with a key derived from the recovery key. */
    rec?: Sealed & {salt: string, iter: number};
}

export interface VaultKey {
    key: CryptoKey; // password key
    kdf: KdfParams;
}

// ---------------------------------------------------------------- encoding

export function toB64(buf: ArrayBuffer | Uint8Array): string {
    const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    let s = "";
    for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    return btoa(s);
}

export function fromB64(b64: string): Uint8Array<ArrayBuffer> {
    const s = atob(b64);
    const out = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
    return out;
}

const rand = (n: number) => crypto.getRandomValues(new Uint8Array(n));

// ---------------------------------------------------------------- input validation

function validB64(value: unknown, bytes?: number): value is string {
    if (typeof value !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(value) || value.length % 4 !== 0) return false;
    try {
        const n = atob(value).length;
        return bytes === undefined ? n > 0 : n === bytes;
    } catch {
        return false;
    }
}

export function validSealed(value: unknown, ivBytes = 12): value is Sealed {
    if (!value || typeof value !== "object") return false;
    const s = value as Sealed;
    if (!validB64(s.iv, ivBytes) || !validB64(s.ct)) return false;
    // AES-GCM appends a 16-byte authentication tag: anything shorter is not a
    // valid ciphertext even before attempting decryption.
    try {
        return atob(s.ct).length >= 16;
    } catch {
        return false;
    }
}

export function safeIterations(iter: unknown, kind: "password" | "recovery" = "password"): number | null {
    if (typeof iter !== "number" || !Number.isSafeInteger(iter)) return null;
    const min = kind === "password" ? MIN_PASSWORD_ITER : MIN_RECOVERY_ITER;
    const max = kind === "password" ? MAX_PASSWORD_ITER : MAX_RECOVERY_ITER;
    return iter >= min && iter <= max ? iter : null;
}

/** Reject malformed or hostile kdf data before feeding it to PBKDF2. */
export function validKdf(value: unknown): value is KdfParams {
    if (!value || typeof value !== "object") return false;
    const k = value as KdfParams;
    if (safeIterations(k.iter) === null || !validB64(k.salt, 16) || !validSealed(k.check)) return false;
    if (k.rec !== undefined) {
        if (!validSealed(k.rec) || !validB64(k.rec.salt, 16) || safeIterations(k.rec.iter, "recovery") === null) return false;
    }
    return true;
}

// ---------------------------------------------------------------- symmetric

async function deriveKey(secret: string, salt: Uint8Array<ArrayBuffer>, iter: number): Promise<CryptoKey> {
    const material = await crypto.subtle.importKey("raw", enc(secret), "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey(
        {name: "PBKDF2", salt, iterations: iter, hash: "SHA-256"},
        material, {name: "AES-GCM", length: 256}, false, ["encrypt", "decrypt"],
    );
}

/** Decrypt with the requested domain, falling back to the legacy AAD for old data. */
async function decrypt(key: CryptoKey, sealed: Sealed, purpose: Purpose): Promise<ArrayBuffer> {
    const params = {name: "AES-GCM", iv: fromB64(sealed.iv), ct: fromB64(sealed.ct)};
    try {
        return await crypto.subtle.decrypt({name: "AES-GCM", iv: params.iv, additionalData: aadFor(purpose)}, key, params.ct);
    } catch (e) {
        if (purpose === "legacy") throw e;
        return crypto.subtle.decrypt({name: "AES-GCM", iv: params.iv, additionalData: AAD_LEGACY}, key, params.ct);
    }
}

export async function seal(key: CryptoKey, plaintext: string, purpose: Purpose = "legacy"): Promise<Sealed> {
    const iv = rand(12);
    const ct = await crypto.subtle.encrypt({name: "AES-GCM", iv, additionalData: aadFor(purpose)}, key, enc(plaintext));
    return {iv: toB64(iv), ct: toB64(ct)};
}

/** Throws if the key is wrong, the data was tampered with, or the domain is wrong. */
export async function open(key: CryptoKey, sealed: Sealed, purpose: Purpose = "legacy"): Promise<string> {
    const pt = await decrypt(key, sealed, purpose);
    return new TextDecoder().decode(pt);
}

/** Binary sealing for attachments: output = iv(12) || ciphertext. */
export async function sealBytes(key: CryptoKey, data: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
    const iv = rand(12);
    const ct = new Uint8Array(await crypto.subtle.encrypt({name: "AES-GCM", iv, additionalData: AAD.asset}, key, data));
    const out = new Uint8Array(12 + ct.length);
    out.set(iv);
    out.set(ct, 12);
    return out;
}

export async function openBytes(key: CryptoKey, data: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
    const iv = data.slice(0, 12);
    const ct = data.slice(12);
    try {
        return new Uint8Array(await crypto.subtle.decrypt({name: "AES-GCM", iv, additionalData: AAD.asset}, key, ct));
    } catch (e) {
        // Attachments written before domain separation used the legacy AAD.
        try {
            return new Uint8Array(await crypto.subtle.decrypt({name: "AES-GCM", iv, additionalData: AAD_LEGACY}, key, ct));
        } catch {
            throw e;
        }
    }
}

// ---------------------------------------------------------------- password keys

/** Create a brand-new password key. Optionally also returns a recovery key. */
export async function createKey(password: string, withRecovery = false): Promise<{vk: VaultKey, recoveryKey?: string}> {
    const salt = rand(16);
    const key = await deriveKey(password, salt, KDF_ITERATIONS);
    const kdf: KdfParams = {salt: toB64(salt), iter: KDF_ITERATIONS, check: await seal(key, CHECK_PLAINTEXT, "check")};
    let recoveryKey: string | undefined;
    if (withRecovery) {
        recoveryKey = newRecoveryKey();
        const rsalt = rand(16);
        const rkey = await deriveKey(normalizeRecoveryKey(recoveryKey), rsalt, RECOVERY_ITERATIONS);
        kdf.rec = {...await seal(rkey, password, "rec"), salt: toB64(rsalt), iter: RECOVERY_ITERATIONS};
    }
    return {vk: {key, kdf}, recoveryKey};
}

/** Re-derive a key from stored params; null if the data is malformed or the password is wrong. */
export async function unlockKey(password: string, kdf: KdfParams): Promise<VaultKey | null> {
    if (!validKdf(kdf)) return null;
    const key = await deriveKey(password, fromB64(kdf.salt), kdf.iter);
    try {
        if (await open(key, kdf.check, "check") !== CHECK_PLAINTEXT) return null;
    } catch {
        return null;
    }
    return {key, kdf};
}

// ---------------------------------------------------------------- recovery keys

const B32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"; // Crockford base32

function newRecoveryKey(): string {
    const bytes = rand(20);
    let bits = 0, value = 0, out = "";
    for (const b of bytes) {
        value = (value << 8) | b;
        bits += 8;
        while (bits >= 5) {
            out += B32[(value >>> (bits - 5)) & 31];
            bits -= 5;
        }
    }
    return out.match(/.{4}/g)!.join("-");
}

export function normalizeRecoveryKey(input: string): string {
    return input.toUpperCase().replace(/O/g, "0").replace(/[IL]/g, "1").replace(/[^0-9A-Z]/g, "");
}

/** Returns the original password, or null if the recovery key is wrong / missing. */
export async function recoverPassword(recoveryKey: string, kdf: KdfParams): Promise<string | null> {
    if (!validKdf(kdf) || !kdf.rec) return null;
    try {
        const rkey = await deriveKey(normalizeRecoveryKey(recoveryKey), fromB64(kdf.rec.salt), kdf.rec.iter);
        return await open(rkey, kdf.rec, "rec");
    } catch {
        return null;
    }
}

// ---------------------------------------------------------------- content keys

export async function newDek(): Promise<{dek: CryptoKey, raw: Uint8Array<ArrayBuffer>}> {
    const raw = rand(32);
    return {dek: await importDek(raw), raw};
}

const importDek = (raw: Uint8Array<ArrayBuffer>) =>
    crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);

export const sealDek = (pwKey: CryptoKey, raw: Uint8Array<ArrayBuffer>) => seal(pwKey, toB64(raw), "dek");
export const openDek = async (pwKey: CryptoKey, sealed: Sealed) => importDek(fromB64(await open(pwKey, sealed, "dek")));

// ---------------------------------------------------------------- notebook key pairs

const RSA = {name: "RSA-OAEP", hash: "SHA-256"};

export async function newNotebookKeyPair(pwKey: CryptoKey): Promise<{pub: string, priv: Sealed, pubHash: string, privateKey: CryptoKey}> {
    const kp = await crypto.subtle.generateKey(
        {...RSA, modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1])}, true, ["encrypt", "decrypt"],
    );
    const pub = toB64(await crypto.subtle.exportKey("spki", kp.publicKey));
    const priv = await seal(pwKey, toB64(await crypto.subtle.exportKey("pkcs8", kp.privateKey)), "priv");
    const privateKey = await crypto.subtle.importKey("pkcs8", await crypto.subtle.exportKey("pkcs8", kp.privateKey), RSA, false, ["decrypt"]);
    return {pub, priv, pubHash: await pubFingerprint(pub), privateKey};
}

export async function openPrivateKey(pwKey: CryptoKey, priv: Sealed): Promise<CryptoKey> {
    return crypto.subtle.importKey("pkcs8", fromB64(await open(pwKey, priv, "priv")), RSA, false, ["decrypt"]);
}

/** Re-seal the private key under a new password key (password change). */
export async function resealPrivateKey(oldKey: CryptoKey, newKey: CryptoKey, priv: Sealed): Promise<Sealed> {
    return seal(newKey, await open(oldKey, priv, "priv"), "priv");
}

export async function wrapDekForNotebook(pub: string, raw: Uint8Array<ArrayBuffer>): Promise<string> {
    const pk = await crypto.subtle.importKey("spki", fromB64(pub), RSA, false, ["encrypt"]);
    return toB64(await crypto.subtle.encrypt(RSA, pk, raw));
}

export async function unwrapNotebookDek(privateKey: CryptoKey, wk: string): Promise<CryptoKey> {
    return importDek(new Uint8Array(await crypto.subtle.decrypt(RSA, privateKey, fromB64(wk))));
}

/**
 * Fingerprint of the DER-encoded public key. Stored next to a public key so a
 * passwordless lock can detect a swapped key before wrapping the content key to it.
 */
export async function pubFingerprint(pub: string): Promise<string> {
    return toB64(await crypto.subtle.digest("SHA-256", fromB64(pub)));
}

/** An absent fingerprint means legacy data: accept it, and write one on the next save. */
export async function pubMatches(pub: string, fingerprint?: string): Promise<boolean> {
    if (!fingerprint) return true;
    return await pubFingerprint(pub) === fingerprint;
}

/**
 * Check that a public key really belongs to a private key (round-trip a random value).
 * Stops a swapped public key from silently redirecting future re-encryptions.
 */
export async function verifyKeyPair(pub: string, privateKey: CryptoKey): Promise<boolean> {
    try {
        const probe = rand(32);
        const pk = await crypto.subtle.importKey("spki", fromB64(pub), RSA, false, ["encrypt"]);
        const back = new Uint8Array(await crypto.subtle.decrypt(RSA, privateKey, await crypto.subtle.encrypt(RSA, pk, probe)));
        return back.length === probe.length && back.every((b, i) => b === probe[i]);
    } catch {
        return false;
    }
}

/** Raw content key bytes (only used to re-seal it under a new password). */
export const openDekRaw = async (pwKey: CryptoKey, sealed: Sealed) => fromB64(await open(pwKey, sealed, "dek"));
