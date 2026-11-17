/**
 * Crypto primitives (WebCrypto): PBKDF2-SHA256 key derivation + AES-256-GCM.
 * The password is never stored; only a random salt and an encrypted
 * "check" value (used to verify the password) are persisted.
 */

export const KDF_ITERATIONS = 600_000;
const AAD = new TextEncoder().encode("siyuan-vault:v1");
const CHECK_PLAINTEXT = "siyuan-vault-check";

/** Public key-derivation parameters + password verifier. Safe to store. */
export interface KdfParams {
    salt: string; // base64
    iter: number;
    check: Sealed; // CHECK_PLAINTEXT encrypted with the derived key
}

export interface Sealed {
    iv: string; // base64
    ct: string; // base64
}

export interface VaultKey {
    key: CryptoKey;
    kdf: KdfParams;
}

export function toB64(buf: ArrayBuffer | Uint8Array): string {
    const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    let s = "";
    for (let i = 0; i < bytes.length; i += 0x8000) {
        s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    }
    return btoa(s);
}

export function fromB64(b64: string): Uint8Array<ArrayBuffer> {
    const s = atob(b64);
    const out = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
    return out;
}

async function deriveKey(password: string, salt: Uint8Array<ArrayBuffer>, iter: number): Promise<CryptoKey> {
    const material = await crypto.subtle.importKey(
        "raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveKey"],
    );
    return crypto.subtle.deriveKey(
        {name: "PBKDF2", salt, iterations: iter, hash: "SHA-256"},
        material,
        {name: "AES-GCM", length: 256},
        false, // non-extractable
        ["encrypt", "decrypt"],
    );
}

export async function seal(key: CryptoKey, plaintext: string): Promise<Sealed> {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt(
        {name: "AES-GCM", iv, additionalData: AAD}, key, new TextEncoder().encode(plaintext),
    );
    return {iv: toB64(iv), ct: toB64(ct)};
}

/** Throws if the key is wrong or the data was tampered with. */
export async function open(key: CryptoKey, sealed: Sealed): Promise<string> {
    const pt = await crypto.subtle.decrypt(
        {name: "AES-GCM", iv: fromB64(sealed.iv), additionalData: AAD}, key, fromB64(sealed.ct),
    );
    return new TextDecoder().decode(pt);
}

/** Create a brand-new key for a password (first lock). */
export async function createKey(password: string): Promise<VaultKey> {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const key = await deriveKey(password, salt, KDF_ITERATIONS);
    const check = await seal(key, CHECK_PLAINTEXT);
    return {key, kdf: {salt: toB64(salt), iter: KDF_ITERATIONS, check}};
}

/** Re-derive a key from stored params; returns null if the password is wrong. */
export async function unlockKey(password: string, kdf: KdfParams): Promise<VaultKey | null> {
    const key = await deriveKey(password, fromB64(kdf.salt), kdf.iter);
    try {
        if (await open(key, kdf.check) !== CHECK_PLAINTEXT) return null;
    } catch {
        return null;
    }
    return {key, kdf};
}
