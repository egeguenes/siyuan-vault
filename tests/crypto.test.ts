import test from "node:test";
import assert from "node:assert/strict";
import {
    createKey, fromB64, KDF_ITERATIONS, newDek, newNotebookKeyPair, open, openDek, openDekRaw, openPrivateKey,
    pubFingerprint, recoverPassword, resealPrivateKey, safeIterations, seal, sealBytes, sealDek, toB64, unlockKey,
    validKdf, verifyKeyPair, wrapDekForNotebook, unwrapNotebookDek, openBytes, normalizeRecoveryKey,
} from "../src/crypto.ts";

const password = "correct horse battery staple";

test("password key round-trip, wrong password and malformed parameters", async () => {
    const {vk} = await createKey(password);
    assert.equal(vk.kdf.iter, KDF_ITERATIONS);
    assert.ok((await unlockKey(password, vk.kdf))?.key);
    assert.equal(await unlockKey("wrong password", vk.kdf), null);
    assert.equal(await unlockKey(password, {...vk.kdf, iter: 1}), null);
    assert.equal(await unlockKey(password, {...vk.kdf, salt: "not base64!"}), null);
});

test("recovery key restores the password; wrong key is rejected", async () => {
    const {vk, recoveryKey} = await createKey(password, true);
    assert.ok(recoveryKey);
    assert.equal(normalizeRecoveryKey(recoveryKey!.toLowerCase().replace(/-/g, " ")), normalizeRecoveryKey(recoveryKey!));
    const wrongKey = recoveryKey!.slice(0, -1) + (recoveryKey!.endsWith("A") ? "B" : "A");
    assert.equal(await recoverPassword(wrongKey, vk.kdf), null);
    assert.equal(await recoverPassword(recoveryKey!, vk.kdf), password);
    const {vk: other} = await createKey(password);
    assert.equal(await recoverPassword(recoveryKey!, other.kdf), null);
});

test("iteration counts are clamped before derivation", () => {
    assert.equal(safeIterations(600_000), 600_000);
    assert.equal(safeIterations(1), null);
    assert.equal(safeIterations(50_000_000), null);
    assert.equal(safeIterations("600000"), null);
    assert.equal(safeIterations(10_000, "recovery"), 10_000);
    assert.equal(safeIterations(0, "recovery"), null);
});

test("validKdf rejects hostile or broken data", async () => {
    const kdf = (await createKey(password)).vk.kdf;
    assert.ok(validKdf(kdf));
    assert.ok(!validKdf({...kdf, iter: 9_000_000_000}));
    assert.ok(!validKdf({...kdf, check: {iv: "oops", ct: kdf.check.ct}}));
    assert.ok(!validKdf({...kdf, rec: {...kdf.check, salt: "x", iter: 10_000}}));
    assert.ok(!validKdf({...kdf, check: {...kdf.check, ct: toB64(new Uint8Array(4))}}));
    assert.ok(!validKdf(null));
});

for (const purpose of ["check", "rec", "dek", "priv", "payload", "asset", "secret"] as const) {
    test(`AEAD round-trip and tamper detection for ${purpose}`, async () => {
        const {vk} = await createKey(password);
        const sealed = await seal(vk.key, "hello world", purpose);
        assert.equal(await open(vk.key, sealed, purpose), "hello world");
        await assert.rejects(open(vk.key, {...sealed, ct: toB64(fromB64(sealed.ct).map((b, i) => i === 0 ? b ^ 1 : b))}, purpose));
        // A value from another domain must not decrypt under this one.
        const other = await seal(vk.key, "hello world", purpose === "check" ? "rec" : "check");
        await assert.rejects(open(vk.key, other, purpose));
    });
}

test("legacy AAD data still decrypts", async () => {
    const {vk} = await createKey(password);
    const sealed = await seal(vk.key, "old data");
    assert.equal(await open(vk.key, sealed, "payload"), "old data");
    const legacyBytes = await (async () => {
        // Re-seal with the legacy AAD through the low-level primitive exposed here.
        const iv = new Uint8Array(12).fill(7);
        const ct = new Uint8Array(await crypto.subtle.encrypt(
            {name: "AES-GCM", iv, additionalData: new TextEncoder().encode("siyuan-vault:v1")}, vk.key, new Uint8Array([4, 5, 6]),
        ));
        const out = new Uint8Array(12 + ct.length);
        out.set(iv);
        out.set(ct, 12);
        return out;
    })();
    assert.deepEqual([...await openBytes(vk.key, legacyBytes)], [4, 5, 6]);
});

test("binary attachment round-trip", async () => {
    const {vk} = await createKey(password);
    const data = new Uint8Array([0, 1, 2, 250, 251, 252]);
    const sealed = await sealBytes(vk.key, data);
    assert.deepEqual([...await openBytes(vk.key, sealed)], [...data]);
});

test("content key sealing and RSA wrapping", async () => {
    const {vk} = await createKey(password);
    const {raw} = await newDek();
    assert.deepEqual([...await openDekRaw(vk.key, await sealDek(vk.key, raw))], [...raw]);
    assert.ok(await openDek(vk.key, await sealDek(vk.key, raw)));
    const kp = await newNotebookKeyPair(vk.key);
    assert.ok(await verifyKeyPair(kp.pub, kp.privateKey));
    const priv = await openPrivateKey(vk.key, kp.priv);
    assert.ok(await unwrapNotebookDek(priv, await wrapDekForNotebook(kp.pub, raw)));
    assert.equal(await pubFingerprint(kp.pub), kp.pubHash);
    const resealed = await resealPrivateKey(vk.key, vk.key, kp.priv);
    assert.ok(await openPrivateKey(vk.key, resealed));
});
