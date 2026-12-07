import test from "node:test";
import assert from "node:assert/strict";
import {createKey, newDek, newNotebookKeyPair, toB64, validKdf, wrapDekForNotebook} from "../src/crypto.ts";
import {
    ATTR_KDF, ATTR_STATE, docStatus, inspectDoc, lockDoc, MixedContentError, openPayload, readBlob, unlockDoc,
    verifyBlobHeader, type NotePkHeader,
} from "../src/vault.ts";
import {
    addBlock, attrsOf, file, getKramdowns, newDoc, putFile, reset, setAssetOwners, setAttrs, setFailAppend,
    setFailFileRemoval, setFailRename, setFlushHook,
} from "./mock-api.ts";

const password = "a long test password";

async function noteHeader() {
    const {vk} = await createKey(password);
    const kp = await newNotebookKeyPair(vk.key);
    const {dek, raw} = await newDek();
    const header: NotePkHeader = {
        scope: "note", kdf: vk.kdf, pub: kp.pub, priv: kp.priv, pubHash: kp.pubHash,
        wk: await wrapDekForNotebook(kp.pub, raw),
    };
    return {header, dek};
}

test("lock and unlock round-trip keeps all text and state consistent", async () => {    reset();
    const doc = newDoc();
    addBlock(doc, "first block");
    addBlock(doc, "second block");
    const {header, dek} = await noteHeader();

    await lockDoc(doc, header, dek);
    const locked = await inspectDoc(doc);
    assert.ok(locked.blob);
    assert.equal(locked.otherIds.length, 0);
    assert.equal(locked.blob!.v, 2);
    assert.ok(validKdf(locked.blob!.kdf));
    assert.equal((await docStatus(doc)).state, "locked");
    assert.equal((await openPayload(locked.blob!, dek)).md, "first block\n\nsecond block");

    await unlockDoc(doc, async () => dek);
    const after = await inspectDoc(doc);
    assert.equal(after.blob, null);
    const md = Object.values(await getKramdowns(after.otherIds)).join("\n");
    assert.match(md, /first block/);
    assert.match(md, /second block/);
    assert.equal((await docStatus(doc)).state, "unlocked");
});

test("a hidden title is restored on unlock, with a retry when the kernel is busy", async () => {
    reset();
    const doc = newDoc();
    addBlock(doc, "secret text");
    await setAttrs(doc, {title: "Real title"});
    const {header, dek} = await noteHeader();

    await lockDoc(doc, header, dek, {hideTitle: true});
    assert.equal(attrsOf(doc).title, "🔒 Locked note", "the real title must be hidden while locked");

    // One flaky rename (kernel busy right after our block writes): the retry must fix it.
    setFailRename(1);
    await unlockDoc(doc, async () => dek);
    assert.equal(attrsOf(doc).title, "Real title", "the real title must come back");
    assert.equal((await docStatus(doc)).state, "unlocked");
    const md = Object.values(await getKramdowns((await inspectDoc(doc)).otherIds)).join("\n");
    assert.match(md, /secret text/);
});

test("a title that cannot be restored leaves the note locked instead of losing the title", async () => {
    reset();
    const doc = newDoc();
    addBlock(doc, "secret text");
    await setAttrs(doc, {title: "Real title"});
    const {header, dek} = await noteHeader();
    await lockDoc(doc, header, dek, {hideTitle: true});
    assert.equal(attrsOf(doc).title, "🔒 Locked note");

    // Every rename attempt fails: unlock must abort, roll the appended text back and
    // leave the ciphertext (with the title inside) untouched.
    setFailRename(3);
    await assert.rejects(() => unlockDoc(doc, async () => dek), /title/);

    assert.equal((await docStatus(doc)).state, "locked", "the note must stay locked");
    assert.equal(attrsOf(doc).title, "🔒 Locked note");
    const ins = await inspectDoc(doc);
    assert.ok(ins.blob, "the ciphertext must still be there");
    assert.equal(ins.otherIds.length, 0, "the decrypted text must have been rolled back");

    // Once the kernel cooperates again the same unlock restores everything.
    setFailRename(0);
    await unlockDoc(doc, async () => dek);
    assert.equal(attrsOf(doc).title, "Real title");
    assert.equal((await docStatus(doc)).state, "unlocked");
    const md = Object.values(await getKramdowns((await inspectDoc(doc)).otherIds)).join("\n");
    assert.equal(md, "secret text", "the text must appear exactly once, not duplicated");
});

test("a failed title hiding is reported loudly instead of silently leaking it", async () => {
    reset();
    const doc = newDoc();
    addBlock(doc, "secret text");
    await setAttrs(doc, {title: "Real title"});
    const {header, dek} = await noteHeader();

    setFailRename(3);
    await assert.rejects(() => lockDoc(doc, header, dek, {hideTitle: true}), /could not be hidden/);

    // The content is encrypted and marked locked; the real title stays visible.
    assert.equal((await docStatus(doc)).state, "locked");
    assert.equal(attrsOf(doc).title, "Real title");
    const ins = await inspectDoc(doc);
    assert.ok(ins.blob);
    assert.equal(ins.otherIds.length, 0);
});

test("a doc with existing ciphertext keeps its original header", async () => {
    reset();
    const doc = newDoc();
    addBlock(doc, "secret text");
    const {header, dek} = await noteHeader();
    await lockDoc(doc, header, dek);
    const otherKdf = (await createKey("another password")).vk.kdf;

    // Caller brings a fresh header with the same public key but a different kdf/DEK.
    await lockDoc(doc, {...header, kdf: otherKdf}, await newDek().then((d) => d.dek));
    const found = await readBlob(doc);
    assert.ok(found);
    assert.equal(found.blob.kdf.salt, header.kdf.salt, "the original header must win");
    assert.equal((await openPayload(found.blob, dek)).md, "secret text");
});

test("mixed plain text and ciphertext is rejected, not marked locked", async () => {
    reset();
    const doc = newDoc();
    addBlock(doc, "secret text");
    const {header, dek} = await noteHeader();
    await lockDoc(doc, header, dek);
    addBlock(doc, "late edit");
    await assert.rejects(lockDoc(doc, header, dek), MixedContentError);
    assert.equal((await docStatus(doc)).state, "locked"); // unchanged by the failed call
});

test("a swapped public key is detected before wrapping a content key", async () => {
    reset();
    const doc = newDoc();
    addBlock(doc, "secret text");
    const {header, dek} = await noteHeader();
    await lockDoc(doc, header, dek);
    const found = (await readBlob(doc))!;
    await verifyBlobHeader(found.blob);
    await assert.rejects(verifyBlobHeader({...found.blob, pubHash: toB64(new Uint8Array(32))} as any), /fingerprint/);
    void dek;
});

test("hostile kdf attributes are ignored", async () => {
    reset();
    const doc = newDoc();
    const {vk} = await createKey(password);
    await setAttrs(doc, {[ATTR_KDF]: JSON.stringify({...vk.kdf, iter: 9_000_000_000}), [ATTR_STATE]: "locked"});
    assert.equal((await docStatus(doc)).kdf, null);
    assert.equal((await docStatus(doc)).state, "locked");
});

test("attachment deletion failure is reported and the doc stays locked", async () => {
    reset();
    const doc = newDoc();
    addBlock(doc, "![pic](assets/test.png)");
    await putFile("/data/assets/test.png", new Uint8Array([1, 2, 3]));
    setAssetOwners("assets/test.png", [doc]);
    setFailFileRemoval(true);
    const {header, dek} = await noteHeader();
    await assert.rejects(lockDoc(doc, header, dek, {encryptAssets: true}), /plaintext copy remains/);
    assert.equal(attrsOf(doc)[ATTR_STATE], "locked");
    assert.ok(file("/data/assets/test.png"), "the plaintext file is still there to be cleaned up");
    setFailFileRemoval(false);
});

test("edits arriving while locking are folded into the ciphertext", async () => {
    reset();
    const doc = newDoc();
    addBlock(doc, "original");
    const {header, dek} = await noteHeader();
    let flushes = 0;
    setFlushHook(() => {
        if (++flushes === 2) {
            setFlushHook(null);
            addBlock(doc, "arrived late");
        }
    });
    await lockDoc(doc, header, dek);
    const found = (await readBlob(doc))!;
    assert.match((await openPayload(found.blob, dek)).md, /arrived late/);
    assert.equal((await inspectDoc(doc)).otherIds.length, 0);
});

test("unlock keeps the ciphertext when the decrypted write was lost", async () => {
    reset();
    const doc = newDoc();
    addBlock(doc, "secret text");
    const {header, dek} = await noteHeader();
    await lockDoc(doc, header, dek);

    setFailAppend(true); // the kernel acknowledged the append but persisted nothing
    await assert.rejects(unlockDoc(doc, async () => dek), /left locked/);
    const ins = await inspectDoc(doc);
    assert.ok(ins.blob, "the only sealed copy must not have been deleted");
    assert.equal(ins.otherIds.length, 0, "no plain text may be left beside it");
    assert.equal((await docStatus(doc)).state, "locked");

    setFailAppend(false);
    await unlockDoc(doc, async () => dek);
    assert.equal((await docStatus(doc)).state, "unlocked");
    const after = await inspectDoc(doc);
    const md = Object.values(await getKramdowns(after.otherIds)).join("\n");
    assert.match(md, /secret text/);
});
