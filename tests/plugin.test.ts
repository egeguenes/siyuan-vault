import "./globals.ts";
import test from "node:test";
import assert from "node:assert/strict";
import VaultPlugin from "../src/index.ts";
import {
    createKey, newDek, newNotebookKeyPair, openPrivateKey, toB64, unlockKey, unwrapNotebookDek,
    wrapDekForNotebook as wrap,
} from "../src/crypto.ts";
import {docStatus, inspectDoc, lockDoc, openPayload, readBlob, unlockDoc, type NotePkHeader} from "../src/vault.ts";
import {buildSettings} from "../src/settings.ts";
import {
    addBlock, DEFAULT_BOX, failAttrsOnceFor, newDoc, reset, setSqlHandler,
} from "./mock-api.ts";
import {setNextNewPassword, setNextRecoveryKey} from "./dialogs-stub.ts";
import {editors, messages} from "./siyuan-stub.ts";

const password = "a long test password";

async function protectedNote(md = "secret text") {
    const doc = newDoc();
    addBlock(doc, md);
    const {vk} = await createKey(password, true);
    const kp = await newNotebookKeyPair(vk.key);
    const {dek, raw} = await newDek();
    const header: NotePkHeader = {scope: "note", kdf: vk.kdf, pub: kp.pub, priv: kp.priv, pubHash: kp.pubHash,
        wk: await wrap(kp.pub, raw)};
    await lockDoc(doc, header, dek);
    return {doc, vk, kp, dek, header,
        relock: {kdf: vk.kdf, pub: kp.pub, priv: kp.priv, pubHash: kp.pubHash}};
}
const markUnlocked = (plugin: VaultPlugin, doc: string) =>
    (plugin as any).mark(doc, {scope: "note", state: "unlocked"});

const quiet = async (fn: () => Promise<void>) => {
    const original = console.error;
    console.error = () => {};
    try { await fn(); } finally { console.error = original; }
};

test("lockAll re-locks an unlocked note without asking for a password", async () => {
    reset(); messages.length = 0;
    const {doc, vk, kp, dek, relock} = await protectedNote();
    await unlockDoc(doc, async () => dek, async () => relock);
    assert.equal((await docStatus(doc)).state, "unlocked");
    const plugin = new VaultPlugin({} as any);
    markUnlocked(plugin, doc);

    await plugin.lockAll("manual");

    const st = await docStatus(doc);
    assert.equal(st.state, "locked");
    assert.equal(st.kdf?.salt, vk.kdf.salt);
    const ins = await inspectDoc(doc);
    assert.ok(ins.blob);
    assert.equal(ins.otherIds.length, 0);
    // A fresh DEK was wrapped to the relock public key; recover it with the password key.
    const originalKey = await unlockKey(password, vk.kdf);
    assert.ok(originalKey);
    const freshDek = await unwrapNotebookDek(await openPrivateKey(originalKey!.key, kp.priv), (ins.blob as any).wk);
    assert.equal(await openPayload(ins.blob!, freshDek).then((p) => p.md), "secret text");
});

test("lockAll refuses a legacy unlocked note that has no relock key", async () => {
    reset(); messages.length = 0;
    const {doc, dek} = await protectedNote();
    await unlockDoc(doc, async () => dek); // no relock info
    const plugin = new VaultPlugin({} as any);
    markUnlocked(plugin, doc);

    await plugin.lockAll("manual");

    assert.equal((await docStatus(doc)).state, "unlocked");
    assert.match(messages.map((m) => m.text).join("\n"), /need their password once/);
});

test("lockAll survives a tampered relock fingerprint without corrupting the note", async () => {
    reset(); messages.length = 0;
    const {doc, dek, relock} = await protectedNote();
    await unlockDoc(doc, async () => dek, async () => ({...relock, pubHash: toB64(new Uint8Array(32))}));
    const plugin = new VaultPlugin({} as any);
    markUnlocked(plugin, doc);

    await quiet(() => plugin.lockAll("manual"));

    assert.equal((await docStatus(doc)).state, "unlocked");
    const found = await readBlob(doc);
    assert.equal(found, null, "ciphertext must not be replaced by a key we could not verify");
});

test("by default a restart re-locks notes that were left unlocked", async () => {
    reset(); messages.length = 0;
    const {doc, dek, relock} = await protectedNote();
    await unlockDoc(doc, async () => dek, async () => relock);
    const plugin = new VaultPlugin({} as any);
    markUnlocked(plugin, doc);

    await plugin.lockAll("startup");

    assert.equal((await docStatus(doc)).state, "locked");
});

test("the unlocked state persists across a restart when re-locking on startup is off", async () => {
    reset(); messages.length = 0;
    const {doc, dek, relock} = await protectedNote();
    await unlockDoc(doc, async () => dek, async () => relock);
    const plugin = new VaultPlugin({} as any);
    markUnlocked(plugin, doc);
    plugin.config.relockOnStartup = false;

    await plugin.lockAll("startup");
    assert.equal((await docStatus(doc)).state, "unlocked", "a start must not re-lock it");

    await plugin.lockAll("unload");
    assert.equal((await docStatus(doc)).state, "unlocked", "a shutdown must not re-lock it either");

    // Locking by hand still works and is not affected by the setting.
    await plugin.lockAll("manual");
    assert.equal((await docStatus(doc)).state, "locked");
});

test("lockAll folds edits made after unlocking into the new ciphertext", async () => {    reset(); messages.length = 0;
    const {doc, vk, dek, relock} = await protectedNote();
    await unlockDoc(doc, async () => dek, async () => relock);
    addBlock(doc, "late plain text");
    const plugin = new VaultPlugin({} as any);
    markUnlocked(plugin, doc);

    await quiet(() => plugin.lockAll("manual"));

    assert.equal((await docStatus(doc)).state, "locked");
    const ins = await inspectDoc(doc);
    assert.equal(ins.otherIds.length, 0, "no plain text may be left beside the ciphertext");
    // The new DEK is under the relock key, so recover it with the password key.
    const key = await unlockKey(password, vk.kdf);
    const freshDek = await unwrapNotebookDek(await openPrivateKey(key!.key, relock.priv), (ins.blob as any).wk);
    assert.match((await openPayload(ins.blob!, freshDek)).md, /late plain text/);
});

test("a half-written master rekey is rolled back and the old master is kept", async () => {
    reset(); messages.length = 0;
    const {vk} = await createKey(password, true);
    const first = await protectedNote("first");
    const second = await protectedNote("second");
    // Rebuild both notes under the shared master key.
    for (const n of [first, second]) {
        await unlockDoc(n.doc, async () => (n as any).dek);
        const kp = await newNotebookKeyPair(vk.key);
        const {dek, raw} = await newDek();
        const header: NotePkHeader = {scope: "note", kdf: vk.kdf, pub: kp.pub, priv: kp.priv, pubHash: kp.pubHash,
            wk: await wrap(kp.pub, raw)};
        await lockDoc(n.doc, header, dek);
        n.relock = {kdf: vk.kdf, pub: kp.pub, priv: kp.priv, pubHash: kp.pubHash};
        (n as any).dek = dek;
    }
    setSqlHandler((stmt) => stmt.includes("'custom-vault-kdf'")
        ? [{block_id: first.doc}, {block_id: second.doc}] : []);
    failAttrsOnceFor(second.doc);
    setNextNewPassword({password: "a different long password", useMaster: false, recovery: false});
    const plugin = new VaultPlugin({} as any);
    plugin.config.master = {kdf: vk.kdf};

    await quiet(() => plugin.changeMaster(vk));

    assert.equal(plugin.config.master?.kdf.salt, vk.kdf.salt, "config must keep the old master");
    assert.equal((await docStatus(first.doc)).kdf?.salt, vk.kdf.salt);
    assert.equal((await docStatus(second.doc)).kdf?.salt, vk.kdf.salt);
    const found = await readBlob(first.doc);
    assert.ok(found);
    assert.match(messages.map((m) => m.text).join("\n"), /restored to the old password/);
    void DEFAULT_BOX;
});

test("recovery key replaces a forgotten password without exposing plaintext", async () => {
    reset(); messages.length = 0;
    const doc = newDoc();
    addBlock(doc, "recovered content");
    const {vk, recoveryKey} = await createKey(password, true);
    const kp = await newNotebookKeyPair(vk.key);
    const {dek, raw} = await newDek();
    await lockDoc(doc, {scope: "note", kdf: vk.kdf, pub: kp.pub, priv: kp.priv, pubHash: kp.pubHash,
        wk: await wrap(kp.pub, raw)}, dek);
    assert.ok(recoveryKey);

    setNextRecoveryKey(recoveryKey!);
    setNextNewPassword({password: "a brand new long password", useMaster: false, recovery: false});
    const plugin = new VaultPlugin({} as any);
    await plugin.recover({kind: "note", docId: doc});

    const st = await docStatus(doc);
    assert.equal(st.state, "locked");
    assert.notEqual(st.kdf?.salt, vk.kdf.salt, "the password key must have changed");
    assert.ok(await unlockKey("a brand new long password", st.kdf!), "new password must open the note");
    assert.equal(await unlockKey(password, st.kdf!), null, "old password must no longer work");
    const found = await readBlob(doc);
    assert.ok(found);
    assert.match(await openPayload(found.blob, await (async () => {
        const key = await unlockKey("a brand new long password", st.kdf!);
        return unwrapNotebookDek(await openPrivateKey(key!.key, (found.blob as any).priv), (found.blob as any).wk);
    })()).then((p) => p.md), /recovered content/);
});

test("a half-written notebook password change restores the old notebook password", async () => {
    reset(); messages.length = 0;
    const {vk} = await createKey(password, true);
    const kp = await newNotebookKeyPair(vk.key);
    const box = DEFAULT_BOX;
    const docs = [newDoc(undefined, box), newDoc(undefined, box)];
    for (const doc of docs) {
        addBlock(doc, "notebook secret");
        const {dek, raw} = await newDek();
        await lockDoc(doc, {scope: "notebook", kdf: vk.kdf, pub: kp.pub, priv: kp.priv, pubHash: kp.pubHash,
            wk: await wrap(kp.pub, raw)}, dek);
    }
    setSqlHandler((stmt) => stmt.includes("FROM blocks WHERE box") ? docs.map((id) => ({id})) : []);
    failAttrsOnceFor(docs[1]);
    setNextNewPassword({password: "a new notebook password", useMaster: false, recovery: false});
    const plugin = new VaultPlugin({} as any);
    plugin.config.notebooks[box] = {kdf: vk.kdf, pub: kp.pub, priv: kp.priv, pubHash: kp.pubHash, locked: true};

    await quiet(() => plugin.changeNotebookPassword(box, vk));

    assert.equal(plugin.config.notebooks[box].kdf.salt, vk.kdf.salt, "config keeps the old password");
    assert.equal(plugin.config.notebooks[box].pendingRekey, undefined);
    for (const doc of docs) {
        assert.equal((await docStatus(doc)).state, "locked");
        const found = await readBlob(doc);
        assert.ok(found);
        assert.equal((found.blob as any).kdf.salt, vk.kdf.salt, "note header restored to the old password");
    }
    assert.match(messages.map((m) => m.text).join("\n"), /restored to the old password/);
});

test("lockAll re-locks a whole notebook using its public key", async () => {
    reset(); messages.length = 0;
    const {vk} = await createKey(password, true);
    const kp = await newNotebookKeyPair(vk.key);
    const box = DEFAULT_BOX;
    const doc = newDoc(undefined, box);
    addBlock(doc, "notebook note");
    const {dek, raw} = await newDek();
    await lockDoc(doc, {scope: "notebook", kdf: vk.kdf, pub: kp.pub, priv: kp.priv, pubHash: kp.pubHash,
        wk: await wrap(kp.pub, raw)}, dek);
    // Decrypt with the private key sealed by the password.
    const key = await unlockKey(password, vk.kdf);
    const privKey = await openPrivateKey(key!.key, kp.priv);
    const originalDek = await unwrapNotebookDek(privKey, ((await readBlob(doc))!.blob as any).wk);
    await unlockDoc(doc, async () => originalDek);
    setSqlHandler((stmt) => stmt.includes("FROM blocks WHERE box") ? [{id: doc}] : []);

    const plugin = new VaultPlugin({} as any);
    plugin.config.notebooks[box] = {kdf: vk.kdf, pub: kp.pub, priv: kp.priv, pubHash: kp.pubHash, locked: false};
    (plugin as any).mark(doc, {scope: "notebook", state: "unlocked"});
    await plugin.lockAll("manual");

    assert.equal(plugin.config.notebooks[box].locked, true);
    assert.equal((await docStatus(doc)).state, "locked");
    const found = await readBlob(doc);
    assert.ok(found);
    assert.equal((found.blob as any).scope, "notebook");
    assert.equal((await inspectDoc(doc)).otherIds.length, 0);
});

test("sweep encrypts a new note left in a locked notebook", async () => {
    reset(); messages.length = 0;
    const {vk} = await createKey(password, true);
    const kp = await newNotebookKeyPair(vk.key);
    const box = DEFAULT_BOX;
    const doc = newDoc(undefined, box);
    addBlock(doc, "brand new note");
    setSqlHandler((stmt) => stmt.includes("type = 'd' AND box") ? [{id: doc}] : []);

    const plugin = new VaultPlugin({} as any);
    plugin.config.notebooks[box] = {kdf: vk.kdf, pub: kp.pub, priv: kp.priv, pubHash: kp.pubHash, locked: true};
    await (plugin as any).sweep();

    assert.equal((await docStatus(doc)).state, "locked");
    const found = await readBlob(doc);
    assert.ok(found);
    assert.equal((found.blob as any).scope, "notebook");
});

test("a shutdown leaves single notes in locked notebooks alone when auto-encrypt is off", async () => {
    reset(); messages.length = 0; editors.length = 0;
    const {vk} = await createKey(password, true);
    const kp = await newNotebookKeyPair(vk.key);
    const box = DEFAULT_BOX;
    const doc = newDoc(undefined, box);
    addBlock(doc, "notebook note");
    const {dek, raw} = await newDek();
    await lockDoc(doc, {scope: "notebook", kdf: vk.kdf, pub: kp.pub, priv: kp.priv, pubHash: kp.pubHash,
        wk: await wrap(kp.pub, raw)}, dek);
    await unlockDoc(doc, async () => dek); // what "Unlock this note" leaves on disk
    const plugin = new VaultPlugin({} as any);
    plugin.config.notebooks[box] = {kdf: vk.kdf, pub: kp.pub, priv: kp.priv, pubHash: kp.pubHash, locked: true};
    (plugin as any).refreshAll = () => undefined; // no real editor DOM in the test
    editors.push({protyle: {
        id: "test-editor",
        block: {rootID: doc},
        notebookId: box,
        element: {isConnected: true, style: {}, dataset: {}, querySelector: () => null, appendChild: () => {},
            classList: {add: () => {}, remove: () => {}, toggle: () => {}}},
    }});

    try {
        // With auto-encrypt on (the default) closing SiYuan still re-encrypts the open note.
        await plugin.lockAll("unload");
        assert.equal((await docStatus(doc)).state, "locked");
        // Re-encryption wrapped a fresh content key, so open it through the notebook private key.
        const openAgain = async () => {
            const blob = (await readBlob(doc))!.blob as any;
            const key = await unlockKey(password, vk.kdf);
            return unwrapNotebookDek(await openPrivateKey(key!.key, kp.priv), blob.wk);
        };
        await unlockDoc(doc, openAgain);

        // With it off, a shutdown must leave the note unlocked, just like closing the tab does.
        plugin.config.autoEncrypt = false;
        await plugin.lockAll("unload");
        assert.equal((await docStatus(doc)).state, "unlocked");

        // "Lock everything" is an explicit lock and ignores the auto-encrypt setting.
        await plugin.lockAll("manual");
        assert.equal((await docStatus(doc)).state, "locked");
    } finally {
        editors.length = 0;
    }
});

test("a damaged secret block is reported instead of crashing or prompting", async () => {
    reset(); messages.length = 0;
    const plugin = new VaultPlugin({} as any);

    // Parses as JSON but the key data is missing: must not reach the key derivation.
    await (plugin as any).revealSecret('{"v":1,"iv":"AAAAAAAAAAAA","ct":"AAAAAAAAAAAAAAAAAAAAAA"}', "Broken", null);
    assert.match(messages.map((m) => m.text).join("\n"), /damaged/);
    messages.length = 0;

    await (plugin as any).revealSecret("not json at all", "Broken", null);
    assert.match(messages.map((m) => m.text).join("\n"), /damaged/);
    assert.equal(messages.length, 1, "no password prompt may have appeared");
});

test("settings changes from a cancelled visit are not applied by a later save", async () => {
    reset(); messages.length = 0;
    const plugin = new VaultPlugin({} as any);
    const setting: any = buildSettings(plugin);

    const select = setting.items[0].createActionElement(); // "when I enter a password…"
    select.value = "edit";
    select._listeners.change();          // user changes the option…
    setting.options.destroyCallback();   // …and closes the panel without saving
    await setting.options.confirmCallback(); // a later visit saves without touching it
    assert.equal(plugin.config.defaultUnlock, "view", "the cancelled change must not leak in");

    const reopened = setting.items[0].createActionElement(); // panel reopened
    reopened.value = "edit";
    reopened._listeners.change();
    await setting.options.confirmCallback();
    assert.equal(plugin.config.defaultUnlock, "edit", "a normal change still saves");
});
