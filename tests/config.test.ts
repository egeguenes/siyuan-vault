import test from "node:test";
import assert from "node:assert/strict";
import {sanitizeConfig} from "../src/config.ts";
import {createKey, validSealed} from "../src/crypto.ts";
import type {Config} from "../src/index.ts";

const base: Config = {
    autoLockMinutes: 10, lockOnHide: false, relockOnStartup: true, defaultUnlock: "view", autoEncrypt: true,
    hideTitles: false, encryptAssets: false, recoveryKeys: true, cascadeRemove: false, notebooks: {},
};

const BOX = "20240101000000-aaaaaaa";
const DOC = "20240101000001-bbbbbbb";

test("garbage input keeps safe defaults", () => {
    assert.deepEqual(sanitizeConfig(null, base), base);
    assert.deepEqual(sanitizeConfig("broken", base), base);
    const out = sanitizeConfig({autoLockMinutes: "abc", defaultUnlock: "delete-everything", hideTitles: 1}, base);
    assert.equal(out.autoLockMinutes, 10);
    assert.equal(out.defaultUnlock, "view");
    assert.equal(out.hideTitles, false);
});

test("numbers are clamped and booleans are typed", () => {
    const out = sanitizeConfig({autoLockMinutes: 100000, lockOnHide: true, cascadeRemove: "yes"}, base);
    assert.equal(out.autoLockMinutes, 1440);
    assert.equal(out.lockOnHide, true);
    assert.equal(out.cascadeRemove, false);
    assert.equal(sanitizeConfig({relockOnStartup: false}, base).relockOnStartup, false);
    assert.equal(sanitizeConfig({relockOnStartup: "no"}, base).relockOnStartup, true);
});

test("broken notebook and master records are dropped, valid ones kept", async () => {
    const {vk} = await createKey("a long password");
    const out = sanitizeConfig({
        master: {kdf: {salt: "x", iter: 1}},
        notebooks: {
            [BOX]: {kdf: {salt: "x", iter: 1}, locked: true},
            badbox: {kdf: vk.kdf, locked: true},
            "20240101000002-ccccccc": {kdf: vk.kdf, locked: false, pub: "pub", priv: vk.kdf.check, pubHash: "hash"},
        },
    }, base);
    assert.equal(out.master, undefined);
    assert.deepEqual(out.notebooks[BOX], undefined);
    assert.equal(out.notebooks.badbox, undefined);
    assert.equal(out.notebooks["20240101000002-ccccccc"].locked, false);
    assert.equal(out.notebooks["20240101000002-ccccccc"].pub, "pub");
    assert.ok(validSealed(out.notebooks["20240101000002-ccccccc"].priv));

    const good = sanitizeConfig({master: {kdf: vk.kdf}}, base);
    assert.equal(good.master?.kdf.salt, vk.kdf.salt);
});

test("rekey journal only accepts valid keys and ids", async () => {
    const {vk} = await createKey("a long password");
    const journal = {kind: "master", oldKdf: vk.kdf, newKdf: vk.kdf, ids: [DOC, "garbage"]};
    assert.deepEqual(sanitizeConfig({pendingRekey: journal}, base).pendingRekey?.ids, [DOC]);
    assert.equal(sanitizeConfig({pendingRekey: {...journal, newKdf: {salt: "x"}}}, base).pendingRekey, undefined);
});
