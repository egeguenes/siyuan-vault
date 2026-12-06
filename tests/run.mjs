/**
 * Minimal test runner: bundle the TypeScript tests with esbuild (already a dev
 * dependency) and run them with Node's built-in test runner. No extra test
 * framework, no compiled artifacts left in the repo.
 */
import {build} from "esbuild";
import {mkdtemp, rm} from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import {pathToFileURL} from "node:url";

const root = path.resolve(import.meta.dirname, "..");
const tmp = await mkdtemp(path.join(os.tmpdir(), "siyuan-vault-tests-"));

const mockApi = {
    name: "mock-siyuan-api",
    setup(b) {
        b.onResolve({filter: /^\.\/api$/}, (args) =>
            args.importer.includes(`${path.sep}src${path.sep}`) ? {path: path.join(root, "tests/mock-api.ts")} : undefined,
        );
        b.onResolve({filter: /^\.\/dialogs$/}, (args) =>
            args.importer.includes(`${path.sep}src${path.sep}`) ? {path: path.join(root, "tests/dialogs-stub.ts")} : undefined,
        );
        b.onResolve({filter: /^siyuan$/}, () => ({path: path.join(root, "tests/siyuan-stub.ts")}));
    },
};

try {
    for (const entry of ["tests/crypto.test.ts", "tests/config.test.ts", "tests/vault.test.ts", "tests/plugin.test.ts"]) {
        const outfile = path.join(tmp, path.basename(entry, ".ts") + ".mjs");
        await build({
            entryPoints: [path.join(root, entry)],
            outfile,
            bundle: true,
            format: "esm",
            platform: "node",
            target: "node20",
            plugins: [mockApi],
            logLevel: "warning",
        });
        await import(pathToFileURL(outfile).href);
    }
} finally {
    await rm(tmp, {recursive: true, force: true});
}
