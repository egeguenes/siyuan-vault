/**
 * Builds the plugin into dist/ — copy that folder to
 * <workspace>/data/plugins/siyuan-vault (or run `npm run install-plugin -- <workspace>`).
 */
const esbuild = require("esbuild");
const fs = require("fs");
const path = require("path");

const out = path.join(__dirname, "dist");
fs.rmSync(out, {recursive: true, force: true});
fs.mkdirSync(out, {recursive: true});

esbuild.buildSync({
    entryPoints: [path.join(__dirname, "src/index.ts")],
    bundle: true,
    format: "cjs",
    platform: "browser",
    target: "es2020",
    external: ["siyuan"],
    outfile: path.join(out, "index.js"),
    legalComments: "none",
});

fs.copyFileSync(path.join(__dirname, "src/index.css"), path.join(out, "index.css"));
for (const f of ["plugin.json", "README.md"]) fs.copyFileSync(path.join(__dirname, f), path.join(out, f));

const target = process.argv[2];
if (target) {
    const dest = path.join(target, "data", "plugins", "siyuan-vault");
    fs.mkdirSync(dest, {recursive: true});
    for (const f of fs.readdirSync(out)) fs.copyFileSync(path.join(out, f), path.join(dest, f));
    console.log("Installed to", dest);
}
console.log("Built", out);
