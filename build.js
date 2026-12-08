/**
 * Builds the plugin into dist/ — copy that folder to
 * <workspace>/data/plugins/siyuan-vault, or run:
 *   npm run build -- /path/to/workspace
 *   SIYUAN_WORKSPACE=/path/to/workspace npm run dev
 */
const esbuild = require("esbuild");
const fs = require("fs");
const path = require("path");

const root = __dirname;
const out = path.join(root, "dist");
const pkg = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));
const plugin = JSON.parse(fs.readFileSync(path.join(root, "plugin.json"), "utf8"));

if (plugin.version !== pkg.version) {
    console.warn(`plugin.json (${plugin.version}) and package.json (${pkg.version}) disagree; using package.json`);
}
plugin.version = pkg.version;

fs.rmSync(out, {recursive: true, force: true});
fs.mkdirSync(out, {recursive: true});

esbuild.buildSync({
    entryPoints: [path.join(root, "src/index.ts")],
    bundle: true,
    format: "cjs",
    platform: "browser",
    target: "es2020",
    external: ["siyuan"],
    outfile: path.join(out, "index.js"),
    legalComments: "none",
});

fs.copyFileSync(path.join(root, "src/index.css"), path.join(out, "index.css"));
fs.copyFileSync(path.join(root, "icon.png"), path.join(out, "icon.png"));
fs.copyFileSync(path.join(root, "README.md"), path.join(out, "README.md"));
fs.writeFileSync(path.join(out, "plugin.json"), JSON.stringify(plugin, null, 2) + "\n");
const i18nDir = path.join(root, "i18n");
if (fs.existsSync(i18nDir)) {
    fs.mkdirSync(path.join(out, "i18n"), {recursive: true});
    for (const f of fs.readdirSync(i18nDir)) fs.copyFileSync(path.join(i18nDir, f), path.join(out, "i18n", f));
}

const target = process.argv[2] || process.env.SIYUAN_WORKSPACE;
if (target) {
    const dest = path.join(target, "data", "plugins", "siyuan-vault");
    fs.mkdirSync(dest, {recursive: true});
    for (const f of fs.readdirSync(out, {withFileTypes: true})) {
        const src = path.join(out, f.name);
        const dst = path.join(dest, f.name);
        if (f.isDirectory()) fs.cpSync(src, dst, {recursive: true});
        else fs.copyFileSync(src, dst);
    }
    console.log("Installed to", dest);
}
console.log("Built", out);
