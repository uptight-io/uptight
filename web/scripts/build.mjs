// Builds uptight-web's browser assets into public/dist/: the app's two
// themes, the public status page's two themes, the main.js bundle and the
// logo.
import * as esbuild from 'esbuild';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

process.chdir(path.join(path.dirname(fileURLToPath(import.meta.url)), '..'));

const DIST = 'public/dist';
const CSS = 'assets/css';

fs.rmSync(DIST, { recursive: true, force: true });
fs.mkdirSync(DIST, { recursive: true });

// Each stylesheet is a theme's colours followed by the shared rules; the
// status page adds its own.
const sheets = {
  'uptight.css': ['theme.light.css', 'base.css'],
  'uptight.dark.css': ['theme.dark.css', 'base.css'],
  'status.css': ['theme.light.css', 'base.css', 'status.css'],
  'status.dark.css': ['theme.dark.css', 'base.css', 'status.css'],
};
for (const [out, parts] of Object.entries(sheets)) {
  const css = parts.map(f => fs.readFileSync(path.join(CSS, f), 'utf8')).join('\n');
  const { code } = await esbuild.transform(css, { loader: 'css', minify: true });
  fs.writeFileSync(path.join(DIST, out), code);
}

await esbuild.build({
  entryPoints: ['assets/js/main.js'], bundle: true, format: 'esm', platform: 'browser', minify: true,
  outfile: path.join(DIST, 'main.js'),
});

// The logo: the browser tab icon and the mark in the header.
fs.copyFileSync('assets/img/favicon.svg', path.join(DIST, 'favicon.svg'));
