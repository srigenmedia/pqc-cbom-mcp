import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const distDir = path.join(__dirname, 'dist');
fs.mkdirSync(distDir, { recursive: true });

const bundlePath = path.join(distDir, 'app.bundle.js');
const cmd = process.platform === 'win32' ? 'npx.cmd' : 'npx';
execFileSync(
  cmd,
  [
    '--no-install',
    'esbuild',
    'src/app.ts',
    '--bundle',
    '--format=iife',
    '--target=es2022',
    '--minify',
    '--outfile=dist/app.bundle.js',
  ],
  { cwd: __dirname, stdio: 'inherit', shell: process.platform === 'win32' },
);

const css = fs.readFileSync(path.join(__dirname, 'src', 'styles.css'), 'utf8');
const js = fs.readFileSync(bundlePath, 'utf8').replace(/<\/script>/gi, '<\\/script>');

const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>PQC CBOM Auditor</title>
<style>
${css}
</style>
</head>
<body>
<div id="app"></div>
<script>
${js}
</script>
</body>
</html>
`;

const outHtml = path.join(distDir, 'app.html');
fs.writeFileSync(outHtml, html, { encoding: 'utf8' });
console.log(`Built ${outHtml} (${Buffer.byteLength(html, 'utf8')} bytes)`);
