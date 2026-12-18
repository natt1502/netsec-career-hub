import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const HUB_ROOT = path.resolve(__dirname, '..');
const CRATE_DIR = path.join(HUB_ROOT, 'crates', 'netsec-wasm');
const MANIFEST_PATH = path.join(CRATE_DIR, 'Cargo.toml');
const WASM_OUT_SRC = path.join(
  CRATE_DIR,
  'target',
  'wasm32-unknown-unknown',
  'release',
  'netsec_wasm.wasm',
);
const WASM_OUT_DEST = path.join(HUB_ROOT, 'public', 'wasm', 'netsec_wasm.wasm');

const userProfile = process.env.USERPROFILE || '';
const cargoBin = path.join(userProfile, '.cargo', 'bin');
const env = {
  ...process.env,
  PATH: cargoBin ? `${cargoBin}${path.delimiter}${process.env.PATH || ''}` : process.env.PATH,
};

execFileSync(
  'cargo',
  ['build', '--manifest-path', MANIFEST_PATH, '--target', 'wasm32-unknown-unknown', '--release'],
  { cwd: HUB_ROOT, stdio: 'inherit', env },
);

if (!fs.existsSync(WASM_OUT_SRC)) {
  throw new Error(`Missing built WASM binary at ${WASM_OUT_SRC}`);
}

fs.mkdirSync(path.dirname(WASM_OUT_DEST), { recursive: true });
fs.copyFileSync(WASM_OUT_SRC, WASM_OUT_DEST);
const sizeKb = (fs.statSync(WASM_OUT_DEST).size / 1024).toFixed(1);
console.log(`Built & copied netsec_wasm.wasm -> public/wasm/netsec_wasm.wasm (${sizeKb} KB)`);
