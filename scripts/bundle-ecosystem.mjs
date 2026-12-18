import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const HUB_ROOT = path.resolve(__dirname, '..');
const SCRATCH_ROOT = path.resolve(HUB_ROOT, '..');
const PUBLIC_DIR = path.join(HUB_ROOT, 'public');

const SAFE_PASSTHROUGH_SW = `// Isolated passthrough service worker (prevents cross-app cache collision)
self.addEventListener('install', () => { self.skipWaiting(); });
self.addEventListener('activate', (event) => { event.waitUntil(self.clients.claim()); });
`;

function ensureDir(dirPath) {
  fs.mkdirSync(dirPath, { recursive: true });
}

function copyToolDemos() {
  const demosOut = path.join(PUBLIC_DIR, 'demos');
  ensureDir(demosOut);

  const sources = [
    { name: 'packet-guard.html', src: path.join(SCRATCH_ROOT, 'packet-guard', 'docs', 'demo_report.html') },
    { name: 'log-guard.html', src: path.join(SCRATCH_ROOT, 'log-guard', 'docs', 'demo_report.html') },
    { name: 'net-diag.html', src: path.join(SCRATCH_ROOT, 'net-diag', 'docs', 'demo_report.html') },
  ];

  const report = [];
  for (const item of sources) {
    if (!fs.existsSync(item.src)) {
      throw new Error(`Missing demo report: ${item.src}`);
    }
    const dest = path.join(demosOut, item.name);
    fs.copyFileSync(item.src, dest);
    const bytes = fs.statSync(dest).size;
    report.push({ target: `demos/${item.name}`, bytes });
  }
  return report;
}

function copyLiveSamples() {
  const samplesOut = path.join(PUBLIC_DIR, 'samples');
  ensureDir(samplesOut);

  const sources = [
    path.join(SCRATCH_ROOT, 'packet-guard', 'samples', '01_normal_web_dns.pcap'),
    path.join(SCRATCH_ROOT, 'packet-guard', 'samples', '02_attack_portscan_arpspoof.pcap'),
    path.join(SCRATCH_ROOT, 'packet-guard', 'samples', '03_cleartext_login_and_retransmit.pcap'),
    path.join(SCRATCH_ROOT, 'log-guard', 'samples', '01_normal_web_traffic.log'),
    path.join(SCRATCH_ROOT, 'log-guard', 'samples', '02_web_attack_sqli_xss_dirscan.log'),
    path.join(SCRATCH_ROOT, 'log-guard', 'samples', '03_ssh_bruteforce_and_offhours.log'),
  ];

  const report = [];
  for (const src of sources) {
    if (!fs.existsSync(src)) {
      throw new Error(`Missing sample file: ${src}`);
    }
    const name = path.basename(src);
    const dest = path.join(samplesOut, name);
    fs.copyFileSync(src, dest);
    report.push({ target: `samples/${name}`, bytes: fs.statSync(dest).size });
  }
  return report;
}

function normalizeSubAppOutput(outDir, slug) {
  const indexPath = path.join(outDir, 'index.html');
  if (!fs.existsSync(indexPath)) {
    throw new Error(`Sub-app ${slug} build missing index.html at ${indexPath}`);
  }

  let html = fs.readFileSync(indexPath, 'utf8');
  html = html
    .replaceAll('href="/favicon.svg"', 'href="./favicon.svg"')
    .replaceAll('href="/manifest.json"', 'href="./manifest.json"');
  fs.writeFileSync(indexPath, html, 'utf8');

  const manifestPath = path.join(outDir, 'manifest.json');
  if (fs.existsSync(manifestPath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
      parsed.start_url = './';
      parsed.scope = './';
      if (Array.isArray(parsed.icons)) {
        parsed.icons = parsed.icons.map((ic) => ({
          ...ic,
          src: typeof ic.src === 'string' ? ic.src.replace(/^\//, './') : ic.src,
        }));
      }
      fs.writeFileSync(manifestPath, JSON.stringify(parsed, null, 2), 'utf8');
    } catch {
      // Keep original manifest if unparseable
    }
  }

  const subHeaders = path.join(outDir, '_headers');
  if (fs.existsSync(subHeaders)) {
    fs.unlinkSync(subHeaders);
  }

  const swPath = path.join(outDir, 'sw.js');
  fs.writeFileSync(swPath, SAFE_PASSTHROUGH_SW, 'utf8');

  let totalBytes = 0;
  let fileCount = 0;
  const stack = [outDir];
  while (stack.length > 0) {
    const cur = stack.pop();
    for (const entry of fs.readdirSync(cur, { withFileTypes: true })) {
      const full = path.join(cur, entry.name);
      if (entry.isDirectory()) {
        stack.push(full);
      } else if (entry.isFile()) {
        fileCount += 1;
        totalBytes += fs.statSync(full).size;
      }
    }
  }
  return { target: `apps/${slug}`, files: fileCount, bytes: totalBytes };
}

function buildKnowledgeApps() {
  const apps = [
    { srcDir: 'vlu-netsec-pathfinder', slug: 'vlu-pathfinder' },
    { srcDir: 'netsec-atlas', slug: 'netsec-atlas' },
    { srcDir: 'infraops-fieldbook', slug: 'infraops-fieldbook' },
  ];

  const results = [];
  for (const app of apps) {
    const repoPath = path.join(SCRATCH_ROOT, app.srcDir);
    const viteBin = path.join(repoPath, 'node_modules', 'vite', 'bin', 'vite.js');
    if (!fs.existsSync(viteBin)) {
      throw new Error(`Missing vite binary inside ${repoPath} (expected ${viteBin})`);
    }
    const outDir = path.join(PUBLIC_DIR, 'apps', app.slug);
    fs.rmSync(outDir, { recursive: true, force: true });
    ensureDir(outDir);

    execFileSync(
      process.execPath,
      [viteBin, 'build', `--base=/apps/${app.slug}/`, `--outDir=${outDir}`, '--emptyOutDir'],
      { cwd: repoPath, stdio: 'inherit' },
    );

    results.push(normalizeSubAppOutput(outDir, app.slug));
  }
  return results;
}

const demoManifest = copyToolDemos();
const sampleManifest = copyLiveSamples();
const appManifest = buildKnowledgeApps();
console.log('\n=== Ecosystem Bundle Complete ===');
for (const d of demoManifest) {
  console.log(`- ${d.target}: ${(d.bytes / 1024).toFixed(1)} KB`);
}
for (const s of sampleManifest) {
  console.log(`- ${s.target}: ${(s.bytes / 1024).toFixed(1)} KB`);
}
for (const a of appManifest) {
  console.log(`- ${a.target}: ${a.files} files, ${(a.bytes / 1024).toFixed(1)} KB`);
}
