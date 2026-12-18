import type { CvProfile } from '../types/hub';

export function buildLiveUrls(origin: string, githubBase = 'https://github.com/natt1502'): {
  hubUrl: string;
  packetGuardDemo: string;
  logGuardDemo: string;
  netDiagDemo: string;
  hubRepo: string;
  packetGuardRepo: string;
  logGuardRepo: string;
  netDiagRepo: string;
} {
  const cleanOrigin = origin.replace(/\/+$/, '');
  const cleanGh = githubBase.replace(/\/+$/, '');
  return {
    hubUrl: cleanOrigin,
    packetGuardDemo: `${cleanOrigin}/demos/packet-guard.html`,
    logGuardDemo: `${cleanOrigin}/demos/log-guard.html`,
    netDiagDemo: `${cleanOrigin}/demos/net-diag.html`,
    hubRepo: `${cleanGh}/netsec-career-hub`,
    packetGuardRepo: `${cleanGh}/packet-guard`,
    logGuardRepo: `${cleanGh}/log-guard`,
    netDiagRepo: `${cleanGh}/net-diag`,
  };
}

function resolveGithubBase(githubHandle: string): string {
  const trimmed = githubHandle.trim().replace(/\/+$/, '');
  if (!trimmed || trimmed.includes('your-username')) {
    return 'https://github.com/natt1502';
  }
  return trimmed.startsWith('http') ? trimmed : `https://${trimmed}`;
}

export function buildGithubProfileReadme(profile: CvProfile, origin: string): string {
  const urls = buildLiveUrls(origin, resolveGithubBase(profile.githubHandle));
  return [
    `# ${profile.fullName} — Computer Networks & Cybersecurity Portfolio`,
    '',
    `> ${profile.headlineEn} | ${profile.universityLineEn}`,
    '',
    `🌐 **Live Portfolio & Rust WASM Workbench:** [${urls.hubUrl}](${urls.hubUrl})`,
    `📦 **Hub Repository:** [${urls.hubRepo}](${urls.hubRepo})`,
    '',
    '## Core Practical Projects (Zero-Cost Static Demos Live)',
    '',
    `1. **PacketGuard** — Pure-Python \`.pcap\` / \`.pcapng\` Binary Dissector ([Source](${urls.packetGuardRepo}))`,
    '   - Detects TCP SYN Port Scan, SYN Flood, ARP Spoofing, HTTP Cleartext Credentials, and TCP Retransmission/RST spikes.',
    `   - Live Demo Report: [PacketGuard Sample Report](${urls.packetGuardDemo}) | 42/42 pytest passing`,
    `2. **LogGuard** — Nginx/Apache & Linux SSH Log Forensics Tool ([Source](${urls.logGuardRepo}))`,
    '   - 5-minute sliding window correlation (`SSH_BRUTE_FORCE`, `SSH_COMPROMISE`, double URL-decoded SQLi/XSS/Path Traversal, 404 Dir Scan, Off-hours UTC+7 login).',
    `   - Live Demo Report: [LogGuard Sample Report](${urls.logGuardDemo}) | 37/37 pytest passing`,
    `3. **NetDiag** — L1–L7 Network Triage, TLS Expiry Checker & VLSM Calculator ([Source](${urls.netDiagRepo}))`,
    '   - Isolates LAN Gateway vs WAN packet loss/jitter, measures DNS & TLS expiration, scans sensitive exposed ports safely (`shell=False`).',
    `   - Live Demo Report: [NetDiag Sample Report](${urls.netDiagDemo}) | 25/25 pytest passing`,
    '',
    '## Technical Focus',
    '- **Protocols & OS:** TCP/IP, Ethernet/VLAN, ARP, DNS, HTTP/TLS, Windows Server/AD, Linux (`ip`, `ss`, `tcpdump`, `systemd`, `journalctl`).',
    '- **Automation & Verification:** Python 3.13, Rust (WebAssembly), TypeScript, FastAPI, Pytest, Vitest, GitHub Actions CI, Cloudflare Pages.',
    '',
  ].join('\n');
}

export function buildCvMarkdown(profile: CvProfile, origin: string, lang: 'vi' | 'en'): string {
  const urls = buildLiveUrls(origin, resolveGithubBase(profile.githubHandle));
  if (lang === 'en') {
    return [
      `# ${profile.fullName}`,
      `${profile.headlineEn}`,
      `${profile.location} · ${profile.emailPlaceholder} · ${profile.githubHandle} · ${profile.linkedinHandle}`,
      '',
      '## SUMMARY',
      profile.summaryEn,
      '',
      '## EDUCATION',
      `- **${profile.universityLineEn}**`,
      '',
      '## PRACTICAL NETWORK & SOC PROJECTS',
      `- **NetSec Career Hub (Rust WebAssembly + React)** — [Live App](${urls.hubUrl}) · [GitHub](${urls.hubRepo})`,
      '  - Compiled Rust (`wasm32-unknown-unknown`) into the browser for zero-server `.pcap`/`.pcapng` and server log triage.',
      `- **PacketGuard (Python PCAP/PCAPNG Analyzer)** — [Live Demo](${urls.packetGuardDemo}) · [GitHub](${urls.packetGuardRepo})`,
      '  - Implemented binary `.pcap`/`.pcapng` frame parsing (`struct` + `ipaddress`, L2–L7) without external Npcap dependencies.',
      '  - Engineered 5 behavioral detection rules (`PORT_SCAN`, `SYN_FLOOD`, `ARP_SPOOF`, `HTTP_CLEARTEXT`, `TCP_ANOMALY`); verified by 42 unit/API tests.',
      `- **LogGuard (Web & Linux SSH Log Triage)** — [Live Demo](${urls.logGuardDemo}) · [GitHub](${urls.logGuardRepo})`,
      '  - Built O(N) linear parser normalizing Nginx/Apache and Linux `auth.log` to UTC+7; implemented 5-minute sliding window & SSH compromise correlation (`37/37` pytest).',
      `- **NetDiag (L1–L7 Diagnostics & VLSM Suite)** — [Live Demo](${urls.netDiagDemo}) · [GitHub](${urls.netDiagRepo})`,
      '  - Automated Gateway/WAN Ping+Jitter, DNS latency, TCP port exposure checks, SSL/TLS expiry inspection, and RFC 3021-aware VLSM planning (`25/25` pytest).',
      '',
      '## TECHNICAL SKILLS',
      '- **Networking & Security:** TCP/IP, CIDR/VLSM, VLAN/STP, OSPF, Wireshark, tcpdump, ACL/Firewall triage, OWASP Top 10 log indicators.',
      '- **Systems & Tooling:** Windows 10/11 & AD basics, Ubuntu Linux (`systemd`, `journalctl`, `ss`, `ip`), Python 3.13, Rust/WASM, FastAPI, Git, Cloudflare Pages.',
      '',
    ].join('\n');
  }

  return [
    `# ${profile.fullName}`,
    `${profile.headlineVi}`,
    `${profile.location} · ${profile.emailPlaceholder} · ${profile.githubHandle} · ${profile.linkedinHandle}`,
    '',
    '## MỤC TIÊU NGHỀ NGHIỆP',
    profile.summaryVi,
    '',
    '## HỌC VẤN',
    `- **${profile.universityLineVi}**`,
    '',
    '## DỰ ÁN THỰC CHIẾN (KÈM DEMO SỐNG & GITHUB)',
    `- **NetSec Career Hub (Rust WebAssembly + React)** — [Web Live](${urls.hubUrl}) · [GitHub](${urls.hubRepo})`,
    '  - Biên dịch lõi Rust (`wasm32-unknown-unknown`) chạy trực tiếp trên trình duyệt để soi `.pcap`/`.log` 0đ server.',
    `- **PacketGuard (Phân tích gói tin Wireshark \`.pcap\`/\`.pcapng\`)** — [Xem Demo](${urls.packetGuardDemo}) · [GitHub](${urls.packetGuardRepo})`,
    '  - Bóc tách nhị phân L2–L7 bằng Python thuần (`struct` + `ipaddress`), không lệ thuộc driver Npcap.',
    '  - Xây dựng 5 luật phát hiện Port Scan, SYN Flood, ARP Spoofing, lộ mật khẩu HTTP cleartext, bất thường TCP (`42/42` pytest pass).',
    `- **LogGuard (Điều tra nhật ký Nginx/Apache & Linux SSH)** — [Xem Demo](${urls.logGuardDemo}) · [GitHub](${urls.logGuardRepo})`,
    '  - Chuẩn hóa log về UTC+7, dùng cửa sổ trượt 5 phút chống báo giả bắt SSH Brute-force, `SSH_COMPROMISE`, giải mã URL 2 vòng bắt SQLi/XSS (`37/37` pytest pass).',
    `- **NetDiag (Chẩn đoán mạng L1–L7 & Chia VLSM)** — [Xem Demo](${urls.netDiagDemo}) · [GitHub](${urls.netDiagRepo})`,
    '  - Cô lập lỗi Gateway vs WAN/Jitter, đo DNS, kiểm tra cổng nhạy cảm (RDP 3389/SMB 445), hạn chứng chỉ SSL/TLS (`25/25` pytest pass).',
    '',
    '## KỸ NĂNG KỸ THUẬT',
    '- **Mạng & Bảo mật:** TCP/IP, CIDR/VLSM, VLAN, ACL, Wireshark, `tcpdump`, phân tích log Web/SSH.',
    '- **Hệ thống & Lập trình:** Linux (`ip`, `ss`, `systemd`, `journalctl`), Windows Server/AD cơ bản, Python 3.13, Rust/WASM, FastAPI, Git, Cloudflare Pages.',
    '',
  ].join('\n');
}
