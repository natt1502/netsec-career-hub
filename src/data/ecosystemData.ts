import type { KnowledgeAppItem, ReadinessItem, ToolShowcase } from '../types/hub';

export const TOOL_SHOWCASES: ToolShowcase[] = [
  {
    id: 'packet-guard',
    name: 'PacketGuard',
    tagline: 'Kéo-thả file Wireshark (.pcap / .pcapng) để tìm quét cổng, giả mạo ARP và lộ mật khẩu',
    plainSummary: 'Kiểm tra file bắt gói tin mạng xem có ai đang dò cổng, nghe lén mạng LAN hay gửi mật khẩu HTTP dạng chữ rõ không.',
    webCapabilityLabel: 'Chạy thật trên Web (Rust WASM)',
    targetWorkbenchMode: 'analyzer',
    samplePresetId: 'pcap-attack',
    layerScope: 'L2 Ethernet/ARP · L3 IPv4/ICMP · L4 TCP/UDP · L7 DNS/HTTP',
    localPath: 'C:/Users/Phuc/.gemini/antigravity/scratch/packet-guard',
    demoPath: '/demos/packet-guard.html',
    cliExample: 'python -m packet_guard samples/02_attack_portscan_arpspoof.pcap --out report.html',
    webCommand: 'python -m packet_guard --web',
    testBadge: '42/42 pytest',
    highlights: [
      'Đọc nhị phân trực tiếp bằng struct + ipaddress (và Rust WASM trên Web), tính đúng IHL * 4 và Data Offset * 4.',
      '5 luật phát hiện thực tế: Port Scan (>=15 cổng SYN), SYN Flood, ARP Spoofing, lộ mật khẩu HTTP, TCP Retransmission/RST.',
      'Xuất báo cáo HTML tĩnh 100% offline có chống XSS.',
    ],
  },
  {
    id: 'log-guard',
    name: 'LogGuard',
    tagline: 'Soi nhật ký Web (Nginx/Apache) & Linux SSH để phát hiện Brute-force và chiếm quyền',
    plainSummary: 'Đưa file access.log hoặc auth.log vào để tìm IP đang dò mật khẩu, quét thư mục ẩn 404 hoặc chèn mã SQLi/XSS.',
    webCapabilityLabel: 'Chạy thật trên Web (Rust WASM)',
    targetWorkbenchMode: 'analyzer',
    samplePresetId: 'log-ssh',
    layerScope: 'Web Access Log · Linux auth.log · Tương quan chuỗi thời gian UTC+7',
    localPath: 'C:/Users/Phuc/.gemini/antigravity/scratch/log-guard',
    demoPath: '/demos/log-guard.html',
    cliExample: 'python -m log_guard samples/02_web_attack_sqli_xss_dirscan.log --out report.html',
    webCommand: 'python -m log_guard --web',
    testBadge: '37/37 pytest',
    highlights: [
      'Gộp đa log Web + SSH cùng trục thời gian UTC+7; chống đếm trùng OpenSSH (Invalid user + Failed password).',
      '6 luật: SSH Brute-force, SSH Compromise (Fail → Accepted), SQLi/XSS/Path Traversal (giải mã URL 2 vòng), Dir Scan 404 theo URL duy nhất, Off-hours.',
      'Phân tích tuyến tính O(N) tránh ReDoS và xuất HTML tĩnh an toàn.',
    ],
  },
  {
    id: 'net-diag',
    name: 'NetDiag',
    tagline: 'Chia dải IP (CIDR / VLSM) ngay trên Web & chẩn đoán lỗi mạng L1→L7 trên máy',
    plainSummary: 'Tính nhanh chia mạng con VLSM theo từng phòng ban ngay trên trình duyệt; bản Python trên máy đo thêm Ping/DNS/TLS.',
    webCapabilityLabel: 'VLSM trên Web · Đo mạng chạy trên máy',
    targetWorkbenchMode: 'vlsm',
    layerScope: 'Local IP/Gateway · WAN Ping/Jitter · DNS · TCP Ports · X.509 TLS · VLSM',
    localPath: 'C:/Users/Phuc/.gemini/antigravity/scratch/net-diag',
    demoPath: '/demos/net-diag.html',
    cliExample: 'python -m net_diag check 1.1.1.1 --ports 80,443,53 --out report.html',
    webCommand: 'python -m net_diag --web',
    testBadge: '25/25 pytest',
    highlights: [
      'Cô lập chính xác lỗi LAN/Gateway vs lỗi WAN/ISP kèm đo Jitter và Packet Loss (trên bản Python local do Sandbox trình duyệt).',
      'Kiểm tra hạn chứng chỉ SSL/TLS (cảnh báo <= 14 ngày) và cổng quản trị nhạy cảm đang mở (21/23/445/3389).',
      'Tích hợp tính toán CIDR/VLSM chuẩn RFC 3021 (/31) ngay trên Web.',
    ],
  },
];

export const KNOWLEDGE_APPS: KnowledgeAppItem[] = [
  {
    id: 'vlu-pathfinder',
    name: 'VLU NetSec Pathfinder',
    whenToChooseBadge: 'Mới học theo môn ở trường VLU',
    audience: 'Bám sát 100% khung CTĐT VLU K31 MMT&TTDL (126 TC)',
    summary:
      'Đi từ giải phẫu 7 tầng OSI tới từng mã học phần VLU, 3 phòng Lab vi mô chạy ngay trên trình duyệt, luyện thi 5 chế độ và kho RFC/CLI.',
    appPath: '/apps/vlu-pathfinder/',
    localPath: 'C:/Users/Phuc/.gemini/antigravity/scratch/vlu-netsec-pathfinder',
    modulesCountLabel: 'HK1–HK10 · 5 tab học tập',
  },
  {
    id: 'netsec-atlas',
    name: 'NetSec Atlas',
    whenToChooseBadge: 'Tự luyện sâu & Làm Lab BGP / SOC',
    audience: 'Lộ trình 6 chặng kỹ sư trọn đời: Foundation → Junior → Mid → Architect',
    summary:
      '30 mô-đun kỹ thuật từ dây mạng tới BGP/VXLAN-EVPN, Kernel Linux eBPF/XDP, SOC/DFIR và Pentest/AppSec, kèm mô phỏng bảng định tuyến RIB LPM & BGP.',
    appPath: '/apps/netsec-atlas/',
    localPath: 'C:/Users/Phuc/.gemini/antigravity/scratch/netsec-atlas',
    modulesCountLabel: '30 mô-đun · 4 Micro-Labs',
  },
  {
    id: 'infraops-fieldbook',
    name: 'InfraOps Fieldbook',
    whenToChooseBadge: 'Học Tiếng Anh Hạ tầng & SysAdmin',
    audience: 'Thực chiến SysAdmin / NetAdmin / Ảo hóa / Tiếng Anh Hạ tầng',
    summary:
      '5 công cụ offline (VLSM, IPv4 Bitwise SVG, trực sự cố 6 tầng), 75 thuật ngữ Tiếng Anh Hạ tầng có phát âm, 20 Error Log thật & 110 câu luyện tập.',
    appPath: '/apps/infraops-fieldbook/',
    localPath: 'C:/Users/Phuc/.gemini/antigravity/scratch/infraops-fieldbook',
    modulesCountLabel: '20 bài · 75 thuật ngữ Anh-Việt',
  },
];

export const READINESS_CHECKLIST: ReadinessItem[] = [
  { id: 'chk-pg-run', label: 'Thử soi file .pcap mẫu ngay trong Xưởng Công Cụ (Rust WASM)', category: 'Công cụ' },
  { id: 'chk-lg-run', label: 'Thử soi file .log mẫu và hiểu 6 cảnh báo tấn công Web/SSH', category: 'Công cụ' },
  { id: 'chk-nd-run', label: 'Chạy thử NetDiag Live Check tới 1.1.1.1 và bài chia VLSM', category: 'Công cụ' },
  { id: 'chk-pb-soc', label: 'Diễn tập ít nhất 2 Playbook SOC Tier 1 (SSH Compromise & Brute-force Web)', category: 'Thực hành' },
  { id: 'chk-pb-net', label: 'Diễn tập 2 Playbook Network Support (Mất mạng người dùng & Rớt gói WAN)', category: 'Thực hành' },
  { id: 'chk-inc-doc', label: 'Đẩy bằng chứng sang Phiếu Sự Cố và xuất thử 1 file báo cáo .md', category: 'Thực hành' },
  { id: 'chk-git-push', label: 'Đẩy đủ 3 repo (packet-guard, log-guard, net-diag) lên GitHub công khai', category: 'Hồ sơ CV' },
  { id: 'chk-live-url', label: 'Kiểm tra link Cloudflare Pages (*.pages.dev) mở mượt trên cả máy tính và điện thoại', category: 'Hồ sơ CV' },
  { id: 'chk-cv-pdf', label: 'Điền thông tin cá nhân & xuất CV PDF (1 trang gọn) kèm link Demo thật', category: 'Hồ sơ CV' },
  { id: 'chk-pitch-2m', label: 'Nói trôi chảy bài giới thiệu bộ 3 công cụ trong <= 2 phút không cần nhìn giấy', category: 'Phỏng vấn' },
  { id: 'chk-qa-60s', label: 'Tự test đạt tối thiểu 15/20 câu hỏi phỏng vấn chế độ bấm giờ 60 giây', category: 'Phỏng vấn' },
  { id: 'chk-vlu-review', label: 'Ôn xong các bài Micro-Lab giải phẫu gói tin & ACL trong VLU NetSec Pathfinder', category: 'Phỏng vấn' },
];
