import { AlertTriangle, Check, Copy, ExternalLink, Printer } from 'lucide-react';
import { useState } from 'react';
import { buildCvMarkdown, buildGithubProfileReadme, buildLiveUrls } from '../lib/cvTemplates';
import { getCvPlaceholderWarnings } from '../lib/storage';
import type { CvProfile } from '../types/hub';

interface CvTabProps {
  profile: CvProfile;
  onChangeProfile: (profile: CvProfile) => void;
}

export function CvTab({ profile, onChangeProfile }: CvTabProps) {
  const [lang, setLang] = useState<'vi' | 'en'>('vi');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const origin = typeof window !== 'undefined' ? window.location.origin : 'https://netsec-career-hub.pages.dev';
  const urls = buildLiveUrls(origin, profile.githubHandle.includes('your-username') ? 'https://github.com/natt1502' : (profile.githubHandle.startsWith('http') ? profile.githubHandle : `https://${profile.githubHandle}`));
  const cvMd = buildCvMarkdown(profile, origin, lang);
  const githubMd = buildGithubProfileReadme(profile, origin);
  const placeholderWarnings = getCvPlaceholderWarnings(profile);

  const copyBlock = (key: string, text: string) => {
    void navigator.clipboard?.writeText(text);
    setCopiedKey(key);
    window.setTimeout(() => setCopiedKey((cur) => (cur === key ? null : cur)), 1500);
  };

  return (
    <div className="space-y-5">
      <div className="no-print surface-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-lg font-bold">Biểu mẫu CV Chuẩn ATS &amp; GitHub README (Tự chèn Link Sống)</h2>
            <p className="text-xs sm:text-sm" style={{ color: 'var(--muted)' }}>
              Thông tin cá nhân lưu cục bộ trên trình duyệt của bạn (<code className="font-mono-tech">localStorage</code>), tuyệt đối không gửi lên server nào.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => setLang('vi')}
              className="min-h-[42px] cursor-pointer rounded-lg border px-3.5 py-2 text-xs font-semibold"
              style={{
                backgroundColor: lang === 'vi' ? 'var(--accent-solid)' : 'var(--surface)',
                borderColor: lang === 'vi' ? 'var(--accent-solid)' : 'var(--border-strong)',
                color: lang === 'vi' ? '#FFFFFF' : 'var(--fg)',
              }}
            >
              Tiếng Việt (VI)
            </button>
            <button
              type="button"
              onClick={() => setLang('en')}
              className="min-h-[42px] cursor-pointer rounded-lg border px-3.5 py-2 text-xs font-semibold"
              style={{
                backgroundColor: lang === 'en' ? 'var(--accent-solid)' : 'var(--surface)',
                borderColor: lang === 'en' ? 'var(--accent-solid)' : 'var(--border-strong)',
                color: lang === 'en' ? '#FFFFFF' : 'var(--fg)',
              }}
            >
              English (EN)
            </button>
            <button
              type="button"
              onClick={() => window.print()}
              className="inline-flex min-h-[42px] cursor-pointer items-center gap-1.5 rounded-lg px-4 py-2 text-xs font-semibold text-white"
              style={{ backgroundColor: 'var(--accent-solid)' }}
            >
              <Printer className="h-4 w-4" />
              <span>In / Lưu CV PDF</span>
            </button>
          </div>
        </div>

        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {(
            [
              ['fullName', 'Họ và tên'],
              ['emailPlaceholder', 'Email liên hệ nộp CV'],
              ['location', 'Khu vực (VD: TP. Hồ Chí Minh)'],
              ['githubHandle', 'GitHub (github.com/...)'],
              ['linkedinHandle', 'LinkedIn (tuỳ chọn)'],
              [lang === 'vi' ? 'headlineVi' : 'headlineEn', lang === 'vi' ? 'Chức danh mục tiêu (VI)' : 'Target Headline (EN)'],
            ] as const
          ).map(([field, label]) => (
            <label key={field} className="block space-y-1 text-xs font-semibold">
              <span>{label}</span>
              <input
                value={profile[field]}
                onChange={(e) => onChangeProfile({ ...profile, [field]: e.target.value })}
                className="w-full rounded-lg border px-3 py-2 text-sm font-normal"
                style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border-strong)', color: 'var(--fg)' }}
              />
            </label>
          ))}
        </div>

        {placeholderWarnings.length > 0 && (
          <div
            className="flex items-start gap-2.5 rounded-xl border p-3.5 text-xs"
            style={{ backgroundColor: 'var(--warn-bg)', borderColor: 'var(--warn-border)', color: 'var(--warn-fg)' }}
          >
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
            <div>
              <div className="font-bold">Nhắc nhẹ trước khi xuất CV PDF:</div>
              <div>{placeholderWarnings.join(' ')}</div>
            </div>
          </div>
        )}
      </div>

      <article className="surface-card print-only-sheet p-6 sm:p-8 space-y-5">
        <header className="border-b pb-4" style={{ borderColor: 'var(--border)' }}>
          <h2 className="text-2xl font-bold">{profile.fullName}</h2>
          <p className="mt-1 text-sm font-semibold" style={{ color: 'var(--accent)' }}>
            {lang === 'vi' ? profile.headlineVi : profile.headlineEn}
          </p>
          <p className="mt-1 text-xs" style={{ color: 'var(--muted)' }}>
            {profile.location} · {profile.emailPlaceholder} · {profile.githubHandle} · {profile.linkedinHandle}
          </p>
        </header>

        <section className="space-y-1">
          <h3 className="text-xs font-bold uppercase tracking-wider" style={{ color: 'var(--muted)' }}>
            {lang === 'vi' ? 'Tóm tắt năng lực' : 'Summary'}
          </h3>
          <p className="text-sm">{lang === 'vi' ? profile.summaryVi : profile.summaryEn}</p>
        </section>

        <section className="space-y-1">
          <h3 className="text-xs font-bold uppercase tracking-wider" style={{ color: 'var(--muted)' }}>
            {lang === 'vi' ? 'Học vấn' : 'Education'}
          </h3>
          <p className="text-sm font-semibold">
            {lang === 'vi' ? profile.universityLineVi : profile.universityLineEn}
          </p>
        </section>

        <section className="space-y-3">
          <h3 className="text-xs font-bold uppercase tracking-wider" style={{ color: 'var(--muted)' }}>
            {lang === 'vi' ? 'Dự án thực chiến (kèm demo sống)' : 'Practical Projects (With Live Demos)'}
          </h3>
          <div className="space-y-3 text-sm">
            <div>
              <div className="flex flex-wrap items-center gap-2 font-bold">
                <span>PacketGuard — {lang === 'vi' ? 'Phân tích gói tin Wireshark (.pcap/.pcapng)' : 'Pure-Python PCAP/PCAPNG Analyzer'}</span>
                <a href={urls.packetGuardDemo} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-xs font-semibold" style={{ color: 'var(--accent)' }}>
                  <span>Live Demo</span>
                  <ExternalLink className="h-3 w-3 no-print" />
                </a>
                <a href={urls.packetGuardRepo} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-xs font-semibold" style={{ color: 'var(--accent)' }}>
                  <span>GitHub</span>
                  <ExternalLink className="h-3 w-3 no-print" />
                </a>
              </div>
              <p className="text-xs" style={{ color: 'var(--muted)' }}>
                {lang === 'vi'
                  ? 'Bóc tách nhị phân Ethernet/ARP/IPv4/TCP/UDP/DNS/HTTP bằng struct + ipaddress không cần Npcap; phát hiện Port Scan, SYN Flood, ARP Spoofing, HTTP Cleartext, TCP Retransmission (42/42 pytest).'
                  : 'Parsed L2–L7 frames with struct + ipaddress without Npcap; implemented 5 security/anomaly rules with XSS-safe offline HTML export (42/42 pytest passing).'}
              </p>
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2 font-bold">
                <span>LogGuard — {lang === 'vi' ? 'Điều tra nhật ký Web Nginx/Apache & Linux SSH' : 'Web & Linux SSH Log Forensics'}</span>
                <a href={urls.logGuardDemo} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-xs font-semibold" style={{ color: 'var(--accent)' }}>
                  <span>Live Demo</span>
                  <ExternalLink className="h-3 w-3 no-print" />
                </a>
                <a href={urls.logGuardRepo} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-xs font-semibold" style={{ color: 'var(--accent)' }}>
                  <span>GitHub</span>
                  <ExternalLink className="h-3 w-3 no-print" />
                </a>
              </div>
              <p className="text-xs" style={{ color: 'var(--muted)' }}>
                {lang === 'vi'
                  ? 'Chuẩn hóa log đa nguồn về UTC+7, dùng cửa sổ trượt 5 phút chống đếm trùng OpenSSH bắt Brute-force, SSH_COMPROMISE, SQLi/XSS giải mã URL 2 vòng (37/37 pytest).'
                  : 'O(N) parser normalizing Nginx/Apache and auth.log to UTC+7; 5-minute sliding window correlation for SSH_COMPROMISE, 404 Dir Scan, and double-URL-decoded SQLi/XSS (37/37 pytest passing).'}
              </p>
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2 font-bold">
                <span>NetDiag — {lang === 'vi' ? 'Chẩn đoán mạng L1–L7 & Máy tính VLSM' : 'L1–L7 Network Triage & VLSM Suite'}</span>
                <a href={urls.netDiagDemo} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-xs font-semibold" style={{ color: 'var(--accent)' }}>
                  <span>Live Demo</span>
                  <ExternalLink className="h-3 w-3 no-print" />
                </a>
                <a href={urls.netDiagRepo} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-xs font-semibold" style={{ color: 'var(--accent)' }}>
                  <span>GitHub</span>
                  <ExternalLink className="h-3 w-3 no-print" />
                </a>
              </div>
              <p className="text-xs" style={{ color: 'var(--muted)' }}>
                {lang === 'vi'
                  ? 'Cô lập lỗi LAN Gateway vs WAN/Jitter, đo DNS, kiểm tra cổng nhạy cảm (3389/445), hạn chứng chỉ SSL/TLS và chia subnet VLSM chuẩn RFC 3021 (25/25 pytest).'
                  : 'Automated Gateway vs WAN packet-loss/jitter isolation, DNS latency, TLS expiry inspection, exposed admin-port checks, and RFC 3021 VLSM allocation with strict shell=False validation (25/25 pytest).'}
              </p>
            </div>
          </div>
        </section>

        <section className="space-y-1">
          <h3 className="text-xs font-bold uppercase tracking-wider" style={{ color: 'var(--muted)' }}>
            {lang === 'vi' ? 'Kỹ năng kỹ thuật' : 'Technical Skills'}
          </h3>
          <p className="text-xs sm:text-sm">
            TCP/IP, Ethernet/VLAN, CIDR/VLSM, Wireshark, tcpdump, Linux (systemd, journalctl, ss, ip), Windows Server &amp; AD basics, Python 3.13, FastAPI, Git, Cloudflare Pages.
          </p>
        </section>
      </article>

      <div className="no-print grid gap-4 lg:grid-cols-2">
        <section className="surface-card p-5 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-bold sm:text-base">Mã Markdown CV ({lang.toUpperCase()})</h3>
            <button
              type="button"
              onClick={() => copyBlock('cv-md', cvMd)}
              className="inline-flex min-h-[38px] cursor-pointer items-center gap-1.5 rounded-lg border px-3 text-xs font-semibold"
              style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border-strong)' }}
            >
              {copiedKey === 'cv-md' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
              <span>{copiedKey === 'cv-md' ? 'Đã chép' : 'Chép CV Markdown'}</span>
            </button>
          </div>
          <pre className="font-mono-tech max-h-72 overflow-auto whitespace-pre-wrap rounded-xl border p-3 text-xs" style={{ backgroundColor: 'var(--surface-subtle)', borderColor: 'var(--border)' }}>
            {cvMd}
          </pre>
        </section>

        <section className="surface-card p-5 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-bold sm:text-base">GitHub Profile README.md (Dán lên trang chủ GitHub)</h3>
            <button
              type="button"
              onClick={() => copyBlock('gh-md', githubMd)}
              className="inline-flex min-h-[38px] cursor-pointer items-center gap-1.5 rounded-lg border px-3 text-xs font-semibold"
              style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border-strong)' }}
            >
              {copiedKey === 'gh-md' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
              <span>{copiedKey === 'gh-md' ? 'Đã chép' : 'Chép GitHub README'}</span>
            </button>
          </div>
          <pre className="font-mono-tech max-h-72 overflow-auto whitespace-pre-wrap rounded-xl border p-3 text-xs" style={{ backgroundColor: 'var(--surface-subtle)', borderColor: 'var(--border)' }}>
            {githubMd}
          </pre>
        </section>
      </div>
    </div>
  );
}
