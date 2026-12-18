import { Calculator, Check, Copy, Cpu, Download, FileWarning } from 'lucide-react';
import { useState } from 'react';
import { buildIncidentReportMarkdown } from '../lib/incidentMarkdown';
import { allocateVlsmPlan, inspectIpv4Cidr } from '../lib/subnetMath';
import type { IncidentDraft, SamplePresetId, WorkbenchMode } from '../types/hub';
import { FileAnalyzerPanel } from './FileAnalyzerPanel';

interface WorkbenchTabProps {
  mode: WorkbenchMode;
  onChangeMode: (mode: WorkbenchMode) => void;
  initialPreset?: SamplePresetId | null;
  onPresetConsumed?: () => void;
  incidentDraft: IncidentDraft;
  onChangeIncidentDraft: (draft: IncidentDraft) => void;
}

const VLSM_PRESETS = [
  { label: 'Văn phòng 3 tầng (/24)', cidr: '192.168.10.0/24', spec: 'Nhan-Vien:60,Ky-Thuat:25,Quan-Tri:10,Camera:12' },
  { label: 'Chi nhánh nhỏ (/25)', cidr: '10.20.5.0/25', spec: 'WiFi-Khach:50,Thu-Ngan:14,Router-Link:2' },
  { label: 'Point-to-Point (/31)', cidr: '172.16.99.0/31', spec: '' },
];

const INCIDENT_PRESETS: Array<{ label: string; draft: IncidentDraft }> = [
  {
    label: 'SSH Compromise 02:14',
    draft: {
      ticketId: 'INC-2026-042',
      title: 'Nghi vấn Brute-force SSH và chiếm quyền tài khoản ops ngoài giờ',
      severity: 'P2 - Cao',
      reporter: 'LogGuard Automated Alert (auth.log)',
      affectedSystem: 'Ubuntu App Server (VLAN 20 — 10.20.20.15)',
      symptom: 'Nhiều lần đăng nhập SSH thất bại dồn dập trong 3 phút rồi xuất hiện 1 dòng Accepted password lúc 02:14 UTC+7.',
      evidenceSummary: '- LogGuard: SSH_BRUTE_FORCE + SSH_COMPROMISE + OFF_HOURS_LOGIN.\n- Source IP ngoại mạng: 198.51.100.77.',
      containmentActions: '1. Chạy `who`, `ss -tp` kiểm tra phiên đang mở.\n2. Khóa tạm tài khoản `ops` (`usermod -L ops`) và chặn 198.51.100.77 trên UFW.\n3. Kiểm tra `~/.ssh/authorized_keys` và crontab.',
      rootCause: 'Còn bật PasswordAuthentication trên SSH và chưa giới hạn truy cập qua VPN nội bộ.',
      nextPrevention: 'Tắt đăng nhập bằng mật khẩu SSH, bắt buộc SSH Key + Fail2ban + cảnh báo ngoài giờ.',
    },
  },
  {
    label: 'Rớt gói WAN / Lộ RDP 3389',
    draft: {
      ticketId: 'INC-2026-058',
      title: 'Cổng RDP 3389 mở công khai & chứng chỉ HTTPS sắp hết hạn',
      severity: 'P1 - Nghiêm trọng',
      reporter: 'NetDiag Scheduled Audit',
      affectedSystem: 'Cổng dịch vụ app-portal.demo-corp.example',
      symptom: 'Người dùng phàn nàn truy cập web chậm ngắt quãng; quét định kỳ phát hiện cổng 3389 phản hồi từ Internet.',
      evidenceSummary: '- NetDiag: SENSITIVE_PORT_EXPOSED (3389 OPEN in 23.9ms), TLS_EXPIRING_SOON (7 ngày), DNS_SLOW (420.5ms).',
      containmentActions: '1. Đóng ngay NAT/Firewall Rule cổng 3389 từ Internet.\n2. Chuyển nhân viên dùng RDP qua WireGuard VPN + MFA.\n3. Gia hạn chứng chỉ TLS và đổi DNS dự phòng.',
      rootCause: 'Nhân viên cấu hình mở tạm port 3389 để hỗ trợ từ xa nhưng quên tắt.',
      nextPrevention: 'Đưa kiểm tra NetDiag vào lịch audit hàng tuần; mọi truy cập quản trị đi qua VPN.',
    },
  },
];

export function WorkbenchTab({
  mode,
  onChangeMode,
  initialPreset,
  onPresetConsumed,
  incidentDraft,
  onChangeIncidentDraft,
}: WorkbenchTabProps) {
  const [cidrInput, setCidrInput] = useState('192.168.10.0/24');
  const [specInput, setSpecInput] = useState('Nhan-Vien:60,Ky-Thuat:25,Quan-Tri:10,Camera:12');
  const [copiedMsg, setCopiedMsg] = useState<string | null>(null);

  let cidrBlock: ReturnType<typeof inspectIpv4Cidr> | null = null;
  let vlsmRows: ReturnType<typeof allocateVlsmPlan> = [];
  let mathError = '';

  try {
    cidrBlock = inspectIpv4Cidr(cidrInput);
    const parsedReqs = specInput
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
      .map((chunk) => {
        const parts = chunk.split(':');
        if (parts.length !== 2) {
          throw new Error(`Cú pháp phòng ban phải là "Tên:SốHost" (sai tại "${chunk}").`);
        }
        return { label: (parts[0] ?? '').trim(), hosts: Number((parts[1] ?? '').trim()) };
      });
    if (parsedReqs.length > 0) {
      vlsmRows = allocateVlsmPlan(cidrInput, parsedReqs);
    }
  } catch (err) {
    mathError = err instanceof Error ? err.message : 'Lỗi tính toán CIDR/VLSM.';
  }

  const reportMd = buildIncidentReportMarkdown(incidentDraft);

  const copyText = (tag: string, content: string) => {
    void navigator.clipboard?.writeText(content);
    setCopiedMsg(tag);
    window.setTimeout(() => setCopiedMsg(null), 1600);
  };

  const downloadMarkdown = () => {
    const blob = new Blob([reportMd], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${(incidentDraft.ticketId || 'incident-report').toLowerCase()}.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-4">
      <div className="surface-card flex flex-wrap items-center justify-between gap-3 p-4 sm:p-5">
        <div>
          <h2 className="text-lg font-bold">Xưởng Công Cụ Thực Chiến</h2>
          <p className="text-xs sm:text-sm" style={{ color: 'var(--muted)' }}>
            Chạy 100% trên trình duyệt — soi file <code className="font-mono-tech">.pcap</code> / <code className="font-mono-tech">.log</code> bằng Rust WASM, chia IP VLSM &amp; soạn Báo cáo Sự cố.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => onChangeMode('analyzer')}
            className="inline-flex min-h-[44px] cursor-pointer items-center gap-2 rounded-lg border px-4 py-2 text-sm font-semibold"
            style={{
              backgroundColor: mode === 'analyzer' ? 'var(--accent-solid)' : 'var(--surface)',
              borderColor: mode === 'analyzer' ? 'var(--accent-solid)' : 'var(--border-strong)',
              color: mode === 'analyzer' ? '#FFFFFF' : 'var(--fg)',
            }}
          >
            <Cpu className="h-4 w-4" />
            <span>Soi .pcap / .log (Rust WASM)</span>
          </button>
          <button
            type="button"
            onClick={() => onChangeMode('vlsm')}
            className="inline-flex min-h-[44px] cursor-pointer items-center gap-2 rounded-lg border px-4 py-2 text-sm font-semibold"
            style={{
              backgroundColor: mode === 'vlsm' ? 'var(--accent-solid)' : 'var(--surface)',
              borderColor: mode === 'vlsm' ? 'var(--accent-solid)' : 'var(--border-strong)',
              color: mode === 'vlsm' ? '#FFFFFF' : 'var(--fg)',
            }}
          >
            <Calculator className="h-4 w-4" />
            <span>CIDR &amp; VLSM Từng Bước</span>
          </button>
          <button
            type="button"
            onClick={() => onChangeMode('incident')}
            className="inline-flex min-h-[44px] cursor-pointer items-center gap-2 rounded-lg border px-4 py-2 text-sm font-semibold"
            style={{
              backgroundColor: mode === 'incident' ? 'var(--accent-solid)' : 'var(--surface)',
              borderColor: mode === 'incident' ? 'var(--accent-solid)' : 'var(--border-strong)',
              color: mode === 'incident' ? '#FFFFFF' : 'var(--fg)',
            }}
          >
            <FileWarning className="h-4 w-4" />
            <span>Soạn Báo Cáo Sự Cố (.md)</span>
          </button>
        </div>
      </div>

      {mode === 'analyzer' ? (
        <FileAnalyzerPanel
          initialPreset={initialPreset}
          onPresetConsumed={onPresetConsumed}
          onPushToIncident={(draft) => {
            onChangeIncidentDraft(draft);
            onChangeMode('incident');
          }}
        />
      ) : mode === 'vlsm' ? (
        <div className="space-y-4">
          <section className="surface-card p-5 space-y-4">
            <div className="flex flex-wrap gap-2">
              {VLSM_PRESETS.map((p) => (
                <button
                  key={p.label}
                  type="button"
                  onClick={() => {
                    setCidrInput(p.cidr);
                    setSpecInput(p.spec);
                  }}
                  className="min-h-[38px] cursor-pointer rounded-lg border px-3 py-1.5 text-xs font-medium"
                  style={{ backgroundColor: 'var(--surface-subtle)', borderColor: 'var(--border-strong)' }}
                >
                  Mẫu: {p.label}
                </button>
              ))}
            </div>

            <div className="grid gap-3 md:grid-cols-[240px_minmax(0,1fr)]">
              <label className="block space-y-1 text-xs font-semibold">
                <span>Dải IPv4 CIDR gốc</span>
                <input
                  value={cidrInput}
                  onChange={(e) => setCidrInput(e.target.value)}
                  className="font-mono-tech w-full rounded-lg border px-3 py-2.5 text-sm"
                  style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border-strong)', color: 'var(--fg)' }}
                  placeholder="192.168.10.0/24"
                />
              </label>
              <label className="block space-y-1 text-xs font-semibold">
                <span>Danh sách phòng ban (Tên:SốHost, để trống nếu chỉ soi CIDR)</span>
                <input
                  value={specInput}
                  onChange={(e) => setSpecInput(e.target.value)}
                  className="font-mono-tech w-full rounded-lg border px-3 py-2.5 text-sm"
                  style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border-strong)', color: 'var(--fg)' }}
                  placeholder="Sales:50,IT:20,Mgmt:10"
                />
              </label>
            </div>

            {mathError && (
              <div className="rounded-lg border p-3 text-sm font-medium" style={{ backgroundColor: 'var(--high-bg)', borderColor: 'var(--high-border)', color: 'var(--high-fg)' }}>
                {mathError}
              </div>
            )}
          </section>

          {cidrBlock && (
            <section className="surface-card p-5 space-y-4">
              <h3 className="text-base font-bold">Kết quả Giải Phẫu CIDR: <span className="font-mono-tech">{cidrBlock.cidr}</span></h3>
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                {[
                  ['Network / Broadcast', `${cidrBlock.network} · ${cidrBlock.broadcast}`],
                  ['Subnet Mask / Wildcard', `${cidrBlock.netmask} · ${cidrBlock.wildcard}`],
                  ['Dải IP gán thiết bị', `${cidrBlock.firstUsable} → ${cidrBlock.lastUsable}`],
                  ['Số Host khả dụng', `${cidrBlock.usableHosts.toLocaleString('en-US')} / ${cidrBlock.totalAddresses.toLocaleString('en-US')} (${cidrBlock.isPrivate ? 'RFC 1918 Private' : 'Public'})`],
                ].map(([k, v]) => (
                  <div key={k} className="rounded-xl border p-3" style={{ backgroundColor: 'var(--surface-subtle)', borderColor: 'var(--border)' }}>
                    <div className="text-xs" style={{ color: 'var(--muted)' }}>{k}</div>
                    <div className="font-mono-tech mt-1 text-xs font-semibold sm:text-sm">{v}</div>
                  </div>
                ))}
              </div>
              <div className="rounded-xl border p-3.5 text-xs space-y-1" style={{ backgroundColor: 'var(--accent-soft)', borderColor: 'var(--border)' }}>
                {cidrBlock.stepsVi.map((step, i) => (
                  <div key={i}>{step}</div>
                ))}
              </div>

              {vlsmRows.length > 0 && (
                <div className="overflow-x-auto">
                  <table className="w-full border-collapse text-left text-xs sm:text-sm">
                    <thead>
                      <tr className="border-b" style={{ borderColor: 'var(--border)', color: 'var(--muted)' }}>
                        <th className="py-2.5 pr-3">Phân đoạn</th>
                        <th className="py-2.5 pr-3">Yêu cầu</th>
                        <th className="py-2.5 pr-3">CIDR cấp phát</th>
                        <th className="py-2.5 pr-3">Network</th>
                        <th className="py-2.5 pr-3">Dải IP khả dụng</th>
                        <th className="py-2.5 pr-3">Broadcast</th>
                        <th className="py-2.5">Dư</th>
                      </tr>
                    </thead>
                    <tbody>
                      {vlsmRows.map((row) => (
                        <tr key={`${row.label}-${row.cidr}`} className="border-b" style={{ borderColor: 'var(--border)' }}>
                          <td className="py-2.5 pr-3 font-semibold">{row.label}</td>
                          <td className="font-mono-tech py-2.5 pr-3">{row.hostsRequested}</td>
                          <td className="font-mono-tech py-2.5 pr-3 font-bold" style={{ color: 'var(--accent)' }}>{row.cidr}</td>
                          <td className="font-mono-tech py-2.5 pr-3">{row.network}</td>
                          <td className="font-mono-tech py-2.5 pr-3">{row.firstUsable} → {row.lastUsable}</td>
                          <td className="font-mono-tech py-2.5 pr-3">{row.broadcast}</td>
                          <td className="font-mono-tech py-2.5">{row.wastedHosts}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          )}
        </div>
      ) : (
        <div className="grid gap-4 lg:grid-cols-2">
          <section className="surface-card p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-base font-bold">Biểu mẫu Phiếu Sự Cố (Incident Ticket)</h3>
              <div className="flex flex-wrap gap-1.5">
                {INCIDENT_PRESETS.map((p) => (
                  <button
                    key={p.label}
                    type="button"
                    onClick={() => onChangeIncidentDraft(p.draft)}
                    className="min-h-[36px] cursor-pointer rounded-lg border px-2.5 text-xs font-medium"
                    style={{ backgroundColor: 'var(--surface-subtle)', borderColor: 'var(--border-strong)' }}
                  >
                    Mẫu: {p.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <label className="block space-y-1 text-xs font-semibold">
                <span>Mã Ticket</span>
                <input
                  value={incidentDraft.ticketId}
                  onChange={(e) => onChangeIncidentDraft({ ...incidentDraft, ticketId: e.target.value })}
                  className="font-mono-tech w-full rounded-lg border px-3 py-2 text-sm"
                  style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border-strong)', color: 'var(--fg)' }}
                />
              </label>
              <label className="block space-y-1 text-xs font-semibold">
                <span>Mức độ ưu tiên</span>
                <select
                  value={incidentDraft.severity}
                  onChange={(e) =>
                    onChangeIncidentDraft({
                      ...incidentDraft,
                      severity: e.target.value as IncidentDraft['severity'],
                    })
                  }
                  className="w-full rounded-lg border px-3 py-2 text-sm"
                  style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border-strong)', color: 'var(--fg)' }}
                >
                  <option value="P1 - Nghiêm trọng">P1 - Nghiêm trọng</option>
                  <option value="P2 - Cao">P2 - Cao</option>
                  <option value="P3 - Trung bình">P3 - Trung bình</option>
                </select>
              </label>
            </div>

            {(
              [
                ['title', 'Tiêu đề sự cố', 'input'],
                ['affectedSystem', 'Hệ thống / IP bị ảnh hưởng', 'input'],
                ['symptom', 'Triệu chứng ghi nhận', 'textarea'],
                ['evidenceSummary', 'Bằng chứng (từ PacketGuard / LogGuard / NetDiag)', 'textarea'],
                ['containmentActions', 'Thao tác cô lập & xử lý tức thời', 'textarea'],
                ['rootCause', 'Nguyên nhân gốc rễ (Root Cause)', 'textarea'],
                ['nextPrevention', 'Phòng ngừa tái diễn', 'textarea'],
              ] as const
            ).map(([field, label, kind]) => (
              <label key={field} className="block space-y-1 text-xs font-semibold">
                <span>{label}</span>
                {kind === 'input' ? (
                  <input
                    value={incidentDraft[field]}
                    onChange={(e) => onChangeIncidentDraft({ ...incidentDraft, [field]: e.target.value })}
                    className="w-full rounded-lg border px-3 py-2 text-sm font-normal"
                    style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border-strong)', color: 'var(--fg)' }}
                  />
                ) : (
                  <textarea
                    rows={2}
                    value={incidentDraft[field]}
                    onChange={(e) => onChangeIncidentDraft({ ...incidentDraft, [field]: e.target.value })}
                    className="w-full rounded-lg border px-3 py-2 text-sm font-normal"
                    style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border-strong)', color: 'var(--fg)' }}
                  />
                )}
              </label>
            ))}
          </section>

          <section className="surface-card flex flex-col justify-between p-5 space-y-3">
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-base font-bold">Bản xem trước Markdown bàn giao ca</h3>
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={() => copyText('inc-md', reportMd)}
                    className="inline-flex min-h-[40px] cursor-pointer items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-semibold"
                    style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border-strong)' }}
                  >
                    {copiedMsg === 'inc-md' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                    <span>{copiedMsg === 'inc-md' ? 'Đã chép Markdown' : 'Chép Markdown'}</span>
                  </button>
                  <button
                    type="button"
                    onClick={downloadMarkdown}
                    className="inline-flex min-h-[40px] cursor-pointer items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold text-white"
                    style={{ backgroundColor: 'var(--accent-solid)' }}
                  >
                    <Download className="h-3.5 w-3.5" />
                    <span>Tải file .md</span>
                  </button>
                </div>
              </div>
              <pre
                className="font-mono-tech max-h-[560px] overflow-auto whitespace-pre-wrap rounded-xl border p-4 text-xs"
                style={{ backgroundColor: 'var(--surface-subtle)', borderColor: 'var(--border)' }}
              >
                {reportMd}
              </pre>
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
