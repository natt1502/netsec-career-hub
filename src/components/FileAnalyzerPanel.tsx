import {
  AlertTriangle,
  CheckCircle2,
  Cpu,
  FileSearch,
  FileWarning,
  Search,
  ShieldAlert,
  Upload,
} from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import {
  analyzeLogWithWasm,
  analyzePcapWithWasm,
  buildIncidentDraftFromAnalysis,
  type LogAnalysisReport,
  type PcapAnalysisReport,
} from '../lib/wasmEngine';
import type { IncidentDraft, SamplePresetId } from '../types/hub';

interface FileAnalyzerPanelProps {
  initialPreset?: SamplePresetId | null;
  onPresetConsumed?: () => void;
  onPushToIncident: (draft: IncidentDraft) => void;
}

const MAX_FILE_BYTES = 50 * 1024 * 1024;

const SAMPLE_BUTTONS: Array<{
  id: SamplePresetId;
  label: string;
  url: string;
  fileName: string;
  kind: 'pcap' | 'log';
  tone: 'attack' | 'clean';
}> = [
  {
    id: 'pcap-attack',
    label: 'Mẫu PCAP: Quét cổng + Giả mạo ARP',
    url: '/samples/02_attack_portscan_arpspoof.pcap',
    fileName: '02_attack_portscan_arpspoof.pcap',
    kind: 'pcap',
    tone: 'attack',
  },
  {
    id: 'pcap-cleartext',
    label: 'Mẫu PCAP: Lộ mật khẩu HTTP',
    url: '/samples/03_cleartext_login_and_retransmit.pcap',
    fileName: '03_cleartext_login_and_retransmit.pcap',
    kind: 'pcap',
    tone: 'attack',
  },
  {
    id: 'log-web',
    label: 'Mẫu Log: Tấn công Web (SQLi/XSS/404)',
    url: '/samples/02_web_attack_sqli_xss_dirscan.log',
    fileName: '02_web_attack_sqli_xss_dirscan.log',
    kind: 'log',
    tone: 'attack',
  },
  {
    id: 'log-ssh',
    label: 'Mẫu Log: Chiếm quyền SSH ngoài giờ',
    url: '/samples/03_ssh_bruteforce_and_offhours.log',
    fileName: '03_ssh_bruteforce_and_offhours.log',
    kind: 'log',
    tone: 'attack',
  },
  {
    id: 'pcap-normal',
    label: 'Mẫu PCAP sạch',
    url: '/samples/01_normal_web_dns.pcap',
    fileName: '01_normal_web_dns.pcap',
    kind: 'pcap',
    tone: 'clean',
  },
  {
    id: 'log-normal',
    label: 'Mẫu Log sạch',
    url: '/samples/01_normal_web_traffic.log',
    fileName: '01_normal_web_traffic.log',
    kind: 'log',
    tone: 'clean',
  },
];

type AnalysisState =
  | { kind: 'pcap'; report: PcapAnalysisReport; durationMs: number }
  | { kind: 'log'; report: LogAnalysisReport; durationMs: number };

function detectKind(fileName: string, bytes: Uint8Array): 'pcap' | 'log' {
  const lower = fileName.toLowerCase();
  if (lower.endsWith('.pcap') || lower.endsWith('.pcapng') || lower.endsWith('.cap')) {
    return 'pcap';
  }
  if (bytes.length >= 4) {
    const b0 = bytes[0];
    const b1 = bytes[1];
    const b2 = bytes[2];
    const b3 = bytes[3];
    const isPcapMagic =
      (b0 === 0xd4 && b1 === 0xc3 && b2 === 0xb2 && b3 === 0xa1) ||
      (b0 === 0xa1 && b1 === 0xb2 && b2 === 0xc3 && b3 === 0xd4) ||
      (b0 === 0x4d && b1 === 0x3c && b2 === 0xb2 && b3 === 0xa1) ||
      (b0 === 0xa1 && b1 === 0xb2 && b2 === 0x3c && b3 === 0x4d) ||
      (b0 === 0x0a && b1 === 0x0d && b2 === 0x0d && b3 === 0x0a);
    if (isPcapMagic) return 'pcap';
  }
  return 'log';
}

export function FileAnalyzerPanel({
  initialPreset,
  onPresetConsumed,
  onPushToIncident,
}: FileAnalyzerPanelProps) {
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');
  const [result, setResult] = useState<AnalysisState | null>(null);
  const [onlySuspicious, setOnlySuspicious] = useState(false);
  const [filterText, setFilterText] = useState('');
  const [dragActive, setDragActive] = useState(false);

  const runBytes = useCallback(
    async (bytes: Uint8Array, fileName: string, forcedKind?: 'pcap' | 'log') => {
      if (bytes.byteLength === 0) {
        setErrorMsg('File rỗng (0 byte), không có dữ liệu để phân tích.');
        return;
      }
      if (bytes.byteLength > MAX_FILE_BYTES) {
        setErrorMsg('File vượt quá 50 MB. Hãy cắt nhỏ file hoặc dùng bản Python trên máy.');
        return;
      }

      setLoading(true);
      setErrorMsg('');
      setOnlySuspicious(false);
      setFilterText('');
      try {
        const kind = forcedKind ?? detectKind(fileName, bytes);
        if (kind === 'pcap') {
          const { report, durationMs } = await analyzePcapWithWasm(bytes, fileName);
          setResult({ kind: 'pcap', report, durationMs });
        } else {
          const { report, durationMs } = await analyzeLogWithWasm(bytes, fileName, 2026);
          setResult({ kind: 'log', report, durationMs });
        }
      } catch (err) {
        setErrorMsg(err instanceof Error ? err.message : 'Không thể phân tích file này.');
      } finally {
        setLoading(false);
      }
    },
    [],
  );

  const runSample = useCallback(
    async (sampleId: SamplePresetId) => {
      const item = SAMPLE_BUTTONS.find((s) => s.id === sampleId);
      if (!item) return;
      setLoading(true);
      setErrorMsg('');
      try {
        const res = await fetch(item.url);
        if (!res.ok) {
          throw new Error(`Không tải được file mẫu ${item.fileName} (HTTP ${res.status}).`);
        }
        const buf = new Uint8Array(await res.arrayBuffer());
        await runBytes(buf, item.fileName, item.kind);
      } catch (err) {
        setLoading(false);
        setErrorMsg(err instanceof Error ? err.message : 'Lỗi tải file mẫu.');
      }
    },
    [runBytes],
  );

  useEffect(() => {
    if (initialPreset) {
      void runSample(initialPreset);
      onPresetConsumed?.();
    }
  }, [initialPreset, onPresetConsumed, runSample]);

  const handleFilePick = (file: File | undefined) => {
    if (!file) return;
    void file.arrayBuffer().then((buf) => runBytes(new Uint8Array(buf), file.name));
  };

  const statusColors =
    result?.report.status === 'CRITICAL'
      ? { bg: 'var(--high-bg)', border: 'var(--high-border)', fg: 'var(--high-fg)', label: 'NGUY HIỂM — PHÁT HIỆN TẤN CÔNG' }
      : result?.report.status === 'WARNING'
        ? { bg: 'var(--warn-bg)', border: 'var(--warn-border)', fg: 'var(--warn-fg)', label: 'CẢNH BÁO — CÓ BẤT THƯỜNG' }
        : { bg: 'var(--clean-bg)', border: 'var(--clean-border)', fg: 'var(--clean-fg)', label: 'AN TOÀN — KHÔNG CÓ CẢNH BÁO' };

  const q = filterText.trim().toLowerCase();

  return (
    <div className="space-y-4">
      <section className="surface-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-base font-bold flex items-center gap-2">
              <Cpu className="h-4 w-4" style={{ color: 'var(--accent)' }} />
              <span>Soi File Gói Tin (.pcap / .pcapng) &amp; Nhật Ký (.log) Trực Tiếp</span>
            </h3>
            <p className="text-xs sm:text-sm mt-0.5" style={{ color: 'var(--muted)' }}>
              Chạy bằng lõi <strong>Rust WebAssembly</strong> ngay trong RAM trình duyệt — dữ liệu của bạn không bao giờ bị gửi lên server.
            </p>
          </div>
          <span
            className="rounded-full border px-3 py-1 text-xs font-semibold"
            style={{ backgroundColor: 'var(--accent-soft)', borderColor: 'var(--border)', color: 'var(--accent)' }}
          >
            100% Offline · Rust WASM
          </span>
        </div>

        <label
          onDragOver={(e) => {
            e.preventDefault();
            setDragActive(true);
          }}
          onDragLeave={() => setDragActive(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragActive(false);
            handleFilePick(e.dataTransfer.files?.[0]);
          }}
          className="flex cursor-pointer flex-col items-center justify-center gap-2 rounded-xl border-2 border-dashed p-6 text-center transition-colors"
          style={{
            borderColor: dragActive ? 'var(--accent-solid)' : 'var(--border-strong)',
            backgroundColor: dragActive ? 'var(--accent-soft)' : 'var(--surface-subtle)',
          }}
        >
          <Upload className="h-6 w-6" style={{ color: 'var(--accent)' }} />
          <div className="text-sm font-semibold">
            Kéo thả file <code className="font-mono-tech">.pcap</code>, <code className="font-mono-tech">.pcapng</code>, <code className="font-mono-tech">access.log</code> hoặc <code className="font-mono-tech">auth.log</code> vào đây
          </div>
          <div className="text-xs" style={{ color: 'var(--muted)' }}>
            Hoặc bấm để chọn file từ máy tính (tối đa 50 MB)
          </div>
          <input
            type="file"
            accept=".pcap,.pcapng,.cap,.log,.txt"
            className="hidden"
            onChange={(e) => handleFilePick(e.target.files?.[0])}
          />
        </label>

        <div className="space-y-2">
          <div className="text-xs font-semibold" style={{ color: 'var(--muted)' }}>
            Chưa có file sẵn? Bấm 1 chạm để soi ngay bằng file mẫu thật:
          </div>
          <div className="flex flex-wrap gap-2">
            {SAMPLE_BUTTONS.map((btn) => (
              <button
                key={btn.id}
                type="button"
                disabled={loading}
                onClick={() => void runSample(btn.id)}
                className="min-h-[38px] cursor-pointer rounded-lg border px-3 py-1.5 text-xs font-semibold transition-colors disabled:opacity-60"
                style={{
                  backgroundColor: btn.tone === 'attack' ? 'var(--surface)' : 'var(--surface-subtle)',
                  borderColor: btn.tone === 'attack' ? 'var(--border-strong)' : 'var(--border)',
                  color: 'var(--fg)',
                }}
              >
                {btn.label}
              </button>
            ))}
          </div>
        </div>

        {loading && (
          <div className="rounded-lg border p-3 text-sm font-medium" style={{ backgroundColor: 'var(--accent-soft)', borderColor: 'var(--border)' }}>
            Đang phân tích dữ liệu bằng Rust WebAssembly...
          </div>
        )}

        {errorMsg && (
          <div className="rounded-lg border p-3 text-sm font-medium" style={{ backgroundColor: 'var(--high-bg)', borderColor: 'var(--high-border)', color: 'var(--high-fg)' }}>
            {errorMsg}
          </div>
        )}
      </section>

      {result && (
        <div className="space-y-4">
          <section
            className="surface-card p-5 space-y-4"
            style={{ borderColor: statusColors.border }}
          >
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className="inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-bold"
                    style={{
                      backgroundColor: statusColors.bg,
                      borderColor: statusColors.border,
                      color: statusColors.fg,
                    }}
                  >
                    {result.report.status === 'CLEAN' ? (
                      <CheckCircle2 className="h-3.5 w-3.5" />
                    ) : (
                      <ShieldAlert className="h-3.5 w-3.5" />
                    )}
                    <span>{statusColors.label}</span>
                  </span>
                  <span className="font-mono-tech rounded-md border px-2 py-1 text-xs font-semibold" style={{ backgroundColor: 'var(--surface-subtle)', borderColor: 'var(--border)' }}>
                    Rust WASM: {result.durationMs.toFixed(1)} ms
                  </span>
                </div>
                <h4 className="text-base font-bold sm:text-lg">
                  {result.report.file_name}{' '}
                  <span className="text-xs font-normal" style={{ color: 'var(--muted)' }}>
                    ({result.kind === 'pcap' ? result.report.format_label : result.report.detected_format})
                  </span>
                </h4>
              </div>

              <button
                type="button"
                onClick={() => onPushToIncident(buildIncidentDraftFromAnalysis(result.kind, result.report))}
                className="inline-flex min-h-[42px] cursor-pointer items-center gap-2 rounded-lg px-4 py-2 text-xs font-semibold text-white sm:text-sm"
                style={{ backgroundColor: 'var(--accent-solid)' }}
              >
                <FileWarning className="h-4 w-4" />
                <span>Đẩy bằng chứng sang Phiếu Sự Cố</span>
              </button>
            </div>

            {result.kind === 'pcap' ? (
              <div className="grid gap-3 sm:grid-cols-4">
                {[
                  ['Tổng gói tin', result.report.total_packets.toLocaleString('en-US')],
                  ['Tổng dung lượng', `${(result.report.total_bytes / 1024).toFixed(1)} KB`],
                  ['Thời lượng bắt', `${result.report.duration_seconds}s`],
                  ['Số cảnh báo', `${result.report.alerts.length} cảnh báo`],
                ].map(([k, v]) => (
                  <div key={k} className="rounded-xl border p-3" style={{ backgroundColor: 'var(--surface-subtle)', borderColor: 'var(--border)' }}>
                    <div className="text-xs" style={{ color: 'var(--muted)' }}>{k}</div>
                    <div className="font-mono-tech mt-1 text-sm font-bold">{v}</div>
                  </div>
                ))}
              </div>
            ) : (
              <div className="grid gap-3 sm:grid-cols-4">
                {[
                  ['Tổng dòng đọc', result.report.total_lines.toLocaleString('en-US')],
                  ['Sự kiện hợp lệ', result.report.parsed_events.toLocaleString('en-US')],
                  ['Dòng đáng ngờ', `${result.report.suspicious_count}`],
                  ['Số cảnh báo', `${result.report.alerts.length} cảnh báo`],
                ].map(([k, v]) => (
                  <div key={k} className="rounded-xl border p-3" style={{ backgroundColor: 'var(--surface-subtle)', borderColor: 'var(--border)' }}>
                    <div className="text-xs" style={{ color: 'var(--muted)' }}>{k}</div>
                    <div className="font-mono-tech mt-1 text-sm font-bold">{v}</div>
                  </div>
                ))}
              </div>
            )}
          </section>

          {result.report.alerts.length > 0 && (
            <section className="surface-card p-5 space-y-3">
              <h4 className="text-sm font-bold sm:text-base flex items-center gap-2">
                <AlertTriangle className="h-4 w-4" style={{ color: 'var(--high-fg)' }} />
                <span>Cảnh báo phát hiện ({result.report.alerts.length})</span>
              </h4>
              <div className="space-y-3">
                {result.report.alerts.map((alert, i) => (
                  <div
                    key={`${alert.rule}-${i}`}
                    className="rounded-xl border p-4 space-y-1.5"
                    style={{
                      backgroundColor: alert.severity === 'HIGH' ? 'var(--high-bg)' : 'var(--warn-bg)',
                      borderColor: alert.severity === 'HIGH' ? 'var(--high-border)' : 'var(--warn-border)',
                    }}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-sm font-bold" style={{ color: alert.severity === 'HIGH' ? 'var(--high-fg)' : 'var(--warn-fg)' }}>
                        {alert.title}
                      </span>
                      <span className="font-mono-tech rounded border px-2 py-0.5 text-[11px] font-bold">
                        {alert.rule} · {alert.severity}
                      </span>
                    </div>
                    <p className="text-xs sm:text-sm font-medium">{alert.plain_summary}</p>
                    <p className="text-xs" style={{ color: 'var(--muted)' }}>
                      <strong>Cách xử lý ngay:</strong> {alert.recommendation}
                    </p>
                    <p className="font-mono-tech text-[11px] break-all" style={{ color: 'var(--muted)' }}>
                      Chi tiết kỹ thuật: {alert.detail}
                    </p>
                  </div>
                ))}
              </div>
            </section>
          )}

          <section className="surface-card p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h4 className="text-sm font-bold sm:text-base flex items-center gap-2">
                <FileSearch className="h-4 w-4" style={{ color: 'var(--accent)' }} />
                <span>
                  {result.kind === 'pcap' ? 'Danh sách gói tin đại diện' : 'Danh sách dòng nhật ký đại diện'}
                </span>
              </h4>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => setOnlySuspicious((v) => !v)}
                  className="min-h-[38px] cursor-pointer rounded-lg border px-3 text-xs font-semibold"
                  style={{
                    backgroundColor: onlySuspicious ? 'var(--accent-solid)' : 'var(--surface)',
                    borderColor: onlySuspicious ? 'var(--accent-solid)' : 'var(--border-strong)',
                    color: onlySuspicious ? '#FFFFFF' : 'var(--fg)',
                  }}
                >
                  {onlySuspicious ? 'Đang lọc: Chỉ dòng đáng ngờ' : 'Chỉ hiện dòng đáng ngờ'}
                </button>
                <div className="relative">
                  <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4" style={{ color: 'var(--muted)' }} />
                  <input
                    value={filterText}
                    onChange={(e) => setFilterText(e.target.value)}
                    placeholder="Lọc IP, giao thức..."
                    className="min-h-[38px] rounded-lg border pl-8 pr-3 text-xs"
                    style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border-strong)', color: 'var(--fg)' }}
                  />
                </div>
              </div>
            </div>

            <div className="overflow-x-auto">
              {result.kind === 'pcap' ? (
                <table className="w-full border-collapse text-left text-xs">
                  <thead>
                    <tr className="border-b" style={{ borderColor: 'var(--border)', color: 'var(--muted)' }}>
                      <th className="py-2 pr-2">#</th>
                      <th className="py-2 pr-2">Nguồn</th>
                      <th className="py-2 pr-2">Đích</th>
                      <th className="py-2 pr-2">Giao thức</th>
                      <th className="py-2 pr-2">Bytes</th>
                      <th className="py-2">Thông tin</th>
                    </tr>
                  </thead>
                  <tbody>
                    {result.report.sample_packets
                      .filter((p) => (!onlySuspicious || p.suspicious) && (!q || `${p.src} ${p.dst} ${p.protocol} ${p.info}`.toLowerCase().includes(q)))
                      .slice(0, 60)
                      .map((p) => (
                        <tr
                          key={p.index}
                          className="border-b"
                          style={{
                            borderColor: 'var(--border)',
                            backgroundColor: p.suspicious ? 'var(--high-bg)' : undefined,
                          }}
                        >
                          <td className="font-mono-tech py-2 pr-2">{p.index}</td>
                          <td className="font-mono-tech py-2 pr-2">{p.src}</td>
                          <td className="font-mono-tech py-2 pr-2">{p.dst}</td>
                          <td className="font-mono-tech py-2 pr-2 font-semibold">{p.protocol}</td>
                          <td className="font-mono-tech py-2 pr-2">{p.length}</td>
                          <td className="font-mono-tech py-2 max-w-md truncate">{p.info}</td>
                        </tr>
                      ))}
                  </tbody>
                </table>
              ) : (
                <table className="w-full border-collapse text-left text-xs">
                  <thead>
                    <tr className="border-b" style={{ borderColor: 'var(--border)', color: 'var(--muted)' }}>
                      <th className="py-2 pr-2">Dòng</th>
                      <th className="py-2 pr-2">Thời gian (UTC+7)</th>
                      <th className="py-2 pr-2">IP Nguồn</th>
                      <th className="py-2 pr-2">Loại</th>
                      <th className="py-2">Nội dung</th>
                    </tr>
                  </thead>
                  <tbody>
                    {result.report.sample_events
                      .filter((ev) => (!onlySuspicious || ev.suspicious) && (!q || `${ev.source_ip} ${ev.kind} ${ev.summary}`.toLowerCase().includes(q)))
                      .slice(0, 60)
                      .map((ev) => (
                        <tr
                          key={ev.line_no}
                          className="border-b"
                          style={{
                            borderColor: 'var(--border)',
                            backgroundColor: ev.suspicious ? 'var(--high-bg)' : undefined,
                          }}
                        >
                          <td className="font-mono-tech py-2 pr-2">{ev.line_no}</td>
                          <td className="font-mono-tech py-2 pr-2 whitespace-nowrap">{ev.timestamp_utc7}</td>
                          <td className="font-mono-tech py-2 pr-2">{ev.source_ip}</td>
                          <td className="font-mono-tech py-2 pr-2 font-semibold">{ev.kind}</td>
                          <td className="font-mono-tech py-2 max-w-md truncate">{ev.summary}</td>
                        </tr>
                      ))}
                  </tbody>
                </table>
              )}
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
