import {
  Briefcase,
  Calculator,
  Check,
  CheckCircle2,
  Copy,
  Cpu,
  Download,
  ExternalLink,
  FolderCode,
  Layers,
  Shield,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import { useRef, useState } from 'react';
import { KNOWLEDGE_APPS, READINESS_CHECKLIST, TOOL_SHOWCASES } from '../data/ecosystemData';
import type { SamplePresetId, TabId, WorkbenchMode } from '../types/hub';

interface OverviewTabProps {
  completedChecklistIds: string[];
  onToggleChecklist: (id: string) => void;
  onNavigateTab: (tab: TabId) => void;
  onOpenWorkbench: (mode: WorkbenchMode, preset?: SamplePresetId) => void;
  onExportBackup: () => void;
  onImportBackup: (rawJson: string) => { ok: boolean; error?: string };
}

export function OverviewTab({
  completedChecklistIds,
  onToggleChecklist,
  onNavigateTab,
  onOpenWorkbench,
  onExportBackup,
  onImportBackup,
}: OverviewTabProps) {
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [backupMsg, setBackupMsg] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const handleCopy = (id: string, text: string) => {
    void navigator.clipboard?.writeText(text);
    setCopiedId(id);
    window.setTimeout(() => setCopiedId((cur) => (cur === id ? null : cur)), 1500);
  };

  const handleImportFile = (file: File | undefined) => {
    if (!file) return;
    void file.text().then((txt) => {
      const res = onImportBackup(txt);
      if (res.ok) {
        setBackupMsg({ kind: 'ok', text: 'Đã khôi phục tiến độ thành công từ file sao lưu.' });
      } else {
        setBackupMsg({ kind: 'err', text: res.error || 'File sao lưu không hợp lệ.' });
      }
      window.setTimeout(() => setBackupMsg(null), 4000);
    });
  };

  const progressPct = Math.round((completedChecklistIds.length / READINESS_CHECKLIST.length) * 100);

  return (
    <div className="space-y-6">
      <section className="surface-card p-5 sm:p-6 space-y-5">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div className="max-w-3xl space-y-1.5">
            <div
              className="inline-flex items-center gap-2 rounded-full border px-3 py-1 text-xs font-semibold"
              style={{ backgroundColor: 'var(--accent-soft)', borderColor: 'var(--border)', color: 'var(--accent)' }}
            >
              <Shield className="h-3.5 w-3.5" />
              <span>Trạm Thực Chiến Mạng &amp; An Ninh Mạng · 100% Miễn phí trên Trình duyệt</span>
            </div>
            <h2 className="text-xl font-bold sm:text-2xl">
              Hôm nay bạn vào đây để làm việc gì?
            </h2>
            <p className="text-sm" style={{ color: 'var(--muted)' }}>
              Chọn nhanh đúng nhu cầu bên dưới — mọi công cụ soi file, chia mạng IP, sổ lệnh trực sự cố và mẫu CV đều nằm sẵn một chỗ.
            </p>
          </div>
        </div>

        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <button
            type="button"
            onClick={() => onOpenWorkbench('analyzer')}
            className="flex min-h-[96px] cursor-pointer flex-col justify-between rounded-xl border p-4 text-left transition-colors"
            style={{ backgroundColor: 'var(--accent-soft)', borderColor: 'var(--accent-solid)' }}
          >
            <div className="flex items-center justify-between gap-2">
              <Cpu className="h-5 w-5" style={{ color: 'var(--accent-solid)' }} />
              <span className="rounded px-2 py-0.5 text-[11px] font-bold text-white" style={{ backgroundColor: 'var(--accent-solid)' }}>
                Rust WASM
              </span>
            </div>
            <div className="mt-2">
              <div className="text-sm font-bold">1. Soi file .pcap / .log thật</div>
              <div className="text-xs" style={{ color: 'var(--muted)' }}>
                Kéo-thả gói tin Wireshark hoặc log server soi ngay trên web
              </div>
            </div>
          </button>

          <button
            type="button"
            onClick={() => onNavigateTab('playbooks')}
            className="flex min-h-[96px] cursor-pointer flex-col justify-between rounded-xl border p-4 text-left transition-colors"
            style={{ backgroundColor: 'var(--surface-subtle)', borderColor: 'var(--border-strong)' }}
          >
            <div className="flex items-center justify-between gap-2">
              <ShieldCheck className="h-5 w-5" style={{ color: 'var(--accent)' }} />
              <span className="text-[11px] font-semibold" style={{ color: 'var(--muted)' }}>
                8 ca sự cố
              </span>
            </div>
            <div className="mt-2">
              <div className="text-sm font-bold">2. Đang gặp lỗi mạng / sự cố</div>
              <div className="text-xs" style={{ color: 'var(--muted)' }}>
                Xem từng bước kiểm tra, lệnh xử lý &amp; tạo phiếu bàn giao
              </div>
            </div>
          </button>

          <button
            type="button"
            onClick={() => onOpenWorkbench('vlsm')}
            className="flex min-h-[96px] cursor-pointer flex-col justify-between rounded-xl border p-4 text-left transition-colors"
            style={{ backgroundColor: 'var(--surface-subtle)', borderColor: 'var(--border-strong)' }}
          >
            <div className="flex items-center justify-between gap-2">
              <Calculator className="h-5 w-5" style={{ color: 'var(--accent)' }} />
              <span className="text-[11px] font-semibold" style={{ color: 'var(--muted)' }}>
                Tức thời
              </span>
            </div>
            <div className="mt-2">
              <div className="text-sm font-bold">3. Chia IP (VLSM) &amp; Báo cáo</div>
              <div className="text-xs" style={{ color: 'var(--muted)' }}>
                Tính subnet giải từng bước và soạn phiếu sự cố (.md)
              </div>
            </div>
          </button>

          <button
            type="button"
            onClick={() => onNavigateTab('interview')}
            className="flex min-h-[96px] cursor-pointer flex-col justify-between rounded-xl border p-4 text-left transition-colors"
            style={{ backgroundColor: 'var(--surface-subtle)', borderColor: 'var(--border-strong)' }}
          >
            <div className="flex items-center justify-between gap-2">
              <Briefcase className="h-5 w-5" style={{ color: 'var(--accent)' }} />
              <span className="text-[11px] font-semibold" style={{ color: 'var(--muted)' }}>
                Xin việc
              </span>
            </div>
            <div className="mt-2">
              <div className="text-sm font-bold">4. Ôn Phỏng Vấn &amp; Xuất CV</div>
              <div className="text-xs" style={{ color: 'var(--muted)' }}>
                20 câu hỏi bấm giờ 60s + mẫu CV song ngữ PDF
              </div>
            </div>
          </button>
        </div>
      </section>

      <section className="space-y-3">
        <div>
          <h3 className="text-base font-bold sm:text-lg">1. Bộ 3 Công Cụ Thực Chiến</h3>
          <p className="text-xs sm:text-sm" style={{ color: 'var(--muted)' }}>
            Bấm nút xanh để <strong>chạy thật ngay trên trình duyệt</strong>, hoặc mở báo cáo mẫu xem trước giao diện kết quả.
          </p>
        </div>

        <div className="grid gap-4 md:grid-cols-3">
          {TOOL_SHOWCASES.map((tool) => (
            <article key={tool.id} className="surface-card flex flex-col justify-between p-5">
              <div className="space-y-3">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <h4 className="text-base font-bold">{tool.name}</h4>
                    <span
                      className="mt-1 inline-block rounded-md border px-2 py-0.5 text-[11px] font-semibold"
                      style={{
                        backgroundColor: 'var(--accent-soft)',
                        borderColor: 'var(--border)',
                        color: 'var(--accent)',
                      }}
                    >
                      {tool.webCapabilityLabel}
                    </span>
                  </div>
                  <span
                    className="tabular-nums shrink-0 rounded-md border px-2 py-0.5 text-xs font-semibold"
                    style={{
                      backgroundColor: 'var(--clean-bg)',
                      borderColor: 'var(--clean-border)',
                      color: 'var(--clean-fg)',
                    }}
                  >
                    {tool.testBadge}
                  </span>
                </div>

                <p className="text-sm font-medium">{tool.plainSummary}</p>

                <details className="rounded-lg border p-2.5 text-xs" style={{ backgroundColor: 'var(--surface-subtle)', borderColor: 'var(--border)' }}>
                  <summary className="cursor-pointer font-semibold" style={{ color: 'var(--fg)' }}>
                    Chi tiết kỹ thuật &amp; lệnh chạy Python trên máy
                  </summary>
                  <div className="mt-2.5 space-y-2" style={{ color: 'var(--muted)' }}>
                    <div className="font-medium" style={{ color: 'var(--accent)' }}>{tool.layerScope}</div>
                    <ul className="space-y-1">
                      {tool.highlights.map((h, i) => (
                        <li key={i} className="flex gap-1.5">
                          <span>•</span>
                          <span>{h}</span>
                        </li>
                      ))}
                    </ul>
                    <div className="flex items-center justify-between gap-2 rounded border px-2 py-1.5" style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}>
                      <code className="font-mono-tech truncate text-[11px]">{tool.webCommand}</code>
                      <button
                        type="button"
                        onClick={() => handleCopy(tool.id, tool.webCommand)}
                        className="inline-flex min-h-[28px] shrink-0 cursor-pointer items-center gap-1 rounded border px-2 text-[11px] font-medium"
                        style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border-strong)' }}
                      >
                        {copiedId === tool.id ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                        <span>{copiedId === tool.id ? 'Đã chép' : 'Chép'}</span>
                      </button>
                    </div>
                  </div>
                </details>
              </div>

              <div className="mt-4 grid gap-2 border-t pt-3" style={{ borderColor: 'var(--border)' }}>
                <button
                  type="button"
                  onClick={() => onOpenWorkbench(tool.targetWorkbenchMode, tool.samplePresetId)}
                  className="inline-flex min-h-[44px] w-full cursor-pointer items-center justify-center gap-2 rounded-lg px-3 py-2 text-sm font-semibold text-white"
                  style={{ backgroundColor: 'var(--accent-solid)' }}
                >
                  <span>
                    {tool.targetWorkbenchMode === 'analyzer'
                      ? 'Chạy ngay trên Web (Rust WASM)'
                      : 'Mở máy tính VLSM trên Web'}
                  </span>
                </button>
                <a
                  href={tool.demoPath}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex min-h-[40px] w-full items-center justify-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-semibold no-underline"
                  style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border-strong)', color: 'var(--fg)' }}
                >
                  <span>Xem báo cáo mẫu dựng sẵn</span>
                  <ExternalLink className="h-3.5 w-3.5" />
                </a>
              </div>
            </article>
          ))}
        </div>
      </section>

      <section className="space-y-3">
        <div>
          <h3 className="text-base font-bold sm:text-lg">2. Bộ 3 Kho Học Tập &amp; Lab Tương Tác</h3>
          <p className="text-xs sm:text-sm" style={{ color: 'var(--muted)' }}>
            Nhìn nhãn màu xanh ở đầu mỗi thẻ để chọn đúng kho bạn cần học ngay bây giờ (mỗi kho lưu tiến độ riêng trên trình duyệt).
          </p>
        </div>

        <div className="grid gap-4 md:grid-cols-3">
          {KNOWLEDGE_APPS.map((app) => (
            <article key={app.id} className="surface-card flex flex-col justify-between p-5">
              <div className="space-y-2.5">
                <span
                  className="inline-block rounded-md border px-2.5 py-0.5 text-xs font-bold"
                  style={{ backgroundColor: 'var(--clean-bg)', borderColor: 'var(--clean-border)', color: 'var(--clean-fg)' }}
                >
                  {app.whenToChooseBadge}
                </span>
                <div className="flex items-center gap-2">
                  <Layers className="h-4 w-4 shrink-0" style={{ color: 'var(--accent)' }} />
                  <h4 className="text-base font-bold">{app.name}</h4>
                </div>
                <span
                  className="inline-block rounded-md border px-2 py-0.5 text-xs font-medium"
                  style={{ backgroundColor: 'var(--surface-subtle)', borderColor: 'var(--border)', color: 'var(--muted)' }}
                >
                  {app.modulesCountLabel}
                </span>
                <p className="text-xs font-semibold" style={{ color: 'var(--accent)' }}>
                  {app.audience}
                </p>
                <p className="text-xs sm:text-sm" style={{ color: 'var(--muted)' }}>
                  {app.summary}
                </p>
              </div>

              <div className="mt-4 border-t pt-3" style={{ borderColor: 'var(--border)' }}>
                <a
                  href={app.appPath}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex min-h-[44px] w-full items-center justify-center gap-2 rounded-lg border px-3 py-2 text-sm font-semibold no-underline"
                  style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border-strong)', color: 'var(--fg)' }}
                >
                  <FolderCode className="h-4 w-4" />
                  <span>Mở Kho Học Tập</span>
                  <ExternalLink className="h-3.5 w-3.5" />
                </a>
              </div>
            </article>
          ))}
        </div>
      </section>

      <section className="surface-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-base font-bold">3. Checklist Sẵn Sàng Đi Thực Tập / Fresher ({progressPct}%)</h3>
            <p className="text-xs" style={{ color: 'var(--muted)' }}>
              Đánh dấu từng bước đã tự tay chạy và kiểm chứng. Bạn có thể sao lưu tiến độ ra file JSON để chuyển sang máy khác.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={onExportBackup}
              className="inline-flex min-h-[38px] cursor-pointer items-center gap-1.5 rounded-lg border px-3 text-xs font-semibold"
              style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border-strong)', color: 'var(--fg)' }}
            >
              <Download className="h-3.5 w-3.5" />
              <span>Sao lưu (.json)</span>
            </button>
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="inline-flex min-h-[38px] cursor-pointer items-center gap-1.5 rounded-lg border px-3 text-xs font-semibold"
              style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border-strong)', color: 'var(--fg)' }}
            >
              <Upload className="h-3.5 w-3.5" />
              <span>Khôi phục (.json)</span>
            </button>
            <input
              ref={fileInputRef}
              type="file"
              accept=".json,application/json"
              className="hidden"
              onChange={(e) => {
                handleImportFile(e.target.files?.[0]);
                e.target.value = '';
              }}
            />
          </div>
        </div>

        <div className="h-2.5 w-full overflow-hidden rounded-full" style={{ backgroundColor: 'var(--surface-subtle)' }}>
          <div className="h-full transition-all" style={{ width: `${progressPct}%`, backgroundColor: 'var(--accent-solid)' }} />
        </div>

        {backupMsg && (
          <div
            className="rounded-lg border p-2.5 text-xs font-semibold"
            style={{
              backgroundColor: backupMsg.kind === 'ok' ? 'var(--clean-bg)' : 'var(--high-bg)',
              borderColor: backupMsg.kind === 'ok' ? 'var(--clean-border)' : 'var(--high-border)',
              color: backupMsg.kind === 'ok' ? 'var(--clean-fg)' : 'var(--high-fg)',
            }}
          >
            {backupMsg.text}
          </div>
        )}

        <div className="grid gap-2.5 sm:grid-cols-2">
          {READINESS_CHECKLIST.map((item) => {
            const checked = completedChecklistIds.includes(item.id);
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onToggleChecklist(item.id)}
                className="flex min-h-[44px] cursor-pointer items-start gap-3 rounded-lg border p-3 text-left transition-colors"
                style={{
                  backgroundColor: checked ? 'var(--clean-bg)' : 'var(--surface)',
                  borderColor: checked ? 'var(--clean-border)' : 'var(--border)',
                }}
              >
                <CheckCircle2
                  className="mt-0.5 h-4 w-4 shrink-0"
                  style={{ color: checked ? 'var(--clean-fg)' : 'var(--muted)' }}
                />
                <div className="min-w-0">
                  <span className="block text-[11px] font-semibold uppercase tracking-wide" style={{ color: 'var(--muted)' }}>
                    {item.category}
                  </span>
                  <span className={`text-xs sm:text-sm ${checked ? 'line-through opacity-80' : 'font-medium'}`}>
                    {item.label}
                  </span>
                </div>
              </button>
            );
          })}
        </div>
      </section>
    </div>
  );
}
