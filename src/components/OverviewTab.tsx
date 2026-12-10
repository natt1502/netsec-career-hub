import { Check, CheckCircle2, Copy, ExternalLink, FolderCode, Layers, Shield } from 'lucide-react';
import { useState } from 'react';
import { KNOWLEDGE_APPS, READINESS_CHECKLIST, TOOL_SHOWCASES } from '../data/ecosystemData';
import type { TabId } from '../types/hub';

interface OverviewTabProps {
  completedChecklistIds: string[];
  onToggleChecklist: (id: string) => void;
  onNavigateTab: (tab: TabId) => void;
}

export function OverviewTab({
  completedChecklistIds,
  onToggleChecklist,
  onNavigateTab,
}: OverviewTabProps) {
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const handleCopy = (id: string, text: string) => {
    void navigator.clipboard?.writeText(text);
    setCopiedId(id);
    window.setTimeout(() => setCopiedId((cur) => (cur === id ? null : cur)), 1500);
  };

  const progressPct = Math.round((completedChecklistIds.length / READINESS_CHECKLIST.length) * 100);

  return (
    <div className="space-y-6">
      <section className="surface-card p-5 sm:p-6">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div className="max-w-3xl space-y-2">
            <div className="inline-flex items-center gap-2 rounded-full border px-3 py-1 text-xs font-semibold" style={{ backgroundColor: 'var(--accent-soft)', borderColor: 'var(--border)', color: 'var(--accent)' }}>
              <Shield className="h-3.5 w-3.5" />
              Hệ sinh thái nghề nghiệp MMT&amp;TTDL — Không chi phí server
            </div>
            <h2 className="text-xl font-bold sm:text-2xl">
              Trạm Tổng Hợp Công Cụ Thực Chiến &amp; Hồ Sơ Xin Việc SOC Tier 1 / Network Support
            </h2>
            <p className="text-sm" style={{ color: 'var(--muted)' }}>
              Gom trọn <strong>3 công cụ Python có kiểm thử thật</strong> (104 pytest passed), <strong>3 kho tự học chuyên ngành</strong>, cùng bộ <strong>Playbook xử lý sự cố 6 tháng đầu đi làm</strong>, Xưởng VLSM &amp; Báo cáo sự cố, Sổ Lệnh và CV gắn sẵn link demo sống.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => onNavigateTab('interview')}
              className="min-h-[44px] cursor-pointer rounded-lg px-4 py-2 text-sm font-semibold text-white"
              style={{ backgroundColor: '#1D4ED8' }}
            >
              Mở Kịch bản Demo 5p
            </button>
            <button
              type="button"
              onClick={() => onNavigateTab('cv')}
              className="min-h-[44px] cursor-pointer rounded-lg border px-4 py-2 text-sm font-semibold"
              style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border-strong)', color: 'var(--fg)' }}
            >
              Xuất CV &amp; GitHub
            </button>
          </div>
        </div>
      </section>

      <section className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-base font-bold sm:text-lg">1. Bộ 3 Công Cụ Thực Chiến (Demo HTML chạy live ngay trên web)</h3>
            <p className="text-xs sm:text-sm" style={{ color: 'var(--muted)' }}>
              Nhà tuyển dụng chỉ cần bấm 1 chạm để xem kết quả thật; khi phỏng vấn bạn bật bản Python local để kéo-thả file thật.
            </p>
          </div>
        </div>

        <div className="grid gap-4 md:grid-cols-3">
          {TOOL_SHOWCASES.map((tool) => (
            <article key={tool.id} className="surface-card flex flex-col justify-between p-5">
              <div className="space-y-3">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <h4 className="text-base font-bold">{tool.name}</h4>
                    <p className="text-xs font-medium" style={{ color: 'var(--accent)' }}>
                      {tool.layerScope}
                    </p>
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
                <p className="text-sm font-medium">{tool.tagline}</p>
                <ul className="space-y-1.5 text-xs" style={{ color: 'var(--muted)' }}>
                  {tool.highlights.map((h, i) => (
                    <li key={i} className="flex gap-2">
                      <span className="font-bold" style={{ color: 'var(--accent)' }}>•</span>
                      <span>{h}</span>
                    </li>
                  ))}
                </ul>
              </div>

              <div className="mt-4 space-y-2 border-t pt-3" style={{ borderColor: 'var(--border)' }}>
                <div className="flex items-center justify-between gap-2 rounded-lg border px-2.5 py-2" style={{ backgroundColor: 'var(--surface-subtle)', borderColor: 'var(--border)' }}>
                  <code className="font-mono-tech truncate text-[11px]">{tool.webCommand}</code>
                  <button
                    type="button"
                    onClick={() => handleCopy(tool.id, tool.webCommand)}
                    className="inline-flex min-h-[32px] shrink-0 cursor-pointer items-center gap-1 rounded border px-2 text-xs font-medium"
                    style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border-strong)' }}
                  >
                    {copiedId === tool.id ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                    <span>{copiedId === tool.id ? 'Đã chép' : 'Chép'}</span>
                  </button>
                </div>

                <a
                  href={tool.demoPath}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex min-h-[44px] w-full items-center justify-center gap-2 rounded-lg px-3 py-2 text-sm font-semibold text-white no-underline"
                  style={{ backgroundColor: '#1D4ED8' }}
                >
                  <span>Mở Demo HTML Sống</span>
                  <ExternalLink className="h-4 w-4" />
                </a>
              </div>
            </article>
          ))}
        </div>
      </section>

      <section className="space-y-3">
        <div>
          <h3 className="text-base font-bold sm:text-lg">2. Bộ 3 Kho Học Tập &amp; Lab Tương Tác Đã Đóng Gói Chung</h3>
          <p className="text-xs sm:text-sm" style={{ color: 'var(--muted)' }}>
            Lưu tiến độ cục bộ trên trình duyệt (<code className="font-mono-tech">localStorage</code>), dùng học xuyên suốt ở trường và sau khi hết hạn gói AI.
          </p>
        </div>

        <div className="grid gap-4 md:grid-cols-3">
          {KNOWLEDGE_APPS.map((app) => (
            <article key={app.id} className="surface-card flex flex-col justify-between p-5">
              <div className="space-y-2.5">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Layers className="h-4 w-4 shrink-0" style={{ color: 'var(--accent)' }} />
                    <h4 className="text-base font-bold">{app.name}</h4>
                  </div>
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
                  <span>Mở Ứng Dụng Học Tập</span>
                  <ExternalLink className="h-3.5 w-3.5" />
                </a>
              </div>
            </article>
          ))}
        </div>
      </section>

      <section className="surface-card p-5">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-base font-bold">3. Checklist Sẵn Sàng Đi Thực Tập / Fresher ({progressPct}%)</h3>
            <p className="text-xs" style={{ color: 'var(--muted)' }}>
              Đánh dấu từng bước đã tự tay chạy và kiểm chứng để không rơi vào tình trạng "có repo nhưng hỏi không biết".
            </p>
          </div>
          <div className="h-2.5 w-full max-w-xs overflow-hidden rounded-full" style={{ backgroundColor: 'var(--surface-subtle)' }}>
            <div className="h-full transition-all" style={{ width: `${progressPct}%`, backgroundColor: '#1D4ED8' }} />
          </div>
        </div>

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
