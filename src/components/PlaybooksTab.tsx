import { AlertTriangle, Check, CheckSquare, Copy, ExternalLink, FileWarning, RotateCcw, Square } from 'lucide-react';
import { useState } from 'react';
import { WORK_PLAYBOOKS } from '../data/playbooksData';
import type { IncidentDraft, RoleTrack } from '../types/hub';

interface PlaybooksTabProps {
  completedStepKeys: string[];
  onToggleStep: (stepKey: string) => void;
  onResetPlaybook: (playbookId: string) => void;
  onCreateIncidentFromPlaybook: (draft: IncidentDraft) => void;
}

const ROLE_FILTERS: Array<{ id: RoleTrack; label: string }> = [
  { id: 'all', label: 'Tất cả (8 ca)' },
  { id: 'soc', label: 'SOC Tier 1' },
  { id: 'netops', label: 'Network Support' },
  { id: 'sysadmin', label: 'SysAdmin / Linux / AD' },
];

export function PlaybooksTab({
  completedStepKeys,
  onToggleStep,
  onResetPlaybook,
  onCreateIncidentFromPlaybook,
}: PlaybooksTabProps) {
  const [role, setRole] = useState<RoleTrack>('all');
  const filtered = WORK_PLAYBOOKS.filter((pb) => role === 'all' || pb.role === role);
  const [selectedId, setSelectedId] = useState<string>(WORK_PLAYBOOKS[0]?.id ?? '');
  const [copiedCmd, setCopiedCmd] = useState<string | null>(null);

  const activePlaybook = filtered.find((pb) => pb.id === selectedId) ?? filtered[0];

  const handleCopy = (key: string, cmd: string) => {
    void navigator.clipboard?.writeText(cmd);
    setCopiedCmd(key);
    window.setTimeout(() => setCopiedCmd((cur) => (cur === key ? null : cur)), 1500);
  };

  return (
    <div className="space-y-4">
      <div className="surface-card p-4 sm:p-5">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-lg font-bold">Playbook Xử Lý Sự Cố 6 Tháng Đầu Đi Làm</h2>
            <p className="text-xs sm:text-sm" style={{ color: 'var(--muted)' }}>
              Quy trình từng bước khi gặp sự cố thật: chạy lệnh nào → tín hiệu Xanh/Đỏ → khi nào phải báo Senior.
            </p>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {ROLE_FILTERS.map((f) => {
              const active = role === f.id;
              return (
                <button
                  key={f.id}
                  type="button"
                  onClick={() => setRole(f.id)}
                  className="min-h-[40px] cursor-pointer rounded-lg border px-3 py-1.5 text-xs font-semibold"
                  style={{
                    backgroundColor: active ? 'var(--accent-solid)' : 'var(--surface)',
                    borderColor: active ? 'var(--accent-solid)' : 'var(--border-strong)',
                    color: active ? '#FFFFFF' : 'var(--fg)',
                  }}
                >
                  {f.label}
                </button>
              );
            })}
          </div>
        </div>
      </div>

      <div className="grid gap-4 lg:grid-cols-[320px_minmax(0,1fr)]">
        <aside className="space-y-2">
          {filtered.map((pb) => {
            const selected = activePlaybook?.id === pb.id;
            const doneCount = pb.steps.filter((s) =>
              completedStepKeys.includes(`${pb.id}:${s.id}`),
            ).length;
            return (
              <button
                key={pb.id}
                type="button"
                onClick={() => setSelectedId(pb.id)}
                className="w-full cursor-pointer rounded-xl border p-3.5 text-left transition-colors"
                style={{
                  backgroundColor: selected ? 'var(--accent-soft)' : 'var(--surface)',
                  borderColor: selected ? 'var(--accent)' : 'var(--border)',
                }}
              >
                <div className="flex items-center justify-between gap-2 text-[11px] font-semibold" style={{ color: 'var(--muted)' }}>
                  <span>{pb.severityLabel}</span>
                  <span className="tabular-nums">
                    {doneCount}/{pb.steps.length} bước
                  </span>
                </div>
                <div className="mt-1 text-sm font-semibold">{pb.title}</div>
              </button>
            );
          })}
        </aside>

        {activePlaybook && (
          <section className="surface-card p-5 space-y-4">
            <div className="flex flex-wrap items-start justify-between gap-3 border-b pb-4" style={{ borderColor: 'var(--border)' }}>
              <div className="space-y-1">
                <span
                  className="inline-block rounded-md border px-2 py-0.5 text-xs font-semibold"
                  style={{
                    backgroundColor: 'var(--warn-bg)',
                    borderColor: 'var(--warn-border)',
                    color: 'var(--warn-fg)',
                  }}
                >
                  {activePlaybook.severityLabel}
                </span>
                <h3 className="text-lg font-bold">{activePlaybook.title}</h3>
                <p className="text-sm" style={{ color: 'var(--muted)' }}>
                  <strong>Triệu chứng:</strong> {activePlaybook.symptom}
                </p>
              </div>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() =>
                    onCreateIncidentFromPlaybook({
                      ticketId: `INC-${new Date().getFullYear()}-${String(Math.floor(100 + Math.random() * 899))}`,
                      title: activePlaybook.title,
                      severity: activePlaybook.severityLabel.includes('P1')
                        ? 'P1 - Nghiêm trọng'
                        : activePlaybook.severityLabel.includes('P2')
                          ? 'P2 - Cao'
                          : 'P3 - Trung bình',
                      reporter: `Playbook ${activePlaybook.linkedToolLabel}`,
                      affectedSystem: 'Hệ thống đang xử lý theo Playbook',
                      symptom: activePlaybook.symptom,
                      evidenceSummary: activePlaybook.steps
                        .map((s, idx) => `- Bước ${idx + 1}: ${s.title} (\`${s.command}\`)`)
                        .join('\n'),
                      containmentActions: activePlaybook.steps
                        .map((s, idx) => `${idx + 1}. ${s.title}: \`${s.command}\``)
                        .join('\n'),
                      rootCause: 'Đang xác minh theo quy trình kiểm tra.',
                      nextPrevention: activePlaybook.escalationCriteria,
                    })
                  }
                  className="inline-flex min-h-[40px] cursor-pointer items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold text-white"
                  style={{ backgroundColor: 'var(--accent-solid)' }}
                >
                  <FileWarning className="h-3.5 w-3.5" />
                  <span>Tạo Phiếu Sự Cố từ ca này</span>
                </button>
                <a
                  href={activePlaybook.linkedDemoPath}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex min-h-[40px] items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-semibold no-underline"
                  style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border-strong)', color: 'var(--fg)' }}
                >
                  <span>{activePlaybook.linkedToolLabel}</span>
                  <ExternalLink className="h-3.5 w-3.5" />
                </a>
                <button
                  type="button"
                  onClick={() => onResetPlaybook(activePlaybook.id)}
                  className="inline-flex min-h-[40px] cursor-pointer items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-semibold"
                  style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border-strong)' }}
                >
                  <RotateCcw className="h-3.5 w-3.5" />
                  <span>Đặt lại</span>
                </button>
              </div>
            </div>

            <div className="space-y-3">
              {activePlaybook.steps.map((step, idx) => {
                const key = `${activePlaybook.id}:${step.id}`;
                const done = completedStepKeys.includes(key);
                return (
                  <div
                    key={step.id}
                    className="rounded-xl border p-4"
                    style={{
                      backgroundColor: done ? 'var(--clean-bg)' : 'var(--surface-subtle)',
                      borderColor: done ? 'var(--clean-border)' : 'var(--border)',
                    }}
                  >
                    <div className="flex items-start justify-between gap-3">
                      <button
                        type="button"
                        onClick={() => onToggleStep(key)}
                        className="flex min-h-[40px] flex-1 cursor-pointer items-start gap-2.5 text-left"
                      >
                        {done ? (
                          <CheckSquare className="mt-0.5 h-5 w-5 shrink-0" style={{ color: 'var(--clean-fg)' }} />
                        ) : (
                          <Square className="mt-0.5 h-5 w-5 shrink-0" style={{ color: 'var(--muted)' }} />
                        )}
                        <div>
                          <div className="text-xs font-semibold uppercase" style={{ color: 'var(--muted)' }}>
                            Bước {idx + 1} · {step.osLabel}
                          </div>
                          <div className="text-sm font-bold">{step.title}</div>
                        </div>
                      </button>
                    </div>

                    <div
                      className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3 py-2"
                      style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
                    >
                      <code className="font-mono-tech break-all text-xs">{step.command}</code>
                      <button
                        type="button"
                        onClick={() => handleCopy(key, step.command)}
                        className="inline-flex min-h-[34px] shrink-0 cursor-pointer items-center gap-1 rounded border px-2.5 text-xs font-medium"
                        style={{ backgroundColor: 'var(--surface-subtle)', borderColor: 'var(--border-strong)' }}
                      >
                        {copiedCmd === key ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                        <span>{copiedCmd === key ? 'Đã chép' : 'Chép lệnh'}</span>
                      </button>
                    </div>

                    <div className="mt-3 grid gap-2 sm:grid-cols-2">
                      <div className="rounded-lg border p-2.5 text-xs" style={{ backgroundColor: 'var(--clean-bg)', borderColor: 'var(--clean-border)', color: 'var(--clean-fg)' }}>
                        <strong>Tín hiệu ổn:</strong> {step.greenSignal}
                      </div>
                      <div className="rounded-lg border p-2.5 text-xs" style={{ backgroundColor: 'var(--high-bg)', borderColor: 'var(--high-border)', color: 'var(--high-fg)' }}>
                        <strong>Tín hiệu báo động:</strong> {step.redSignal}
                      </div>
                    </div>
                    <p className="mt-2 text-xs" style={{ color: 'var(--muted)' }}>
                      <strong>Lưu ý thực chiến:</strong> {step.note}
                    </p>
                  </div>
                );
              })}
            </div>

            <div
              className="flex items-start gap-2.5 rounded-xl border p-3.5 text-xs sm:text-sm"
              style={{
                backgroundColor: 'var(--warn-bg)',
                borderColor: 'var(--warn-border)',
                color: 'var(--warn-fg)',
              }}
            >
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
              <div>
                <strong>Ngưỡng leo thang (Escalation):</strong> {activePlaybook.escalationCriteria}
              </div>
            </div>
          </section>
        )}
      </div>
    </div>
  );
}
