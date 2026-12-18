import { CheckCircle2, Clock, Eye, EyeOff, Pause, Play, RotateCcw, Search } from 'lucide-react';
import { useEffect, useState } from 'react';
import { DEMO_SCRIPT_PHASES, INTERVIEW_QUESTIONS } from '../data/interviewData';
import { matchesVietnameseQuery } from '../lib/searchText';
import type { InterviewCategory } from '../types/hub';

interface InterviewTabProps {
  masteredQuestionIds: string[];
  onToggleMastered: (id: string) => void;
}

const Q_CATEGORIES: Array<{ id: InterviewCategory; label: string }> = [
  { id: 'all', label: 'Tất cả (20)' },
  { id: 'packet-guard', label: 'PacketGuard' },
  { id: 'log-guard', label: 'LogGuard' },
  { id: 'net-diag', label: 'NetDiag' },
  { id: 'situational', label: 'Tình huống & Thái độ' },
];

export function InterviewTab({ masteredQuestionIds, onToggleMastered }: InterviewTabProps) {
  const [cat, setCat] = useState<InterviewCategory>('all');
  const [query, setQuery] = useState('');
  const [selfTestHide, setSelfTestHide] = useState(false);
  const [revealedIds, setRevealedIds] = useState<string[]>([]);
  const [secondsLeft, setSecondsLeft] = useState(60);
  const [timerRunning, setTimerRunning] = useState(false);

  useEffect(() => {
    if (!timerRunning) return undefined;
    const id = window.setInterval(() => {
      setSecondsLeft((prev) => {
        if (prev <= 1) {
          setTimerRunning(false);
          return 0;
        }
        return prev - 1;
      });
    }, 1000);
    return () => window.clearInterval(id);
  }, [timerRunning]);

  const filtered = INTERVIEW_QUESTIONS.filter((q) => {
    if (cat !== 'all' && q.category !== cat) return false;
    return matchesVietnameseQuery(
      [q.question, q.shortAnswer, q.categoryLabel, ...q.keyPoints],
      query,
    );
  });

  const toggleReveal = (id: string) => {
    setRevealedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  return (
    <div className="space-y-5">
      <section className="surface-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-lg font-bold">Kịch bản Demo Trực Tiếp 5 Phút (Dành cho Buổi Phỏng Vấn)</h2>
            <p className="text-xs sm:text-sm" style={{ color: 'var(--muted)' }}>
              Mở sẵn link Cloudflare Pages trên laptop → trình bày đúng 4 nhịp này để nhà tuyển dụng thấy ngay năng lực thực chiến.
            </p>
          </div>
          <span
            className="tabular-nums rounded-full border px-3 py-1 text-xs font-semibold"
            style={{ backgroundColor: 'var(--clean-bg)', borderColor: 'var(--clean-border)', color: 'var(--clean-fg)' }}
          >
            Đã nắm chắc: {masteredQuestionIds.length}/{INTERVIEW_QUESTIONS.length} câu
          </span>
        </div>

        <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-4">
          {DEMO_SCRIPT_PHASES.map((phase) => (
            <div
              key={phase.minuteRange}
              className="rounded-xl border p-3.5 space-y-1.5"
              style={{ backgroundColor: 'var(--surface-subtle)', borderColor: 'var(--border)' }}
            >
              <div className="font-mono-tech text-xs font-bold" style={{ color: 'var(--accent)' }}>
                {phase.minuteRange}
              </div>
              <div className="text-sm font-bold">{phase.title}</div>
              <div className="text-xs" style={{ color: 'var(--muted)' }}>
                <strong>Thao tác:</strong> {phase.action}
              </div>
              <div className="text-xs italic">{phase.spokenCue}</div>
            </div>
          ))}
        </div>
      </section>

      <section className="surface-card p-5 space-y-4">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex flex-wrap items-center gap-2">
            <div
              className="inline-flex min-h-[44px] items-center gap-2 rounded-lg border px-3 py-1.5"
              style={{
                backgroundColor: secondsLeft <= 10 ? 'var(--high-bg)' : 'var(--surface-subtle)',
                borderColor: secondsLeft <= 10 ? 'var(--high-border)' : 'var(--border)',
                color: secondsLeft <= 10 ? 'var(--high-fg)' : 'var(--fg)',
              }}
            >
              <Clock className="h-4 w-4" />
              <span className="font-mono-tech text-sm font-bold">{secondsLeft}s</span>
              <span className="text-xs">Đồng hồ 60s</span>
            </div>
            <button
              type="button"
              onClick={() => setTimerRunning((r) => !r)}
              className="inline-flex min-h-[44px] cursor-pointer items-center gap-1.5 rounded-lg px-3 py-2 text-xs font-semibold text-white"
              style={{ backgroundColor: 'var(--accent-solid)' }}
            >
              {timerRunning ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
              <span>{timerRunning ? 'Tạm dừng' : 'Bấm giờ 60s'}</span>
            </button>
            <button
              type="button"
              onClick={() => {
                setTimerRunning(false);
                setSecondsLeft(60);
              }}
              className="inline-flex min-h-[44px] cursor-pointer items-center gap-1.5 rounded-lg border px-3 py-2 text-xs font-semibold"
              style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border-strong)' }}
            >
              <RotateCcw className="h-3.5 w-3.5" />
              <span>Đặt lại</span>
            </button>
            <button
              type="button"
              onClick={() => {
                setSelfTestHide((h) => !h);
                setRevealedIds([]);
              }}
              className="inline-flex min-h-[44px] cursor-pointer items-center gap-1.5 rounded-lg border px-3 py-2 text-xs font-semibold"
              style={{
                backgroundColor: selfTestHide ? 'var(--accent-soft)' : 'var(--surface)',
                borderColor: selfTestHide ? 'var(--accent)' : 'var(--border-strong)',
              }}
            >
              {selfTestHide ? <Eye className="h-3.5 w-3.5" /> : <EyeOff className="h-3.5 w-3.5" />}
              <span>{selfTestHide ? 'Đang ẩn đáp án (Tự test)' : 'Ẩn đáp án để tự tập nói'}</span>
            </button>
          </div>

          <div className="relative w-full lg:max-w-xs">
            <Search className="pointer-events-none absolute left-3 top-3.5 h-4 w-4" style={{ color: 'var(--muted)' }} />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Lọc câu hỏi (ARP, 3389, DNS...)"
              className="min-h-[44px] w-full rounded-lg border py-2 pl-9 pr-3 text-sm"
              style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border-strong)', color: 'var(--fg)' }}
            />
          </div>
        </div>

        <div className="flex flex-wrap gap-1.5">
          {Q_CATEGORIES.map((c) => {
            const active = cat === c.id;
            return (
              <button
                key={c.id}
                type="button"
                onClick={() => setCat(c.id)}
                className="min-h-[40px] cursor-pointer rounded-lg border px-3 py-1.5 text-xs font-semibold"
                style={{
                  backgroundColor: active ? 'var(--accent-solid)' : 'var(--surface)',
                  borderColor: active ? 'var(--accent-solid)' : 'var(--border-strong)',
                  color: active ? '#FFFFFF' : 'var(--fg)',
                }}
              >
                {c.label}
              </button>
            );
          })}
        </div>
      </section>

      <div className="space-y-3">
        {filtered.map((q) => {
          const isMastered = masteredQuestionIds.includes(q.id);
          const showAnswer = !selfTestHide || revealedIds.includes(q.id);
          return (
            <article key={q.id} className="surface-card p-5 space-y-3">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="space-y-1">
                  <span
                    className="inline-block rounded-md border px-2 py-0.5 text-[11px] font-semibold"
                    style={{ backgroundColor: 'var(--surface-subtle)', borderColor: 'var(--border)', color: 'var(--muted)' }}
                  >
                    {q.categoryLabel}
                  </span>
                  <h3 className="text-sm font-bold sm:text-base">{q.question}</h3>
                </div>
                <button
                  type="button"
                  onClick={() => onToggleMastered(q.id)}
                  className="inline-flex min-h-[38px] shrink-0 cursor-pointer items-center gap-1.5 rounded-lg border px-3 py-1 text-xs font-semibold"
                  style={{
                    backgroundColor: isMastered ? 'var(--clean-bg)' : 'var(--surface)',
                    borderColor: isMastered ? 'var(--clean-border)' : 'var(--border-strong)',
                    color: isMastered ? 'var(--clean-fg)' : 'var(--fg)',
                  }}
                >
                  <CheckCircle2 className="h-3.5 w-3.5" />
                  <span>{isMastered ? 'Đã thuộc' : 'Đánh dấu đã thuộc'}</span>
                </button>
              </div>

              {!showAnswer ? (
                <button
                  type="button"
                  onClick={() => toggleReveal(q.id)}
                  className="min-h-[42px] cursor-pointer rounded-lg border px-4 py-2 text-xs font-semibold"
                  style={{ backgroundColor: 'var(--accent-soft)', borderColor: 'var(--accent)', color: 'var(--accent)' }}
                >
                  Bấm xem đáp án gợi ý
                </button>
              ) : (
                <div className="space-y-2.5 border-t pt-3" style={{ borderColor: 'var(--border)' }}>
                  <p className="text-sm font-medium">{q.shortAnswer}</p>
                  <ul className="space-y-1 text-xs" style={{ color: 'var(--muted)' }}>
                    {q.keyPoints.map((pt, idx) => (
                      <li key={idx} className="flex gap-2">
                        <span style={{ color: 'var(--accent)' }}>•</span>
                        <span>{pt}</span>
                      </li>
                    ))}
                  </ul>
                  <div
                    className="rounded-lg border px-3 py-2 text-xs"
                    style={{ backgroundColor: 'var(--warn-bg)', borderColor: 'var(--warn-border)', color: 'var(--warn-fg)' }}
                  >
                    <strong>Cẩn thận câu hỏi vặn:</strong> {q.followUpTrap}
                  </div>
                </div>
              )}
            </article>
          );
        })}
      </div>
    </div>
  );
}
