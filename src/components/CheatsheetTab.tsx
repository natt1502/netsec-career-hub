import { AlertTriangle, Check, Copy, Search, X } from 'lucide-react';
import { useState } from 'react';
import { CHEATSHEET_ENTRIES } from '../data/cheatsheetData';
import { matchesVietnameseQuery, splitHighlightSegments } from '../lib/searchText';
import type { CheatsheetCategory } from '../types/hub';

const CATEGORIES: Array<{ id: CheatsheetCategory; label: string }> = [
  { id: 'all', label: 'Tất cả (32)' },
  { id: 'windows-ad', label: 'Windows & AD' },
  { id: 'linux-systemd', label: 'Linux & systemd' },
  { id: 'wireshark-tcpdump', label: 'Wireshark & tcpdump' },
  { id: 'cisco-ios', label: 'Cisco IOS' },
  { id: 'tls-dns', label: 'TLS / HTTP / DNS' },
  { id: 'backup-hardening', label: 'Hardening & Backup' },
];

function HighlightedText({ text, query }: { text: string; query: string }) {
  const parts = splitHighlightSegments(text, query);
  return (
    <>
      {parts.map((part, idx) =>
        part.match ? (
          <mark key={idx} className="mark-hl">
            {part.text}
          </mark>
        ) : (
          <span key={idx}>{part.text}</span>
        ),
      )}
    </>
  );
}

export function CheatsheetTab() {
  const [category, setCategory] = useState<CheatsheetCategory>('all');
  const [query, setQuery] = useState('');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const visible = CHEATSHEET_ENTRIES.filter((entry) => {
    if (category !== 'all' && entry.category !== category) return false;
    return matchesVietnameseQuery(
      [entry.title, entry.command, entry.purpose, entry.categoryLabel, entry.caution ?? ''],
      query,
    );
  });

  const handleCopy = (id: string, cmd: string) => {
    void navigator.clipboard?.writeText(cmd);
    setCopiedId(id);
    window.setTimeout(() => setCopiedId((cur) => (cur === id ? null : cur)), 1500);
  };

  return (
    <div className="space-y-4">
      <section className="surface-card p-5 space-y-4">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-lg font-bold">Sổ Lệnh Ops Thực Chiến (Tìm tiếng Việt không dấu)</h2>
            <p className="text-xs sm:text-sm" style={{ color: 'var(--muted)' }}>
              Gõ thử <code className="font-mono-tech">cong</code>, <code className="font-mono-tech">duong dan</code>, <code className="font-mono-tech">dns</code> hoặc <code className="font-mono-tech">ss -tulnp</code> để lọc ngay.
            </p>
          </div>
          <div className="relative w-full sm:max-w-sm">
            <Search className="pointer-events-none absolute left-3 top-3.5 h-4 w-4" style={{ color: 'var(--muted)' }} />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Tìm lệnh, triệu chứng hoặc từ khóa..."
              className="min-h-[44px] w-full rounded-lg border py-2 pl-9 pr-9 text-sm"
              style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border-strong)', color: 'var(--fg)' }}
            />
            {query && (
              <button
                type="button"
                aria-label="Xóa tìm kiếm"
                onClick={() => setQuery('')}
                className="absolute right-2 top-2 flex h-7 w-7 cursor-pointer items-center justify-center rounded"
              >
                <X className="h-4 w-4" />
              </button>
            )}
          </div>
        </div>

        <div className="flex flex-wrap gap-1.5">
          {CATEGORIES.map((cat) => {
            const active = category === cat.id;
            return (
              <button
                key={cat.id}
                type="button"
                onClick={() => setCategory(cat.id)}
                className="min-h-[40px] cursor-pointer rounded-lg border px-3 py-1.5 text-xs font-semibold"
                style={{
                  backgroundColor: active ? 'var(--accent-solid)' : 'var(--surface)',
                  borderColor: active ? 'var(--accent-solid)' : 'var(--border-strong)',
                  color: active ? '#FFFFFF' : 'var(--fg)',
                }}
              >
                {cat.label}
              </button>
            );
          })}
        </div>
      </section>

      {visible.length === 0 ? (
        <section className="surface-card p-8 text-center space-y-3">
          <p className="text-sm font-medium" style={{ color: 'var(--muted)' }}>
            Không tìm thấy lệnh nào khớp với &ldquo;{query}&rdquo;.
          </p>
          <button
            type="button"
            onClick={() => {
              setQuery('');
              setCategory('all');
            }}
            className="min-h-[42px] cursor-pointer rounded-lg border px-4 py-2 text-sm font-semibold"
            style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border-strong)' }}
          >
            Đặt lại bộ lọc
          </button>
        </section>
      ) : (
        <div className="grid gap-3 md:grid-cols-2">
          {visible.map((entry) => (
            <article key={entry.id} className="surface-card flex flex-col justify-between p-4 space-y-3">
              <div className="space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <span
                    className="rounded-md border px-2 py-0.5 text-[11px] font-semibold"
                    style={{ backgroundColor: 'var(--surface-subtle)', borderColor: 'var(--border)', color: 'var(--muted)' }}
                  >
                    {entry.categoryLabel}
                  </span>
                </div>
                <h3 className="text-sm font-bold">
                  <HighlightedText text={entry.title} query={query} />
                </h3>
                <p className="text-xs sm:text-sm" style={{ color: 'var(--muted)' }}>
                  <HighlightedText text={entry.purpose} query={query} />
                </p>
              </div>

              <div className="space-y-2">
                <div
                  className="flex items-center justify-between gap-2 rounded-lg border px-3 py-2"
                  style={{ backgroundColor: 'var(--surface-subtle)', borderColor: 'var(--border)' }}
                >
                  <code className="font-mono-tech break-all text-xs">
                    <HighlightedText text={entry.command} query={query} />
                  </code>
                  <button
                    type="button"
                    onClick={() => handleCopy(entry.id, entry.command)}
                    className="inline-flex min-h-[34px] shrink-0 cursor-pointer items-center gap-1 rounded border px-2.5 text-xs font-medium"
                    style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border-strong)' }}
                  >
                    {copiedId === entry.id ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                    <span>{copiedId === entry.id ? 'Đã chép' : 'Chép'}</span>
                  </button>
                </div>
                {entry.caution && (
                  <div
                    className="flex items-start gap-2 rounded-lg border px-2.5 py-2 text-xs"
                    style={{ backgroundColor: 'var(--warn-bg)', borderColor: 'var(--warn-border)', color: 'var(--warn-fg)' }}
                  >
                    <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                    <span>{entry.caution}</span>
                  </div>
                )}
              </div>
            </article>
          ))}
        </div>
      )}
    </div>
  );
}
