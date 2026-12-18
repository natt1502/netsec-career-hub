import {
  Briefcase,
  BookOpen,
  Compass,
  Moon,
  ShieldCheck,
  Sun,
  Terminal,
  Wrench,
} from 'lucide-react';
import type { PaletteId, TabId, ThemeMode } from '../types/hub';

interface HeaderNavProps {
  activeTab: TabId;
  onSelectTab: (tab: TabId) => void;
  theme: ThemeMode;
  onToggleTheme: () => void;
  palette: PaletteId;
  onSelectPalette: (palette: PaletteId) => void;
  readinessDone: number;
  readinessTotal: number;
}

const NAV_ITEMS: Array<{ id: TabId; label: string; icon: typeof Compass }> = [
  { id: 'overview', label: 'Tổng Quan', icon: Compass },
  { id: 'playbooks', label: 'Playbook Đi Làm', icon: ShieldCheck },
  { id: 'workbench', label: 'Xưởng Công Cụ', icon: Wrench },
  { id: 'cheatsheet', label: 'Sổ Lệnh Ops', icon: Terminal },
  { id: 'interview', label: 'Phỏng Vấn 5p', icon: BookOpen },
  { id: 'cv', label: 'CV & GitHub', icon: Briefcase },
];

const PALETTE_SWATCHES: Array<{ id: PaletteId; label: string; color: string }> = [
  { id: 'emerald', label: 'Ngọc Lục Bảo & Giấy Ấm', color: '#0D7A5F' },
  { id: 'copper', label: 'Than Đá & Cam Đồng', color: '#B45309' },
  { id: 'teal', label: 'Xám Băng & Xanh Teal', color: '#0F766E' },
  { id: 'cobalt', label: 'Xanh Dương Chuẩn', color: '#1D4ED8' },
];

export function HeaderNav({
  activeTab,
  onSelectTab,
  theme,
  onToggleTheme,
  palette,
  onSelectPalette,
  readinessDone,
  readinessTotal,
}: HeaderNavProps) {
  return (
    <header
      className="no-print sticky top-0 z-30 border-b"
      style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
    >
      <div className="mx-auto max-w-6xl px-4 py-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <div
              className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl font-bold text-white"
              style={{ backgroundColor: 'var(--accent-solid)' }}
            >
              NS
            </div>
            <div className="min-w-0">
              <h1 className="truncate text-base font-bold sm:text-lg" style={{ color: 'var(--fg)' }}>
                NetSec Career Hub
              </h1>
              <p className="truncate text-xs" style={{ color: 'var(--muted)' }}>
                Trạm Thực Chiến SOC Tier 1 · Network Support · SysAdmin (0đ Cloud)
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <span
              className="tabular-nums rounded-full border px-3 py-1.5 text-xs font-semibold"
              style={{
                backgroundColor: 'var(--surface-subtle)',
                borderColor: 'var(--border)',
                color: 'var(--fg)',
              }}
            >
              Sẵn sàng: {readinessDone}/{readinessTotal}
            </span>

            <div
              role="group"
              aria-label="Chọn bảng màu giao diện"
              className="inline-flex min-h-[44px] items-center gap-1.5 rounded-lg border px-2.5"
              style={{ backgroundColor: 'var(--surface-subtle)', borderColor: 'var(--border-strong)' }}
            >
              {PALETTE_SWATCHES.map((sw) => {
                const active = palette === sw.id;
                return (
                  <button
                    key={sw.id}
                    type="button"
                    title={sw.label}
                    aria-label={`Đổi bảng màu: ${sw.label}`}
                    aria-pressed={active}
                    onClick={() => onSelectPalette(sw.id)}
                    className="flex h-6 w-6 cursor-pointer items-center justify-center rounded-full transition-transform"
                    style={{
                      backgroundColor: sw.color,
                      outline: active ? `2px solid var(--fg)` : '2px solid transparent',
                      outlineOffset: '2px',
                      transform: active ? 'scale(1.08)' : undefined,
                    }}
                  />
                );
              })}
            </div>

            <button
              type="button"
              onClick={onToggleTheme}
              aria-label={theme === 'light' ? 'Bật chế độ tối' : 'Bật chế độ sáng'}
              className="inline-flex min-h-[44px] min-w-[44px] cursor-pointer items-center justify-center rounded-lg border px-3 transition-colors"
              style={{
                backgroundColor: 'var(--surface)',
                borderColor: 'var(--border-strong)',
                color: 'var(--fg)',
              }}
            >
              {theme === 'light' ? <Moon className="h-4 w-4" /> : <Sun className="h-4 w-4" />}
            </button>
          </div>
        </div>

        <nav className="mt-3 flex flex-wrap gap-1.5" aria-label="Điều hướng chính">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelectTab(item.id)}
                className="inline-flex min-h-[44px] cursor-pointer items-center gap-2 rounded-lg border px-3.5 py-2 text-xs font-semibold transition-colors sm:text-sm"
                style={{
                  backgroundColor: active ? 'var(--accent-solid)' : 'var(--surface)',
                  borderColor: active ? 'var(--accent-solid)' : 'var(--border)',
                  color: active ? '#FFFFFF' : 'var(--fg)',
                }}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>
      </div>
    </header>
  );
}
