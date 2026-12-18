import { beforeEach, describe, expect, it } from 'vitest';
import { buildCvMarkdown, buildGithubProfileReadme } from '../src/lib/cvTemplates';
import { buildIncidentReportMarkdown } from '../src/lib/incidentMarkdown';
import {
  DEFAULT_CV_PROFILE,
  DEFAULT_INCIDENT_DRAFT,
  HUB_STORAGE_KEY,
  createDefaultHubState,
  exportHubStateJson,
  getCvPlaceholderWarnings,
  importHubStateJson,
  loadHubState,
} from '../src/lib/storage';

describe('storage and markdown builders', () => {
  beforeEach(() => {
    if (!window.localStorage) {
      const store = new Map<string, string>();
      Object.defineProperty(window, 'localStorage', {
        configurable: true,
        value: {
          getItem: (k: string) => store.get(k) ?? null,
          setItem: (k: string, v: string) => store.set(k, String(v)),
          removeItem: (k: string) => store.delete(k),
          clear: () => store.clear(),
        },
      });
    }
    window.localStorage.clear();
  });

  it('recovers cleanly when localStorage holds corrupted JSON', () => {
    window.localStorage.setItem(HUB_STORAGE_KEY, '{not-valid-json');
    const state = loadHubState();
    expect(state.schemaVersion).toBe(1);
    expect(state.theme).toBe('light');
    expect(state.completedChecklistIds).toEqual([]);
  });

  it('generates incident markdown and CV/GitHub markdown with live origin links', () => {
    const incMd = buildIncidentReportMarkdown(DEFAULT_INCIDENT_DRAFT, '2026-12-10 12:00 UTC+7');
    expect(incMd).toContain('INC-2026-042');
    expect(incMd).toContain('2026-12-10 12:00 UTC+7');

    const origin = 'https://netsec-career-hub.pages.dev';
    const cvVi = buildCvMarkdown(DEFAULT_CV_PROFILE, origin, 'vi');
    expect(cvVi).toContain(`${origin}/demos/packet-guard.html`);
    expect(cvVi).toContain(`${origin}/demos/log-guard.html`);
    expect(cvVi).toContain(`${origin}/demos/net-diag.html`);
    expect(cvVi).toContain('https://github.com/natt1502/packet-guard');

    const gh = buildGithubProfileReadme(DEFAULT_CV_PROFILE, origin);
    expect(gh).toContain(`(${origin})`);
    expect(gh).toContain(`${origin}/demos/net-diag.html`);
    expect(gh).toContain('https://github.com/natt1502/netsec-career-hub');
  });

  it('exports/imports hub backup JSON safely and flags CV placeholder fields', () => {
    const base = createDefaultHubState();
    expect(base.palette).toBe('emerald');
    base.palette = 'copper';
    base.completedChecklistIds = ['chk-pg-run', 'chk-lg-run'];
    const exported = exportHubStateJson(base);

    const imported = importHubStateJson(exported);
    expect(imported.ok).toBe(true);
    if (imported.ok) {
      expect(imported.state.palette).toBe('copper');
      expect(imported.state.completedChecklistIds).toEqual(['chk-pg-run', 'chk-lg-run']);
    }

    const bad = importHubStateJson('{broken');
    expect(bad.ok).toBe(false);

    const warnings = getCvPlaceholderWarnings(DEFAULT_CV_PROFILE);
    expect(warnings.length).toBeGreaterThanOrEqual(2);
  });
});
