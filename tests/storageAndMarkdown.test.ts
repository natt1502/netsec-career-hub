import { beforeEach, describe, expect, it } from 'vitest';
import { buildCvMarkdown, buildGithubProfileReadme } from '../src/lib/cvTemplates';
import { buildIncidentReportMarkdown } from '../src/lib/incidentMarkdown';
import { DEFAULT_CV_PROFILE, DEFAULT_INCIDENT_DRAFT, HUB_STORAGE_KEY, loadHubState } from '../src/lib/storage';

describe('storage and markdown builders', () => {
  beforeEach(() => {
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

    const gh = buildGithubProfileReadme(DEFAULT_CV_PROFILE, origin);
    expect(gh).toContain(`(${origin})`);
    expect(gh).toContain(`${origin}/demos/net-diag.html`);
  });
});
