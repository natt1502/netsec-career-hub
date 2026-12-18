import type { CvProfile, HubState, IncidentDraft, PaletteId } from '../types/hub';

export const HUB_STORAGE_KEY = 'netsec_career_hub_v1';

export const DEFAULT_CV_PROFILE: CvProfile = {
  fullName: 'Đỗ Cao Phúc',
  headlineVi: 'Sinh viên MMT&TTDL · Thực tập sinh SOC Tier 1 / Network & IT Support',
  headlineEn: 'Computer Networks Student · SOC Tier 1 / Network & IT Support Intern',
  location: 'TP. Hồ Chí Minh, Việt Nam',
  emailPlaceholder: 'email-cua-ban@example.com',
  githubHandle: 'github.com/your-username',
  linkedinHandle: 'linkedin.com/in/your-username',
  universityLineVi: 'Đại học Văn Lang (VLU) — Chuyên ngành Mạng máy tính & Truyền thông dữ liệu',
  universityLineEn: 'Van Lang University (VLU) — B.Eng. in Computer Networks & Data Communications',
  summaryVi:
    'Sinh viên định hướng Vận hành Mạng & An ninh mạng (SOC Tier 1 / Network Support). Tự thiết kế và hoàn thiện bộ 3 công cụ Python (PacketGuard, LogGuard, NetDiag) để bóc tách gói tin .pcapng, điều tra log Nginx/SSH và chẩn đoán sự cố mạng L1–L7 kèm kiểm thử tự động.',
  summaryEn:
    'Networking & Cybersecurity undergraduate targeting SOC Tier 1 and Network/IT Support roles. Built a tested 3-tool Python suite (PacketGuard, LogGuard, NetDiag) for .pcap/.pcapng packet inspection, Nginx/SSH sliding-window log triage, and L1–L7 network diagnostics with offline HTML reporting.',
};

export const DEFAULT_INCIDENT_DRAFT: IncidentDraft = {
  ticketId: 'INC-2026-042',
  title: 'Nghi vấn Brute-force SSH và chiếm quyền tài khoản ops ngoài giờ',
  severity: 'P2 - Cao',
  reporter: 'LogGuard Automated Alert (auth.log)',
  affectedSystem: 'Ubuntu Web/App Server (VLAN 20 — 10.20.20.15)',
  symptom: 'Hệ thống ghi nhận chuỗi đăng nhập thất bại liên tiếp từ IP lạ lúc 02:14 UTC+7, sau đó có 1 phiên Accepted password.',
  evidenceSummary:
    '- LogGuard cảnh báo SSH_BRUTE_FORCE (>= 5 lần trong 5 phút) + SSH_COMPROMISE.\n- Thời điểm 02:14:32 UTC+7 trùng khung OFF_HOURS_LOGIN.',
  containmentActions:
    '1. Kiểm tra phiên đang mở bằng `who`, `w` và `ss -tp`.\n2. Khóa tạm tài khoản `ops` (`usermod -L ops`) và chặn IP nguồn trên Firewall.\n3. Xuất bản sao `/var/log/auth.log` + kiểm tra `~/.ssh/authorized_keys`.',
  rootCause: 'Tài khoản `ops` còn cho phép PasswordAuthentication và chưa giới hạn IP SSH qua VPN/Bastion.',
  nextPrevention: 'Tắt PasswordAuthentication, bắt buộc SSH Key + Fail2ban/NFTables và bật cảnh báo đăng nhập 22:00–05:59.',
};

export function createDefaultHubState(): HubState {
  return {
    schemaVersion: 1,
    theme: 'light',
    palette: 'emerald',
    completedChecklistIds: [],
    completedPlaybookStepKeys: [],
    masteredQuestionIds: [],
    cvProfile: { ...DEFAULT_CV_PROFILE },
    incidentDraft: { ...DEFAULT_INCIDENT_DRAFT },
  };
}

function asStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return Array.from(new Set(value.filter((item): item is string => typeof item === 'string')));
}

export function sanitizeHubState(parsed: unknown): HubState {
  const fallback = createDefaultHubState();
  if (typeof parsed !== 'object' || parsed === null) return fallback;
  const rec = parsed as Record<string, unknown>;

  const rawCv = (typeof rec['cvProfile'] === 'object' && rec['cvProfile'] !== null
    ? rec['cvProfile']
    : {}) as Record<string, unknown>;
  const rawInc = (typeof rec['incidentDraft'] === 'object' && rec['incidentDraft'] !== null
    ? rec['incidentDraft']
    : {}) as Record<string, unknown>;

  const severityRaw = rawInc['severity'];
  const validSeverity =
    severityRaw === 'P1 - Nghiêm trọng' || severityRaw === 'P2 - Cao' || severityRaw === 'P3 - Trung bình'
      ? severityRaw
      : fallback.incidentDraft.severity;

  const rawPalette = rec['palette'];
  const validPalette: PaletteId =
    rawPalette === 'emerald' || rawPalette === 'copper' || rawPalette === 'teal' || rawPalette === 'cobalt'
      ? rawPalette
      : fallback.palette;

  return {
    schemaVersion: 1,
    theme: rec['theme'] === 'dark' ? 'dark' : 'light',
    palette: validPalette,
    completedChecklistIds: asStringArray(rec['completedChecklistIds']),
    completedPlaybookStepKeys: asStringArray(rec['completedPlaybookStepKeys']),
    masteredQuestionIds: asStringArray(rec['masteredQuestionIds']),
    cvProfile: {
      fullName: typeof rawCv['fullName'] === 'string' ? rawCv['fullName'] : fallback.cvProfile.fullName,
      headlineVi: typeof rawCv['headlineVi'] === 'string' ? rawCv['headlineVi'] : fallback.cvProfile.headlineVi,
      headlineEn: typeof rawCv['headlineEn'] === 'string' ? rawCv['headlineEn'] : fallback.cvProfile.headlineEn,
      location: typeof rawCv['location'] === 'string' ? rawCv['location'] : fallback.cvProfile.location,
      emailPlaceholder:
        typeof rawCv['emailPlaceholder'] === 'string' ? rawCv['emailPlaceholder'] : fallback.cvProfile.emailPlaceholder,
      githubHandle: typeof rawCv['githubHandle'] === 'string' ? rawCv['githubHandle'] : fallback.cvProfile.githubHandle,
      linkedinHandle: typeof rawCv['linkedinHandle'] === 'string' ? rawCv['linkedinHandle'] : fallback.cvProfile.linkedinHandle,
      universityLineVi:
        typeof rawCv['universityLineVi'] === 'string' ? rawCv['universityLineVi'] : fallback.cvProfile.universityLineVi,
      universityLineEn:
        typeof rawCv['universityLineEn'] === 'string' ? rawCv['universityLineEn'] : fallback.cvProfile.universityLineEn,
      summaryVi: typeof rawCv['summaryVi'] === 'string' ? rawCv['summaryVi'] : fallback.cvProfile.summaryVi,
      summaryEn: typeof rawCv['summaryEn'] === 'string' ? rawCv['summaryEn'] : fallback.cvProfile.summaryEn,
    },
    incidentDraft: {
      ticketId: typeof rawInc['ticketId'] === 'string' ? rawInc['ticketId'] : fallback.incidentDraft.ticketId,
      title: typeof rawInc['title'] === 'string' ? rawInc['title'] : fallback.incidentDraft.title,
      severity: validSeverity,
      reporter: typeof rawInc['reporter'] === 'string' ? rawInc['reporter'] : fallback.incidentDraft.reporter,
      affectedSystem:
        typeof rawInc['affectedSystem'] === 'string'
          ? rawInc['affectedSystem']
          : fallback.incidentDraft.affectedSystem,
      symptom: typeof rawInc['symptom'] === 'string' ? rawInc['symptom'] : fallback.incidentDraft.symptom,
      evidenceSummary:
        typeof rawInc['evidenceSummary'] === 'string'
          ? rawInc['evidenceSummary']
          : fallback.incidentDraft.evidenceSummary,
      containmentActions:
        typeof rawInc['containmentActions'] === 'string'
          ? rawInc['containmentActions']
          : fallback.incidentDraft.containmentActions,
      rootCause: typeof rawInc['rootCause'] === 'string' ? rawInc['rootCause'] : fallback.incidentDraft.rootCause,
      nextPrevention:
        typeof rawInc['nextPrevention'] === 'string'
          ? rawInc['nextPrevention']
          : fallback.incidentDraft.nextPrevention,
    },
  };
}

export function loadHubState(): HubState {
  const fallback = createDefaultHubState();
  if (typeof window === 'undefined') return fallback;
  try {
    const raw = window.localStorage.getItem(HUB_STORAGE_KEY);
    if (!raw) return fallback;
    const parsed: unknown = JSON.parse(raw);
    return sanitizeHubState(parsed);
  } catch {
    return fallback;
  }
}

export function exportHubStateJson(state: HubState): string {
  return JSON.stringify(state, null, 2);
}

export function importHubStateJson(
  rawJson: string,
): { ok: true; state: HubState } | { ok: false; error: string } {
  try {
    const parsed: unknown = JSON.parse(rawJson);
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      return { ok: false, error: 'File JSON không đúng định dạng sao lưu của NetSec Career Hub.' };
    }
    return { ok: true, state: sanitizeHubState(parsed) };
  } catch {
    return { ok: false, error: 'Không đọc được nội dung JSON (file có thể bị hỏng hoặc sai định dạng).' };
  }
}

export function getCvPlaceholderWarnings(profile: CvProfile): string[] {
  const warnings: string[] = [];
  if (!profile.fullName.trim()) {
    warnings.push('Chưa nhập Họ và tên.');
  }
  if (!profile.emailPlaceholder.trim() || profile.emailPlaceholder.includes('example.com')) {
    warnings.push('Email đang dùng địa chỉ mẫu (example.com).');
  }
  if (!profile.githubHandle.trim() || profile.githubHandle.includes('your-username')) {
    warnings.push('GitHub đang dùng đường dẫn mẫu (your-username).');
  }
  if (profile.linkedinHandle.includes('your-username')) {
    warnings.push('LinkedIn đang dùng đường dẫn mẫu (your-username).');
  }
  return warnings;
}

export function saveHubState(state: HubState): void {
  if (typeof window === 'undefined') return;
  try {
    window.localStorage.setItem(HUB_STORAGE_KEY, JSON.stringify(state));
  } catch {
    // Ignore quota failure safely
  }
}

export function formatUtc7Timestamp(date: Date = new Date()): string {
  const utc7Ms = date.getTime() + 7 * 60 * 60 * 1000;
  const d = new Date(utc7Ms);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())} UTC+7`;
}
