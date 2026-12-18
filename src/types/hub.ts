export type TabId =
  | 'overview'
  | 'playbooks'
  | 'workbench'
  | 'cheatsheet'
  | 'interview'
  | 'cv';

export type WorkbenchMode = 'analyzer' | 'vlsm' | 'incident';

export type SamplePresetId =
  | 'pcap-attack'
  | 'pcap-cleartext'
  | 'pcap-normal'
  | 'log-web'
  | 'log-ssh'
  | 'log-normal';

export type ThemeMode = 'light' | 'dark';

export type PaletteId = 'emerald' | 'copper' | 'teal' | 'cobalt';

export type RoleTrack = 'all' | 'soc' | 'netops' | 'sysadmin';

export interface ToolShowcase {
  id: 'packet-guard' | 'log-guard' | 'net-diag';
  name: string;
  tagline: string;
  plainSummary: string;
  webCapabilityLabel: string;
  targetWorkbenchMode: WorkbenchMode;
  samplePresetId?: SamplePresetId;
  layerScope: string;
  localPath: string;
  demoPath: string;
  cliExample: string;
  webCommand: string;
  testBadge: string;
  highlights: string[];
}

export interface KnowledgeAppItem {
  id: 'vlu-pathfinder' | 'netsec-atlas' | 'infraops-fieldbook';
  name: string;
  whenToChooseBadge: string;
  audience: string;
  summary: string;
  appPath: string;
  localPath: string;
  modulesCountLabel: string;
}

export interface ReadinessItem {
  id: string;
  label: string;
  category: 'Công cụ' | 'Thực hành' | 'Hồ sơ CV' | 'Phỏng vấn';
}

export interface PlaybookStep {
  id: string;
  title: string;
  command: string;
  osLabel: string;
  greenSignal: string;
  redSignal: string;
  note: string;
}

export interface WorkPlaybook {
  id: string;
  title: string;
  role: Exclude<RoleTrack, 'all'>;
  severityLabel: string;
  symptom: string;
  linkedToolLabel: string;
  linkedDemoPath: string;
  escalationCriteria: string;
  steps: PlaybookStep[];
}

export type CheatsheetCategory =
  | 'all'
  | 'windows-ad'
  | 'linux-systemd'
  | 'wireshark-tcpdump'
  | 'cisco-ios'
  | 'tls-dns'
  | 'backup-hardening';

export interface CheatsheetEntry {
  id: string;
  category: Exclude<CheatsheetCategory, 'all'>;
  categoryLabel: string;
  title: string;
  command: string;
  purpose: string;
  caution?: string;
}

export type InterviewCategory =
  | 'all'
  | 'packet-guard'
  | 'log-guard'
  | 'net-diag'
  | 'situational';

export interface DemoScriptPhase {
  minuteRange: string;
  title: string;
  action: string;
  spokenCue: string;
}

export interface InterviewQuestion {
  id: string;
  category: Exclude<InterviewCategory, 'all'>;
  categoryLabel: string;
  question: string;
  shortAnswer: string;
  keyPoints: string[];
  followUpTrap: string;
}

export interface IncidentDraft {
  ticketId: string;
  title: string;
  severity: 'P1 - Nghiêm trọng' | 'P2 - Cao' | 'P3 - Trung bình';
  reporter: string;
  affectedSystem: string;
  symptom: string;
  evidenceSummary: string;
  containmentActions: string;
  rootCause: string;
  nextPrevention: string;
}

export interface CvProfile {
  fullName: string;
  headlineVi: string;
  headlineEn: string;
  location: string;
  emailPlaceholder: string;
  githubHandle: string;
  linkedinHandle: string;
  universityLineVi: string;
  universityLineEn: string;
  summaryVi: string;
  summaryEn: string;
}

export interface HubState {
  schemaVersion: 1;
  theme: ThemeMode;
  palette: PaletteId;
  completedChecklistIds: string[];
  completedPlaybookStepKeys: string[];
  masteredQuestionIds: string[];
  cvProfile: CvProfile;
  incidentDraft: IncidentDraft;
}
