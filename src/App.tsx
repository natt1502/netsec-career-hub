import { useEffect, useState } from 'react';
import { CheatsheetTab } from './components/CheatsheetTab';
import { CvTab } from './components/CvTab';
import { HeaderNav } from './components/HeaderNav';
import { InterviewTab } from './components/InterviewTab';
import { OverviewTab } from './components/OverviewTab';
import { PlaybooksTab } from './components/PlaybooksTab';
import { WorkbenchTab } from './components/WorkbenchTab';
import { READINESS_CHECKLIST } from './data/ecosystemData';
import { loadHubState, saveHubState } from './lib/storage';
import type { CvProfile, HubState, IncidentDraft, TabId } from './types/hub';

const VALID_TABS: TabId[] = ['overview', 'playbooks', 'workbench', 'cheatsheet', 'interview', 'cv'];

function readTabFromHash(): TabId {
  if (typeof window === 'undefined') return 'overview';
  const h = window.location.hash.replace(/^#/, '') as TabId;
  return VALID_TABS.includes(h) ? h : 'overview';
}

function toggleListItem(list: string[], id: string): string[] {
  return list.includes(id) ? list.filter((x) => x !== id) : [...list, id];
}

export function App() {
  const [state, setState] = useState<HubState>(() => loadHubState());
  const [activeTab, setActiveTab] = useState<TabId>(() => readTabFromHash());

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', state.theme);
    saveHubState(state);
  }, [state]);

  useEffect(() => {
    const onHash = () => setActiveTab(readTabFromHash());
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  const handleSelectTab = (tab: TabId) => {
    setActiveTab(tab);
    if (typeof window !== 'undefined') {
      window.location.hash = tab;
    }
  };

  const handleToggleChecklist = (id: string) => {
    setState((prev) => ({
      ...prev,
      completedChecklistIds: toggleListItem(prev.completedChecklistIds, id),
    }));
  };

  const handleTogglePlaybookStep = (stepKey: string) => {
    setState((prev) => ({
      ...prev,
      completedPlaybookStepKeys: toggleListItem(prev.completedPlaybookStepKeys, stepKey),
    }));
  };

  const handleResetPlaybook = (playbookId: string) => {
    setState((prev) => ({
      ...prev,
      completedPlaybookStepKeys: prev.completedPlaybookStepKeys.filter(
        (key) => !key.startsWith(`${playbookId}:`),
      ),
    }));
  };

  const handleToggleMastered = (id: string) => {
    setState((prev) => ({
      ...prev,
      masteredQuestionIds: toggleListItem(prev.masteredQuestionIds, id),
    }));
  };

  const handleChangeIncidentDraft = (draft: IncidentDraft) => {
    setState((prev) => ({ ...prev, incidentDraft: draft }));
  };

  const handleChangeCvProfile = (cvProfile: CvProfile) => {
    setState((prev) => ({ ...prev, cvProfile }));
  };

  return (
    <div className="min-h-screen flex flex-col">
      <HeaderNav
        activeTab={activeTab}
        onSelectTab={handleSelectTab}
        theme={state.theme}
        onToggleTheme={() =>
          setState((prev) => ({ ...prev, theme: prev.theme === 'light' ? 'dark' : 'light' }))
        }
        readinessDone={state.completedChecklistIds.length}
        readinessTotal={READINESS_CHECKLIST.length}
      />

      <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-6">
        {activeTab === 'overview' && (
          <OverviewTab
            completedChecklistIds={state.completedChecklistIds}
            onToggleChecklist={handleToggleChecklist}
            onNavigateTab={handleSelectTab}
          />
        )}
        {activeTab === 'playbooks' && (
          <PlaybooksTab
            completedStepKeys={state.completedPlaybookStepKeys}
            onToggleStep={handleTogglePlaybookStep}
            onResetPlaybook={handleResetPlaybook}
          />
        )}
        {activeTab === 'workbench' && (
          <WorkbenchTab
            incidentDraft={state.incidentDraft}
            onChangeIncidentDraft={handleChangeIncidentDraft}
          />
        )}
        {activeTab === 'cheatsheet' && <CheatsheetTab />}
        {activeTab === 'interview' && (
          <InterviewTab
            masteredQuestionIds={state.masteredQuestionIds}
            onToggleMastered={handleToggleMastered}
          />
        )}
        {activeTab === 'cv' && (
          <CvTab profile={state.cvProfile} onChangeProfile={handleChangeCvProfile} />
        )}
      </main>

      <footer
        className="no-print border-t py-4 text-center text-xs"
        style={{ borderColor: 'var(--border)', color: 'var(--muted)' }}
      >
        NetSec Career Hub · Bộ 3 công cụ thực chiến (PacketGuard · LogGuard · NetDiag) &amp; 3 kho học tập tĩnh 0đ
      </footer>
    </div>
  );
}
