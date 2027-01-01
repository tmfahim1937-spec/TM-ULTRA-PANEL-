import { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  Archive,
  Clock,
  Copy,
  Database,
  Download,
  FolderOpen,
  Globe,
  HardDrive,
  Pause,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  Save,
  Search,
  Send,
  Settings,
  Skull,
  Square,
  Terminal,
  Trash2,
  Users,
  Wrench,
  X,
} from 'lucide-react';
import {
  classifyLogLevel,
} from '../utils/minecraft';
import { authFetch } from '../lib/firebase';
import {
  SERVER_ICONS,
  type IntegrationStatus,
  type NodeOperationRecord,
  type NodeRecord,
  type ScheduleRecord,
  type ScheduleRunRecord,
  type ServerRecord,
  type SubuserRecord,
  type ToastMessage,
  type UserProfile,
} from '../types';
import { ConfirmDialog } from './Toast';
import { MinecraftVersionSelector } from './MinecraftVersionSelector';
import { ServerFileManager } from './ServerFileManager';
import { ServerBackupCenter } from './ServerBackupCenter';
import { ServerDatabasesPanel } from './ServerDatabasesPanel';
import { NetworkDnsPanel } from './NetworkDnsPanel';

interface ServersViewProps {
  mode: 'servers' | 'files' | 'backups' | 'databases' | 'network' | 'schedules';
  user: UserProfile | null;
  servers: ServerRecord[];
  nodes: NodeRecord[];
  integration: IntegrationStatus | null;
  wizardOpen: boolean;
  onCloseWizard: () => void;
  onOpenWizard: () => void;
  onServersChanged: () => void;
  onToast: (t: Omit<ToastMessage, 'id'>) => void;
}

const COMMAND_SUGGESTIONS = [
  'list',
  'tps',
  'say Server restarting in 5 minutes',
  'save-all',
  'whitelist list',
  'whitelist add ',
  'op ',
  'gamerule keepInventory true',
  'spark profiler start',
];

export function ServersAndConsole({
  mode,
  user,
  servers,
  nodes,
  integration,
  wizardOpen,
  onCloseWizard,
  onOpenWizard,
  onServersChanged,
  onToast,
}: ServersViewProps) {
  const [selectedId, setSelectedId] = useState<number | null>(servers[0]?.id ?? null);
  const [detailTab, setDetailTab] = useState<'console' | 'files' | 'backups' | 'databases' | 'network' | 'schedules' | 'subusers' | 'settings'>('console');
  const [searchTerm, setSearchTerm] = useState('');
  const [confirmKill, setConfirmKill] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState<ServerRecord | null>(null);

  // Console state (connects to /ws/console for honest live status)
  const [consoleLines, setConsoleLines] = useState<{ ts: string; text: string }[]>([]);
  const [cmdInput, setCmdInput] = useState('');
  const [cmdHistory, setCmdHistory] = useState<string[]>([]);
  const [cmdHistIdx, setCmdHistIdx] = useState(-1);
  const [logFilter, setLogFilter] = useState<'all' | 'error' | 'warn' | 'info'>('all');
  const [logSearch, setLogSearch] = useState('');
  const [autoScroll, setAutoScroll] = useState(true);
  const [wsState, setWsState] = useState<'connecting' | 'ready' | 'closed'>('connecting');
  const logEndRef = useRef<HTMLDivElement | null>(null);

  // Operations / EULA / Schedules / Subusers / Settings state
  const [serverOps, setServerOps] = useState<NodeOperationRecord[]>([]);
  const [retryingProvision, setRetryingProvision] = useState(false);
  const [repairingServer, setRepairingServer] = useState(false);
  const [eulaChecked, setEulaChecked] = useState(false);
  const [acceptingEula, setAcceptingEula] = useState(false);
  const [scheduleList, setScheduleList] = useState<ScheduleRecord[]>([]);
  const [scheduleRunsById, setScheduleRunsById] = useState<Record<number, ScheduleRunRecord[]>>({});
  const [schedName, setSchedName] = useState('Nightly Restart');
  const [schedCron, setSchedCron] = useState('0 4 * * *');
  const [schedTimezone, setSchedTimezone] = useState('UTC');
  const [schedAction, setSchedAction] = useState<'restart' | 'backup' | 'command' | 'announcement' | 'maintenance'>('restart');
  const [schedPayload, setSchedPayload] = useState('');
  const [subuserList, setSubuserList] = useState<SubuserRecord[]>([]);
  const [subuserEmail, setSubuserEmail] = useState('');
  const [subuserPerms, setSubuserPerms] = useState<string[]>(['console.read', 'files.read']);
  const [settingsForm, setSettingsForm] = useState({
    name: '',
    description: '',
    javaVersion: 21,
    jvmFlags: '',
    memoryMb: 4096,
    cpuLimit: 200,
  });
  const [savingSettings, setSavingSettings] = useState(false);
  const [confirmReinstall, setConfirmReinstall] = useState(false);

  // Server Creation Wizard state (dynamic version/build/java)
  const [wizStep, setWizStep] = useState(1);
  const [wizForm, setWizForm] = useState({
    name: 'Survival Realm',
    description: 'Primary PaperMC community world',
    edition: 'java' as 'java' | 'bedrock',
    software: 'paper',
    minecraftVersion: '1.21.4',
    softwareBuild: '',
    javaVersion: 21,
    jvmFlags: '',
    nodeId: '' as string,
    memoryMb: 4096,
    cpuLimit: 200,
    diskMb: 25600,
    primaryPort: 25565,
    startupCommand: 'java -Xms128M -Xmx{{SERVER_MEMORY}}M -jar server.jar --nogui',
  });

  const notifyHelper = (title: string, message?: string, type: 'info' | 'success' | 'warning' | 'error' = 'info') => {
    onToast({ title, message, type });
  };

  useEffect(() => {
    if (servers.length > 0 && (selectedId === null || !servers.some((s) => s.id === selectedId))) {
      setSelectedId(servers[0].id);
    }
  }, [servers, selectedId]);

  useEffect(() => {
    if (mode === 'files') setDetailTab('files');
    else if (mode === 'backups') setDetailTab('backups');
    else if (mode === 'databases') setDetailTab('databases');
    else if (mode === 'network') setDetailTab('network');
    else if (mode === 'schedules') setDetailTab('schedules');
    else setDetailTab('console');
  }, [mode]);

  // Real WebSocket handshake to /ws/console
  useEffect(() => {
    if (detailTab !== 'console') return;
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const ws = new WebSocket(`${proto}//${window.location.host}/ws/console`);
    setWsState('connecting');
    ws.onopen = () => setWsState('ready');
    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(String(ev.data)) as {
          type?: string;
          serverId?: number | null;
          line?: string;
          message?: string;
          timestamp?: string;
        };
        if (msg.type === 'console' && msg.line) {
          if (msg.serverId != null && selectedId != null && msg.serverId !== selectedId) return;
          setConsoleLines((prev) => [
            ...prev.slice(-299),
            { ts: msg.timestamp || new Date().toISOString(), text: msg.line! },
          ]);
        } else if (msg.message) {
          setConsoleLines((prev) => [
            ...prev.slice(-299),
            { ts: msg.timestamp || new Date().toISOString(), text: `[INFO] ${msg.message}` },
          ]);
        }
      } catch {
        // Ignore malformed frame
      }
    };
    ws.onerror = () => setWsState('closed');
    ws.onclose = () => setWsState('closed');
    return () => ws.close();
  }, [detailTab, selectedId]);

  useEffect(() => {
    if (autoScroll) logEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [consoleLines, autoScroll]);

  const activeServer = servers.find((s) => s.id === selectedId) ?? null;

  const loadServerOperations = async (serverId: number) => {
    try {
      const r = await authFetch(`/api/servers/${serverId}/operations`);
      if (r.ok) {
        const j = await r.json();
        setServerOps(j.operations || []);
      }
    } catch {
      // Leave existing list intact on transient error
    }
  };

  useEffect(() => {
    if (!user || !activeServer) {
      setServerOps([]);
      return;
    }
    void loadServerOperations(activeServer.id);
    setSettingsForm({
      name: activeServer.name,
      description: activeServer.description || '',
      javaVersion: activeServer.javaVersion || 21,
      jvmFlags: activeServer.jvmFlags || '',
      memoryMb: activeServer.memoryMb,
      cpuLimit: activeServer.cpuLimit,
    });
    if (detailTab === 'schedules') {
      void authFetch(`/api/servers/${activeServer.id}/schedules`)
        .then((r) => r.json())
        .then((j) => setScheduleList(j.schedules || []))
        .catch(() => {});
    }
    if (detailTab === 'subusers') {
      void authFetch(`/api/servers/${activeServer.id}/subusers`)
        .then((r) => r.json())
        .then((j) => setSubuserList(j.subusers || []))
        .catch(() => {});
    }
  }, [user, activeServer, detailTab]);

  const activeCreateOp = serverOps.find(
    (o) =>
      (o.operationType === 'server.create' || o.operationType === 'server.repair') &&
      (o.status === 'queued' || o.status === 'dispatched')
  );
  const latestCreateOp = serverOps.find((o) => o.operationType === 'server.create') ?? null;
  const latestServerOp = serverOps[0] ?? null;
  const isUnprovisioned = Boolean(
    activeServer && (activeServer.status === 'pending_provision' || !activeServer.containerId)
  );
  const needsEulaAcceptance = Boolean(
    activeServer && activeServer.edition !== 'bedrock' && !activeServer.eulaAccepted
  );

  useEffect(() => {
    setEulaChecked(false);
  }, [activeServer?.id]);

  const handleAcceptEula = async () => {
    if (!activeServer || !user || !eulaChecked) return;
    setAcceptingEula(true);
    try {
      const res = await authFetch(`/api/servers/${activeServer.id}/eula`, {
        method: 'POST',
        body: JSON.stringify({ accepted: true }),
      });
      const json = await res.json();
      if (!res.ok) {
        onToast({ type: 'error', title: 'Could not save EULA acceptance', message: json.error });
      } else {
        onToast({
          type: 'success',
          title: 'Minecraft EULA accepted',
          message: `Recorded explicit EULA acceptance for ${activeServer.name}.`,
        });
        setConsoleLines((prev) => [
          ...prev,
          { ts: new Date().toISOString(), text: `[INFO] Explicit Minecraft EULA acceptance saved for server #${activeServer.id}.` },
        ]);
        onServersChanged();
      }
    } catch {
      onToast({ type: 'error', title: 'Network error saving EULA acceptance' });
    } finally {
      setAcceptingEula(false);
    }
  };

  const handleRepairServer = async () => {
    if (!activeServer || !user) return;
    setRepairingServer(true);
    try {
      const res = await authFetch(`/api/servers/${activeServer.id}/repair`, {
        method: 'POST',
      });
      const json = await res.json();
      if (!res.ok) {
        onToast({ type: 'warning', title: 'Cannot repair container', message: json.error });
        setConsoleLines((prev) => [
          ...prev,
          { ts: new Date().toISOString(), text: `[WARN] Repair rejected: ${json.error}` },
        ]);
      } else {
        onToast({
          type: 'success',
          title: `Container repair queued for "${activeServer.name}"`,
          message: json.note,
        });
        setConsoleLines((prev) => [
          ...prev,
          {
            ts: new Date().toISOString(),
            text: `[INFO] ${json.note || `Queued server.repair for server #${activeServer.id}.`}`,
          },
        ]);
        onServersChanged();
      }
      await loadServerOperations(activeServer.id);
    } catch {
      onToast({ type: 'error', title: 'Network error queueing container repair' });
    } finally {
      setRepairingServer(false);
    }
  };

  const handleRetryProvision = async () => {
    if (!activeServer || !user) return;
    setRetryingProvision(true);
    try {
      const res = await authFetch(`/api/servers/${activeServer.id}/retry-provision`, {
        method: 'POST',
      });
      const json = await res.json();
      if (!res.ok) {
        onToast({
          type: 'warning',
          title: 'Cannot retry provisioning',
          message: json.error || 'Try again once the node is online.',
        });
        setConsoleLines((prev) => [
          ...prev,
          { ts: new Date().toISOString(), text: `[WARN] Retry provisioning rejected: ${json.error}` },
        ]);
      } else {
        onToast({
          type: 'success',
          title: `Provisioning queued for "${activeServer.name}"`,
          message: json.note,
        });
        setConsoleLines((prev) => [
          ...prev,
          {
            ts: new Date().toISOString(),
            text: `[INFO] ${json.note || `Queued server.create for server #${activeServer.id}.`}`,
          },
        ]);
        onServersChanged();
      }
      await loadServerOperations(activeServer.id);
    } catch {
      onToast({ type: 'error', title: 'Network error queueing provisioning retry' });
    } finally {
      setRetryingProvision(false);
    }
  };

  const handlePower = async (signal: 'start' | 'stop' | 'restart' | 'kill') => {
    if (!activeServer) {
      onToast({ type: 'warning', title: 'Select or create a server first.' });
      return;
    }
    if (!user) {
      onToast({ type: 'warning', title: 'Sign in required', message: 'Power controls require an authenticated session.' });
      return;
    }
    try {
      const res = await authFetch(`/api/servers/${activeServer.id}/power`, {
        method: 'POST',
        body: JSON.stringify({ signal }),
      });
      const json = await res.json();
      if (!res.ok) {
        onToast({ type: 'warning', title: `Cannot send "${signal}"`, message: json.error });
        setConsoleLines((prev) => [
          ...prev,
          { ts: new Date().toISOString(), text: `[WARN] ${json.error}` },
        ]);
      } else {
        onToast({
          type: 'success',
          title: `Power signal "${signal}" queued`,
          message: `Operation #${json.operationId} sent to TM Node Agent.`,
        });
        await loadServerOperations(activeServer.id);
      }
    } catch {
      onToast({ type: 'error', title: 'Network error sending power signal' });
    }
  };

  const handleSendCommand = async () => {
    const cmd = cmdInput.trim();
    if (!cmd) return;
    setCmdHistory((prev) => [cmd, ...prev.slice(0, 29)]);
    setCmdHistIdx(-1);
    setCmdInput('');
    setConsoleLines((prev) => [...prev, { ts: new Date().toISOString(), text: `> ${cmd}` }]);

    if (!user || !activeServer) {
      setConsoleLines((prev) => [
        ...prev,
        {
          ts: new Date().toISOString(),
          text: '[WARN] Command not dispatched: sign in and connect an online TM Node Agent VPS first.',
        },
      ]);
      return;
    }
    try {
      const res = await authFetch(`/api/servers/${activeServer.id}/command`, {
        method: 'POST',
        body: JSON.stringify({ command: cmd }),
      });
      const json = await res.json();
      if (!res.ok) {
        setConsoleLines((prev) => [...prev, { ts: new Date().toISOString(), text: `[ERROR] ${json.error}` }]);
      }
    } catch {
      setConsoleLines((prev) => [...prev, { ts: new Date().toISOString(), text: '[ERROR] Unable to reach backend proxy.' }]);
    }
  };

  const handleCreateServer = async () => {
    if (!user) {
      onToast({
        type: 'warning',
        title: 'Sign in required',
        message: 'Sign in with Google to save new servers to PostgreSQL.',
      });
      return;
    }
    try {
      const res = await authFetch('/api/servers', {
        method: 'POST',
        body: JSON.stringify({
          ...wizForm,
          nodeId: wizForm.nodeId ? parseInt(wizForm.nodeId, 10) : null,
        }),
      });
      const json = await res.json();
      if (!res.ok) {
        onToast({ type: 'error', title: 'Creation failed', message: json.error });
        return;
      }
      onToast({
        type: 'success',
        title: `Created "${json.server.name}"`,
        message: json.note,
      });
      onCloseWizard();
      setWizStep(1);
      onServersChanged();
    } catch {
      onToast({ type: 'error', title: 'Failed to create server' });
    }
  };

  const handleDeleteServer = async (srv: ServerRecord) => {
    setConfirmDelete(null);
    if (!user) return;
    const res = await authFetch(`/api/servers/${srv.id}`, { method: 'DELETE' });
    if (res.ok) {
      onToast({ type: 'success', title: `Deleted "${srv.name}"` });
      onServersChanged();
    } else {
      onToast({ type: 'error', title: 'Failed to delete server' });
    }
  };

  const handleCreateSchedule = async () => {
    if (!user || !activeServer) {
      onToast({ type: 'warning', title: 'Sign in and select a server first.' });
      return;
    }
    const res = await authFetch(`/api/servers/${activeServer.id}/schedules`, {
      method: 'POST',
      body: JSON.stringify({
        name: schedName,
        cronExpression: schedCron,
        timezone: schedTimezone,
        actionType: schedAction,
        payload: schedPayload,
      }),
    });
    const json = await res.json();
    if (res.ok) {
      setScheduleList((prev) => [json.schedule, ...prev]);
      setSchedPayload('');
      onToast({ type: 'success', title: 'Schedule saved to PostgreSQL' });
    } else {
      onToast({ type: 'error', title: json.error || 'Schedule creation failed' });
    }
  };

  const handleToggleSchedule = async (s: ScheduleRecord) => {
    if (!activeServer) return;
    const res = await authFetch(`/api/servers/${activeServer.id}/schedules/${s.id}`, {
      method: 'PATCH',
      body: JSON.stringify({ isActive: !s.isActive }),
    });
    if (res.ok) {
      const json = await res.json();
      setScheduleList((prev) => prev.map((x) => (x.id === s.id ? json.schedule : x)));
      onToast({ type: 'info', title: json.schedule.isActive ? 'Schedule resumed' : 'Schedule paused' });
    }
  };

  const handleDeleteSchedule = async (s: ScheduleRecord) => {
    if (!activeServer || !confirm(`Delete schedule "${s.name}"?`)) return;
    const res = await authFetch(`/api/servers/${activeServer.id}/schedules/${s.id}`, { method: 'DELETE' });
    if (res.ok) {
      setScheduleList((prev) => prev.filter((x) => x.id !== s.id));
      onToast({ type: 'info', title: `Deleted schedule "${s.name}"` });
    }
  };

  const handleRunScheduleNow = async (s: ScheduleRecord) => {
    if (!activeServer) return;
    const res = await authFetch(`/api/servers/${activeServer.id}/schedules/${s.id}/run`, { method: 'POST' });
    const json = await res.json();
    if (res.ok) {
      onToast({ type: json.run?.status === 'failed' ? 'warning' : 'success', title: `Run: ${json.run?.status}`, message: json.run?.message });
      setScheduleRunsById((prev) => ({
        ...prev,
        [s.id]: [json.run, ...(prev[s.id] || [])].slice(0, 10),
      }));
      setScheduleList((prev) => prev.map((x) => (x.id === s.id ? { ...x, lastStatus: json.run.status, lastRunAt: json.run.executedAt } : x)));
    } else {
      onToast({ type: 'error', title: json.error || 'Run failed' });
    }
  };

  const handleLoadScheduleRuns = async (schedId: number) => {
    if (!activeServer) return;
    const res = await authFetch(`/api/servers/${activeServer.id}/schedules/${schedId}/runs`);
    if (res.ok) {
      const json = await res.json();
      setScheduleRunsById((prev) => ({ ...prev, [schedId]: json.runs || [] }));
    }
  };

  const handleInviteSubuser = async () => {
    if (!user || !activeServer || !subuserEmail.trim()) {
      onToast({ type: 'warning', title: 'Provide a valid email and select a server.' });
      return;
    }
    const res = await authFetch(`/api/servers/${activeServer.id}/subusers`, {
      method: 'POST',
      body: JSON.stringify({ userEmail: subuserEmail.trim(), permissions: subuserPerms }),
    });
    const json = await res.json();
    if (res.ok) {
      setSubuserEmail('');
      setSubuserList((prev) => [json.subuser, ...prev.filter((x) => x.id !== json.subuser.id)]);
      onToast({ type: 'success', title: 'Subuser permissions saved' });
    } else {
      onToast({ type: 'error', title: json.error || 'Invalid email or server selection' });
    }
  };

  const handleRemoveSubuser = async (sub: SubuserRecord) => {
    if (!activeServer || !confirm(`Remove ${sub.userEmail} from this server?`)) return;
    const res = await authFetch(`/api/servers/${activeServer.id}/subusers/${sub.id}`, { method: 'DELETE' });
    if (res.ok) {
      setSubuserList((prev) => prev.filter((x) => x.id !== sub.id));
      onToast({ type: 'info', title: `Removed ${sub.userEmail}` });
    }
  };

  const handleSaveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeServer) return;
    setSavingSettings(true);
    try {
      const res = await authFetch(`/api/servers/${activeServer.id}`, {
        method: 'PATCH',
        body: JSON.stringify(settingsForm),
      });
      const json = await res.json();
      if (!res.ok) {
        onToast({ type: 'error', title: 'Settings save failed', message: json.error });
        return;
      }
      onToast({ type: 'success', title: 'Server settings updated', message: 'Repair or restart the container to apply runtime image/RAM changes.' });
      onServersChanged();
    } catch {
      onToast({ type: 'error', title: 'Network error saving settings' });
    } finally {
      setSavingSettings(false);
    }
  };

  const handleConfirmReinstall = async () => {
    if (!activeServer) return;
    setConfirmReinstall(false);
    const res = await authFetch(`/api/servers/${activeServer.id}/reinstall`, {
      method: 'POST',
      body: JSON.stringify({ confirmDataLoss: true }),
    });
    const json = await res.json();
    if (res.ok) {
      onToast({ type: 'success', title: 'Reinstall queued', message: `Operation #${json.operation?.id} queued on TM Node Agent.` });
      await loadServerOperations(activeServer.id);
    } else {
      onToast({ type: 'error', title: 'Reinstall rejected', message: json.error });
    }
  };

  const filteredLogs = consoleLines.filter((line) => {
    const level = classifyLogLevel(line.text);
    if (logFilter !== 'all' && level !== logFilter) return false;
    if (logSearch && !line.text.toLowerCase().includes(logSearch.toLowerCase())) return false;
    return true;
  });

  const filteredServers = servers.filter((s) =>
    `${s.name} ${s.software} ${s.minecraftVersion}`.toLowerCase().includes(searchTerm.toLowerCase())
  );

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-50 font-display">
            {mode === 'files'
              ? 'File Manager Pro'
              : mode === 'backups'
              ? 'Backup & Restore Center'
              : mode === 'databases'
              ? 'Database Manager'
              : mode === 'network'
              ? 'Network & Domain Center'
              : mode === 'schedules'
              ? 'Schedules & Automation'
              : 'My Servers & Console'}
          </h1>
          <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
            Independent TM Node Agent server controls, live WebSocket console relay, safe file path guard, backups, DNS/SRV generator, and subuser RBAC.
          </p>
        </div>
        <button
          type="button"
          onClick={onOpenWizard}
          className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white whitespace-nowrap self-start sm:self-center"
        >
          <Plus className="w-3.5 h-3.5" />
          New Server Wizard
        </button>
      </div>

      {/* Server Selector Row */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-4 space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div className="relative flex-1 max-w-sm">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
            <input
              type="text"
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              placeholder="Filter servers by name, software, version..."
              className="w-full pl-9 pr-3 py-1.5 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117]"
            />
          </div>
          <span className="text-xs text-slate-500 tabular-nums">
            {filteredServers.length} server(s) in PostgreSQL
          </span>
        </div>

        {filteredServers.length === 0 ? (
          <div className="py-6 text-center text-sm text-slate-500">
            No servers registered yet. Use the <button type="button" onClick={onOpenWizard} className="text-emerald-600 dark:text-emerald-400 underline">New Server Wizard</button> to create your first server entry.
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
            {filteredServers.map((srv, idx) => {
              const selected = srv.id === selectedId;
              return (
                <div
                  key={srv.id}
                  className={`flex items-center gap-3 p-3 rounded-lg border transition-colors ${
                    selected
                      ? 'border-emerald-500 bg-emerald-500/5'
                      : 'border-slate-200 dark:border-slate-800 hover:border-slate-400 dark:hover:border-slate-600'
                  }`}
                >
                  <button
                    type="button"
                    onClick={() => setSelectedId(srv.id)}
                    className="flex items-center gap-3 min-w-0 flex-1 text-left"
                  >
                    <img
                      src={srv.iconUrl || SERVER_ICONS[idx % SERVER_ICONS.length]}
                      alt={`${srv.name} icon`}
                      className="w-11 h-11 rounded-lg object-cover shrink-0"
                    />
                    <div className="min-w-0 flex-1">
                      <p className="text-sm font-medium text-slate-900 dark:text-slate-100 truncate">
                        {srv.name}
                      </p>
                      <p className="text-xs text-slate-500 truncate tabular-nums">
                        {srv.software} {srv.minecraftVersion} · {(srv.memoryMb / 1024).toFixed(0)} GB · {srv.status}
                      </p>
                    </div>
                  </button>
                  <button
                    type="button"
                    aria-label={`Delete ${srv.name}`}
                    onClick={() => setConfirmDelete(srv)}
                    className="p-2 rounded text-slate-400 hover:text-red-500 shrink-0"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Sub-tabs */}
      <div className="flex items-center gap-1 overflow-x-auto pb-1 border-b border-slate-200 dark:border-slate-800">
        {[
          { id: 'console', label: 'Console', icon: Terminal },
          { id: 'files', label: 'Files', icon: FolderOpen },
          { id: 'backups', label: 'Backups', icon: Archive },
          { id: 'databases', label: 'Databases', icon: Database },
          { id: 'network', label: 'Network & DNS', icon: Globe },
          { id: 'schedules', label: 'Schedules', icon: Clock },
          { id: 'subusers', label: 'Subusers', icon: Users },
          { id: 'settings', label: 'Settings', icon: Settings },
        ].map((t) => {
          const Icon = t.icon;
          const active = detailTab === t.id;
          return (
            <button
              key={t.id}
              type="button"
              onClick={() => setDetailTab(t.id as typeof detailTab)}
              className={`inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-t-lg border-b-2 whitespace-nowrap shrink-0 transition-colors ${
                active
                  ? 'border-emerald-500 text-emerald-700 dark:text-emerald-400 bg-emerald-500/5'
                  : 'border-transparent text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              {t.label}
            </button>
          );
        })}
      </div>

      {/* Explicit Minecraft EULA Acceptance Banner */}
      {activeServer && needsEulaAcceptance && (
        <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-4 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="space-y-1.5 min-w-0 flex-1">
            <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Minecraft EULA Required — {activeServer.name} (#{activeServer.id})
            </div>
            <p className="text-xs text-slate-700 dark:text-slate-300">
              Before starting this Java server, you must explicitly agree to the{' '}
              <a
                href="https://aka.ms/MinecraftEULA"
                target="_blank"
                rel="noreferrer"
                className="underline font-medium text-emerald-700 dark:text-emerald-400"
              >
                Minecraft End User License Agreement
              </a>
              . TM HOSTING never writes <code className="font-mono">eula=true</code> automatically.
            </p>
            <label className="inline-flex items-center gap-2 text-xs text-slate-800 dark:text-slate-200 cursor-pointer pt-0.5">
              <input
                type="checkbox"
                checked={eulaChecked}
                onChange={(e) => setEulaChecked(e.target.checked)}
                className="rounded border-slate-400 text-emerald-600 focus:ring-emerald-500"
              />
              I agree to the Minecraft EULA for {activeServer.name}
            </label>
          </div>
          <button
            type="button"
            disabled={!eulaChecked || acceptingEula}
            onClick={() => void handleAcceptEula()}
            className="inline-flex shrink-0 items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg bg-emerald-600 hover:bg-emerald-700 disabled:opacity-50 disabled:cursor-not-allowed text-white"
          >
            {acceptingEula ? 'Saving...' : 'Accept EULA'}
          </button>
        </div>
      )}

      {/* Provisioning Status / Failure Banner */}
      {activeServer && (activeServer.status === 'pending_provision' || latestServerOp?.status === 'failed') && (
        <div
          className={`rounded-xl border p-4 flex flex-col sm:flex-row sm:items-start justify-between gap-3 ${
            latestServerOp?.status === 'failed' || latestCreateOp?.status === 'failed'
              ? 'border-amber-500/40 bg-amber-500/10'
              : 'border-sky-500/40 bg-sky-500/10'
          }`}
        >
          <div className="space-y-1 min-w-0 flex-1">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
              <AlertTriangle className="w-4 h-4 text-amber-500 shrink-0" />
              <span>
                {activeServer.status === 'pending_provision'
                  ? `Provisioning Pending — ${activeServer.name} (#${activeServer.id})`
                  : `Latest Operation Failed — ${activeServer.name} (#${activeServer.id})`}
              </span>
            </div>
            <p className="text-xs text-slate-700 dark:text-slate-300">
              {activeCreateOp
                ? `${activeCreateOp.operationType} operation #${activeCreateOp.id} is currently ${activeCreateOp.status}. Status updates only after TM Node Agent confirms container creation.`
                : latestCreateOp?.status === 'failed' && activeServer.status === 'pending_provision'
                ? `Last server.create (#${latestCreateOp.id}${latestCreateOp.exitCode !== null ? `, exit ${latestCreateOp.exitCode}` : ''}) failed: ${latestCreateOp.resultMessage || 'No error message recorded.'}`
                : latestServerOp?.status === 'failed'
                ? `Last ${latestServerOp.operationType} (#${latestServerOp.id}${latestServerOp.exitCode !== null ? `, exit ${latestServerOp.exitCode}` : ''}) failed: ${latestServerOp.resultMessage || 'No error message recorded.'}`
                : `Waiting for container tm-srv-${activeServer.id} (${activeServer.dockerImage || 'configured image'}) to be created by TM Node Agent.`}
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => {
                onServersChanged();
                void loadServerOperations(activeServer.id);
              }}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 bg-white/80 dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <RefreshCw className="w-3.5 h-3.5" /> Refresh
            </button>
            {activeServer.status === 'pending_provision' ? (
              <button
                type="button"
                disabled={Boolean(activeCreateOp) || retryingProvision}
                onClick={() => void handleRetryProvision()}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium rounded-lg bg-emerald-600 hover:bg-emerald-700 disabled:opacity-50 disabled:cursor-not-allowed text-white"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                {activeCreateOp
                  ? 'Provisioning Queued'
                  : retryingProvision
                  ? 'Queueing...'
                  : 'Retry Provisioning'}
              </button>
            ) : (
              <button
                type="button"
                disabled={Boolean(activeCreateOp) || repairingServer}
                title="Safely recreates container with valid Java startup command and verifies server.jar while preserving all /data volume files."
                onClick={() => void handleRepairServer()}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium rounded-lg bg-emerald-600 hover:bg-emerald-700 disabled:opacity-50 disabled:cursor-not-allowed text-white"
              >
                <Wrench className="w-3.5 h-3.5" />
                {activeCreateOp
                  ? 'Repair Queued'
                  : repairingServer
                  ? 'Queueing...'
                  : 'Repair Container'}
              </button>
            )}
          </div>
        </div>
      )}

      {/* CONSOLE */}
      {detailTab === 'console' && (
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-4 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={isUnprovisioned || needsEulaAcceptance}
                title={
                  isUnprovisioned
                    ? 'Provision this server first before starting'
                    : needsEulaAcceptance
                    ? 'Accept the Minecraft EULA above before starting'
                    : 'Start server'
                }
                onClick={() => void handlePower('start')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-emerald-600 hover:bg-emerald-700 disabled:opacity-40 disabled:cursor-not-allowed text-white"
              >
                <Play className="w-3.5 h-3.5" /> Start
              </button>
              <button
                type="button"
                disabled={isUnprovisioned || needsEulaAcceptance}
                title={
                  isUnprovisioned
                    ? 'Provision this server first before restarting'
                    : needsEulaAcceptance
                    ? 'Accept the Minecraft EULA above before restarting'
                    : 'Restart server'
                }
                onClick={() => void handlePower('restart')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-40 disabled:cursor-not-allowed"
              >
                <RotateCcw className="w-3.5 h-3.5" /> Restart
              </button>
              {activeServer && !isUnprovisioned && (
                <button
                  type="button"
                  disabled={Boolean(activeCreateOp) || repairingServer}
                  title="Safely recreate container with valid Java startup command and verify server.jar (preserves /data files)."
                  onClick={() => void handleRepairServer()}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-40 disabled:cursor-not-allowed"
                >
                  <Wrench className="w-3.5 h-3.5" /> Repair
                </button>
              )}
              <button
                type="button"
                disabled={isUnprovisioned}
                onClick={() => void handlePower('stop')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-40 disabled:cursor-not-allowed"
              >
                <Square className="w-3.5 h-3.5" /> Stop
              </button>
              <button
                type="button"
                disabled={isUnprovisioned}
                onClick={() => setConfirmKill(true)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-red-400/50 text-red-600 dark:text-red-400 hover:bg-red-500/10 disabled:opacity-40 disabled:cursor-not-allowed"
              >
                <Skull className="w-3.5 h-3.5" /> Kill
              </button>
            </div>
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className="text-slate-500 font-mono">WS: {wsState}</span>
              <select value={logFilter} onChange={(e) => setLogFilter(e.target.value as typeof logFilter)} className="rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-2 py-1 text-xs">
                <option value="all">All Levels</option>
                <option value="error">Errors</option>
                <option value="warn">Warnings</option>
                <option value="info">Info</option>
              </select>
              <input
                type="text"
                value={logSearch}
                onChange={(e) => setLogSearch(e.target.value)}
                placeholder="Search logs..."
                className="rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-2.5 py-1 text-xs w-36"
              />
              <label className="inline-flex items-center gap-1 text-[11px] text-slate-400 cursor-pointer">
                <input
                  type="checkbox"
                  checked={autoScroll}
                  onChange={(e) => setAutoScroll(e.target.checked)}
                  className="accent-emerald-500"
                />
                Auto-scroll
              </label>
              <button
                type="button"
                onClick={() => setConsoleLines([])}
                className="px-2 py-1 rounded border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-[11px]"
                aria-label="Clear console output"
              >
                Clear
              </button>
              <button
                type="button"
                onClick={() => {
                  const blob = new Blob([consoleLines.map((l) => `${l.ts} ${l.text}`).join('\n')], { type: 'text/plain' });
                  const url = URL.createObjectURL(blob);
                  const a = document.createElement('a');
                  a.href = url;
                  a.download = 'console.log';
                  a.click();
                  URL.revokeObjectURL(url);
                }}
                className="p-1.5 rounded border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
                aria-label="Download console logs"
              >
                <Download className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>

          <div className="h-72 overflow-y-auto rounded-lg bg-[#080C12] border border-slate-800 p-3 font-mono text-xs space-y-1">
            {filteredLogs.length === 0 ? (
              <p className="text-slate-500">No console lines matching the current filter.</p>
            ) : (
              filteredLogs.map((l, i) => {
                const lvl = classifyLogLevel(l.text);
                const cls =
                  lvl === 'error'
                    ? 'text-red-400'
                    : lvl === 'warn'
                    ? 'text-amber-300'
                    : l.text.startsWith('>')
                    ? 'text-emerald-400'
                    : 'text-slate-300';
                return (
                  <div key={i} className={`${cls} break-all`}>
                    <span className="text-slate-600 mr-2 tabular-nums">
                      {new Date(l.ts).toLocaleTimeString()}
                    </span>
                    {l.text}
                  </div>
                );
              })
            )}
            <div ref={logEndRef} />
          </div>

          <div className="flex gap-2">
            <input
              type="text"
              value={cmdInput}
              onChange={(e) => setCmdInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') void handleSendCommand();
                if (e.key === 'ArrowUp' && cmdHistory.length > 0) {
                  const next = Math.min(cmdHistory.length - 1, cmdHistIdx + 1);
                  setCmdHistIdx(next);
                  setCmdInput(cmdHistory[next]);
                }
              }}
              list="mc-cmd-suggestions"
              placeholder="Send Minecraft server command (e.g. list, save-all, tps)..."
              className="flex-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-sm font-mono"
            />
            <datalist id="mc-cmd-suggestions">
              {COMMAND_SUGGESTIONS.map((s) => (
                <option key={s} value={s} />
              ))}
            </datalist>
            <button
              type="button"
              onClick={() => void handleSendCommand()}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white"
            >
              <Send className="w-3.5 h-3.5" />
              Send
            </button>
          </div>

          {/* Recent Agent Operations for Selected Server */}
          {activeServer && serverOps.length > 0 && (
            <div className="pt-3 border-t border-slate-200 dark:border-slate-800 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                  Recent Agent Operations — {activeServer.name} (#{activeServer.id})
                </h3>
                <button
                  type="button"
                  onClick={() => {
                    onServersChanged();
                    void loadServerOperations(activeServer.id);
                  }}
                  className="inline-flex items-center gap-1 text-xs text-emerald-600 dark:text-emerald-400 hover:underline"
                >
                  <RefreshCw className="w-3 h-3" /> Refresh
                </button>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full min-w-[540px] text-left text-xs">
                  <thead className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                    <tr>
                      <th className="py-1.5 pr-3">ID</th>
                      <th className="py-1.5 pr-3">Operation</th>
                      <th className="py-1.5 pr-3">Status</th>
                      <th className="py-1.5 pr-3">Result / Error</th>
                      <th className="py-1.5">Time</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                    {serverOps.slice(0, 6).map((op) => (
                      <tr key={op.id}>
                        <td className="py-1.5 pr-3 font-mono text-slate-500 tabular-nums">#{op.id}</td>
                        <td className="py-1.5 pr-3 font-mono text-slate-800 dark:text-slate-200">{op.operationType}</td>
                        <td
                          className={`py-1.5 pr-3 font-medium ${
                            op.status === 'completed'
                              ? 'text-emerald-600 dark:text-emerald-400'
                              : op.status === 'failed'
                              ? 'text-rose-600 dark:text-rose-400'
                              : 'text-amber-600 dark:text-amber-400'
                          }`}
                        >
                          {op.status}
                          {op.exitCode !== null ? ` (${op.exitCode})` : ''}
                        </td>
                        <td className="py-1.5 pr-3 text-slate-600 dark:text-slate-300 break-words max-w-md">
                          {op.resultMessage || 'Waiting for TM Node Agent poll'}
                        </td>
                        <td className="py-1.5 font-mono text-slate-500 tabular-nums whitespace-nowrap">
                          {new Date(op.createdAt).toLocaleString()}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}

      {/* FILES */}
      {detailTab === 'files' && (
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-5">
          {activeServer ? (
            <ServerFileManager serverId={activeServer.id} notify={notifyHelper} />
          ) : (
            <p className="py-8 text-center text-sm text-slate-500">Select or create a server to browse its files.</p>
          )}
        </div>
      )}

      {/* BACKUPS */}
      {detailTab === 'backups' && (
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-5">
          {activeServer ? (
            <ServerBackupCenter
              serverId={activeServer.id}
              serverName={activeServer.name}
              servers={servers}
              notify={notifyHelper}
            />
          ) : (
            <p className="py-8 text-center text-sm text-slate-500">Select or create a server to manage backups.</p>
          )}
        </div>
      )}

      {/* DATABASES */}
      {detailTab === 'databases' && (
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-5">
          {activeServer ? (
            <ServerDatabasesPanel serverId={activeServer.id} notify={notifyHelper} />
          ) : (
            <p className="py-8 text-center text-sm text-slate-500">Select or create a server to manage databases.</p>
          )}
        </div>
      )}

      {/* NETWORK & DNS */}
      {detailTab === 'network' && (
        <NetworkDnsPanel
          user={user}
          servers={servers}
          activeServer={activeServer}
          onServersChanged={onServersChanged}
          onToast={onToast}
        />
      )}

      {/* SCHEDULES */}
      {detailTab === 'schedules' && (
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-5 space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-6 gap-2.5">
            <input type="text" value={schedName} onChange={(e) => setSchedName(e.target.value)} placeholder="Task name" className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-xs sm:col-span-2" />
            <input type="text" value={schedCron} onChange={(e) => setSchedCron(e.target.value)} placeholder="Cron (0 4 * * *)" className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-xs font-mono" />
            <select value={schedTimezone} onChange={(e) => setSchedTimezone(e.target.value)} className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-2 py-2 text-xs">
              <option value="UTC">UTC</option>
              <option value="America/New_York">America/New_York</option>
              <option value="Europe/London">Europe/London</option>
              <option value="Asia/Kolkata">Asia/Kolkata</option>
              <option value="Asia/Tokyo">Asia/Tokyo</option>
            </select>
            <select value={schedAction} onChange={(e) => setSchedAction(e.target.value as typeof schedAction)} className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-2 py-2 text-xs">
              <option value="restart">Scheduled Restart</option>
              <option value="backup">Scheduled Backup</option>
              <option value="command">Run Command</option>
              <option value="announcement">Announcement</option>
              <option value="maintenance">Maintenance Notice</option>
            </select>
            <button type="button" onClick={() => void handleCreateSchedule()} className="px-3 py-2 text-xs font-medium rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white">
              Add Schedule
            </button>
          </div>
          {(schedAction === 'command' || schedAction === 'announcement' || schedAction === 'maintenance') && (
            <input
              type="text"
              value={schedPayload}
              onChange={(e) => setSchedPayload(e.target.value)}
              placeholder="Optional command or announcement text..."
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-xs font-mono"
            />
          )}
          {scheduleList.length === 0 ? (
            <p className="text-sm text-slate-500 py-4 text-center">No schedules configured for this server yet.</p>
          ) : (
            <div className="divide-y divide-slate-200 dark:divide-slate-800">
              {scheduleList.map((s) => (
                <div key={s.id} className="py-3 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-sm">
                    <div>
                      <p className="font-medium text-slate-900 dark:text-slate-100">
                        {s.name}{' '}
                        <span className={`ml-1.5 rounded px-1.5 py-0.5 text-[10px] uppercase ${s.isActive ? 'bg-emerald-500/15 text-emerald-400' : 'bg-slate-500/20 text-slate-400'}`}>
                          {s.isActive ? 'Active' : 'Paused'}
                        </span>
                      </p>
                      <p className="text-xs font-mono text-slate-500">
                        {s.cronExpression} · {s.timezone} · {s.actionType} · Last: {s.lastStatus || 'never'}
                      </p>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5 text-xs">
                      <button type="button" onClick={() => void handleRunScheduleNow(s)} className="inline-flex items-center gap-1 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-emerald-300 hover:bg-emerald-500/20">
                        <Play className="w-3 h-3" /> Run Now
                      </button>
                      <button type="button" onClick={() => void handleToggleSchedule(s)} className="inline-flex items-center gap-1 rounded-lg border border-white/10 bg-white/5 px-2.5 py-1 text-slate-300 hover:bg-white/10">
                        <Pause className="w-3 h-3" /> {s.isActive ? 'Pause' : 'Resume'}
                      </button>
                      <button type="button" onClick={() => void handleLoadScheduleRuns(s.id)} className="rounded-lg border border-white/10 bg-white/5 px-2.5 py-1 text-slate-300 hover:bg-white/10">
                        History
                      </button>
                      <button type="button" aria-label={`Delete schedule ${s.name}`} onClick={() => void handleDeleteSchedule(s)} className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-1.5 text-rose-300 hover:bg-rose-500/20">
                        <Trash2 className="w-3 h-3" />
                      </button>
                    </div>
                  </div>
                  {scheduleRunsById[s.id] && scheduleRunsById[s.id].length > 0 && (
                    <div className="rounded-lg border border-white/10 bg-black/25 p-2.5 text-[11px] space-y-1">
                      {scheduleRunsById[s.id].map((r) => (
                        <div key={r.id} className="flex flex-wrap justify-between gap-2 text-slate-300">
                          <span><strong className="uppercase">{r.status}</strong> — {r.message}</span>
                          <span className="font-mono text-slate-500">{new Date(r.executedAt).toLocaleString()}</span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* SUBUSERS */}
      {detailTab === 'subusers' && (
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-5 space-y-4">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Subusers &amp; Least-Privilege RBAC
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Permissions are enforced server-side on console, file manager, backup, database, schedule, and settings APIs.
            </p>
          </div>
          <div className="flex flex-col sm:flex-row gap-2">
            <input type="email" value={subuserEmail} onChange={(e) => setSubuserEmail(e.target.value)} placeholder="teammate@example.com" className="flex-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-sm" />
            <button type="button" onClick={() => void handleInviteSubuser()} className="px-4 py-2 text-xs font-medium rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white">
              Invite / Update
            </button>
          </div>
          <div className="flex flex-wrap gap-3 text-xs">
            {['console.read', 'console.send', 'power.manage', 'files.read', 'files.write', 'backups.manage', 'databases.manage', 'schedules.manage', 'settings.manage'].map((perm) => (
              <label key={perm} className="inline-flex items-center gap-1.5 text-slate-700 dark:text-slate-300 font-mono">
                <input
                  type="checkbox"
                  checked={subuserPerms.includes(perm)}
                  onChange={(e) =>
                    setSubuserPerms((prev) => (e.target.checked ? [...prev, perm] : prev.filter((x) => x !== perm)))
                  }
                />
                {perm}
              </label>
            ))}
          </div>

          <div className="pt-3 border-t border-slate-200 dark:border-slate-800 space-y-2">
            <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-500">
              Active &amp; Invited Subusers ({subuserList.length})
            </h3>
            {subuserList.length === 0 ? (
              <p className="text-xs text-slate-500 py-2">No subusers assigned to this server yet.</p>
            ) : (
              <div className="divide-y divide-slate-200 dark:divide-slate-800">
                {subuserList.map((sub) => (
                  <div key={sub.id} className="py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div>
                      <p className="font-medium text-slate-900 dark:text-slate-100">
                        {sub.userEmail}{' '}
                        <span className="ml-1 rounded bg-white/10 px-1.5 py-0.5 text-[10px] uppercase text-slate-400">
                          {sub.status}
                        </span>
                      </p>
                      <p className="font-mono text-[11px] text-slate-500 mt-0.5">
                        {sub.permissions.join(', ')}
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={() => void handleRemoveSubuser(sub)}
                      className="inline-flex items-center gap-1 rounded-lg border border-rose-500/30 bg-rose-500/10 px-2.5 py-1 text-rose-300 hover:bg-rose-500/20"
                    >
                      <Trash2 className="w-3 h-3" /> Remove
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* SETTINGS */}
      {detailTab === 'settings' && activeServer && (
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-5 space-y-5">
          <form onSubmit={handleSaveSettings} className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-xs text-slate-500 mb-1">Server Name</label>
                <input
                  type="text"
                  value={settingsForm.name}
                  onChange={(e) => setSettingsForm({ ...settingsForm, name: e.target.value })}
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-sm"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-500 mb-1">Java Runtime</label>
                <select
                  value={settingsForm.javaVersion}
                  disabled={activeServer.edition === 'bedrock'}
                  onChange={(e) => setSettingsForm({ ...settingsForm, javaVersion: Number(e.target.value) })}
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-sm disabled:opacity-50"
                >
                  <option value={8}>Java 8</option>
                  <option value={11}>Java 11</option>
                  <option value={17}>Java 17 LTS</option>
                  <option value={21}>Java 21 LTS</option>
                  <option value={25}>Java 25</option>
                </select>
              </div>
            </div>
            <div>
              <label className="block text-xs text-slate-500 mb-1">Description</label>
              <input
                type="text"
                value={settingsForm.description}
                onChange={(e) => setSettingsForm({ ...settingsForm, description: e.target.value })}
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-sm"
              />
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-xs text-slate-500 mb-1">RAM Limit (MB)</label>
                <input
                  type="number"
                  step={512}
                  min={512}
                  value={settingsForm.memoryMb}
                  onChange={(e) => setSettingsForm({ ...settingsForm, memoryMb: parseInt(e.target.value, 10) || 4096 })}
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-sm font-mono"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-500 mb-1">CPU Limit (%)</label>
                <input
                  type="number"
                  step={50}
                  min={50}
                  value={settingsForm.cpuLimit}
                  onChange={(e) => setSettingsForm({ ...settingsForm, cpuLimit: parseInt(e.target.value, 10) || 200 })}
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-sm font-mono"
                />
              </div>
            </div>
            <div>
              <label className="block text-xs text-slate-500 mb-1">Safe Extra JVM Flags (-XX: / -Dkey=value only)</label>
              <input
                type="text"
                value={settingsForm.jvmFlags}
                onChange={(e) => setSettingsForm({ ...settingsForm, jvmFlags: e.target.value })}
                placeholder="-XX:+UseG1GC -XX:+ParallelRefProcEnabled -XX:MaxGCPauseMillis=200"
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-xs font-mono"
              />
            </div>
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-white/10 bg-black/20 p-3 text-xs font-mono text-slate-400">
              <span>Software: {activeServer.software} {activeServer.minecraftVersion} {activeServer.softwareBuild ? `(build #${activeServer.softwareBuild})` : ''}</span>
              <span>Image: {activeServer.dockerImage || 'default'}</span>
            </div>
            <button
              type="submit"
              disabled={savingSettings}
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-4 py-2 text-xs font-medium text-white hover:bg-emerald-700 disabled:opacity-50"
            >
              <Save className="w-3.5 h-3.5" /> {savingSettings ? 'Saving...' : 'Save Server Settings'}
            </button>
          </form>

          <div className="border-t border-rose-500/20 pt-4">
            <h3 className="text-sm font-semibold text-rose-400">Reinstall Server JAR / Container</h3>
            <p className="mt-1 text-xs text-slate-400">
              Queues a server.repair with forced JAR verification and container recreation. World files are preserved where possible, but take a backup first.
            </p>
            <button
              type="button"
              onClick={() => setConfirmReinstall(true)}
              className="mt-3 inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3.5 py-2 text-xs font-medium text-rose-300 hover:bg-rose-500/20"
            >
              <Wrench className="w-3.5 h-3.5" /> Reinstall Server Software
            </button>
          </div>
        </div>
      )}

      <ConfirmDialog
        open={confirmReinstall}
        title="Reinstall Server Software?"
        description="This will force-redownload the server JAR and recreate the Docker container on the VPS node. Create a backup before proceeding."
        confirmLabel="Confirm Reinstall"
        destructive
        onCancel={() => setConfirmReinstall(false)}
        onConfirm={() => void handleConfirmReinstall()}
      />

      {/* SERVER CREATION WIZARD MODAL */}
      {wizardOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4" role="dialog" aria-modal="true" aria-label="Server Creation Wizard">
          <div className="w-full max-w-2xl rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#111824] p-6 space-y-5 shadow-2xl max-h-[92vh] overflow-y-auto">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-lg font-semibold font-display text-slate-900 dark:text-slate-50">
                  Server Creation Wizard
                </h2>
                <p className="text-xs text-slate-500 mt-0.5 tabular-nums">Step {wizStep} of 4</p>
              </div>
              <button type="button" onClick={onCloseWizard} aria-label="Close wizard" className="p-1 text-slate-400 hover:text-slate-200">
                <X className="w-5 h-5" />
              </button>
            </div>

            {wizStep === 1 && (
              <div className="space-y-4">
                <div>
                  <label className="block text-xs font-medium text-slate-500 mb-1">Server Name</label>
                  <input type="text" value={wizForm.name} onChange={(e) => setWizForm({ ...wizForm, name: e.target.value })} className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-sm" />
                </div>
                <MinecraftVersionSelector
                  edition={wizForm.edition}
                  software={wizForm.software}
                  minecraftVersion={wizForm.minecraftVersion}
                  softwareBuild={wizForm.softwareBuild}
                  javaVersion={wizForm.javaVersion}
                  onEditionChange={(edition) => setWizForm((f) => ({ ...f, edition }))}
                  onSoftwareChange={(software) => setWizForm((f) => ({ ...f, software }))}
                  onVersionChange={(minecraftVersion) => setWizForm((f) => ({ ...f, minecraftVersion }))}
                  onBuildChange={(softwareBuild) => setWizForm((f) => ({ ...f, softwareBuild }))}
                  onJavaVersionChange={(javaVersion) => setWizForm((f) => ({ ...f, javaVersion }))}
                />
              </div>
            )}

            {wizStep === 2 && (
              <div className="space-y-4">
                <div>
                  <label className="block text-xs font-medium text-slate-500 mb-1">Target Node</label>
                  <select value={wizForm.nodeId} onChange={(e) => setWizForm({ ...wizForm, nodeId: e.target.value })} className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-sm">
                    <option value="">Unassigned (configure node later)</option>
                    {nodes.map((n) => (
                      <option key={n.id} value={String(n.id)}>
                        {n.name} — {n.location} ({(n.memoryMb / 1024).toFixed(0)} GB)
                      </option>
                    ))}
                  </select>
                </div>
                <div className="grid grid-cols-3 gap-3">
                  <div>
                    <label className="block text-xs font-medium text-slate-500 mb-1">RAM (MB)</label>
                    <input type="number" step={512} value={wizForm.memoryMb} onChange={(e) => setWizForm({ ...wizForm, memoryMb: parseInt(e.target.value, 10) || 4096 })} className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-sm font-mono tabular-nums" />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-500 mb-1">CPU (%)</label>
                    <input type="number" step={50} value={wizForm.cpuLimit} onChange={(e) => setWizForm({ ...wizForm, cpuLimit: parseInt(e.target.value, 10) || 200 })} className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-sm font-mono tabular-nums" />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-500 mb-1">Disk (MB)</label>
                    <input type="number" step={1024} value={wizForm.diskMb} onChange={(e) => setWizForm({ ...wizForm, diskMb: parseInt(e.target.value, 10) || 20480 })} className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-sm font-mono tabular-nums" />
                  </div>
                </div>
              </div>
            )}

            {wizStep === 3 && (
              <div className="space-y-4">
                <div>
                  <label className="block text-xs font-medium text-slate-500 mb-1">Primary Port Allocation</label>
                  <input type="number" value={wizForm.primaryPort} onChange={(e) => setWizForm({ ...wizForm, primaryPort: parseInt(e.target.value, 10) || 25565 })} className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-sm font-mono tabular-nums" />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-500 mb-1">Startup Command</label>
                  <textarea rows={3} value={wizForm.startupCommand} onChange={(e) => setWizForm({ ...wizForm, startupCommand: e.target.value })} className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-xs font-mono" />
                </div>
              </div>
            )}

            {wizStep === 4 && (
              <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B1117] p-4 space-y-2 text-xs font-mono">
                <p>Name: <strong>{wizForm.name}</strong></p>
                <p>Software: Minecraft {wizForm.edition} · {wizForm.software} {wizForm.minecraftVersion}</p>
                <p>Resources: {(wizForm.memoryMb / 1024).toFixed(1)} GB RAM · {wizForm.cpuLimit}% CPU · {(wizForm.diskMb / 1024).toFixed(1)} GB Disk</p>
                <p>Port: {wizForm.primaryPort}</p>
                <p className="text-amber-600 dark:text-amber-400 pt-1">
                  {integration?.agentConnected
                    ? 'TM Node Agent online — Docker container creation will be queued on the selected node.'
                    : 'No TM Node Agent online yet — entry will be saved safely in PostgreSQL as "unconnected".'}
                </p>
              </div>
            )}

            <div className="flex items-center justify-between pt-2">
              <button
                type="button"
                disabled={wizStep === 1}
                onClick={() => setWizStep((s) => Math.max(1, s - 1))}
                className="px-4 py-2 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 disabled:opacity-40"
              >
                Back
              </button>
              {wizStep < 4 ? (
                <button
                  type="button"
                  onClick={() => setWizStep((s) => Math.min(4, s + 1))}
                  className="px-4 py-2 text-xs font-medium rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white"
                >
                  Continue
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => void handleCreateServer()}
                  className="px-4 py-2 text-xs font-medium rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white"
                >
                  Confirm Creation
                </button>
              )}
            </div>
          </div>
        </div>
      )}

      <ConfirmDialog
        open={confirmKill}
        title="Force Kill Server Process?"
        description="Killing a Minecraft server immediately can cause unsaved chunk corruption. Only use this if a graceful stop hangs."
        confirmLabel="Kill Process"
        destructive
        onCancel={() => setConfirmKill(false)}
        onConfirm={() => {
          setConfirmKill(false);
          void handlePower('kill');
        }}
      />
      <ConfirmDialog
        open={Boolean(confirmDelete)}
        title={`Delete "${confirmDelete?.name ?? ''}"?`}
        description="This removes the server record from TM HOSTING PostgreSQL permanently."
        confirmLabel="Delete Server"
        destructive
        onCancel={() => setConfirmDelete(null)}
        onConfirm={() => confirmDelete && void handleDeleteServer(confirmDelete)}
      />
    </div>
  );
}
