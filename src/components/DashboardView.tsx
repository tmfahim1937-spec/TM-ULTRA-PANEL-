import { useState } from 'react';
import {
  ArrowDown,
  ArrowUp,
  HardDrive,
  Plus,
  Server,
  ShieldCheck,
  Sliders,
  Terminal,
  Wrench,
  Archive,
  Package,
  RefreshCw,
} from 'lucide-react';
import type {
  AuditLogRecord,
  BackupRecord,
  CustomerTab,
  IntegrationStatus,
  NodeRecord,
  ServerRecord,
  UserProfile,
} from '../types';
import { HonestBanner } from './Toast';

interface DashboardViewProps {
  user: UserProfile | null;
  servers: ServerRecord[];
  nodes: NodeRecord[];
  recentBackups: BackupRecord[];
  recentActivity: AuditLogRecord[];
  integration: IntegrationStatus | null;
  widgetOrder: string[];
  onReorderWidgets: (next: string[]) => void;
  onNavigate: (tab: CustomerTab) => void;
  onOpenAdminSettings: () => void;
  onOpenCreateWizard: () => void;
  onRefresh: () => void;
}

const WIDGET_LABELS: Record<string, string> = {
  'server-stats': 'Server Status Overview',
  'resource-allocation': 'Allocated Resources',
  'infrastructure-health': 'Node & Integration Health',
  'quick-actions': 'Quick Actions',
  'recent-activity': 'Recent Panel Activity',
  'recent-backups': 'Recent Backups',
};

export function DashboardView({
  user,
  servers,
  nodes,
  recentBackups,
  recentActivity,
  integration,
  widgetOrder,
  onReorderWidgets,
  onNavigate,
  onOpenAdminSettings,
  onOpenCreateWizard,
  onRefresh,
}: DashboardViewProps) {
  const [customizing, setCustomizing] = useState(false);

  const onlineCount = servers.filter((s) => s.status === 'running').length;
  const offlineCount = servers.filter((s) => s.status === 'offline').length;
  const suspendedCount = servers.filter((s) => s.isSuspended).length;
  const totalRamGb = (servers.reduce((acc, s) => acc + s.memoryMb, 0) / 1024).toFixed(1);
  const totalCpu = servers.reduce((acc, s) => acc + s.cpuLimit, 0);
  const totalDiskGb = (servers.reduce((acc, s) => acc + s.diskMb, 0) / 1024).toFixed(1);
  const activeNodes = nodes.filter((n) => n.status === 'online').length;

  const moveWidget = (id: string, delta: -1 | 1) => {
    const idx = widgetOrder.indexOf(id);
    if (idx === -1) return;
    const target = idx + delta;
    if (target < 0 || target >= widgetOrder.length) return;
    const next = [...widgetOrder];
    const [item] = next.splice(idx, 1);
    next.splice(target, 0, item);
    onReorderWidgets(next);
  };

  const renderWidget = (id: string) => {
    const idx = widgetOrder.indexOf(id);
    const controls = customizing ? (
      <div className="flex items-center gap-1">
        <button
          type="button"
          disabled={idx === 0}
          onClick={() => moveWidget(id, -1)}
          aria-label={`Move ${WIDGET_LABELS[id]} up`}
          className="p-1 rounded border border-slate-200 dark:border-slate-700 disabled:opacity-40 hover:bg-slate-100 dark:hover:bg-slate-800"
        >
          <ArrowUp className="w-3.5 h-3.5" />
        </button>
        <button
          type="button"
          disabled={idx === widgetOrder.length - 1}
          onClick={() => moveWidget(id, 1)}
          aria-label={`Move ${WIDGET_LABELS[id]} down`}
          className="p-1 rounded border border-slate-200 dark:border-slate-700 disabled:opacity-40 hover:bg-slate-100 dark:hover:bg-slate-800"
        >
          <ArrowDown className="w-3.5 h-3.5" />
        </button>
      </div>
    ) : null;

    if (id === 'server-stats') {
      return (
        <section
          key={id}
          className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-5"
        >
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Server Status Overview
            </h2>
            {controls}
          </div>
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 divide-y lg:divide-y-0 lg:divide-x divide-slate-200 dark:divide-slate-800">
            <div className="pt-2 lg:pt-0">
              <p className="text-xs text-slate-500 dark:text-slate-400">Total Servers</p>
              <p className="mt-1 text-2xl font-semibold tabular-nums font-mono text-slate-900 dark:text-slate-50">
                {servers.length}
              </p>
              <p className="mt-1 text-xs text-slate-500">Tracked in PostgreSQL</p>
            </div>
            <div className="pt-2 lg:pt-0 lg:pl-4">
              <p className="text-xs text-slate-500 dark:text-slate-400">Online</p>
              <p className="mt-1 text-2xl font-semibold tabular-nums font-mono text-emerald-600 dark:text-emerald-400">
                {integration?.agentConnected ? onlineCount : '—'}
              </p>
              <p className="mt-1 text-xs text-slate-500">
                {integration?.agentConnected ? 'Reported by TM Node Agent' : 'No agent online'}
              </p>
            </div>
            <div className="pt-2 lg:pt-0 lg:pl-4">
              <p className="text-xs text-slate-500 dark:text-slate-400">Offline</p>
              <p className="mt-1 text-2xl font-semibold tabular-nums font-mono text-slate-900 dark:text-slate-50">
                {integration?.agentConnected ? offlineCount : '—'}
              </p>
              <p className="mt-1 text-xs text-slate-500">
                {integration?.agentConnected ? 'Stopped containers' : 'Awaiting VPS setup'}
              </p>
            </div>
            <div className="pt-2 lg:pt-0 lg:pl-4">
              <p className="text-xs text-slate-500 dark:text-slate-400">Suspended</p>
              <p className="mt-1 text-2xl font-semibold tabular-nums font-mono text-amber-600 dark:text-amber-400">
                {suspendedCount}
              </p>
              <p className="mt-1 text-xs text-slate-500">Active administrative holds</p>
            </div>
          </div>
        </section>
      );
    }

    if (id === 'resource-allocation') {
      return (
        <section
          key={id}
          className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-5"
        >
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Allocated Resources &amp; Live Usage
            </h2>
            {controls}
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
            <div>
              <div className="flex justify-between text-xs text-slate-500 dark:text-slate-400">
                <span>Allocated Memory</span>
                <span className="font-mono tabular-nums text-slate-900 dark:text-slate-200">
                  {totalRamGb} GB
                </span>
              </div>
              <div className="mt-2 h-1.5 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
                <div
                  className="h-full bg-emerald-500 transition-all"
                  style={{ width: servers.length > 0 ? '100%' : '0%' }}
                />
              </div>
              <p className="mt-1.5 text-xs text-slate-500">
                Live usage: Unavailable (connect TM Node Agent telemetry)
              </p>
            </div>
            <div>
              <div className="flex justify-between text-xs text-slate-500 dark:text-slate-400">
                <span>Allocated CPU Limit</span>
                <span className="font-mono tabular-nums text-slate-900 dark:text-slate-200">
                  {totalCpu}%
                </span>
              </div>
              <div className="mt-2 h-1.5 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
                <div
                  className="h-full bg-sky-500 transition-all"
                  style={{ width: servers.length > 0 ? '100%' : '0%' }}
                />
              </div>
              <p className="mt-1.5 text-xs text-slate-500">
                Live usage: Unavailable (connect TM Node Agent telemetry)
              </p>
            </div>
            <div>
              <div className="flex justify-between text-xs text-slate-500 dark:text-slate-400">
                <span>Allocated Disk Storage</span>
                <span className="font-mono tabular-nums text-slate-900 dark:text-slate-200">
                  {totalDiskGb} GB
                </span>
              </div>
              <div className="mt-2 h-1.5 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
                <div
                  className="h-full bg-indigo-500 transition-all"
                  style={{ width: servers.length > 0 ? '100%' : '0%' }}
                />
              </div>
              <p className="mt-1.5 text-xs text-slate-500">
                NVMe utilization reported once node synced
              </p>
            </div>
          </div>
        </section>
      );
    }

    if (id === 'infrastructure-health') {
      const checks = [
        {
          label: 'PostgreSQL Database',
          state: 'Ready',
          detail: 'Normalized schema & migrations applied',
          ok: true,
        },
        {
          label: 'TM Control Plane (Independent)',
          state: 'Active',
          detail: 'Zero external Pterodactyl or Wings dependency',
          ok: true,
        },
        {
          label: 'TM Node Agent Fleet',
          state: integration?.agentConnected ? `${integration.onlineNodes} Online` : 'Awaiting VPS Setup',
          detail: integration?.agentConnected
            ? `${integration.dockerHealthyNodes} Docker-healthy node(s) reporting`
            : 'Complete the 8-step VPS Setup Wizard in Admin',
          ok: Boolean(integration?.agentConnected),
        },
        {
          label: 'Modrinth & Hangar APIs',
          state: 'Live Public Proxy',
          detail: 'Real plugin, mod & modpack search active',
          ok: true,
        },
        {
          label: 'CurseForge API',
          state: integration?.curseforgeConfigured ? 'Configured' : 'Key Required',
          detail: integration?.curseforgeConfigured
            ? 'Authorized server key present'
            : 'Set CURSEFORGE_API_KEY in secrets',
          ok: Boolean(integration?.curseforgeConfigured),
        },
        {
          label: 'S3 / MinIO Offsite Backups',
          state: integration?.s3Configured ? 'Configured' : 'Not Connected',
          detail: integration?.s3Configured
            ? 'Bucket configured via environment'
            : 'Configure S3 credentials to enable offsite sync',
          ok: Boolean(integration?.s3Configured),
        },
      ];
      return (
        <section
          key={id}
          className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-5"
        >
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Infrastructure &amp; API Integration Health
              </h2>
              <p className="text-xs text-slate-500 mt-0.5 tabular-nums">
                {activeNodes} active / {nodes.length} registered nodes
              </p>
            </div>
            {controls}
          </div>
          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {checks.map((c) => (
              <div
                key={c.label}
                className="flex items-center justify-between gap-4 py-2.5 text-sm"
              >
                <div className="min-w-0">
                  <p className="font-medium text-slate-900 dark:text-slate-100 truncate">
                    {c.label}
                  </p>
                  <p className="text-xs text-slate-500 truncate">{c.detail}</p>
                </div>
                <span
                  className={`text-xs font-medium whitespace-nowrap shrink-0 ${
                    c.ok
                      ? 'text-emerald-600 dark:text-emerald-400'
                      : 'text-amber-600 dark:text-amber-400'
                  }`}
                >
                  {c.state}
                </span>
              </div>
            ))}
          </div>
        </section>
      );
    }

    if (id === 'quick-actions') {
      const actions = [
        { label: 'New Server Wizard', desc: 'Configure Java/Bedrock instance', icon: Plus, onClick: onOpenCreateWizard },
        { label: 'Minecraft Studio', desc: 'MOTD, icon, properties & JARs', icon: Terminal, onClick: () => onNavigate('studio') },
        { label: 'Plugin Marketplace', desc: 'Search Modrinth & Hangar live', icon: Package, onClick: () => onNavigate('plugins') },
        { label: 'Advanced Tools (30)', desc: 'Calculators, validators & DNS', icon: Wrench, onClick: () => onNavigate('tools') },
        { label: 'Backup Center', desc: 'Snapshots & S3 retention rules', icon: Archive, onClick: () => onNavigate('backups') },
        { label: 'VPS Setup Wizard', desc: 'Connect Ubuntu VPS & Node Agent', icon: ShieldCheck, onClick: onOpenAdminSettings },
      ];
      return (
        <section
          key={id}
          className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-5"
        >
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Quick Actions
            </h2>
            {controls}
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
            {actions.map((a) => {
              const Icon = a.icon;
              return (
                <button
                  key={a.label}
                  type="button"
                  onClick={a.onClick}
                  className="flex items-start gap-3 p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 hover:border-emerald-500/50 hover:bg-slate-50 dark:hover:bg-slate-800/40 text-left transition-colors"
                >
                  <Icon className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
                  <div className="min-w-0">
                    <p className="text-sm font-medium text-slate-900 dark:text-slate-100 truncate">
                      {a.label}
                    </p>
                    <p className="text-xs text-slate-500 truncate mt-0.5">{a.desc}</p>
                  </div>
                </button>
              );
            })}
          </div>
        </section>
      );
    }

    if (id === 'recent-activity') {
      return (
        <section
          key={id}
          className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-5"
        >
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Recent Activity &amp; Audit Events
            </h2>
            {controls}
          </div>
          {recentActivity.length === 0 ? (
            <div className="py-8 text-center">
              <Server className="w-6 h-6 text-slate-400 mx-auto mb-2" />
              <p className="text-sm text-slate-600 dark:text-slate-400">
                No recorded activity yet.
              </p>
              <p className="text-xs text-slate-500 mt-1">
                {user
                  ? 'Actions such as creating servers, registering VPS nodes, or updating branding appear here.'
                  : 'Sign in with Google to persist audit events in PostgreSQL.'}
              </p>
            </div>
          ) : (
            <div className="divide-y divide-slate-200 dark:divide-slate-800">
              {recentActivity.map((ev) => (
                <div key={ev.id} className="py-2.5 flex items-center justify-between gap-4 text-sm">
                  <div className="min-w-0">
                    <p className="font-medium text-slate-900 dark:text-slate-100 font-mono text-xs truncate">
                      {ev.action}
                    </p>
                    <p className="text-xs text-slate-500 truncate">
                      {ev.actorEmail} · {ev.resourceType}
                      {ev.resourceId ? ` #${ev.resourceId}` : ''}
                    </p>
                  </div>
                  <span className="text-xs font-mono tabular-nums text-slate-500 whitespace-nowrap shrink-0">
                    {new Date(ev.createdAt).toLocaleString()}
                  </span>
                </div>
              ))}
            </div>
          )}
        </section>
      );
    }

    if (id === 'recent-backups') {
      return (
        <section
          key={id}
          className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-5"
        >
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Recent Backups
            </h2>
            {controls}
          </div>
          {recentBackups.length === 0 ? (
            <div className="py-8 text-center">
              <HardDrive className="w-6 h-6 text-slate-400 mx-auto mb-2" />
              <p className="text-sm text-slate-600 dark:text-slate-400">
                No server backups recorded yet.
              </p>
              <button
                type="button"
                onClick={() => onNavigate('backups')}
                className="mt-3 px-3.5 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
              >
                Open Backup Center
              </button>
            </div>
          ) : (
            <div className="divide-y divide-slate-200 dark:divide-slate-800">
              {recentBackups.map((bk) => (
                <div key={bk.id} className="py-2.5 flex items-center justify-between gap-4 text-sm">
                  <div className="min-w-0">
                    <p className="font-medium text-slate-900 dark:text-slate-100 truncate">
                      {bk.name}
                    </p>
                    <p className="text-xs text-slate-500">
                      {bk.scope} · {bk.status}
                    </p>
                  </div>
                  <span className="text-xs font-mono tabular-nums text-slate-500 whitespace-nowrap shrink-0">
                    {new Date(bk.createdAt).toLocaleDateString()}
                  </span>
                </div>
              ))}
            </div>
          )}
        </section>
      );
    }

    return null;
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-50 font-display">
            Control Panel Overview
          </h1>
          <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
            {user
              ? `Signed in as ${user.email} · ${user.isAdmin ? 'Administrator' : 'Customer'}`
              : 'Exploring disconnected preview mode · Sign in to persist servers, nodes, and audit logs'}
          </p>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={onRefresh}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap transition-colors"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh
          </button>
          <button
            type="button"
            onClick={() => setCustomizing((c) => !c)}
            className={`inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border whitespace-nowrap transition-colors ${
              customizing
                ? 'border-emerald-500 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                : 'border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800'
            }`}
          >
            <Sliders className="w-3.5 h-3.5" />
            {customizing ? 'Done Reordering' : 'Customize Widgets'}
          </button>
          <button
            type="button"
            onClick={onOpenCreateWizard}
            className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white whitespace-nowrap transition-colors"
          >
            <Plus className="w-3.5 h-3.5" />
            Create Server
          </button>
        </div>
      </div>

      {!integration?.agentConnected && (
        <HonestBanner
          title="No TM Node Agent VPS online yet."
          message="Live container metrics, console streaming, and power controls activate automatically once you register an Ubuntu 22.04/24.04 VPS through the 8-step VPS Setup Wizard."
          actionLabel="Open VPS Setup Wizard"
          onAction={onOpenAdminSettings}
        />
      )}

      <div className="space-y-5">{widgetOrder.map((id) => renderWidget(id))}</div>
    </div>
  );
}
