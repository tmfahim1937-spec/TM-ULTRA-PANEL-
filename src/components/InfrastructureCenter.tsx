import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Box,
  Cpu,
  Download,
  HardDrive,
  KeyRound,
  Network,
  Plus,
  RefreshCw,
  ScrollText,
  Server,
  Shield,
  Stethoscope,
  Trash2,
  Wrench,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type {
  AdminTab,
  InstallationLogRecord,
  NodeHealthSnapshot,
  NodeOperationRecord,
  NodeRecord,
  ResourceLimitsRecord,
  ServerRecord,
} from '../types';
import { formatNodeStatusLabel, type HonestNodeState } from '../utils/controlPlane';
import { ConfirmDialog, HonestBanner } from './Toast';
import { VpsSetupWizard, statusTextColor } from './VpsSetupWizard';

interface AllocationRow {
  id: number;
  nodeId: number;
  ip: string;
  port: number;
  alias: string;
  assignedServerId: number | null;
  isPrimary: boolean;
}

interface DiagnosticCheck {
  id: string;
  label: string;
  status: 'ok' | 'pending' | 'warning';
  detail: string;
}

interface Props {
  tab: AdminTab;
  apiFetch: (path: string, init?: RequestInit) => Promise<Response>;
  notify: (title: string, message?: string, type?: 'info' | 'success' | 'warning' | 'error') => void;
  servers: ServerRecord[];
  onNavigateAdmin: (tab: AdminTab) => void;
}

export function InfrastructureCenter({ tab, apiFetch, notify, servers, onNavigateAdmin }: Props) {
  const [nodes, setNodes] = useState<NodeRecord[]>([]);
  const [allocs, setAllocs] = useState<AllocationRow[]>([]);
  const [ops, setOps] = useState<NodeOperationRecord[]>([]);
  const [installLogs, setInstallLogs] = useState<InstallationLogRecord[]>([]);
  const [limits, setLimits] = useState<ResourceLimitsRecord[]>([]);
  const [snapshots, setSnapshots] = useState<NodeHealthSnapshot[]>([]);
  const [selectedNodeId, setSelectedNodeId] = useState<number | null>(null);
  const [diagnostics, setDiagnostics] = useState<{
    checks: DiagnosticCheck[];
    sampleContainerSpec?: Record<string, unknown>;
  }>({ checks: [] });
  const [logFilter, setLogFilter] = useState<'all' | 'instruction' | 'control_plane' | 'agent_reported'>('all');
  const [deleteTarget, setDeleteTarget] = useState<NodeRecord | null>(null);

  const [newAlloc, setNewAlloc] = useState({ nodeId: '', ip: '0.0.0.0', port: '25565', alias: '' });

  const loadAll = useCallback(async () => {
    try {
      const [nRes, aRes, oRes, lRes, rRes, dRes] = await Promise.all([
        apiFetch('/api/infra/nodes'),
        apiFetch('/api/infra/allocations'),
        apiFetch('/api/infra/operations'),
        apiFetch('/api/infra/installation-logs'),
        apiFetch('/api/infra/resource-limits'),
        apiFetch('/api/infra/diagnostics'),
      ]);
      if (nRes.ok) {
        const j = await nRes.json();
        const list: NodeRecord[] = j.nodes || [];
        setNodes(list);
        setSelectedNodeId((prev) => prev ?? list[0]?.id ?? null);
        setNewAlloc((prev) => ({ ...prev, nodeId: prev.nodeId || String(list[0]?.id || '') }));
      }
      if (aRes.ok) setAllocs((await aRes.json()).allocations || []);
      if (oRes.ok) setOps((await oRes.json()).operations || []);
      if (lRes.ok) setInstallLogs((await lRes.json()).logs || []);
      if (rRes.ok) setLimits((await rRes.json()).limits || []);
      if (dRes.ok) setDiagnostics(await dRes.json());
    } catch {
      // Handled gracefully with empty honest state
    }
  }, [apiFetch]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  useEffect(() => {
    if (!selectedNodeId || tab !== 'monitoring') return;
    apiFetch(`/api/infra/nodes/${selectedNodeId}/health`)
      .then((r) => (r.ok ? r.json() : { snapshots: [] }))
      .then((j) => setSnapshots(j.snapshots || []))
      .catch(() => setSnapshots([]));
  }, [selectedNodeId, tab, apiFetch]);

  const handleQueueOp = async (nodeId: number, operationType: string) => {
    const res = await apiFetch('/api/infra/operations', {
      method: 'POST',
      body: JSON.stringify({ nodeId, operationType }),
    });
    const json = await res.json();
    if (!res.ok) {
      notify('Operation rejected', json.error || 'Try again.', 'error');
      return;
    }
    notify('Operation queued', `${operationType} queued for node #${nodeId}.`, 'info');
    loadAll();
  };

  const handleRetryProvision = async (serverId: number) => {
    const res = await apiFetch(`/api/servers/${serverId}/retry-provision`, {
      method: 'POST',
    });
    const json = await res.json();
    if (!res.ok) {
      notify('Retry provisioning rejected', json.error || 'Try again.', 'warning');
      return;
    }
    notify('Provisioning retry queued', json.note || `Queued server.create for server #${serverId}.`, 'success');
    loadAll();
  };

  const handleRepairServer = async (serverId: number) => {
    const res = await apiFetch(`/api/servers/${serverId}/repair`, {
      method: 'POST',
    });
    const json = await res.json();
    if (!res.ok) {
      notify('Container repair rejected', json.error || 'Try again.', 'warning');
      return;
    }
    notify('Container repair queued', json.note || `Queued server.repair for server #${serverId}.`, 'success');
    loadAll();
  };

  const handleDeleteNode = async () => {
    if (!deleteTarget) return;
    const res = await apiFetch(`/api/infra/nodes/${deleteTarget.id}`, { method: 'DELETE' });
    const json = await res.json();
    setDeleteTarget(null);
    if (!res.ok) {
      notify('Could not delete node', json.error || 'Error', 'error');
      return;
    }
    notify('Node removed', `${deleteTarget.name} removed from registry.`, 'success');
    loadAll();
  };

  const handleRevokeTokens = async (node: NodeRecord) => {
    const res = await apiFetch(`/api/infra/nodes/${node.id}/revoke-tokens`, { method: 'POST' });
    if (res.ok) {
      notify('Credentials revoked', `All tokens for ${node.name} were revoked. Re-register to reconnect.`, 'warning');
      loadAll();
    }
  };

  const handleAddAllocation = async (e: React.FormEvent) => {
    e.preventDefault();
    const nodeId = Number(newAlloc.nodeId);
    const port = Number(newAlloc.port);
    if (!nodeId || !port) {
      notify('Select node and port', 'Valid IPv4 and port (1024-65535) required.', 'warning');
      return;
    }
    const res = await apiFetch(`/api/infra/nodes/${nodeId}/allocations`, {
      method: 'POST',
      body: JSON.stringify({ ip: newAlloc.ip, port, alias: newAlloc.alias }),
    });
    const json = await res.json();
    if (!res.ok) {
      notify('Allocation rejected', json.error || 'Check for port conflicts.', 'error');
      return;
    }
    notify('Port allocated', `${newAlloc.ip}:${port} added cleanly.`, 'success');
    setNewAlloc({ ...newAlloc, port: String(Math.min(65535, port + 1)), alias: '' });
    loadAll();
  };

  const handleDeleteAllocation = async (id: number) => {
    const res = await apiFetch(`/api/infra/allocations/${id}`, { method: 'DELETE' });
    if (res.ok) {
      notify('Allocation removed', undefined, 'info');
      loadAll();
    }
  };

  const handleSaveLimit = async (srv: ServerRecord, memoryMb: number, cpuQuotaPercent: number, diskQuotaMb: number, pidsLimit: number) => {
    const res = await apiFetch(`/api/infra/resource-limits/${srv.id}`, {
      method: 'PUT',
      body: JSON.stringify({
        memoryMb,
        memorySwapMb: 0,
        cpuQuotaPercent,
        diskQuotaMb,
        pidsLimit,
        ioWeight: 500,
        backupLimit: 5,
        databaseLimit: 2,
        allocationLimit: 3,
        oomKillDisable: false,
      }),
    });
    if (res.ok) {
      notify('Resource limits saved', `Updated Docker cgroup limits for ${srv.name}.`, 'success');
      loadAll();
    } else {
      notify('Update failed', 'Check numeric bounds.', 'error');
    }
  };

  if (tab === 'vps') {
    return (
      <VpsSetupWizard
        apiFetch={apiFetch}
        notify={notify}
        nodes={nodes}
        onRefresh={loadAll}
        initialNodeId={selectedNodeId}
      />
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-100">
            {tab === 'nodes' && 'Node & VPS Manager'}
            {tab === 'docker' && 'Docker Infrastructure Manager'}
            {tab === 'agent' && 'TM Node Agent Manager'}
            {tab === 'allocations' && 'Network & Port Allocations'}
            {tab === 'resources' && 'Container Resource Manager'}
            {tab === 'monitoring' && 'Infrastructure Monitoring'}
            {tab === 'install_logs' && 'Installation Logs'}
            {tab === 'diagnostics' && 'System Diagnostics'}
            {tab === 'security' && 'Infrastructure Security Center'}
            {tab === 'settings' && 'Independent Control Plane Settings'}
          </h2>
          <p className="mt-0.5 text-sm text-slate-500 dark:text-slate-400">
            Fully independent TM HOSTING Control Plane · Zero Pterodactyl Panel or Wings dependency.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => onNavigateAdmin('vps')}
            className="inline-flex h-10 items-center gap-2 rounded-lg bg-emerald-600 px-3.5 text-sm font-medium whitespace-nowrap text-white hover:bg-emerald-500"
          >
            <Plus className="h-4 w-4" />
            VPS Setup Wizard
          </button>
          <button
            type="button"
            onClick={loadAll}
            className="inline-flex h-10 items-center gap-2 rounded-lg border border-slate-200 bg-white px-3.5 text-sm font-medium whitespace-nowrap text-slate-700 hover:bg-slate-50 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <RefreshCw className="h-4 w-4" />
            Refresh
          </button>
        </div>
      </div>

      {/* Node & VPS Manager */}
      {tab === 'nodes' && (
        <div className="space-y-4">
          {nodes.length === 0 ? (
            <div className="rounded-lg border border-dashed border-slate-300 bg-white p-8 text-center dark:border-slate-700 dark:bg-slate-900">
              <Server className="mx-auto h-8 w-8 text-slate-400" />
              <h3 className="mt-3 text-base font-semibold text-slate-900 dark:text-slate-100">
                No VPS nodes registered yet
              </h3>
              <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
                Use the 8-step Ubuntu Setup Wizard to add your first server node and install TM Node Agent.
              </p>
              <button
                type="button"
                onClick={() => onNavigateAdmin('vps')}
                className="mt-4 inline-flex h-10 items-center gap-2 rounded-lg bg-emerald-600 px-4 text-sm font-medium text-white hover:bg-emerald-50"
              >
                Open VPS Setup Wizard
              </button>
            </div>
          ) : (
            <div className="overflow-x-auto rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
              <table className="w-full min-w-[780px] text-left text-sm">
                <thead className="border-b border-slate-200 bg-slate-50 text-xs font-medium uppercase tracking-wider text-slate-500 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400">
                  <tr>
                    <th className="px-4 py-3">Node</th>
                    <th className="px-4 py-3">State</th>
                    <th className="px-4 py-3">OS / Agent</th>
                    <th className="px-4 py-3">Docker</th>
                    <th className="px-4 py-3">Capacity</th>
                    <th className="px-4 py-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {nodes.map((node) => {
                    const eff = (node.effectiveStatus || node.agentStatus || 'not_configured') as HonestNodeState;
                    return (
                      <tr key={node.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/30">
                        <td className="px-4 py-3">
                          <div className="font-medium text-slate-900 dark:text-slate-100">{node.name}</div>
                          <div className="text-xs text-slate-500 dark:text-slate-400">
                            {node.fqdn} · {node.location}
                          </div>
                        </td>
                        <td className="px-4 py-3">
                          <span className={`font-medium ${statusTextColor(eff)}`}>
                            {formatNodeStatusLabel(eff)}
                          </span>
                          <div className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                            {node.lastHeartbeatAt
                              ? `Last: ${new Date(node.lastHeartbeatAt).toLocaleTimeString()}`
                              : 'No heartbeat'}
                          </div>
                        </td>
                        <td className="px-4 py-3 text-xs text-slate-600 dark:text-slate-300">
                          <div>{node.osName || 'Pending verify'}</div>
                          <div className="text-slate-500">Agent {node.agentVersion || '—'}</div>
                        </td>
                        <td className="px-4 py-3 text-xs tabular-nums text-slate-600 dark:text-slate-300">
                          {node.dockerVersion || node.dockerStatus || 'unknown'}
                        </td>
                        <td className="px-4 py-3 text-xs tabular-nums text-slate-600 dark:text-slate-300">
                          {Math.round(node.memoryMb / 1024)} GB RAM · {Math.round(node.diskMb / 1024)} GB Disk
                        </td>
                        <td className="px-4 py-3 text-right">
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              type="button"
                              onClick={() => {
                                setSelectedNodeId(node.id);
                                onNavigateAdmin('vps');
                              }}
                              className="h-8 rounded-md border border-slate-200 px-2.5 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
                            >
                              Wizard
                            </button>
                            <button
                              type="button"
                              onClick={() => handleQueueOp(node.id, 'docker.check')}
                              className="h-8 rounded-md border border-slate-200 px-2.5 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
                            >
                              Check Docker
                            </button>
                            <button
                              type="button"
                              aria-label={`Delete ${node.name}`}
                              onClick={() => setDeleteTarget(node)}
                              className="inline-flex h-8 w-8 items-center justify-center rounded-md border border-rose-500/30 text-rose-600 hover:bg-rose-500/10 dark:text-rose-400"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* Docker Infrastructure Manager */}
      {tab === 'docker' && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <div className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
              <Box className="h-4 w-4 text-emerald-500" />
              <span>Container Runtime Isolation Policy</span>
            </div>
            <ul className="mt-3 space-y-2 text-sm text-slate-600 dark:text-slate-400">
              <li>• Non-root execution enforced (<code className="font-mono text-xs">1000:1000</code>)</li>
              <li>• All Linux capabilities dropped (<code className="font-mono text-xs">CapDrop: ALL</code>)</li>
              <li>• Privilege escalation blocked (<code className="font-mono text-xs">no-new-privileges:true</code>)</li>
              <li>• Isolated bridge network (<code className="font-mono text-xs">tm-isolated-net</code>)</li>
              <li>• Never mounts <code className="font-mono text-xs">/var/run/docker.sock</code> inside game containers</li>
              <li>• Strict RAM, swap, CPU nanoCpus, and PIDs cgroup limits</li>
            </ul>
          </div>
          <div className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
              <Wrench className="h-4 w-4 text-emerald-500" />
              <span>Hardened Docker Spec Preview</span>
            </div>
            <pre className="mt-3 max-h-64 overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-xs text-emerald-300">
              {JSON.stringify(diagnostics.sampleContainerSpec || {}, null, 2)}
            </pre>
          </div>
        </div>
      )}

      {/* TM Node Agent Manager */}
      {tab === 'agent' && (
        <div className="space-y-4">
          <div className="flex flex-col gap-3 rounded-lg border border-slate-200 bg-white p-5 sm:flex-row sm:items-center sm:justify-between dark:border-slate-800 dark:bg-slate-900">
            <div>
              <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                TM Node Agent v1.1.1 (Ubuntu 22.04 / 24.04)
              </h3>
              <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
                Zero external runtime dependencies. Connects outbound over HTTPS with SHA-256 hashed Bearer tokens and manages Docker exclusively over the local Unix socket.
              </p>
            </div>
            <div className="flex shrink-0 flex-wrap gap-2">
              <a
                href="/api/infra/installer.sh"
                download="tm-agent-install.sh"
                className="inline-flex h-10 items-center gap-2 rounded-lg border border-slate-300 bg-white px-3.5 text-sm font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200 dark:hover:bg-slate-800"
              >
                <Download className="h-4 w-4" />
                install.sh
              </a>
              <a
                href="/api/infra/agent.mjs"
                download="agent.mjs"
                className="inline-flex h-10 items-center gap-2 rounded-lg border border-slate-300 bg-white px-3.5 text-sm font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200 dark:hover:bg-slate-800"
              >
                <Download className="h-4 w-4" />
                agent.mjs
              </a>
            </div>
          </div>

          <div className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
            <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Recent Queued & Completed Operations
            </h4>
            {ops.length === 0 ? (
              <p className="mt-3 text-sm text-slate-500 dark:text-slate-400">
                No agent operations queued yet.
              </p>
            ) : (
              <div className="mt-3 overflow-x-auto">
                <table className="w-full min-w-[740px] text-left text-xs">
                  <thead className="border-b border-slate-200 uppercase text-slate-500 dark:border-slate-800 dark:text-slate-400">
                    <tr>
                      <th className="py-2 pr-3">ID</th>
                      <th className="py-2 pr-3">Server</th>
                      <th className="py-2 pr-3">Operation</th>
                      <th className="py-2 pr-3">Status</th>
                      <th className="py-2 pr-3">Result / Error</th>
                      <th className="py-2 pr-3">Time</th>
                      <th className="py-2">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                    {ops.map((o) => {
                      const srv = o.serverId ? servers.find((s) => s.id === o.serverId) : undefined;
                      const hasActiveCreate =
                        o.serverId != null &&
                        ops.some(
                          (x) =>
                            x.serverId === o.serverId &&
                            (x.operationType === 'server.create' || x.operationType === 'server.repair') &&
                            (x.status === 'queued' || x.status === 'dispatched')
                        );
                      const canRetry =
                        o.operationType === 'server.create' &&
                        o.status === 'failed' &&
                        o.serverId != null &&
                        srv?.status === 'pending_provision' &&
                        !hasActiveCreate;
                      const canRepair =
                        (o.operationType === 'server.start' ||
                          o.operationType === 'server.restart' ||
                          o.operationType === 'server.create' ||
                          o.operationType === 'server.repair') &&
                        o.status === 'failed' &&
                        o.serverId != null &&
                        srv?.status !== 'pending_provision' &&
                        !hasActiveCreate;
                      return (
                        <tr key={o.id}>
                          <td className="py-2 pr-3 tabular-nums text-slate-500">#{o.id}</td>
                          <td className="py-2 pr-3 text-slate-700 dark:text-slate-300">
                            {o.serverId ? (
                              <span className="font-mono">
                                #{o.serverId}
                                {srv ? ` ${srv.name}` : ''}
                              </span>
                            ) : (
                              <span className="text-slate-400">Node #{o.nodeId}</span>
                            )}
                          </td>
                          <td className="py-2 pr-3 font-mono text-slate-800 dark:text-slate-200">
                            {o.operationType}
                          </td>
                          <td
                            className={`py-2 pr-3 font-medium ${
                              o.status === 'completed'
                                ? 'text-emerald-600 dark:text-emerald-400'
                                : o.status === 'failed'
                                ? 'text-rose-600 dark:text-rose-400'
                                : 'text-amber-600 dark:text-amber-400'
                            }`}
                          >
                            {o.status}
                            {o.exitCode !== null ? ` (${o.exitCode})` : ''}
                          </td>
                          <td className="py-2 pr-3 text-slate-500 dark:text-slate-400 max-w-sm break-words">
                            {o.resultMessage || 'Waiting for agent poll'}
                          </td>
                          <td className="py-2 pr-3 tabular-nums text-slate-500 whitespace-nowrap">
                            {new Date(o.createdAt).toLocaleString()}
                          </td>
                          <td className="py-2">
                            {canRetry && o.serverId ? (
                              <button
                                type="button"
                                onClick={() => void handleRetryProvision(o.serverId!)}
                                className="inline-flex h-7 items-center gap-1 rounded-md bg-emerald-600 px-2.5 text-[11px] font-medium text-white hover:bg-emerald-500 whitespace-nowrap"
                              >
                                <RefreshCw className="h-3 w-3" />
                                Retry
                              </button>
                            ) : canRepair && o.serverId ? (
                              <button
                                type="button"
                                onClick={() => void handleRepairServer(o.serverId!)}
                                className="inline-flex h-7 items-center gap-1 rounded-md bg-emerald-600 px-2.5 text-[11px] font-medium text-white hover:bg-emerald-500 whitespace-nowrap"
                              >
                                <RefreshCw className="h-3 w-3" />
                                Repair
                              </button>
                            ) : (
                              <span className="text-slate-400">—</span>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Network & Allocations Manager */}
      {tab === 'allocations' && (
        <div className="space-y-4">
          <form
            onSubmit={handleAddAllocation}
            className="grid grid-cols-1 gap-3 rounded-lg border border-slate-200 bg-white p-4 sm:grid-cols-5 dark:border-slate-800 dark:bg-slate-900"
          >
            <select
              value={newAlloc.nodeId}
              onChange={(e) => setNewAlloc({ ...newAlloc, nodeId: e.target.value })}
              className="h-10 rounded-lg border border-slate-300 bg-white px-3 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            >
              <option value="">Select node…</option>
              {nodes.map((n) => (
                <option key={n.id} value={n.id}>
                  {n.name}
                </option>
              ))}
            </select>
            <input
              value={newAlloc.ip}
              onChange={(e) => setNewAlloc({ ...newAlloc, ip: e.target.value })}
              placeholder="0.0.0.0"
              className="h-10 rounded-lg border border-slate-300 bg-white px-3 text-sm tabular-nums text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
            <input
              type="number"
              min={1024}
              max={65535}
              value={newAlloc.port}
              onChange={(e) => setNewAlloc({ ...newAlloc, port: e.target.value })}
              placeholder="25565"
              className="h-10 rounded-lg border border-slate-300 bg-white px-3 text-sm tabular-nums text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
            <input
              value={newAlloc.alias}
              onChange={(e) => setNewAlloc({ ...newAlloc, alias: e.target.value })}
              placeholder="Alias (optional)"
              className="h-10 rounded-lg border border-slate-300 bg-white px-3 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
            <button
              type="submit"
              className="inline-flex h-10 items-center justify-center gap-1.5 rounded-lg bg-emerald-600 px-4 text-sm font-medium text-white hover:bg-emerald-500"
            >
              <Network className="h-4 w-4" />
              Add Port
            </button>
          </form>

          <div className="overflow-x-auto rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-200 bg-slate-50 text-xs uppercase text-slate-500 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400">
                <tr>
                  <th className="px-4 py-3">Node</th>
                  <th className="px-4 py-3">Bind Address</th>
                  <th className="px-4 py-3">Port</th>
                  <th className="px-4 py-3">Alias</th>
                  <th className="px-4 py-3 text-right">Remove</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {allocs.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="px-4 py-6 text-center text-sm text-slate-500 dark:text-slate-400">
                      No port allocations added yet. Privileged ports (&lt;1024) are blocked automatically.
                    </td>
                  </tr>
                ) : (
                  allocs.map((a) => (
                    <tr key={a.id}>
                      <td className="px-4 py-3 text-slate-800 dark:text-slate-200">
                        {nodes.find((n) => n.id === a.nodeId)?.name || `Node #${a.nodeId}`}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-slate-700 dark:text-slate-300">{a.ip}</td>
                      <td className="px-4 py-3 font-mono text-xs tabular-nums text-emerald-600 dark:text-emerald-400">
                        {a.port}
                      </td>
                      <td className="px-4 py-3 text-xs text-slate-500">{a.alias || '—'}</td>
                      <td className="px-4 py-3 text-right">
                        <button
                          type="button"
                          onClick={() => handleDeleteAllocation(a.id)}
                          className="text-xs font-medium text-rose-600 hover:underline dark:text-rose-400"
                        >
                          Remove
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Container Resource Manager */}
      {tab === 'resources' && (
        <div className="space-y-3">
          {servers.length === 0 ? (
            <div className="rounded-lg border border-slate-200 bg-white p-6 text-sm text-slate-500 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-400">
              No servers created yet. Create a server first to tune Docker RAM, CPU quota, disk quota, and PID limits.
            </div>
          ) : (
            servers.map((srv) => {
              const existing = limits.find((l) => l.serverId === srv.id);
              const latestCreate = ops.find((o) => o.serverId === srv.id && o.operationType === 'server.create') ?? null;
              const activeCreate = ops.some(
                (o) =>
                  o.serverId === srv.id &&
                  o.operationType === 'server.create' &&
                  (o.status === 'queued' || o.status === 'dispatched')
              );
              return (
                <ResourceLimitRow
                  key={srv.id}
                  server={srv}
                  initial={existing}
                  latestCreateOp={latestCreate}
                  hasActiveCreate={activeCreate}
                  onRetryProvision={handleRetryProvision}
                  onSave={handleSaveLimit}
                />
              );
            })
          )}
        </div>
      )}

      {/* Infrastructure Monitoring (Honest telemetry from node_health_snapshots) */}
      {tab === 'monitoring' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-3">
            <select
              aria-label="Select monitored node"
              value={selectedNodeId ?? ''}
              onChange={(e) => setSelectedNodeId(e.target.value ? Number(e.target.value) : null)}
              className="h-10 rounded-lg border border-slate-300 bg-white px-3 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            >
              {nodes.length === 0 && <option value="">No nodes registered</option>}
              {nodes.map((n) => (
                <option key={n.id} value={n.id}>
                  {n.name} — {formatNodeStatusLabel((n.effectiveStatus || n.agentStatus || 'not_configured') as HonestNodeState)}
                </option>
              ))}
            </select>
          </div>
          {snapshots.length === 0 ? (
            <HonestBanner
              title="No Live Node Telemetry Received Yet"
              message="Charts populate strictly from real heartbeats sent by TM Node Agent on your VPS. Complete the 8-step VPS Setup Wizard to start streaming CPU, RAM, disk, and container metrics."
            />
          ) : (
            <div className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
              <div className="mb-3 flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
                <Activity className="h-4 w-4 text-emerald-500" />
                <span>Real Node CPU & Memory Utilization</span>
              </div>
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart
                    data={snapshots.map((s) => ({
                      time: new Date(s.recordedAt).toLocaleTimeString(),
                      cpu: s.cpuPercent,
                      ramPct: s.memoryTotalMb > 0 ? Math.round((s.memoryUsedMb / s.memoryTotalMb) * 100) : 0,
                    }))}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.25} />
                    <XAxis dataKey="time" tick={{ fontSize: 11 }} />
                    <YAxis domain={[0, 100]} unit="%" tick={{ fontSize: 11 }} />
                    <Tooltip />
                    <Area type="monotone" dataKey="cpu" name="CPU %" stroke="#10B981" fill="#10B981" fillOpacity={0.18} />
                    <Area type="monotone" dataKey="ramPct" name="RAM %" stroke="#3B82F6" fill="#3B82F6" fillOpacity={0.12} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Installation Logs */}
      {tab === 'install_logs' && (
        <div className="space-y-4">
          <div className="flex flex-wrap gap-2">
            {(['all', 'instruction', 'control_plane', 'agent_reported'] as const).map((src) => (
              <button
                key={src}
                type="button"
                onClick={() => setLogFilter(src)}
                className={`h-9 rounded-lg border px-3 text-xs font-medium transition-colors ${
                  logFilter === src
                    ? 'border-emerald-500 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                    : 'border-slate-200 bg-white text-slate-600 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-400'
                }`}
              >
                {src === 'all' ? 'All Sources' : src.replace('_', ' ')}
              </button>
            ))}
          </div>
          <div className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
            {installLogs.filter((l) => logFilter === 'all' || l.source === logFilter).length === 0 ? (
              <div className="flex items-center gap-2 text-sm text-slate-500 dark:text-slate-400">
                <ScrollText className="h-4 w-4" />
                <span>No installation logs recorded for this filter yet.</span>
              </div>
            ) : (
              <div className="space-y-2">
                {installLogs
                  .filter((l) => logFilter === 'all' || l.source === logFilter)
                  .map((log) => (
                    <div
                      key={log.id}
                      className="flex flex-col gap-1 border-b border-slate-100 pb-2 last:border-b-0 sm:flex-row sm:items-center sm:justify-between dark:border-slate-800"
                    >
                      <div className="text-sm text-slate-800 dark:text-slate-200">
                        <span className="font-mono text-xs text-slate-500">
                          [Node #{log.nodeId} · Step {log.stepNumber}]
                        </span>{' '}
                        {log.message}
                      </div>
                      <div className="flex shrink-0 items-center gap-3 text-xs text-slate-500">
                        <span className="capitalize">{log.source.replace('_', ' ')}</span>
                        <span className="tabular-nums">{new Date(log.createdAt).toLocaleString()}</span>
                      </div>
                    </div>
                  ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* System Diagnostics */}
      {tab === 'diagnostics' && (
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          {diagnostics.checks.map((chk) => (
            <div
              key={chk.id}
              className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900"
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
                  <Stethoscope className="h-4 w-4 text-emerald-500" />
                  <span>{chk.label}</span>
                </div>
                <span
                  className={`text-xs font-semibold uppercase ${
                    chk.status === 'ok'
                      ? 'text-emerald-600 dark:text-emerald-400'
                      : chk.status === 'warning'
                      ? 'text-amber-600 dark:text-amber-400'
                      : 'text-slate-500 dark:text-slate-400'
                  }`}
                >
                  {chk.status}
                </span>
              </div>
              <p className="mt-1.5 text-xs text-slate-600 dark:text-slate-400">{chk.detail}</p>
            </div>
          ))}
        </div>
      )}

      {/* Security Center */}
      {tab === 'security' && (
        <div className="space-y-4">
          <div className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
            <div className="flex items-center gap-2 text-base font-semibold text-slate-900 dark:text-slate-100">
              <Shield className="h-4 w-4 text-emerald-500" />
              <span>Security Posture & Credential Hygiene</span>
            </div>
            <div className="mt-3 grid grid-cols-1 gap-3 text-sm sm:grid-cols-2">
              <div className="rounded-lg border border-slate-200 p-3 dark:border-slate-800">
                <div className="font-medium text-slate-900 dark:text-slate-100">Token Storage</div>
                <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                  All node registration and bearer tokens are SHA-256 hashed in PostgreSQL and checked with timing-safe comparison.
                </p>
              </div>
              <div className="rounded-lg border border-slate-200 p-3 dark:border-slate-800">
                <div className="font-medium text-slate-900 dark:text-slate-100">No Public Docker Socket</div>
                <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                  TM Node Agent talks to /var/run/docker.sock locally only and never exposes ports 2375 or 2376.
                </p>
              </div>
            </div>
          </div>
          {nodes.length > 0 && (
            <div className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
              <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Node Credential Controls
              </h4>
              <div className="mt-3 divide-y divide-slate-200 dark:divide-slate-800">
                {nodes.map((node) => (
                  <div key={node.id} className="flex items-center justify-between py-2.5">
                    <div>
                      <div className="text-sm font-medium text-slate-900 dark:text-slate-100">{node.name}</div>
                      <div className="text-xs text-slate-500 dark:text-slate-400">
                        TLS Verified: {node.tlsVerified ? 'Yes' : 'Not yet verified'}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => handleRevokeTokens(node)}
                      className="inline-flex h-8 items-center gap-1.5 rounded-md border border-rose-500/30 px-3 text-xs font-medium text-rose-600 hover:bg-rose-500/10 dark:text-rose-400"
                    >
                      <KeyRound className="h-3.5 w-3.5" />
                      Revoke All Tokens
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Independent Control Plane Settings (replaces Pterodactyl Settings) */}
      {tab === 'settings' && (
        <div className="space-y-4">
          <div className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
            <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Architecture Mode: Independent TM HOSTING Platform
            </h3>
            <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
              External Pterodactyl Panel and Wings integrations have been replaced by the native TM Control Plane and TM Node Agent. All existing PostgreSQL data and tables remain preserved.
            </p>
            <div className="mt-4 flex flex-wrap gap-3">
              <button
                type="button"
                onClick={() => onNavigateAdmin('vps')}
                className="inline-flex h-10 items-center gap-2 rounded-lg bg-emerald-600 px-4 text-sm font-medium text-white hover:bg-emerald-500"
              >
                <Server className="h-4 w-4" />
                Launch VPS Setup Wizard
              </button>
              <button
                type="button"
                onClick={() => onNavigateAdmin('diagnostics')}
                className="inline-flex h-10 items-center gap-2 rounded-lg border border-slate-300 bg-white px-4 text-sm font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200 dark:hover:bg-slate-800"
              >
                <Stethoscope className="h-4 w-4" />
                Run System Diagnostics
              </button>
            </div>
          </div>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
            <div className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
              <div className="flex items-center gap-2 text-xs font-medium uppercase text-slate-500">
                <Cpu className="h-3.5 w-3.5" />
                <span>CurseForge API</span>
              </div>
              <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
                Set <code className="font-mono">CURSEFORGE_API_KEY</code> in server secrets for CurseForge catalog browsing.
              </p>
            </div>
            <div className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
              <div className="flex items-center gap-2 text-xs font-medium uppercase text-slate-500">
                <HardDrive className="h-3.5 w-3.5" />
                <span>S3 Off-node Backups</span>
              </div>
              <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
                Set <code className="font-mono">S3_BUCKET</code>, <code className="font-mono">S3_ACCESS_KEY_ID</code>, and secret key in server env.
              </p>
            </div>
            <div className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
              <div className="flex items-center gap-2 text-xs font-medium uppercase text-slate-500">
                <Network className="h-3.5 w-3.5" />
                <span>Cloudflare DNS</span>
              </div>
              <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
                Set <code className="font-mono">CLOUDFLARE_API_TOKEN</code> for automated SRV/A record updates.
              </p>
            </div>
          </div>
        </div>
      )}

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title={`Remove node "${deleteTarget?.name || ''}"?`}
        description="This removes the node record and its credentials from PostgreSQL. It never deletes Docker containers or world data on your VPS."
        confirmLabel="Remove Node"
        destructive
        onCancel={() => setDeleteTarget(null)}
        onConfirm={handleDeleteNode}
      />
    </div>
  );
}

function ResourceLimitRow({
  server,
  initial,
  latestCreateOp,
  hasActiveCreate,
  onRetryProvision,
  onSave,
}: {
  server: ServerRecord;
  initial?: ResourceLimitsRecord;
  latestCreateOp?: NodeOperationRecord | null;
  hasActiveCreate?: boolean;
  onRetryProvision: (serverId: number) => void;
  onSave: (srv: ServerRecord, memoryMb: number, cpuQuotaPercent: number, diskQuotaMb: number, pidsLimit: number) => void;
}) {
  const [mem, setMem] = useState(initial?.memoryMb ?? server.memoryMb);
  const [cpu, setCpu] = useState(initial?.cpuQuotaPercent ?? server.cpuLimit);
  const [disk, setDisk] = useState(initial?.diskQuotaMb ?? server.diskMb);
  const [pids, setPids] = useState(initial?.pidsLimit ?? 512);

  return (
    <div className="space-y-3 rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
    <div className="grid grid-cols-1 gap-3 sm:grid-cols-6 sm:items-end">
      <div className="sm:col-span-1">
        <div className="font-medium text-slate-900 dark:text-slate-100">{server.name}</div>
        <div className="text-xs text-slate-500">
          #{server.id} · {server.software} {server.minecraftVersion} · {server.status}
        </div>
      </div>
      <div>
        <label className="block text-[11px] text-slate-500">RAM (MB)</label>
        <input
          type="number"
          min={512}
          step={512}
          value={mem}
          onChange={(e) => setMem(Number(e.target.value))}
          className="mt-1 h-9 w-full rounded-md border border-slate-300 bg-white px-2.5 text-sm tabular-nums dark:border-slate-700 dark:bg-slate-950"
        />
      </div>
      <div>
        <label className="block text-[11px] text-slate-500">CPU (%)</label>
        <input
          type="number"
          min={50}
          step={50}
          value={cpu}
          onChange={(e) => setCpu(Number(e.target.value))}
          className="mt-1 h-9 w-full rounded-md border border-slate-300 bg-white px-2.5 text-sm tabular-nums dark:border-slate-700 dark:bg-slate-950"
        />
      </div>
      <div>
        <label className="block text-[11px] text-slate-500">Disk (MB)</label>
        <input
          type="number"
          min={1024}
          step={1024}
          value={disk}
          onChange={(e) => setDisk(Number(e.target.value))}
          className="mt-1 h-9 w-full rounded-md border border-slate-300 bg-white px-2.5 text-sm tabular-nums dark:border-slate-700 dark:bg-slate-950"
        />
      </div>
      <div>
        <label className="block text-[11px] text-slate-500">PIDs Limit</label>
        <input
          type="number"
          min={64}
          step={64}
          value={pids}
          onChange={(e) => setPids(Number(e.target.value))}
          className="mt-1 h-9 w-full rounded-md border border-slate-300 bg-white px-2.5 text-sm tabular-nums dark:border-slate-700 dark:bg-slate-950"
        />
      </div>
      <button
        type="button"
        onClick={() => onSave(server, mem, cpu, disk, pids)}
        className="h-9 rounded-md bg-emerald-600 px-3 text-xs font-medium text-white hover:bg-emerald-500"
      >
        Save Limits
      </button>
    </div>
    {server.status === 'pending_provision' && (
      <div className="flex flex-col gap-2 border-t border-slate-200 pt-2.5 text-xs sm:flex-row sm:items-center sm:justify-between dark:border-slate-800">
        <span className="text-amber-700 dark:text-amber-300 break-words">
          {hasActiveCreate
            ? 'Provisioning queued — waiting for TM Node Agent to confirm container creation.'
            : latestCreateOp?.status === 'failed'
            ? `Last server.create failed: ${latestCreateOp.resultMessage || 'Unknown error.'}`
            : `Container tm-srv-${server.id} has not been created yet (${server.dockerImage || 'image configured'}).`}
        </span>
        <button
          type="button"
          disabled={Boolean(hasActiveCreate)}
          onClick={() => onRetryProvision(server.id)}
          className="inline-flex h-8 shrink-0 items-center gap-1.5 rounded-md bg-emerald-600 px-3 text-xs font-medium text-white hover:bg-emerald-500 disabled:opacity-50 disabled:cursor-not-allowed"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          {hasActiveCreate ? 'Provisioning Queued' : 'Retry Provisioning'}
        </button>
      </div>
    )}
    </div>
  );
}
