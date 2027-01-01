import React, { useEffect, useMemo, useState } from 'react';
import {
  Check,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Copy,
  KeyRound,
  RefreshCw,
  Server,
  ShieldCheck,
  Smartphone,
  Terminal,
} from 'lucide-react';
import type { NodeRecord } from '../types';
import { formatNodeStatusLabel, generateVpsSetupSteps, type HonestNodeState } from '../utils/controlPlane';
import { HonestBanner } from './Toast';

interface Props {
  apiFetch: (path: string, init?: RequestInit) => Promise<Response>;
  notify: (title: string, message?: string, type?: 'info' | 'success' | 'warning' | 'error') => void;
  nodes: NodeRecord[];
  onRefresh: () => void;
  initialNodeId?: number | null;
}

export function statusTextColor(state: string): string {
  switch (state) {
    case 'online':
      return 'text-emerald-600 dark:text-emerald-400';
    case 'connecting':
    case 'awaiting_registration':
      return 'text-amber-600 dark:text-amber-400';
    case 'error':
    case 'offline':
      return 'text-rose-600 dark:text-rose-400';
    case 'maintenance':
      return 'text-sky-600 dark:text-sky-400';
    default:
      return 'text-slate-600 dark:text-slate-400';
  }
}

export function VpsSetupWizard({ apiFetch, notify, nodes, onRefresh, initialNodeId }: Props) {
  const [selectedNodeId, setSelectedNodeId] = useState<number | null>(initialNodeId ?? nodes[0]?.id ?? null);
  const [step, setStep] = useState<number>(1);
  const [copiedKey, setCopiedKey] = useState<string>('');
  const [savingNode, setSavingNode] = useState(false);
  const [issuingToken, setIssuingToken] = useState(false);
  const [queueingCheck, setQueueingCheck] = useState(false);
  const [tokenOnce, setTokenOnce] = useState<string>('');
  const [tokenExpires, setTokenExpires] = useState<string>('');

  const [newNode, setNewNode] = useState({
    name: '',
    fqdn: '',
    location: 'Mumbai, IN',
    ipAddress: '',
    osName: 'Ubuntu 24.04 LTS',
    memoryMb: 16384,
    diskMb: 204800,
    cpuPercentLimit: 400,
  });

  useEffect(() => {
    if (initialNodeId) setSelectedNodeId(initialNodeId);
    else if (!selectedNodeId && nodes[0]) setSelectedNodeId(nodes[0].id);
  }, [initialNodeId, nodes, selectedNodeId]);

  const activeNode = useMemo(
    () => nodes.find((n) => n.id === selectedNodeId) ?? null,
    [nodes, selectedNodeId]
  );

  const controlPlaneUrl =
    typeof window !== 'undefined' ? window.location.origin : 'https://your-tm-hosting-domain';

  const wizardSteps = useMemo(
    () =>
      generateVpsSetupSteps({
        controlPlaneUrl,
        nodeName: activeNode?.name || newNode.name || 'node-01',
        fqdn: activeNode?.fqdn || newNode.fqdn || 'node1.example.com',
        registrationToken: tokenOnce || undefined,
      }),
    [controlPlaneUrl, activeNode, newNode.name, newNode.fqdn, tokenOnce]
  );

  const currentDef = wizardSteps[step - 1] ?? wizardSteps[0];

  const handleCopy = async (text: string, key: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      notify('Copied command', 'Paste it into your VPS SSH terminal (Termius/JuiceSSH on Android).', 'success');
      setTimeout(() => setCopiedKey(''), 1800);
    } catch {
      notify('Copy failed', 'Select and copy the command manually.', 'warning');
    }
  };

  const handleCreateNode = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newNode.name.trim() || !newNode.fqdn.trim()) {
      notify('Missing required fields', 'Enter a node name and hostname/IP.', 'warning');
      return;
    }
    setSavingNode(true);
    try {
      const res = await apiFetch('/api/infra/nodes', {
        method: 'POST',
        body: JSON.stringify(newNode),
      });
      const json = await res.json();
      if (!res.ok) {
        notify('Could not create node', json.error || 'Check node parameters.', 'error');
        return;
      }
      setSelectedNodeId(json.node.id);
      setNewNode({ ...newNode, name: '', fqdn: '', ipAddress: '' });
      onRefresh();
      notify('VPS node saved', 'Node status is Pending Installation until TM Node Agent registers.', 'success');
      setStep(2);
    } finally {
      setSavingNode(false);
    }
  };

  const handleIssueToken = async () => {
    if (!activeNode) {
      notify('Select or create a node first', 'Complete Step 1 before issuing a token.', 'warning');
      return;
    }
    setIssuingToken(true);
    try {
      const res = await apiFetch(`/api/infra/nodes/${activeNode.id}/registration-token`, {
        method: 'POST',
      });
      const json = await res.json();
      if (!res.ok) {
        notify('Token issuance failed', json.error || 'Try again.', 'error');
        return;
      }
      setTokenOnce(json.registrationTokenOnce);
      setTokenExpires(json.expiresAt);
      onRefresh();
      notify('One-time token generated', 'Copy and run Step 5 on your VPS within 15 minutes.', 'success');
    } finally {
      setIssuingToken(false);
    }
  };

  const handleQueueDockerCheck = async () => {
    if (!activeNode) return;
    setQueueingCheck(true);
    try {
      const res = await apiFetch('/api/infra/operations', {
        method: 'POST',
        body: JSON.stringify({ nodeId: activeNode.id, operationType: 'docker.check' }),
      });
      const json = await res.json();
      if (!res.ok) {
        notify('Could not queue check', json.error || 'Error', 'error');
        return;
      }
      notify(
        'Docker check queued',
        json.nodeEffectiveStatus === 'online'
          ? 'The online TM Node Agent will verify /var/run/docker.sock on its next poll.'
          : 'Queued in PostgreSQL. It will execute once TM Node Agent connects from your VPS.',
        'info'
      );
      onRefresh();
    } finally {
      setQueueingCheck(false);
    }
  };

  const effectiveState = (activeNode?.effectiveStatus || activeNode?.agentStatus || 'not_configured') as HonestNodeState;
  const isRegistered = Boolean(activeNode && ['connecting', 'online', 'offline'].includes(effectiveState));
  const isDockerVerified = activeNode?.dockerStatus === 'healthy';
  const isOnline = effectiveState === 'online';

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-100">
            VPS Setup Wizard
          </h2>
          <p className="mt-0.5 text-sm text-slate-500 dark:text-slate-400">
            Connect an Ubuntu 22.04 or 24.04 VPS to TM HOSTING independently with zero Pterodactyl dependency.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={onRefresh}
            className="inline-flex h-10 items-center gap-2 rounded-lg border border-slate-200 bg-white px-3.5 text-sm font-medium whitespace-nowrap text-slate-700 hover:bg-slate-50 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <RefreshCw className="h-4 w-4" />
            Refresh Status
          </button>
        </div>
      </div>

      <HonestBanner
        title="Manual Instructions vs Verified VPS State"
        message="This control plane never executes hidden root commands on your VPS. Steps marked Manual Instruction give you safe copyable commands to run over SSH. Verification steps update strictly when TM Node Agent reports back."
      />

      {/* Node Selector Strip */}
      <div className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-center gap-2.5">
            <Server className="h-4 w-4 shrink-0 text-emerald-500" />
            <span className="text-sm font-medium text-slate-700 dark:text-slate-300">Target Node:</span>
            {nodes.length > 0 ? (
              <select
                aria-label="Target VPS Node"
                value={selectedNodeId ?? ''}
                onChange={(e) => {
                  setSelectedNodeId(e.target.value ? Number(e.target.value) : null);
                  setTokenOnce('');
                }}
                className="h-9 rounded-lg border border-slate-300 bg-white px-3 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              >
                {nodes.map((n) => (
                  <option key={n.id} value={n.id}>
                    {n.name} ({n.fqdn})
                  </option>
                ))}
              </select>
            ) : (
              <span className="text-sm text-slate-500 dark:text-slate-400">
                No nodes registered yet — create one in Step 1 below.
              </span>
            )}
          </div>
          {activeNode && (
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs font-medium">
              <span className={statusTextColor(effectiveState)}>
                State: {formatNodeStatusLabel(effectiveState)}
              </span>
              <span className="text-slate-500 dark:text-slate-400 tabular-nums">
                Docker: {activeNode.dockerVersion || activeNode.dockerStatus || 'unverified'}
              </span>
              <span className="text-slate-500 dark:text-slate-400 tabular-nums">
                Heartbeat: {activeNode.lastHeartbeatAt ? new Date(activeNode.lastHeartbeatAt).toLocaleTimeString() : 'never'}
              </span>
            </div>
          )}
        </div>
      </div>

      {/* 8-Step Mobile-Friendly Stepper */}
      <div className="grid grid-cols-4 gap-2 sm:grid-cols-8">
        {wizardSteps.map((s) => {
          const shortLabels = ['Info', 'OS Check', 'Docker', 'Agent', 'Register', 'TLS / Net', 'Verify', 'Health'];
          const isCurrent = s.step === step;
          const isDone =
            (s.step === 1 && Boolean(activeNode)) ||
            (s.step === 5 && isRegistered) ||
            (s.step === 7 && isDockerVerified) ||
            (s.step === 8 && isOnline);
          return (
            <button
              key={s.step}
              type="button"
              onClick={() => setStep(s.step)}
              className={`flex min-h-[48px] flex-col items-center justify-center rounded-lg border px-2 py-2 text-center transition-colors ${
                isCurrent
                  ? 'border-emerald-500 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                  : isDone
                  ? 'border-emerald-500/40 bg-white text-emerald-600 dark:bg-slate-900 dark:text-emerald-400'
                  : 'border-slate-200 bg-white text-slate-600 hover:bg-slate-50 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-400 dark:hover:bg-slate-800/70'
              }`}
            >
              <span className="text-xs font-semibold tabular-nums">
                {isDone ? '✓ ' : ''}
                {s.step}
              </span>
              <span className="mt-0.5 line-clamp-1 text-[10px] leading-tight">
                {shortLabels[s.step - 1] ?? s.title}
              </span>
            </button>
          );
        })}
      </div>

      {/* Active Step Card */}
      <div className="rounded-lg border border-slate-200 bg-white p-5 sm:p-6 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-col gap-2 border-b border-slate-200 pb-4 sm:flex-row sm:items-start sm:justify-between dark:border-slate-800">
          <div>
            <div className="flex items-center gap-2 text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-slate-400">
              <span>Step {currentDef.step} of 8</span>
              <span>·</span>
              <span className={currentDef.isInstructionOnly ? 'text-slate-600 dark:text-slate-300' : 'text-emerald-600 dark:text-emerald-400'}>
                {currentDef.isInstructionOnly ? 'Manual Instruction (Run on VPS)' : 'Control Plane / Agent Verified'}
              </span>
            </div>
            <h3 className="mt-1 text-lg font-semibold text-slate-900 dark:text-slate-100">
              {currentDef.title}
            </h3>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">{currentDef.summary}</p>
          </div>
          <div className="flex items-center gap-1.5 text-xs text-slate-500 dark:text-slate-400 shrink-0">
            <Smartphone className="h-3.5 w-3.5" />
            <span>Android SSH Ready</span>
          </div>
        </div>

        {/* Step 1 Inline Node Creation Form */}
        {step === 1 && (
          <form onSubmit={handleCreateNode} className="mt-5 grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-400">
                Node Name
              </label>
              <input
                required
                value={newNode.name}
                onChange={(e) => setNewNode({ ...newNode, name: e.target.value })}
                placeholder="e.g. mumbai-vps-01"
                className="h-11 w-full rounded-lg border border-slate-300 bg-white px-3 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-400">
                FQDN or Public IPv4
              </label>
              <input
                required
                value={newNode.fqdn}
                onChange={(e) => setNewNode({ ...newNode, fqdn: e.target.value })}
                placeholder="e.g. node1.yourdomain.com"
                className="h-11 w-full rounded-lg border border-slate-300 bg-white px-3 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-400">
                Datacenter / Region
              </label>
              <input
                value={newNode.location}
                onChange={(e) => setNewNode({ ...newNode, location: e.target.value })}
                placeholder="Mumbai, IN"
                className="h-11 w-full rounded-lg border border-slate-300 bg-white px-3 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-400">
                Target Operating System
              </label>
              <select
                value={newNode.osName}
                onChange={(e) => setNewNode({ ...newNode, osName: e.target.value })}
                className="h-11 w-full rounded-lg border border-slate-300 bg-white px-3 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              >
                <option value="Ubuntu 24.04 LTS">Ubuntu 24.04 LTS (Recommended)</option>
                <option value="Ubuntu 22.04 LTS">Ubuntu 22.04 LTS</option>
              </select>
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-400">
                Allocated RAM Capacity (MB)
              </label>
              <input
                type="number"
                min={1024}
                step={1024}
                value={newNode.memoryMb}
                onChange={(e) => setNewNode({ ...newNode, memoryMb: Number(e.target.value) })}
                className="h-11 w-full rounded-lg border border-slate-300 bg-white px-3 text-sm tabular-nums text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-400">
                Disk Capacity (MB)
              </label>
              <input
                type="number"
                min={1024}
                step={1024}
                value={newNode.diskMb}
                onChange={(e) => setNewNode({ ...newNode, diskMb: Number(e.target.value) })}
                className="h-11 w-full rounded-lg border border-slate-300 bg-white px-3 text-sm tabular-nums text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              />
            </div>
            <div className="sm:col-span-2 flex flex-wrap items-center gap-3 pt-1">
              <button
                type="submit"
                disabled={savingNode}
                className="inline-flex h-11 items-center gap-2 rounded-lg bg-emerald-600 px-5 text-sm font-medium text-white hover:bg-emerald-500 disabled:opacity-50"
              >
                <Server className="h-4 w-4" />
                {savingNode ? 'Saving Node…' : 'Save VPS Node Record'}
              </button>
              <span className="text-xs text-slate-500 dark:text-slate-400">
                Creates the node in Pending Installation state inside PostgreSQL.
              </span>
            </div>
          </form>
        )}

        {/* Step 5 One-Time Token Generator */}
        {step === 5 && (
          <div className="mt-5 rounded-lg border border-amber-500/30 bg-amber-500/5 p-4">
            <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
              <div>
                <div className="flex items-center gap-2 text-sm font-medium text-amber-800 dark:text-amber-300">
                  <KeyRound className="h-4 w-4" />
                  <span>One-Time Registration Token (Expires in 30 Minutes)</span>
                </div>
                <p className="mt-1 text-xs text-amber-700/90 dark:text-amber-200/80">
                  Only the SHA-256 hash is stored in PostgreSQL. Once your VPS exchanges it, the token is immediately invalidated.
                </p>
              </div>
              <button
                type="button"
                disabled={!activeNode || issuingToken}
                onClick={handleIssueToken}
                className="inline-flex h-11 shrink-0 items-center justify-center gap-2 rounded-lg bg-amber-600 px-4 text-sm font-medium text-white hover:bg-amber-500 disabled:opacity-50"
              >
                <KeyRound className="h-4 w-4" />
                {issuingToken ? 'Generating…' : tokenOnce ? 'Rotate Token' : 'Generate Token'}
              </button>
            </div>
            {tokenOnce && (
              <div className="mt-3 flex flex-col gap-2 rounded-lg border border-slate-300 bg-slate-950 p-3 sm:flex-row sm:items-center sm:justify-between dark:border-slate-700">
                <code className="break-all font-mono text-xs text-emerald-400">{tokenOnce}</code>
                <button
                  type="button"
                  onClick={() => handleCopy(tokenOnce, 'raw-token')}
                  className="inline-flex h-9 shrink-0 items-center justify-center gap-1.5 rounded-md border border-slate-700 px-3 text-xs font-medium text-slate-200 hover:bg-slate-800"
                >
                  {copiedKey === 'raw-token' ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                  Copy Token
                </button>
              </div>
            )}
            {tokenExpires && (
              <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
                Expires at {new Date(tokenExpires).toLocaleString()}
              </p>
            )}
          </div>
        )}

        {/* Step 7 Live Docker Check Trigger */}
        {step === 7 && activeNode && (
          <div className="mt-5 flex flex-col gap-3 rounded-lg border border-slate-200 bg-slate-50 p-4 sm:flex-row sm:items-center sm:justify-between dark:border-slate-800 dark:bg-slate-950">
            <div className="text-sm text-slate-700 dark:text-slate-300">
              Current Docker status:{' '}
              <span className="font-semibold text-slate-900 dark:text-slate-100">
                {activeNode.dockerVersion || activeNode.dockerStatus || 'Unverified'}
              </span>
            </div>
            <button
              type="button"
              disabled={queueingCheck}
              onClick={handleQueueDockerCheck}
              className="inline-flex h-10 items-center justify-center gap-2 rounded-lg bg-emerald-600 px-4 text-sm font-medium text-white hover:bg-emerald-500 disabled:opacity-50"
            >
              <ShieldCheck className="h-4 w-4" />
              {queueingCheck ? 'Queueing…' : 'Queue Docker Health Check'}
            </button>
          </div>
        )}

        {/* Step 8 Final Health Status */}
        {step === 8 && activeNode && (
          <div className="mt-5 rounded-lg border border-slate-200 bg-slate-50 p-4 dark:border-slate-800 dark:bg-slate-950">
            <div className="flex items-center gap-2.5">
              <CheckCircle2 className={`h-5 w-5 ${isOnline ? 'text-emerald-500' : 'text-slate-400'}`} />
              <div>
                <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  {isOnline
                    ? 'Node is Online and reporting live heartbeats'
                    : `Node is currently ${formatNodeStatusLabel(effectiveState)}`}
                </div>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  {isOnline
                    ? `Agent v${activeNode.agentVersion || '1.1.1'} · Docker ${activeNode.dockerVersion || 'connected'} · TLS ${activeNode.tlsVerified ? 'verified' : 'check recommended'}`
                    : 'Start tm-node-agent on your VPS and tap Refresh Status to confirm connectivity.'}
                </p>
              </div>
            </div>
          </div>
        )}

        {/* Copyable Commands Block */}
        <div className="mt-5 space-y-2.5">
          <div className="flex items-center gap-2 text-xs font-medium text-slate-600 dark:text-slate-400">
            <Terminal className="h-3.5 w-3.5" />
            <span>Copyable SSH Commands (Ubuntu 22.04 / 24.04)</span>
          </div>
          {currentDef.commands.map((cmd, idx) => {
            const key = `cmd-${step}-${idx}`;
            return (
              <div
                key={key}
                className="flex flex-col gap-2 rounded-lg border border-slate-800 bg-slate-950 p-3 sm:flex-row sm:items-center sm:justify-between"
              >
                <pre className="overflow-x-auto font-mono text-xs leading-relaxed text-emerald-300">
                  {cmd}
                </pre>
                <button
                  type="button"
                  onClick={() => handleCopy(cmd, key)}
                  className="inline-flex h-10 shrink-0 items-center justify-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
                >
                  {copiedKey === key ? (
                    <>
                      <Check className="h-3.5 w-3.5 text-emerald-400" />
                      Copied
                    </>
                  ) : (
                    <>
                      <Copy className="h-3.5 w-3.5" />
                      Copy
                    </>
                  )}
                </button>
              </div>
            );
          })}
          <p className="text-xs text-slate-500 dark:text-slate-400">
            <strong className="font-medium text-slate-700 dark:text-slate-300">Android tip:</strong>{' '}
            {currentDef.androidTip}
          </p>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            <strong className="font-medium text-slate-700 dark:text-slate-300">Verification:</strong>{' '}
            {currentDef.verificationHint}
          </p>
        </div>

        {/* Navigation Buttons */}
        <div className="mt-6 flex items-center justify-between border-t border-slate-200 pt-4 dark:border-slate-800">
          <button
            type="button"
            disabled={step <= 1}
            onClick={() => setStep((s) => Math.max(1, s - 1))}
            className="inline-flex h-11 items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-4 text-sm font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <ChevronLeft className="h-4 w-4" />
            Previous
          </button>
          <button
            type="button"
            disabled={step >= 8}
            onClick={() => setStep((s) => Math.min(8, s + 1))}
            className="inline-flex h-11 items-center gap-1.5 rounded-lg bg-emerald-600 px-5 text-sm font-medium text-white hover:bg-emerald-500 disabled:opacity-40"
          >
            Next Step
            <ChevronRight className="h-4 w-4" />
          </button>
        </div>
      </div>
    </div>
  );
}
