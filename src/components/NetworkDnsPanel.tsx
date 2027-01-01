import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  Cloud,
  Copy,
  ExternalLink,
  Globe,
  KeyRound,
  Loader2,
  Plus,
  RefreshCw,
  Server,
  ShieldCheck,
  Trash2,
  Unlink,
  X,
} from 'lucide-react';
import { authFetch } from '../lib/firebase';
import { generateMinecraftDnsRecords } from '../utils/minecraft';
import type {
  CloudflareConnectionStatus,
  CustomDomainRecord,
  DetectedServerEndpoint,
  ServerRecord,
  ToastMessage,
  UserProfile,
} from '../types';
import { ConfirmDialog } from './Toast';

interface NetworkDnsPanelProps {
  user: UserProfile | null;
  servers: ServerRecord[];
  activeServer: ServerRecord | null;
  onServersChanged: () => void;
  onToast: (t: Omit<ToastMessage, 'id'>) => void;
}

function statusBadgeMeta(status: CustomDomainRecord['overallStatus']) {
  switch (status) {
    case 'connection_verified':
      return {
        label: 'Connection Verified',
        cls: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30',
        Icon: CheckCircle2,
      };
    case 'dns_verified':
      return {
        label: 'DNS Verified',
        cls: 'bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-500/30',
        Icon: ShieldCheck,
      };
    case 'dns_pending':
      return {
        label: 'DNS Pending',
        cls: 'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30',
        Icon: Clock,
      };
    case 'configuring':
      return {
        label: 'Configuring',
        cls: 'bg-indigo-500/15 text-indigo-700 dark:text-indigo-300 border-indigo-500/30',
        Icon: Loader2,
      };
    default:
      return {
        label: 'Failed',
        cls: 'bg-rose-500/15 text-rose-700 dark:text-rose-300 border-rose-500/30',
        Icon: AlertCircle,
      };
  }
}

function dnsOnlyLabel(dnsStatus: CustomDomainRecord['dnsStatus']) {
  if (dnsStatus === 'dns_verified') return 'DNS Verified';
  if (dnsStatus === 'dns_pending') return 'DNS Pending';
  if (dnsStatus === 'configuring') return 'Configuring';
  return 'Failed';
}

function connectionOnlyLabel(connStatus: CustomDomainRecord['connectionStatus']) {
  if (connStatus === 'connection_verified') return 'Connection Verified';
  if (connStatus === 'unreachable') return 'Unreachable';
  if (connStatus === 'failed') return 'Failed';
  return 'Unverified';
}

export function NetworkDnsPanel({
  user,
  servers,
  activeServer,
  onServersChanged,
  onToast,
}: NetworkDnsPanelProps) {
  const [cfStatus, setCfStatus] = useState<CloudflareConnectionStatus>({
    connected: false,
    status: 'disconnected',
    label: 'Not Connected',
    tokenMask: '',
    selectedZoneIds: [],
    zones: [],
    lastValidatedAt: null,
    lastError: '',
  });
  const [domains, setDomains] = useState<CustomDomainRecord[]>([]);
  const [loading, setLoading] = useState(false);

  // Simple Add Domain form
  const [selectedZoneId, setSelectedZoneId] = useState('');
  const [subdomain, setSubdomain] = useState('play');
  const [targetServerId, setTargetServerId] = useState<number | ''>(activeServer?.id ?? servers[0]?.id ?? '');
  const [detectedEndpoint, setDetectedEndpoint] = useState<DetectedServerEndpoint | null>(null);
  const [detecting, setDetecting] = useState(false);
  const [adding, setAdding] = useState(false);
  const [addError, setAddError] = useState('');

  // Row actions
  const [refreshingId, setRefreshingId] = useState<number | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<CustomDomainRecord | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [disconnectOpen, setDisconnectOpen] = useState(false);

  // Connect Cloudflare modal
  const [connectOpen, setConnectOpen] = useState(false);
  const [tokenInput, setTokenInput] = useState('');
  const [labelInput, setLabelInput] = useState('My Cloudflare Account');
  const [connecting, setConnecting] = useState(false);
  const [connectError, setConnectError] = useState('');

  // Manage zones modal
  const [zonesOpen, setZonesOpen] = useState(false);
  const [zoneDraftIds, setZoneDraftIds] = useState<string[]>([]);
  const [savingZones, setSavingZones] = useState(false);
  const [refreshingZones, setRefreshingZones] = useState(false);

  // Optional manual preview drawer
  const [showManualPreview, setShowManualPreview] = useState(false);

  const enabledZones = useMemo(() => {
    if (!cfStatus.zones.length) return [];
    if (!cfStatus.selectedZoneIds.length) return cfStatus.zones;
    const allowed = new Set(cfStatus.selectedZoneIds);
    const filtered = cfStatus.zones.filter((z) => allowed.has(z.id));
    return filtered.length > 0 ? filtered : cfStatus.zones;
  }, [cfStatus.zones, cfStatus.selectedZoneIds]);

  const selectedZone = useMemo(
    () => enabledZones.find((z) => z.id === selectedZoneId) ?? enabledZones[0] ?? null,
    [enabledZones, selectedZoneId]
  );

  useEffect(() => {
    if (enabledZones.length > 0 && (!selectedZoneId || !enabledZones.some((z) => z.id === selectedZoneId))) {
      setSelectedZoneId(enabledZones[0].id);
    }
  }, [enabledZones, selectedZoneId]);

  useEffect(() => {
    if (activeServer?.id && (targetServerId === '' || !servers.some((s) => s.id === targetServerId))) {
      setTargetServerId(activeServer.id);
    } else if (targetServerId === '' && servers[0]?.id) {
      setTargetServerId(servers[0].id);
    }
  }, [activeServer?.id, servers, targetServerId]);

  const loadAll = useCallback(async () => {
    if (!user) return;
    setLoading(true);
    try {
      const [cfRes, domRes] = await Promise.all([
        authFetch('/api/domains/cloudflare'),
        authFetch('/api/domains'),
      ]);
      if (cfRes.ok) {
        const cfJson = (await cfRes.json()) as CloudflareConnectionStatus;
        setCfStatus(cfJson);
      }
      if (domRes.ok) {
        const domJson = (await domRes.json()) as { domains?: CustomDomainRecord[] };
        setDomains(Array.isArray(domJson.domains) ? domJson.domains : []);
      }
    } catch {
      // Keep previous state intact on transient network failure
    } finally {
      setLoading(false);
    }
  }, [user]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const detectEndpoint = useCallback(async (serverId: number | '') => {
    if (!user || !serverId) {
      setDetectedEndpoint(null);
      return;
    }
    setDetecting(true);
    try {
      const res = await authFetch(`/api/domains/detect-endpoint/${serverId}`);
      if (res.ok) {
        const json = (await res.json()) as { endpoint?: DetectedServerEndpoint };
        setDetectedEndpoint(json.endpoint ?? null);
      } else {
        setDetectedEndpoint(null);
      }
    } catch {
      setDetectedEndpoint(null);
    } finally {
      setDetecting(false);
    }
  }, [user]);

  useEffect(() => {
    void detectEndpoint(targetServerId);
  }, [targetServerId, detectEndpoint]);

  const handleCopy = (value: string, label = 'Minecraft Java address') => {
    navigator.clipboard?.writeText(value);
    onToast({ type: 'success', title: `Copied ${label}`, message: value });
  };

  const handleConnectCloudflare = async (e: React.FormEvent) => {
    e.preventDefault();
    setConnectError('');
    const clean = tokenInput.trim();
    if (!clean) {
      setConnectError('Paste your scoped Cloudflare API Token.');
      return;
    }
    setConnecting(true);
    try {
      const res = await authFetch('/api/domains/cloudflare/connect', {
        method: 'POST',
        body: JSON.stringify({ apiToken: clean, label: labelInput.trim() || 'Cloudflare Account' }),
      });
      const json = await res.json();
      if (!res.ok) {
        setConnectError(json.error || 'Failed to validate Cloudflare API Token.');
        return;
      }
      setCfStatus(json as CloudflareConnectionStatus);
      setTokenInput(''); // Clear token immediately from React state
      setConnectOpen(false);
      setZoneDraftIds((json.selectedZoneIds || []) as string[]);
      onToast({
        type: 'success',
        title: 'Cloudflare Connected',
        message: `Loaded ${(json.zones || []).length} active domain zone(s).`,
      });
      if (Array.isArray(json.zones) && json.zones.length > 1) {
        setZonesOpen(true);
      }
    } catch {
      setConnectError('Network error reaching TM HOSTING backend.');
    } finally {
      setConnecting(false);
    }
  };

  const handleRefreshZones = async () => {
    setRefreshingZones(true);
    try {
      const res = await authFetch('/api/domains/cloudflare/zones');
      const json = await res.json();
      if (!res.ok) {
        onToast({ type: 'error', title: 'Could not refresh zones', message: json.error });
        return;
      }
      setCfStatus((prev) => ({
        ...prev,
        zones: json.zones || [],
        selectedZoneIds: json.selectedZoneIds || [],
      }));
      setZoneDraftIds(json.selectedZoneIds || []);
      onToast({ type: 'success', title: 'Zones refreshed', message: `${(json.zones || []).length} active zone(s) loaded.` });
    } catch {
      onToast({ type: 'error', title: 'Network error refreshing Cloudflare zones' });
    } finally {
      setRefreshingZones(false);
    }
  };

  const handleSaveSelectedZones = async () => {
    if (zoneDraftIds.length === 0) {
      onToast({ type: 'warning', title: 'Select at least one domain zone' });
      return;
    }
    setSavingZones(true);
    try {
      const res = await authFetch('/api/domains/cloudflare/zones', {
        method: 'PATCH',
        body: JSON.stringify({ selectedZoneIds: zoneDraftIds }),
      });
      const json = await res.json();
      if (!res.ok) {
        onToast({ type: 'error', title: 'Failed to save selected zones', message: json.error });
        return;
      }
      setCfStatus((prev) => ({ ...prev, selectedZoneIds: json.selectedZoneIds || zoneDraftIds }));
      setZonesOpen(false);
      onToast({ type: 'success', title: 'Selected zones updated' });
    } catch {
      onToast({ type: 'error', title: 'Network error saving zones' });
    } finally {
      setSavingZones(false);
    }
  };

  const handleDisconnectCloudflare = async () => {
    setDisconnectOpen(false);
    try {
      const res = await authFetch('/api/domains/cloudflare', { method: 'DELETE' });
      if (!res.ok) {
        onToast({ type: 'error', title: 'Could not disconnect Cloudflare' });
        return;
      }
      setCfStatus({
        connected: false,
        status: 'disconnected',
        label: 'Not Connected',
        tokenMask: '',
        selectedZoneIds: [],
        zones: [],
        lastValidatedAt: null,
        lastError: '',
      });
      setSelectedZoneId('');
      onToast({
        type: 'info',
        title: 'Cloudflare disconnected',
        message: 'Stored token removed. Existing DNS records in Cloudflare were left untouched.',
      });
    } catch {
      onToast({ type: 'error', title: 'Network error disconnecting Cloudflare' });
    }
  };

  const handleAddDomain = async (e: React.FormEvent) => {
    e.preventDefault();
    setAddError('');
    if (!cfStatus.connected) {
      setAddError('Connect Cloudflare first to automatically configure DNS records.');
      return;
    }
    if (!selectedZone) {
      setAddError('Select a domain from your connected Cloudflare zones.');
      return;
    }
    if (!subdomain.trim()) {
      setAddError('Enter a subdomain (for example, play).');
      return;
    }
    if (!targetServerId) {
      setAddError('Select a Minecraft server to connect.');
      return;
    }
    setAdding(true);
    try {
      const res = await authFetch('/api/domains', {
        method: 'POST',
        body: JSON.stringify({
          zoneId: selectedZone.id,
          subdomain: subdomain.trim(),
          serverId: Number(targetServerId),
        }),
      });
      const json = await res.json();
      if (!res.ok) {
        setAddError(json.error || 'Could not configure custom domain.');
        if (json.endpoint) setDetectedEndpoint(json.endpoint as DetectedServerEndpoint);
        return;
      }
      const created = json.domain as CustomDomainRecord;
      setDomains((prev) => [created, ...prev.filter((d) => d.id !== created.id)]);
      if (json.endpoint) setDetectedEndpoint(json.endpoint as DetectedServerEndpoint);
      onServersChanged();
      onToast({
        type: created.overallStatus === 'connection_verified' ? 'success' : 'info',
        title: `Configured ${created.fqdn}`,
        message:
          created.overallStatus === 'connection_verified'
            ? 'DNS records and Minecraft connectivity verified.'
            : created.overallStatus === 'dns_verified'
            ? 'DNS verified. Start the server or verify firewall access to confirm player reachability.'
            : 'Cloudflare DNS records created. Waiting for DNS propagation.',
      });
    } catch {
      setAddError('Network error while adding custom domain.');
    } finally {
      setAdding(false);
    }
  };

  const handleRefreshDomain = async (dom: CustomDomainRecord) => {
    setRefreshingId(dom.id);
    try {
      const res = await authFetch(`/api/domains/${dom.id}/refresh`, { method: 'POST' });
      const json = await res.json();
      if (!res.ok) {
        onToast({ type: 'error', title: 'Refresh failed', message: json.error });
        return;
      }
      const updated = json.domain as CustomDomainRecord;
      setDomains((prev) => prev.map((d) => (d.id === updated.id ? updated : d)));
      onToast({
        type: updated.overallStatus === 'connection_verified' ? 'success' : 'info',
        title: `DNS refreshed for ${updated.fqdn}`,
        message: statusBadgeMeta(updated.overallStatus).label,
      });
    } catch {
      onToast({ type: 'error', title: 'Network error refreshing DNS verification' });
    } finally {
      setRefreshingId(null);
    }
  };

  const handleConfirmDeleteDomain = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      const res = await authFetch(`/api/domains/${deleteTarget.id}`, { method: 'DELETE' });
      const json = await res.json();
      if (!res.ok) {
        onToast({ type: 'error', title: 'Remove failed', message: json.error });
        return;
      }
      setDomains((prev) => prev.filter((d) => d.id !== deleteTarget.id));
      onServersChanged();
      onToast({
        type: 'success',
        title: `Removed ${deleteTarget.fqdn}`,
        message:
          Array.isArray(json.removedRecords) && json.removedRecords.length > 0
            ? `Removed managed records: ${json.removedRecords.join(', ')}`
            : 'Mapping removed from TM HOSTING.',
      });
      setDeleteTarget(null);
    } catch {
      onToast({ type: 'error', title: 'Network error removing domain' });
    } finally {
      setDeleting(false);
    }
  };

  const featuredDomain = useMemo(() => {
    if (targetServerId) {
      const forSelected = domains.find((d) => d.serverId === Number(targetServerId));
      if (forSelected) return forSelected;
    }
    return domains[0] ?? null;
  }, [domains, targetServerId]);

  const previewSub = subdomain.trim().toLowerCase() || 'play';
  const previewZone = selectedZone?.name || 'yourdomain.com';
  const previewFqdn = `${previewSub}.${previewZone}`;

  const manualRecords = useMemo(
    () =>
      generateMinecraftDnsRecords({
        subdomain: previewSub,
        domain: previewZone,
        ip: detectedEndpoint?.publicIp || '',
        port: detectedEndpoint?.port || 25565,
      }),
    [previewSub, previewZone, detectedEndpoint?.publicIp, detectedEndpoint?.port]
  );

  return (
    <div className="space-y-5">
      {/* 1. Header & Cloudflare Connection Card */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-5">
        <div className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2.5">
              <Cloud className="w-5 h-5 text-emerald-500" />
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Cloudflare Connection
              </h2>
              <span
                className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${
                  cfStatus.connected
                    ? 'border-emerald-500/30 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                    : 'border-amber-500/30 bg-amber-500/15 text-amber-700 dark:text-amber-300'
                }`}
              >
                {cfStatus.connected ? (
                  <>
                    <CheckCircle2 className="w-3 h-3" /> Connected
                  </>
                ) : (
                  <>
                    <AlertCircle className="w-3 h-3" /> Not Connected
                  </>
                )}
              </span>
            </div>
            {cfStatus.connected ? (
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Token <code className="font-mono text-slate-700 dark:text-slate-300">{cfStatus.tokenMask}</code> · Encrypted at rest on backend ·{' '}
                {enabledZones.length} active zone{enabledZones.length === 1 ? '' : 's'} enabled (DNS Only mode for Minecraft).
              </p>
            ) : (
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Connect a scoped Cloudflare API Token (<strong className="font-medium text-slate-700 dark:text-slate-300">Zone:Read</strong> &amp;{' '}
                <strong className="font-medium text-slate-700 dark:text-slate-300">DNS:Edit</strong>) for one-click Minecraft A &amp; SRV DNS setup. Never use a Global API Key.
              </p>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {cfStatus.connected ? (
              <>
                <button
                  type="button"
                  onClick={() => {
                    setZoneDraftIds(
                      cfStatus.selectedZoneIds.length > 0
                        ? cfStatus.selectedZoneIds
                        : cfStatus.zones.map((z) => z.id)
                    );
                    setZonesOpen(true);
                  }}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:border-emerald-500"
                >
                  <Globe className="w-3.5 h-3.5" /> Manage Zones ({enabledZones.length})
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setConnectError('');
                    setTokenInput('');
                    setConnectOpen(true);
                  }}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:border-emerald-500"
                >
                  <KeyRound className="w-3.5 h-3.5" /> Update Token
                </button>
                <button
                  type="button"
                  onClick={() => setDisconnectOpen(true)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs font-medium text-rose-700 dark:text-rose-300 hover:bg-rose-500/20"
                >
                  <Unlink className="w-3.5 h-3.5" /> Disconnect
                </button>
              </>
            ) : (
              <button
                type="button"
                onClick={() => {
                  setConnectError('');
                  setTokenInput('');
                  setConnectOpen(true);
                }}
                className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-700 px-4 py-2 text-xs font-semibold text-white transition-colors"
              >
                <KeyRound className="w-3.5 h-3.5" /> Connect Cloudflare
              </button>
            )}
          </div>
        </div>
        {cfStatus.lastError && (
          <div className="mt-3 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-700 dark:text-rose-300">
            {cfStatus.lastError}
          </div>
        )}
      </div>

      {/* 2. Prominent Java Edition Connection Address Card */}
      {featuredDomain && (
        <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/5 dark:bg-emerald-950/20 p-5">
          <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
            <div className="space-y-1.5 min-w-0">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-emerald-700 dark:text-emerald-400">
                Your Minecraft Java Address
              </div>
              <div className="font-mono text-2xl font-bold tracking-tight text-slate-900 dark:text-white break-all">
                {featuredDomain.javaAddress.primaryAddress}
              </div>
              <div className="flex flex-wrap items-center gap-2 text-xs text-slate-600 dark:text-slate-400">
                <span>Server: <strong className="text-slate-800 dark:text-slate-200">{featuredDomain.serverName}</strong></span>
                <span>·</span>
                <span>
                  {featuredDomain.javaAddress.usingFallback
                    ? `Fallback IP:Port shown while ${featuredDomain.requiresSrv ? 'SRV' : 'A'} record finishes verifying (${featuredDomain.fqdn}).`
                    : featuredDomain.requiresSrv
                    ? `SRV verified — players join with ${featuredDomain.fqdn} (no port required).`
                    : `Default port 25565 — DNS-only A record points directly to ${featuredDomain.publicIp}.`}
                </span>
              </div>
              {featuredDomain.javaAddress.usingFallback && (
                <div className="text-[11px] font-mono text-slate-500">
                  Target Domain: {featuredDomain.fqdn} → {featuredDomain.publicIp}:{featuredDomain.port}
                </div>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={() => handleCopy(featuredDomain.javaAddress.primaryAddress, 'Minecraft Java address')}
                className="inline-flex items-center gap-2 rounded-lg bg-emerald-600 hover:bg-emerald-700 px-4 py-2.5 text-xs font-semibold text-white"
              >
                <Copy className="w-4 h-4" /> COPY ADDRESS
              </button>
              <button
                type="button"
                disabled={refreshingId === featuredDomain.id}
                onClick={() => void handleRefreshDomain(featuredDomain)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:border-emerald-500 disabled:opacity-60"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${refreshingId === featuredDomain.id ? 'animate-spin' : ''}`} /> Refresh
              </button>
            </div>
          </div>
        </div>
      )}

      {/* 3. One-Click Simple Domain Add Interface */}
      <form
        onSubmit={handleAddDomain}
        className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-5 space-y-4"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Add Custom Minecraft Domain
            </h3>
            <p className="text-xs text-slate-500 mt-0.5">
              Select a domain, enter a subdomain, pick a server, and press add. Public IP, port mapping, DNS Only A record, SRV record, and verification run automatically.
            </p>
          </div>
          <span className="font-mono text-xs text-emerald-600 dark:text-emerald-400">
            Preview: {previewFqdn}
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
          <label className="block space-y-1">
            <span className="text-[11px] font-medium uppercase tracking-wide text-slate-500">
              Select Domain
            </span>
            <select
              aria-label="Select Domain"
              value={selectedZone?.id || ''}
              onChange={(e) => setSelectedZoneId(e.target.value)}
              disabled={!cfStatus.connected || enabledZones.length === 0}
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2.5 text-sm font-mono text-slate-900 dark:text-slate-100 disabled:opacity-60"
            >
              {!cfStatus.connected ? (
                <option value="">Connect Cloudflare first</option>
              ) : enabledZones.length === 0 ? (
                <option value="">No active zones</option>
              ) : (
                enabledZones.map((z) => (
                  <option key={z.id} value={z.id}>
                    {z.name}
                  </option>
                ))
              )}
            </select>
          </label>

          <label className="block space-y-1">
            <span className="text-[11px] font-medium uppercase tracking-wide text-slate-500">
              Enter Subdomain
            </span>
            <input
              type="text"
              aria-label="Enter Subdomain"
              value={subdomain}
              onChange={(e) => setSubdomain(e.target.value)}
              placeholder="play"
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2.5 text-sm font-mono text-slate-900 dark:text-slate-100"
            />
          </label>

          <label className="block space-y-1">
            <span className="text-[11px] font-medium uppercase tracking-wide text-slate-500">
              Select Minecraft Server
            </span>
            <select
              aria-label="Select Minecraft Server"
              value={targetServerId}
              onChange={(e) => setTargetServerId(e.target.value ? Number(e.target.value) : '')}
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2.5 text-sm text-slate-900 dark:text-slate-100"
            >
              {servers.length === 0 ? (
                <option value="">No servers available</option>
              ) : (
                servers.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.name} (#{s.id})
                  </option>
                ))
              )}
            </select>
          </label>

          <div className="flex items-end">
            <button
              type="submit"
              disabled={adding || !cfStatus.connected || !selectedZone || !targetServerId}
              className="w-full min-h-[42px] inline-flex items-center justify-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-700 px-4 py-2.5 text-xs font-semibold uppercase tracking-wide text-white disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
            >
              {adding ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" /> Configuring...
                </>
              ) : (
                <>
                  <Plus className="w-4 h-4" /> Add Custom Domain
                </>
              )}
            </button>
          </div>
        </div>

        {/* Automatic Server IP & Port Detection Readout */}
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B1117] p-3.5 text-xs space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-300">
              <Server className="w-3.5 h-3.5 text-emerald-500" />
              Automatic Endpoint Detection
              {detecting && <Loader2 className="w-3 h-3 animate-spin text-slate-400" />}
            </div>
            {targetServerId && (
              <button
                type="button"
                onClick={() => void detectEndpoint(targetServerId)}
                className="inline-flex items-center gap-1 text-[11px] text-slate-500 hover:text-emerald-500"
              >
                <RefreshCw className="w-3 h-3" /> Re-detect
              </button>
            )}
          </div>

          {!user ? (
            <p className="text-slate-500">Sign in to auto-detect your server&apos;s public IPv4 and allocation port.</p>
          ) : !detectedEndpoint ? (
            <p className="text-slate-500">
              {servers.length === 0
                ? 'Create or select a Minecraft server to auto-detect its allocation.'
                : 'Inspecting server allocation and VPS node endpoint...'}
            </p>
          ) : (
            <div className="space-y-2">
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 font-mono">
                <div>
                  <div className="text-[10px] font-sans uppercase text-slate-500">Public IPv4</div>
                  <div className={detectedEndpoint.ipRoutable ? 'text-slate-900 dark:text-slate-100' : 'text-amber-600 dark:text-amber-400'}>
                    {detectedEndpoint.publicIp || 'Not detected'}
                  </div>
                </div>
                <div>
                  <div className="text-[10px] font-sans uppercase text-slate-500">Minecraft Port</div>
                  <div className="text-slate-900 dark:text-slate-100">
                    {detectedEndpoint.port ?? 'Unassigned'}
                    {detectedEndpoint.hostPort && detectedEndpoint.containerPort && detectedEndpoint.hostPort !== detectedEndpoint.containerPort
                      ? ` (host:${detectedEndpoint.hostPort}→${detectedEndpoint.containerPort})`
                      : ''}
                  </div>
                </div>
                <div>
                  <div className="text-[10px] font-sans uppercase text-slate-500">DNS Records</div>
                  <div className="text-slate-900 dark:text-slate-100">
                    {detectedEndpoint.requiresSrv ? 'A + _minecraft._tcp SRV' : 'A Only (DNS Only)'}
                  </div>
                </div>
                <div>
                  <div className="text-[10px] font-sans uppercase text-slate-500">Reachability</div>
                  <div className={detectedEndpoint.tcpReachable ? 'text-emerald-600 dark:text-emerald-400' : 'text-amber-600 dark:text-amber-400'}>
                    {detectedEndpoint.minecraftPingOk
                      ? `Online (${detectedEndpoint.latencyMs ?? 0}ms)`
                      : detectedEndpoint.tcpReachable
                      ? 'TCP Open'
                      : 'Not Reachable'}
                  </div>
                </div>
              </div>
              <p className="text-[11px] text-slate-500">{detectedEndpoint.reachabilityNote}</p>
              {detectedEndpoint.blockers.length > 0 && (
                <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-800 dark:text-amber-300 space-y-1">
                  {detectedEndpoint.blockers.map((b, idx) => (
                    <p key={idx}>{b}</p>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>

        {addError && (
          <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2.5 text-xs text-rose-700 dark:text-rose-300">
            {addError}
          </div>
        )}
      </form>

      {/* 4. Custom Domain Management Table */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-5 space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Managed Custom Domains ({domains.length})
            </h3>
            <p className="text-xs text-slate-500 mt-0.5">
              Each domain maps exclusively to its assigned Minecraft server with DNS Only (unproxied) records.
            </p>
          </div>
          <button
            type="button"
            onClick={() => void loadAll()}
            disabled={loading}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-600 dark:text-slate-300 hover:border-emerald-500"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} /> Sync
          </button>
        </div>

        {domains.length === 0 ? (
          <div className="rounded-lg border border-dashed border-slate-300 dark:border-slate-700 py-8 text-center text-xs text-slate-500">
            {cfStatus.connected
              ? 'No custom domains added yet. Choose a domain, enter a subdomain, select a server, and click Add Custom Domain.'
              : 'Connect Cloudflare above to start mapping custom domains to your Minecraft servers.'}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-[11px] uppercase text-slate-500">
                  <th className="py-2 pr-3">Domain</th>
                  <th className="py-2 pr-3">Server</th>
                  <th className="py-2 pr-3">Public IP</th>
                  <th className="py-2 pr-3">Port</th>
                  <th className="py-2 pr-3">DNS Status</th>
                  <th className="py-2 pr-3">Connection</th>
                  <th className="py-2 pr-3">Added</th>
                  <th className="py-2 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {domains.map((dom) => {
                  const meta = statusBadgeMeta(dom.overallStatus);
                  const StatusIcon = meta.Icon;
                  return (
                    <tr key={dom.id} className="align-middle">
                      <td className="py-3 pr-3 font-mono font-semibold text-slate-900 dark:text-slate-100">
                        <div>{dom.fqdn}</div>
                        <div className="text-[10px] font-sans font-normal text-slate-500">
                          {dom.requiresSrv ? 'A + SRV (DNS Only)' : 'A Record (DNS Only)'}
                        </div>
                      </td>
                      <td className="py-3 pr-3 text-slate-700 dark:text-slate-300">
                        {dom.serverName}
                      </td>
                      <td className="py-3 pr-3 font-mono text-slate-700 dark:text-slate-300">
                        {dom.publicIp}
                      </td>
                      <td className="py-3 pr-3 font-mono tabular-nums text-slate-700 dark:text-slate-300">
                        {dom.port}
                      </td>
                      <td className="py-3 pr-3">
                        <span
                          className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-medium ${
                            dom.dnsStatus === 'dns_verified'
                              ? 'border-sky-500/30 bg-sky-500/15 text-sky-700 dark:text-sky-300'
                              : dom.dnsStatus === 'dns_pending'
                              ? 'border-amber-500/30 bg-amber-500/15 text-amber-700 dark:text-amber-300'
                              : dom.dnsStatus === 'configuring'
                              ? 'border-indigo-500/30 bg-indigo-500/15 text-indigo-700 dark:text-indigo-300'
                              : 'border-rose-500/30 bg-rose-500/15 text-rose-700 dark:text-rose-300'
                          }`}
                        >
                          {dnsOnlyLabel(dom.dnsStatus)}
                        </span>
                      </td>
                      <td className="py-3 pr-3">
                        <span
                          className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-medium ${meta.cls}`}
                        >
                          <StatusIcon className={`w-3 h-3 ${dom.overallStatus === 'configuring' ? 'animate-spin' : ''}`} />
                          {connectionOnlyLabel(dom.connectionStatus)}
                        </span>
                      </td>
                      <td className="py-3 pr-3 text-slate-500 whitespace-nowrap">
                        {new Date(dom.createdAt).toLocaleDateString()}
                      </td>
                      <td className="py-3 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => handleCopy(dom.javaAddress.primaryAddress, dom.fqdn)}
                            className="inline-flex items-center gap-1 rounded-md border border-slate-300 dark:border-slate-700 px-2 py-1 text-[11px] text-slate-700 dark:text-slate-200 hover:border-emerald-500"
                          >
                            <Copy className="w-3 h-3" /> Copy Address
                          </button>
                          <button
                            type="button"
                            disabled={refreshingId === dom.id}
                            onClick={() => void handleRefreshDomain(dom)}
                            className="inline-flex items-center gap-1 rounded-md border border-slate-300 dark:border-slate-700 px-2 py-1 text-[11px] text-slate-700 dark:text-slate-200 hover:border-sky-500 disabled:opacity-50"
                          >
                            <RefreshCw className={`w-3 h-3 ${refreshingId === dom.id ? 'animate-spin' : ''}`} /> Refresh DNS
                          </button>
                          <button
                            type="button"
                            onClick={() => setDeleteTarget(dom)}
                            className="inline-flex items-center gap-1 rounded-md border border-rose-500/30 bg-rose-500/10 px-2 py-1 text-[11px] text-rose-700 dark:text-rose-300 hover:bg-rose-500/20"
                          >
                            <Trash2 className="w-3 h-3" /> Remove Domain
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

      {/* 5. Collapsible Manual Record Preview */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-4">
        <button
          type="button"
          onClick={() => setShowManualPreview((v) => !v)}
          className="w-full flex items-center justify-between text-xs font-medium text-slate-700 dark:text-slate-300"
        >
          <span>Manual DNS Record Preview (if configuring outside Cloudflare)</span>
          {showManualPreview ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
        </button>
        {showManualPreview && (
          <div className="mt-4 overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                  <th className="py-2 pr-3">Type</th>
                  <th className="py-2 pr-3">Host / Name</th>
                  <th className="py-2 pr-3">Value / Target</th>
                  <th className="py-2 pr-3">Priority/Weight/Port</th>
                  <th className="py-2">Proxy</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {manualRecords.map((rec, i) => (
                  <tr key={i}>
                    <td className="py-2 pr-3 font-semibold text-emerald-600 dark:text-emerald-400">{rec.type}</td>
                    <td className="py-2 pr-3">{rec.host}</td>
                    <td className="py-2 pr-3">{rec.target}</td>
                    <td className="py-2 pr-3">{rec.port ? `${rec.priority} / ${rec.weight} / ${rec.port}` : '—'}</td>
                    <td className="py-2">DNS Only</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Connect Cloudflare Modal */}
      {connectOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm"
          role="dialog"
          aria-modal="true"
          aria-labelledby="cf-connect-title"
        >
          <div className="w-full max-w-lg rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-6 shadow-2xl space-y-4">
            <div className="flex items-start justify-between gap-3">
              <div>
                <h3 id="cf-connect-title" className="text-base font-semibold text-slate-900 dark:text-slate-100">
                  Connect Cloudflare API Token
                </h3>
                <p className="text-xs text-slate-500 mt-1">
                  Encrypted at rest on the backend and never exposed to frontend JavaScript.
                </p>
              </div>
              <button
                type="button"
                aria-label="Close Connect Cloudflare modal"
                onClick={() => {
                  setTokenInput('');
                  setConnectOpen(false);
                }}
                className="rounded-lg p-1 text-slate-400 hover:text-slate-200"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="rounded-lg border border-sky-500/30 bg-sky-500/10 p-3.5 text-xs text-slate-700 dark:text-slate-200 space-y-1.5">
              <div className="font-semibold flex items-center justify-between">
                <span>How to create a scoped API Token</span>
                <a
                  href="https://dash.cloudflare.com/profile/api-tokens"
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1 text-sky-600 dark:text-sky-400 hover:underline"
                >
                  Open Cloudflare <ExternalLink className="w-3 h-3" />
                </a>
              </div>
              <ol className="list-decimal list-inside space-y-1 text-[11px] text-slate-600 dark:text-slate-300">
                <li>Click <strong>Create Token → Create Custom Token</strong>.</li>
                <li>Add permission: <strong>Zone → Zone → Read</strong>.</li>
                <li>Add permission: <strong>Zone → DNS → Edit</strong>.</li>
                <li>Under <strong>Zone Resources</strong>, select only the domains you want to connect.</li>
                <li>Never paste your <strong>Global API Key</strong>.</li>
              </ol>
            </div>

            <form onSubmit={handleConnectCloudflare} className="space-y-3">
              <label className="block space-y-1">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Label</span>
                <input
                  type="text"
                  value={labelInput}
                  onChange={(e) => setLabelInput(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-sm text-slate-900 dark:text-slate-100"
                />
              </label>
              <label className="block space-y-1">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  Cloudflare Scoped API Token
                </span>
                <input
                  type="password"
                  autoComplete="off"
                  value={tokenInput}
                  onChange={(e) => setTokenInput(e.target.value)}
                  placeholder="Paste API Token (Zone:Read + DNS:Edit)"
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-sm font-mono text-slate-900 dark:text-slate-100"
                />
              </label>

              {connectError && (
                <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-700 dark:text-rose-300">
                  {connectError}
                </div>
              )}

              <div className="flex items-center justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => {
                    setTokenInput('');
                    setConnectOpen(false);
                  }}
                  className="rounded-lg border border-slate-300 dark:border-slate-700 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-300"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={connecting}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-700 px-4 py-2 text-xs font-semibold text-white disabled:opacity-60"
                >
                  {connecting ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <ShieldCheck className="w-3.5 h-3.5" />}
                  Validate &amp; Connect
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Manage Selected Zones Modal */}
      {zonesOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm"
          role="dialog"
          aria-modal="true"
          aria-labelledby="cf-zones-title"
        >
          <div className="w-full max-w-md rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-6 shadow-2xl space-y-4">
            <div className="flex items-start justify-between gap-2">
              <div>
                <h3 id="cf-zones-title" className="text-base font-semibold text-slate-900 dark:text-slate-100">
                  Restrict Enabled Domains
                </h3>
                <p className="text-xs text-slate-500 mt-0.5">
                  Choose which Cloudflare zones TM HOSTING may configure DNS records on.
                </p>
              </div>
              <button
                type="button"
                aria-label="Refresh zones"
                disabled={refreshingZones}
                onClick={() => void handleRefreshZones()}
                className="rounded-lg border border-slate-300 dark:border-slate-700 p-1.5 text-slate-500 hover:text-emerald-500"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${refreshingZones ? 'animate-spin' : ''}`} />
              </button>
            </div>
            <div className="max-h-60 overflow-y-auto space-y-2">
              {cfStatus.zones.map((z) => {
                const checked = zoneDraftIds.includes(z.id);
                return (
                  <label
                    key={z.id}
                    className="flex items-center justify-between gap-2 rounded-lg border border-slate-200 dark:border-slate-800 px-3 py-2 text-sm cursor-pointer hover:border-emerald-500/50"
                  >
                    <span className="flex items-center gap-2 font-mono text-xs text-slate-900 dark:text-slate-100">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={(e) => {
                          setZoneDraftIds((prev) =>
                            e.target.checked ? [...prev, z.id] : prev.filter((id) => id !== z.id)
                          );
                        }}
                      />
                      {z.name}
                    </span>
                    <span className="text-[10px] uppercase text-emerald-500">{z.status}</span>
                  </label>
                );
              })}
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setZonesOpen(false)}
                className="rounded-lg border border-slate-300 dark:border-slate-700 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-300"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={savingZones}
                onClick={() => void handleSaveSelectedZones()}
                className="rounded-lg bg-emerald-600 hover:bg-emerald-700 px-4 py-2 text-xs font-semibold text-white disabled:opacity-60"
              >
                {savingZones ? 'Saving...' : 'Save Zones'}
              </button>
            </div>
          </div>
        </div>
      )}

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title={`Remove "${deleteTarget?.fqdn || ''}"?`}
        description="TM HOSTING will verify ownership of each managed DNS record ID and remove only the records created by this integration. Unrelated Cloudflare records are never touched."
        confirmLabel={deleting ? 'Removing...' : 'Remove Domain'}
        destructive
        onCancel={() => setDeleteTarget(null)}
        onConfirm={handleConfirmDeleteDomain}
      />

      <ConfirmDialog
        open={disconnectOpen}
        title="Disconnect Cloudflare?"
        description="This deletes the encrypted Cloudflare API Token from TM HOSTING. Your existing DNS records in Cloudflare will not be modified or removed."
        confirmLabel="Disconnect"
        destructive
        onCancel={() => setDisconnectOpen(false)}
        onConfirm={handleDisconnectCloudflare}
      />
    </div>
  );
}
