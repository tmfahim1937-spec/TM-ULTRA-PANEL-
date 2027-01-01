import { useEffect, useState } from 'react';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  CartesianGrid,
} from 'recharts';
import { Key, LifeBuoy, Plus, Shield, Trash2 } from 'lucide-react';
import { authFetch } from '../lib/firebase';
import type { IntegrationStatus, ServerRecord, TicketRecord, ToastMessage, UserProfile } from '../types';
import { HonestBanner } from './Toast';

export function MonitoringAndSupport({
  view,
  user,
  servers,
  integration,
  theme,
  onToggleTheme,
  onToast,
}: {
  view: 'analytics' | 'support' | 'account';
  user: UserProfile | null;
  servers: ServerRecord[];
  integration: IntegrationStatus | null;
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
  onToast: (t: Omit<ToastMessage, 'id'>) => void;
}) {
  // Support tickets
  const [tickets, setTickets] = useState<TicketRecord[]>([]);
  const [subject, setSubject] = useState('');
  const [priority, setPriority] = useState<'low' | 'normal' | 'high' | 'urgent'>('normal');
  const [body, setBody] = useState('');

  // API Tokens
  const [tokens, setTokens] = useState<{ id: number; name: string; tokenPrefix: string; revoked: boolean; createdAt: string }[]>([]);
  const [tokenName, setTokenName] = useState('');
  const [revealedToken, setRevealedToken] = useState('');

  useEffect(() => {
    if (!user) return;
    if (view === 'support') {
      void authFetch('/api/tickets').then((r) => r.json()).then((j) => setTickets(j.tickets || [])).catch(() => {});
    }
    if (view === 'account') {
      void authFetch('/api/api-tokens').then((r) => r.json()).then((j) => setTokens(j.tokens || [])).catch(() => {});
    }
  }, [user, view]);

  if (view === 'analytics') {
    const chartData = servers.map((s) => ({
      name: s.name.slice(0, 14),
      ramGb: Number((s.memoryMb / 1024).toFixed(1)),
      diskGb: Number((s.diskMb / 1024).toFixed(1)),
    }));
    return (
      <div className="space-y-6">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight font-display">Monitoring &amp; Analytics</h1>
          <p className="text-sm text-slate-500 mt-1">
            Allocated resource breakdown from PostgreSQL. Live CPU, RAM, TPS, and network charts activate once TM Node Agent telemetry is connected.
          </p>
        </div>
        {!integration?.agentConnected && (
          <HonestBanner
            title="Live runtime metrics unavailable."
            message="We never invent CPU, player count, or latency numbers. Register an Ubuntu VPS via the VPS Setup Wizard to stream real TM Node Agent telemetry."
          />
        )}
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-5">
          <h2 className="text-sm font-semibold mb-4">Allocated RAM &amp; Disk by Server (GB)</h2>
          {chartData.length === 0 ? (
            <div className="h-64 flex items-center justify-center text-sm text-slate-500">
              Create servers to populate resource allocation analytics.
            </div>
          ) : (
            <div className="h-72 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={chartData}>
                  <CartesianGrid strokeDasharray="3 3" stroke={theme === 'dark' ? '#1e293b' : '#e2e8f0'} />
                  <XAxis dataKey="name" tick={{ fontSize: 12, fill: theme === 'dark' ? '#94a3b8' : '#475569' }} />
                  <YAxis tick={{ fontSize: 12, fill: theme === 'dark' ? '#94a3b8' : '#475569' }} />
                  <Tooltip contentStyle={{ backgroundColor: theme === 'dark' ? '#0f172a' : '#fff', borderColor: '#334155', fontSize: 12 }} />
                  <Bar dataKey="ramGb" name="RAM (GB)" fill="#10B981" radius={[4, 4, 0, 0]} />
                  <Bar dataKey="diskGb" name="Disk (GB)" fill="#38BDF8" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </div>
    );
  }

  if (view === 'support') {
    const createTicket = async () => {
      if (!user) {
        onToast({ type: 'warning', title: 'Sign in required to submit tickets.' });
        return;
      }
      const res = await authFetch('/api/tickets', {
        method: 'POST',
        body: JSON.stringify({ subject, priority, body, category: 'technical' }),
      });
      const json = await res.json();
      if (res.ok) {
        setTickets((prev) => [json.ticket, ...prev]);
        setSubject('');
        setBody('');
        onToast({ type: 'success', title: 'Support ticket created' });
      } else {
        onToast({ type: 'error', title: json.error || 'Could not create ticket' });
      }
    };
    return (
      <div className="space-y-6">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight font-display">Support &amp; Notifications</h1>
          <p className="text-sm text-slate-500 mt-1">Submit technical tickets stored in PostgreSQL with priority tracking and staff response threads.</p>
        </div>
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-5 space-y-3">
            <h2 className="text-sm font-semibold">Open New Ticket</h2>
            <input value={subject} onChange={(e) => setSubject(e.target.value)} placeholder="Subject" className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-sm" />
            <select value={priority} onChange={(e) => setPriority(e.target.value as typeof priority)} className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-sm">
              <option value="low">Low Priority</option>
              <option value="normal">Normal Priority</option>
              <option value="high">High Priority</option>
              <option value="urgent">Urgent</option>
            </select>
            <textarea rows={4} value={body} onChange={(e) => setBody(e.target.value)} placeholder="Describe your server issue..." className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] p-3 text-sm" />
            <button type="button" onClick={() => void createTicket()} className="w-full inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-medium rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white">
              <Plus className="w-3.5 h-3.5" /> Submit Ticket
            </button>
          </div>
          <div className="lg:col-span-7 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-5 space-y-3">
            <h2 className="text-sm font-semibold">Your Tickets</h2>
            {tickets.length === 0 ? (
              <div className="py-10 text-center text-sm text-slate-500">
                <LifeBuoy className="w-6 h-6 mx-auto mb-2 text-slate-400" />
                No support tickets opened yet.
              </div>
            ) : (
              <div className="divide-y divide-slate-200 dark:divide-slate-800">
                {tickets.map((t) => (
                  <div key={t.id} className="py-3 flex items-center justify-between gap-4">
                    <div>
                      <p className="text-sm font-medium">{t.subject}</p>
                      <p className="text-xs text-slate-500">{t.category} · {t.priority} · {t.status}</p>
                    </div>
                    <span className="text-xs font-mono text-slate-500 tabular-nums">
                      {new Date(t.createdAt).toLocaleDateString()}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    );
  }

  const createApiToken = async () => {
    if (!user || !tokenName.trim()) {
      onToast({ type: 'warning', title: 'Sign in and enter a token name.' });
      return;
    }
    const res = await authFetch('/api/api-tokens', {
      method: 'POST',
      body: JSON.stringify({ name: tokenName.trim(), scopes: ['servers:read'] }),
    });
    const json = await res.json();
    if (res.ok) {
      setRevealedToken(json.plaintextOnce || '');
      setTokens((prev) => [json.token, ...prev]);
      setTokenName('');
      onToast({ type: 'success', title: 'API token generated (copy now — shown once)' });
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight font-display">Account Settings &amp; API Center</h1>
        <p className="text-sm text-slate-500 mt-1">Manage appearance preferences, security posture, and scoped API tokens (hashed with SHA-256).</p>
      </div>
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-5 space-y-4">
          <div className="flex items-center gap-2">
            <Shield className="w-4 h-4 text-emerald-500" />
            <h2 className="text-sm font-semibold">Profile &amp; Appearance</h2>
          </div>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            {user ? `${user.displayName} (${user.email}) · ${user.isAdmin ? 'Administrator' : 'Customer'}` : 'Not signed in (Preview Mode)'}
          </p>
          <div className="flex items-center justify-between pt-3 border-t border-slate-200 dark:border-slate-800">
            <span className="text-sm">Interface Theme</span>
            <button
              type="button"
              onClick={onToggleTheme}
              className="px-3.5 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 capitalize"
            >
              Switch to {theme === 'dark' ? 'Light' : 'Dark'} Mode
            </button>
          </div>
        </div>
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-5 space-y-4">
          <div className="flex items-center gap-2">
            <Key className="w-4 h-4 text-emerald-500" />
            <h2 className="text-sm font-semibold">Scoped API Tokens</h2>
          </div>
          <div className="flex gap-2">
            <input value={tokenName} onChange={(e) => setTokenName(e.target.value)} placeholder="Token label (e.g. CI Deployer)" className="flex-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-sm" />
            <button type="button" onClick={() => void createApiToken()} className="px-4 py-2 text-xs font-medium rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white">
              Create
            </button>
          </div>
          {revealedToken && (
            <div className="rounded-lg bg-emerald-500/10 border border-emerald-500/40 p-3 text-xs font-mono break-all">
              Save now (never shown again): <strong>{revealedToken}</strong>
            </div>
          )}
          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {tokens.map((tok) => (
              <div key={tok.id} className="py-2 flex items-center justify-between text-xs font-mono">
                <span>{tok.name} · {tok.tokenPrefix}•••• {tok.revoked ? '(revoked)' : ''}</span>
                {!tok.revoked && (
                  <button
                    type="button"
                    aria-label={`Revoke ${tok.name}`}
                    onClick={async () => {
                      await authFetch(`/api/api-tokens/${tok.id}`, { method: 'DELETE' });
                      setTokens((prev) => prev.map((x) => (x.id === tok.id ? { ...x, revoked: true } : x)));
                    }}
                    className="text-red-500 hover:underline"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
