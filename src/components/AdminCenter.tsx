import { useEffect, useState } from 'react';
import { Palette, Save } from 'lucide-react';
import { authFetch } from '../lib/firebase';
import type {
  AdminTab,
  AuditLogRecord,
  BrandingConfig,
  IntegrationStatus,
  PlanRecord,
  ServerRecord,
  ToastMessage,
  UserProfile,
} from '../types';
import { InfrastructureCenter } from './InfrastructureCenter';
import { HonestBanner } from './Toast';

const INFRA_TABS = new Set<AdminTab>([
  'vps',
  'nodes',
  'docker',
  'agent',
  'allocations',
  'resources',
  'monitoring',
  'install_logs',
  'diagnostics',
  'security',
  'settings',
]);

export function AdminCenter({
  tab,
  user,
  branding,
  integration,
  servers,
  onNavigateAdmin,
  onBrandingSaved,
  onIntegrationChanged,
  onToast,
}: {
  tab: AdminTab;
  user: UserProfile | null;
  branding: BrandingConfig;
  integration: IntegrationStatus | null;
  servers: ServerRecord[];
  onNavigateAdmin: (tab: AdminTab) => void;
  onBrandingSaved: (b: BrandingConfig) => void;
  onIntegrationChanged: () => void;
  onToast: (t: Omit<ToastMessage, 'id'>) => void;
}) {
  const [brandForm, setBrandForm] = useState<BrandingConfig>(branding);
  const [customers, setCustomers] = useState<
    { id: number; email: string; displayName: string; isAdmin: boolean; status: string }[]
  >([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogRecord[]>([]);
  const [plans, setPlans] = useState<PlanRecord[]>([]);

  useEffect(() => {
    setBrandForm(branding);
  }, [branding]);

  useEffect(() => {
    if (!user?.isAdmin) return;
    if (tab === 'customers') {
      void authFetch('/api/admin/users')
        .then((r) => r.json())
        .then((j) => setCustomers(j.users || []))
        .catch(() => {});
    }
    if (tab === 'audit') {
      void authFetch('/api/admin/audit-logs')
        .then((r) => r.json())
        .then((j) => setAuditLogs(j.logs || []))
        .catch(() => {});
    }
    if (tab === 'billing') {
      void authFetch('/api/admin/plans')
        .then((r) => r.json())
        .then((j) => setPlans(j.plans || []))
        .catch(() => {});
    }
  }, [tab, user]);

  const handleSaveBranding = async () => {
    onBrandingSaved(brandForm);
    if (!user?.isAdmin) {
      onToast({
        type: 'info',
        title: 'Branding preview updated live',
        message: 'Sign in as an Administrator to persist branding changes to PostgreSQL.',
      });
      return;
    }
    const res = await authFetch('/api/admin/branding', {
      method: 'PUT',
      body: JSON.stringify(brandForm),
    });
    if (res.ok) {
      onToast({ type: 'success', title: 'Branding saved to PostgreSQL' });
    } else {
      onToast({ type: 'error', title: 'Could not save branding settings' });
    }
  };

  // --- INDEPENDENT INFRASTRUCTURE & VPS CONTROL PLANE ---
  if (INFRA_TABS.has(tab)) {
    return (
      <div className="space-y-4">
        {!user?.isAdmin && (
          <HonestBanner
            title="Administrator sign-in required for mutations."
            message="You can explore the 8-step Ubuntu VPS Setup Wizard and copyable SSH commands now. Sign in with the admin Google account to register nodes, issue one-time tokens, or view live telemetry."
          />
        )}
        <InfrastructureCenter
          tab={tab}
          apiFetch={authFetch}
          notify={(title, message, type) => {
            onToast({ title, message, type: type || 'info' });
            if (type === 'success' || type === 'warning') onIntegrationChanged();
          }}
          servers={servers}
          onNavigateAdmin={onNavigateAdmin}
        />
      </div>
    );
  }

  // --- BRANDING ---
  if (tab === 'branding') {
    return (
      <div className="space-y-6">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight font-display">Branding &amp; Appearance</h1>
          <p className="text-sm text-slate-500 mt-1">
            Customize company identity, accent color, domain, footer, support email, and modular feature toggles.
          </p>
        </div>
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-6 grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs font-medium text-slate-500 mb-1">Hosting Company Name</label>
            <input
              value={brandForm.companyName}
              onChange={(e) => setBrandForm({ ...brandForm, companyName: e.target.value })}
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-sm"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-500 mb-1">Website Title</label>
            <input
              value={brandForm.websiteTitle}
              onChange={(e) => setBrandForm({ ...brandForm, websiteTitle: e.target.value })}
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-sm"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-500 mb-1">Brand Accent Color</label>
            <div className="flex items-center gap-2">
              <input
                type="color"
                value={brandForm.accentColor}
                onChange={(e) => setBrandForm({ ...brandForm, accentColor: e.target.value })}
                className="w-10 h-9 rounded cursor-pointer"
              />
              <input
                value={brandForm.accentColor}
                onChange={(e) => setBrandForm({ ...brandForm, accentColor: e.target.value })}
                className="flex-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-sm font-mono"
              />
            </div>
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-500 mb-1">Custom Domain</label>
            <input
              value={brandForm.customDomain}
              onChange={(e) => setBrandForm({ ...brandForm, customDomain: e.target.value })}
              placeholder="panel.yourdomain.com"
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-sm font-mono"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-500 mb-1">Support Email</label>
            <input
              value={brandForm.supportEmail}
              onChange={(e) => setBrandForm({ ...brandForm, supportEmail: e.target.value })}
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-sm"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-500 mb-1">Email Sender Brand</label>
            <input
              value={brandForm.emailBrandName}
              onChange={(e) => setBrandForm({ ...brandForm, emailBrandName: e.target.value })}
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-sm"
            />
          </div>
          <div className="md:col-span-2">
            <label className="block text-xs font-medium text-slate-500 mb-1">Footer Text</label>
            <input
              value={brandForm.footerText}
              onChange={(e) => setBrandForm({ ...brandForm, footerText: e.target.value })}
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-sm"
            />
          </div>
          <div className="md:col-span-2 flex flex-wrap items-center gap-6 pt-2">
            <label className="inline-flex items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={brandForm.billingEnabled}
                onChange={(e) => setBrandForm({ ...brandForm, billingEnabled: e.target.checked })}
              />
              Enable Billing Module
            </label>
            <label className="inline-flex items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={brandForm.maintenanceMode}
                onChange={(e) => setBrandForm({ ...brandForm, maintenanceMode: e.target.checked })}
              />
              Maintenance Mode Banner
            </label>
          </div>
          <div className="md:col-span-2 pt-2">
            <button
              type="button"
              onClick={() => void handleSaveBranding()}
              className="inline-flex items-center gap-2 px-5 py-2.5 text-xs font-medium rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white"
            >
              <Save className="w-3.5 h-3.5" /> Save Branding Settings
            </button>
          </div>
        </div>
      </div>
    );
  }

  // --- CUSTOMERS ---
  if (tab === 'customers') {
    return (
      <div className="space-y-6">
        <h1 className="text-2xl font-semibold tracking-tight font-display">Customer Directory</h1>
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-5 overflow-x-auto">
          {customers.length === 0 ? (
            <p className="py-8 text-center text-sm text-slate-500">
              Sign in as administrator to view registered PostgreSQL accounts.
            </p>
          ) : (
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500">
                  <th className="py-2 pr-4">User</th>
                  <th className="py-2 pr-4">Email</th>
                  <th className="py-2 pr-4">Role</th>
                  <th className="py-2">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {customers.map((c) => (
                  <tr key={c.id}>
                    <td className="py-2.5 pr-4 font-medium">{c.displayName}</td>
                    <td className="py-2.5 pr-4 font-mono text-xs">{c.email}</td>
                    <td className="py-2.5 pr-4 text-xs">{c.isAdmin ? 'Admin' : 'Customer'}</td>
                    <td className="py-2.5 text-xs">{c.status}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    );
  }

  // --- AUDIT LOGS ---
  if (tab === 'audit') {
    return (
      <div className="space-y-6">
        <h1 className="text-2xl font-semibold tracking-tight font-display">Security Audit Logs</h1>
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-5">
          {auditLogs.length === 0 ? (
            <p className="py-8 text-center text-sm text-slate-500">
              No audit records returned (requires Administrator sign-in).
            </p>
          ) : (
            <div className="divide-y divide-slate-200 dark:divide-slate-800">
              {auditLogs.map((l) => (
                <div key={l.id} className="py-2.5 flex items-center justify-between gap-4 text-xs">
                  <div>
                    <p className="font-mono font-semibold text-slate-900 dark:text-slate-100">{l.action}</p>
                    <p className="text-slate-500">
                      {l.actorEmail} · {l.resourceType} {l.resourceId}
                    </p>
                  </div>
                  <span className="font-mono text-slate-500 tabular-nums shrink-0">
                    {new Date(l.createdAt).toLocaleString()}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    );
  }

  // --- BILLING & PLANS ---
  if (tab === 'billing') {
    return (
      <div className="space-y-6">
        <h1 className="text-2xl font-semibold tracking-tight font-display">Billing &amp; Hosting Plans</h1>
        <HonestBanner
          title="Payment provider not connected."
          message="No card data is ever stored on this platform. Orders remain pending until an approved payment webhook or manual administrator verification confirms settlement."
        />
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-5">
          {plans.length === 0 ? (
            <p className="py-8 text-center text-sm text-slate-500">
              No hosting plans created yet. Module status: {branding.billingEnabled ? 'Enabled' : 'Disabled in Branding'}.
            </p>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              {plans.map((p) => (
                <div key={p.id} className="p-4 rounded-lg border border-slate-200 dark:border-slate-800">
                  <h3 className="font-semibold">{p.name}</h3>
                  <p className="text-xl font-mono tabular-nums mt-1">
                    ${(p.priceCents / 100).toFixed(2)} / {p.billingCycle}
                  </p>
                  <p className="text-xs text-slate-500 mt-1">
                    {(p.memoryMb / 1024).toFixed(0)} GB RAM · {p.cpuLimit}% CPU · {(p.diskMb / 1024).toFixed(0)} GB Disk
                  </p>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    );
  }

  // --- OVERVIEW & OTHER ADMIN MODULES ---
  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <h1 className="text-2xl font-semibold tracking-tight font-display capitalize">
          Admin · {tab}
        </h1>
        <button
          type="button"
          onClick={() => onNavigateAdmin('vps')}
          className="inline-flex h-10 items-center gap-2 rounded-lg bg-emerald-600 px-4 text-xs font-medium text-white hover:bg-emerald-500 self-start sm:self-auto"
        >
          Open VPS Setup Wizard
        </button>
      </div>
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-6 space-y-3">
        <div className="flex items-center gap-2 text-emerald-500">
          <Palette className="w-4 h-4" />
          <span className="text-sm font-medium">Independent Control Plane Ready</span>
        </div>
        <p className="text-sm text-slate-600 dark:text-slate-400">
          {tab === 'extensions'
            ? 'Extensions operate with sandboxed permission manifests and never execute untrusted code inside the core Node.js process.'
            : `PostgreSQL schema tables and independent TM Control Plane routes are active for "${tab}". Use the VPS Setup Wizard to connect an Ubuntu node and TM Node Agent.`}
        </p>
        <p className="text-xs font-mono text-slate-500">
          Control Plane: Independent · TM Node Agent Online: {integration?.onlineNodes ?? 0}/{integration?.totalNodes ?? 0} · S3: {integration?.s3Configured ? 'Configured' : 'Not Connected'} · Cloudflare: {integration?.cloudflareConfigured ? 'Configured' : 'Not Connected'}
        </p>
      </div>
    </div>
  );
}
