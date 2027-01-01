import { useCallback, useEffect, useState } from 'react';
import { onAuthStateChanged } from 'firebase/auth';
import {
  Activity,
  Archive,
  Box,
  Boxes,
  Clock,
  Cpu,
  CreditCard,
  Database,
  FileCode2,
  FolderOpen,
  Globe,
  LayoutDashboard,
  LifeBuoy,
  LogIn,
  LogOut,
  Menu,
  Moon,
  Network,
  Package,
  Palette,
  Puzzle,
  ScrollText,
  Server,
  Settings,
  Shield,
  Stethoscope,
  Sun,
  Terminal,
  Users,
  Wrench,
  X,
} from 'lucide-react';
import { auth, authFetch, logOut, signInWithGoogle } from './lib/firebase';
import {
  BRAND_EMBLEM,
  HERO_BANNER,
  type AdminTab,
  type AuditLogRecord,
  type BackupRecord,
  type BrandingConfig,
  type CustomerTab,
  type IntegrationStatus,
  type NodeRecord,
  type PortalMode,
  type ServerRecord,
  type ToastMessage,
  type UserProfile,
} from './types';
import { DashboardView } from './components/DashboardView';
import { MinecraftStudio } from './components/MinecraftStudio';
import { ServersAndConsole } from './components/ServersAndConsole';
import { MarketplaceView } from './components/MarketplaceView';
import { AdvancedToolsView } from './components/AdvancedToolsView';
import { MonitoringAndSupport } from './components/MonitoringAndSupport';
import { AdminCenter } from './components/AdminCenter';
import { ToastContainer } from './components/Toast';

const DEFAULT_BRANDING: BrandingConfig = {
  companyName: 'TM HOSTING',
  websiteTitle: 'TM HOSTING — Minecraft Hosting Control Panel',
  accentColor: '#10B981',
  logoUrl: BRAND_EMBLEM,
  faviconUrl: BRAND_EMBLEM,
  customDomain: '',
  supportEmail: 'support@tmhosting.example',
  footerText: 'TM HOSTING Infrastructure',
  emailBrandName: 'TM HOSTING Operations',
  billingEnabled: true,
  maintenanceMode: false,
};

const DEFAULT_WIDGETS = [
  'server-stats',
  'resource-allocation',
  'infrastructure-health',
  'quick-actions',
  'recent-activity',
  'recent-backups',
];

const CUSTOMER_NAV: { id: CustomerTab; label: string; icon: typeof LayoutDashboard }[] = [
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'servers', label: 'My Servers', icon: Server },
  { id: 'studio', label: 'Minecraft Studio', icon: Terminal },
  { id: 'plugins', label: 'Plugin Marketplace', icon: Package },
  { id: 'mods', label: 'Mod Center', icon: Boxes },
  { id: 'files', label: 'File Manager', icon: FolderOpen },
  { id: 'backups', label: 'Backups', icon: Archive },
  { id: 'databases', label: 'Databases', icon: Database },
  { id: 'network', label: 'Network', icon: Globe },
  { id: 'schedules', label: 'Schedules', icon: Clock },
  { id: 'analytics', label: 'Analytics', icon: Activity },
  { id: 'tools', label: 'Advanced Tools', icon: Wrench },
  { id: 'support', label: 'Support', icon: LifeBuoy },
  { id: 'account', label: 'Account Settings', icon: Settings },
];

const ADMIN_NAV: { id: AdminTab; label: string; icon: typeof LayoutDashboard }[] = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'vps', label: 'VPS Setup Wizard', icon: Terminal },
  { id: 'nodes', label: 'Nodes & VPS', icon: Cpu },
  { id: 'docker', label: 'Docker Manager', icon: Box },
  { id: 'agent', label: 'TM Node Agent', icon: Shield },
  { id: 'allocations', label: 'Allocations', icon: Network },
  { id: 'resources', label: 'Resources', icon: Activity },
  { id: 'monitoring', label: 'Monitoring', icon: Activity },
  { id: 'install_logs', label: 'Installation Logs', icon: ScrollText },
  { id: 'diagnostics', label: 'System Diagnostics', icon: Stethoscope },
  { id: 'security', label: 'Security Center', icon: Shield },
  { id: 'customers', label: 'Customers', icon: Users },
  { id: 'servers', label: 'Servers', icon: Server },
  { id: 'eggs', label: 'Templates', icon: FileCode2 },
  { id: 'marketplace', label: 'Marketplace', icon: Package },
  { id: 'backups', label: 'Backups', icon: Archive },
  { id: 'databases', label: 'Databases', icon: Database },
  { id: 'network', label: 'Network', icon: Globe },
  { id: 'automation', label: 'Automation', icon: Clock },
  { id: 'billing', label: 'Billing', icon: CreditCard },
  { id: 'support', label: 'Support', icon: LifeBuoy },
  { id: 'extensions', label: 'Extensions', icon: Puzzle },
  { id: 'branding', label: 'Branding', icon: Palette },
  { id: 'settings', label: 'System Settings', icon: Settings },
  { id: 'audit', label: 'Audit Logs', icon: ScrollText },
];

export default function App() {
  const [enteredPanel, setEnteredPanel] = useState<boolean>(() => {
    try {
      return new URLSearchParams(window.location.search).get('autostart') === '1';
    } catch {
      return false;
    }
  });
  const [theme, setTheme] = useState<'dark' | 'light'>('dark');
  const [portalMode, setPortalMode] = useState<PortalMode>('customer');
  const [customerTab, setCustomerTab] = useState<CustomerTab>('dashboard');
  const [adminTab, setAdminTab] = useState<AdminTab>('overview');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [wizardOpen, setWizardOpen] = useState(false);

  const [branding, setBranding] = useState<BrandingConfig>(DEFAULT_BRANDING);
  const [user, setUser] = useState<UserProfile | null>(null);
  const [authReady, setAuthReady] = useState(false);
  const [integration, setIntegration] = useState<IntegrationStatus | null>(null);
  const [servers, setServers] = useState<ServerRecord[]>([]);
  const [nodes, setNodes] = useState<NodeRecord[]>([]);
  const [recentBackups, setRecentBackups] = useState<BackupRecord[]>([]);
  const [recentActivity, setRecentActivity] = useState<AuditLogRecord[]>([]);
  const [widgetOrder, setWidgetOrder] = useState<string[]>(DEFAULT_WIDGETS);
  const [toasts, setToasts] = useState<ToastMessage[]>([]);

  const pushToast = useCallback((t: Omit<ToastMessage, 'id'>) => {
    const id = Date.now() + Math.floor(Math.random() * 1000);
    setToasts((prev) => [...prev.slice(-3), { ...t, id }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((x) => x.id !== id));
    }, 4500);
  }, []);

  // Sync Tailwind v4 class dark mode
  useEffect(() => {
    const root = document.documentElement;
    if (theme === 'dark') root.classList.add('dark');
    else root.classList.remove('dark');
  }, [theme]);

  // Apply dynamic branding title & accent CSS variable
  useEffect(() => {
    document.title = branding.websiteTitle || `${branding.companyName} — Control Panel`;
    document.documentElement.style.setProperty('--tm-accent', branding.accentColor || '#10B981');
  }, [branding]);

  const loadPublicStatus = useCallback(async () => {
    try {
      const [brandRes, intRes] = await Promise.all([
        fetch('/api/branding'),
        fetch('/api/integration-status'),
      ]);
      if (brandRes.ok) {
        const bJson = await brandRes.json();
        if (bJson.branding) setBranding(bJson.branding);
      }
      if (intRes.ok) {
        const iJson = await intRes.json();
        setIntegration(iJson);
      }
    } catch {
      // Ignore transient initial load failure
    }
  }, []);

  const loadAuthedData = useCallback(async () => {
    try {
      const [meRes, ovRes, widRes] = await Promise.all([
        authFetch('/api/me'),
        authFetch('/api/dashboard/overview'),
        authFetch('/api/dashboard/widgets'),
      ]);
      if (meRes.ok) {
        const meJson = await meRes.json();
        setUser(meJson.user);
      }
      if (ovRes.ok) {
        const ovJson = await ovRes.json();
        setServers(ovJson.servers || []);
        setNodes(ovJson.nodes || []);
        setRecentBackups(ovJson.recentBackups || []);
        setRecentActivity(ovJson.recentActivity || []);
      }
      if (widRes.ok) {
        const wJson = await widRes.json();
        if (Array.isArray(wJson.layout) && wJson.layout.length > 0) {
          setWidgetOrder(wJson.layout);
        }
      }
    } catch (err) {
      console.error('Failed to sync authenticated dashboard:', err);
    }
  }, []);

  useEffect(() => {
    void loadPublicStatus();
    const unsub = onAuthStateChanged(auth, async (fbUser) => {
      if (fbUser) {
        setEnteredPanel(true);
        await loadAuthedData();
      } else {
        setUser(null);
        setServers([]);
        setNodes([]);
        setRecentBackups([]);
        setRecentActivity([]);
      }
      setAuthReady(true);
    });
    return () => unsub();
  }, [loadAuthedData, loadPublicStatus]);

  const handleGoogleSignIn = async () => {
    try {
      await signInWithGoogle();
      setEnteredPanel(true);
      pushToast({ type: 'success', title: 'Signed in with Google' });
    } catch (err) {
      pushToast({
        type: 'error',
        title: 'Sign-in cancelled or blocked',
        message: err instanceof Error ? err.message : 'Allow popups and try again.',
      });
    }
  };

  const handleSignOut = async () => {
    await logOut();
    setUser(null);
    pushToast({ type: 'info', title: 'Signed out' });
  };

  const handleReorderWidgets = async (next: string[]) => {
    setWidgetOrder(next);
    if (user) {
      await authFetch('/api/dashboard/widgets', {
        method: 'PUT',
        body: JSON.stringify({ layout: next }),
      }).catch(() => {});
    }
  };

  const handleToggleTheme = () => {
    const next = theme === 'dark' ? 'light' : 'dark';
    setTheme(next);
    if (user) {
      void authFetch('/api/me/preferences', {
        method: 'PATCH',
        body: JSON.stringify({ preferredTheme: next }),
      }).catch(() => {});
    }
  };

  const openAdminSettings = () => {
    setPortalMode('admin');
    setAdminTab('vps');
    setMobileMenuOpen(false);
  };

  // --- ENTRY / SIGN-IN PORTAL ---
  if (!enteredPanel && !user) {
    return (
      <div className="min-h-screen bg-[#0B1117] text-slate-100 flex flex-col lg:flex-row">
        <div className="relative lg:w-3/5 min-h-[300px] lg:min-h-screen overflow-hidden flex items-end">
          <img
            src={HERO_BANNER}
            alt="Enterprise data center infrastructure"
            className="absolute inset-0 w-full h-full object-cover"
          />
          <div className="absolute inset-0 bg-gradient-to-t from-[#0B1117] via-[#0B1117]/55 to-transparent" />
          <div className="relative z-10 p-8 lg:p-14 max-w-2xl space-y-4">
            <div className="flex items-center gap-3">
              <img
                src={branding.logoUrl || BRAND_EMBLEM}
                alt={`${branding.companyName} emblem`}
                className="w-10 h-10 rounded-lg object-cover border border-white/15"
              />
              <span className="font-display font-semibold tracking-tight text-xl text-white">
                {branding.companyName}
              </span>
            </div>
            <h1 className="text-3xl lg:text-5xl font-semibold tracking-tight font-display text-balance text-white leading-tight">
              Enterprise Minecraft Hosting Control Panel
            </h1>
            <p className="text-slate-300 text-sm lg:text-base leading-relaxed max-w-xl">
              Manage Java and Bedrock servers independently through the TM Control Plane, TM Node Agent, Docker Engine, PostgreSQL persistence, Minecraft Studio tools, and live Modrinth &amp; Hangar marketplaces.
            </p>
          </div>
        </div>

        <div className="lg:w-2/5 flex items-center justify-center p-8 lg:p-14 bg-[#0D141D] border-t lg:border-t-0 lg:border-l border-slate-800/80">
          <div className="w-full max-w-sm space-y-6">
            <div>
              <h2 className="text-xl font-semibold font-display text-white">
                Access Control Panel
              </h2>
              <p className="text-sm text-slate-400 mt-1.5">
                Sign in with Google to manage persisted servers, nodes, backups, and administrator settings.
              </p>
            </div>
            <div className="space-y-3">
              <button
                type="button"
                onClick={() => void handleGoogleSignIn()}
                className="w-full flex items-center justify-center gap-2.5 px-5 py-3 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white text-sm font-medium transition-colors"
              >
                <LogIn className="w-4 h-4" />
                Sign in with Google
              </button>
              <button
                type="button"
                onClick={() => setEnteredPanel(true)}
                className="w-full px-5 py-3 rounded-lg border border-slate-700 hover:bg-slate-800/70 text-slate-200 text-sm font-medium transition-colors"
              >
                Open Control Panel Workspace
              </button>
            </div>
            <p className="text-xs text-slate-500 leading-relaxed">
              All secrets stay server-side with SHA-256 token hashing. Unconnected VPS nodes and Docker engines always display honestly as pending or offline until TM Node Agent reports live heartbeats.
            </p>
            {!authReady && (
              <p className="text-xs text-slate-500">Checking existing session…</p>
            )}
          </div>
        </div>
        <ToastContainer toasts={toasts} onDismiss={(id) => setToasts((p) => p.filter((x) => x.id !== id))} />
      </div>
    );
  }

  const activeLabel =
    portalMode === 'customer'
      ? CUSTOMER_NAV.find((i) => i.id === customerTab)?.label || 'Dashboard'
      : ADMIN_NAV.find((i) => i.id === adminTab)?.label || 'Overview';

  const sidebarContent = (
    <div className="flex flex-col h-full">
      <div className="h-16 px-4 flex items-center justify-between border-b border-slate-200 dark:border-slate-800 shrink-0">
        <button
          type="button"
          onClick={() => {
            setPortalMode('customer');
            setCustomerTab('dashboard');
            setMobileMenuOpen(false);
          }}
          className="flex items-center gap-2.5 min-w-0"
        >
          <img
            src={branding.logoUrl || BRAND_EMBLEM}
            alt={branding.companyName}
            className="w-8 h-8 rounded-md object-cover border border-slate-300 dark:border-slate-700 shrink-0"
          />
          <span className="font-display font-semibold tracking-tight text-sm text-slate-900 dark:text-slate-50 truncate whitespace-nowrap">
            {branding.companyName}
          </span>
        </button>
        <button
          type="button"
          onClick={() => setMobileMenuOpen(false)}
          aria-label="Close navigation menu"
          className="lg:hidden p-2 rounded-lg text-slate-500 hover:bg-slate-200 dark:hover:bg-slate-800"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      {/* Portal Switcher */}
      <div className="p-3 border-b border-slate-200 dark:border-slate-800">
        <div className="grid grid-cols-2 gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-800/80">
          <button
            type="button"
            onClick={() => setPortalMode('customer')}
            className={`py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              portalMode === 'customer'
                ? 'bg-white dark:bg-[#111824] text-slate-900 dark:text-slate-100 shadow-sm'
                : 'text-slate-500 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            Customer
          </button>
          <button
            type="button"
            onClick={() => setPortalMode('admin')}
            className={`py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              portalMode === 'admin'
                ? 'bg-white dark:bg-[#111824] text-slate-900 dark:text-slate-100 shadow-sm'
                : 'text-slate-500 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            Admin
          </button>
        </div>
      </div>

      {/* Nav Links */}
      <nav aria-label={`${portalMode} navigation`} className="flex-1 overflow-y-auto p-3 space-y-0.5">
        {portalMode === 'customer'
          ? CUSTOMER_NAV.map((item) => {
              const Icon = item.icon;
              const active = customerTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    setCustomerTab(item.id);
                    setMobileMenuOpen(false);
                  }}
                  className={`w-full flex items-center gap-2.5 px-3 py-2 text-xs font-medium rounded-lg transition-colors whitespace-nowrap ${
                    active
                      ? 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-400'
                      : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/60 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  <Icon className="w-4 h-4 shrink-0" />
                  <span className="truncate">{item.label}</span>
                </button>
              );
            })
          : ADMIN_NAV.map((item) => {
              const Icon = item.icon;
              const active = adminTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    setAdminTab(item.id);
                    setMobileMenuOpen(false);
                  }}
                  className={`w-full flex items-center gap-2.5 px-3 py-2 text-xs font-medium rounded-lg transition-colors whitespace-nowrap ${
                    active
                      ? 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-400'
                      : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/60 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  <Icon className="w-4 h-4 shrink-0" />
                  <span className="truncate">{item.label}</span>
                </button>
              );
            })}
      </nav>

      <div className="p-3 border-t border-slate-200 dark:border-slate-800 text-[11px] text-slate-500 space-y-1">
        <p className="truncate">{branding.footerText}</p>
        <p className="truncate font-mono">{branding.supportEmail}</p>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-[#0B1117] text-slate-900 dark:text-slate-100 flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:block w-60 shrink-0 border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0E151F] sticky top-0 h-screen">
        {sidebarContent}
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="fixed inset-0 bg-black/60" onClick={() => setMobileMenuOpen(false)} />
          <aside className="relative w-72 max-w-[85vw] h-full bg-white dark:bg-[#0E151F] border-r border-slate-200 dark:border-slate-800 z-10">
            {sidebarContent}
          </aside>
        </div>
      )}

      {/* Main Column */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Clean Single-Row Header */}
        <header className="h-16 sticky top-0 z-30 border-b border-slate-200 dark:border-slate-800 bg-white/95 dark:bg-[#0B1117]/95 backdrop-blur px-4 lg:px-6 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden p-2 rounded-lg border border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <Menu className="w-4 h-4" />
            </button>
            <div className="text-sm font-medium text-slate-500 dark:text-slate-400 truncate whitespace-nowrap">
              <span className="capitalize">{portalMode}</span>
              <span className="mx-2 text-slate-400">/</span>
              <span className="text-slate-900 dark:text-slate-100">{activeLabel}</span>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleToggleTheme}
              aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
              className="p-2 rounded-lg border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
            >
              {theme === 'dark' ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
            </button>
            {user ? (
              <button
                type="button"
                onClick={() => void handleSignOut()}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
              >
                <LogOut className="w-3.5 h-3.5" />
                <span className="hidden sm:inline">Sign Out</span>
              </button>
            ) : (
              <button
                type="button"
                onClick={() => void handleGoogleSignIn()}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white whitespace-nowrap"
              >
                <LogIn className="w-3.5 h-3.5" />
                <span>Sign In</span>
              </button>
            )}
          </div>
        </header>

        {branding.maintenanceMode && (
          <div className="bg-amber-500/15 border-b border-amber-500/30 px-4 lg:px-6 py-2 text-xs text-amber-800 dark:text-amber-200">
            Maintenance mode is enabled by the administrator. Customer server actions may be paused.
          </div>
        )}

        {/* Viewport Content */}
        <main className="flex-1 p-4 lg:p-6 max-w-[1440px] w-full mx-auto">
          {portalMode === 'customer' ? (
            <>
              {customerTab === 'dashboard' && (
                <DashboardView
                  user={user}
                  servers={servers}
                  nodes={nodes}
                  recentBackups={recentBackups}
                  recentActivity={recentActivity}
                  integration={integration}
                  widgetOrder={widgetOrder}
                  onReorderWidgets={(next) => void handleReorderWidgets(next)}
                  onNavigate={setCustomerTab}
                  onOpenAdminSettings={openAdminSettings}
                  onOpenCreateWizard={() => {
                    setCustomerTab('servers');
                    setWizardOpen(true);
                  }}
                  onRefresh={() => {
                    void loadPublicStatus();
                    if (user) void loadAuthedData();
                  }}
                />
              )}
              {customerTab === 'studio' && (
                <MinecraftStudio user={user} onToast={pushToast} />
              )}
              {(customerTab === 'servers' ||
                customerTab === 'files' ||
                customerTab === 'backups' ||
                customerTab === 'databases' ||
                customerTab === 'network' ||
                customerTab === 'schedules') && (
                <ServersAndConsole
                  mode={customerTab}
                  user={user}
                  servers={servers}
                  nodes={nodes}
                  integration={integration}
                  wizardOpen={wizardOpen}
                  onCloseWizard={() => setWizardOpen(false)}
                  onOpenWizard={() => setWizardOpen(true)}
                  onServersChanged={() => void loadAuthedData()}
                  onToast={pushToast}
                />
              )}
              {(customerTab === 'plugins' || customerTab === 'mods') && (
                <MarketplaceView
                  kind={customerTab === 'plugins' ? 'plugin' : 'mod'}
                  user={user}
                  integration={integration}
                  onToast={pushToast}
                />
              )}
              {customerTab === 'tools' && (
                <AdvancedToolsView
                  user={user}
                  onNavigate={setCustomerTab}
                  onToast={pushToast}
                />
              )}
              {(customerTab === 'analytics' ||
                customerTab === 'support' ||
                customerTab === 'account') && (
                <MonitoringAndSupport
                  view={customerTab}
                  user={user}
                  servers={servers}
                  integration={integration}
                  theme={theme}
                  onToggleTheme={handleToggleTheme}
                  onToast={pushToast}
                />
              )}
            </>
          ) : (
            <AdminCenter
              tab={adminTab}
              user={user}
              branding={branding}
              integration={integration}
              servers={servers}
              onNavigateAdmin={setAdminTab}
              onBrandingSaved={setBranding}
              onIntegrationChanged={() => void loadPublicStatus()}
              onToast={pushToast}
            />
          )}
        </main>
      </div>

      <ToastContainer toasts={toasts} onDismiss={(id) => setToasts((p) => p.filter((x) => x.id !== id))} />
    </div>
  );
}
