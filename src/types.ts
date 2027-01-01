export type PortalMode = 'customer' | 'admin';

export type CustomerTab =
  | 'dashboard'
  | 'servers'
  | 'studio'
  | 'plugins'
  | 'mods'
  | 'files'
  | 'backups'
  | 'databases'
  | 'network'
  | 'schedules'
  | 'analytics'
  | 'tools'
  | 'support'
  | 'account';

export type AdminTab =
  | 'overview'
  | 'customers'
  | 'servers'
  | 'vps'
  | 'nodes'
  | 'docker'
  | 'agent'
  | 'allocations'
  | 'eggs'
  | 'resources'
  | 'marketplace'
  | 'backups'
  | 'databases'
  | 'network'
  | 'automation'
  | 'monitoring'
  | 'install_logs'
  | 'diagnostics'
  | 'security'
  | 'billing'
  | 'support'
  | 'extensions'
  | 'branding'
  | 'settings'
  | 'audit';

export interface BrandingConfig {
  companyName: string;
  websiteTitle: string;
  accentColor: string;
  logoUrl: string;
  faviconUrl: string;
  customDomain: string;
  supportEmail: string;
  footerText: string;
  emailBrandName: string;
  billingEnabled: boolean;
  maintenanceMode: boolean;
}

export interface UserProfile {
  id: number;
  uid: string;
  email: string;
  displayName: string;
  avatarUrl: string;
  isAdmin: boolean;
  status: string;
  preferredTheme: string;
}

export interface ServerRecord {
  id: number;
  nodeId?: number | null;
  containerId?: string;
  containerName?: string;
  dockerImage?: string;
  volumePath?: string;
  eulaAccepted?: boolean;
  eulaAcceptedAt?: string | null;
  agentSyncedAt?: string | null;
  name: string;
  description: string;
  edition: 'java' | 'bedrock';
  software: string;
  minecraftVersion: string;
  softwareBuild?: string;
  javaVersion?: number;
  jvmFlags?: string;
  status: string;
  memoryMb: number;
  cpuLimit: number;
  diskMb: number;
  primaryAddress: string;
  primaryPort: number;
  subdomain: string;
  customDomain: string;
  startupCommand: string;
  iconUrl: string;
  isSuspended: boolean;
  createdAt?: string;
}

export interface NodeRecord {
  id: number;
  nodeUuid?: string | null;
  name: string;
  fqdn: string;
  location: string;
  ipAddress: string;
  osName?: string;
  agentVersion?: string;
  dockerVersion?: string;
  agentEndpoint?: string;
  agentStatus?: string;
  effectiveStatus?: string;
  effectiveStatusLabel?: string;
  tlsVerified?: boolean;
  setupStep?: number;
  memoryMb: number;
  diskMb: number;
  cpuPercentLimit: number;
  status: string;
  wingsStatus: string;
  dockerStatus: string;
  maintenanceMode: boolean;
  labels: string[];
  lastHeartbeatAt?: string | null;
  lastSyncedAt?: string | null;
  createdAt?: string;
}

export interface NodeCredentialRecord {
  id: number;
  nodeId: number;
  tokenType: string;
  tokenPrefix: string;
  expiresAt: string | null;
  usedAt: string | null;
  revoked: boolean;
  createdAt: string;
}

export interface NodeHealthSnapshot {
  id: number;
  nodeId: number;
  cpuPercent: number;
  memoryUsedMb: number;
  memoryTotalMb: number;
  diskUsedMb: number;
  diskTotalMb: number;
  netRxBytes: number;
  netTxBytes: number;
  containerCount: number;
  runningContainers: number;
  dockerHealthy: boolean;
  loadAverage: string;
  recordedAt: string;
}

export interface NodeOperationRecord {
  id: number;
  nodeId: number;
  serverId: number | null;
  operationType: string;
  status: string;
  resultMessage: string;
  resultData?: Record<string, unknown> | null;
  exitCode: number | null;
  createdAt: string;
  startedAt: string | null;
  completedAt: string | null;
}

export interface InstallationLogRecord {
  id: number;
  nodeId: number;
  stepNumber: number;
  stepTitle: string;
  source: 'instruction' | 'control_plane' | 'agent_reported';
  severity: 'info' | 'success' | 'warning' | 'error';
  message: string;
  createdAt: string;
}

export interface ResourceLimitsRecord {
  id: number;
  serverId: number;
  memoryMb: number;
  memorySwapMb: number;
  cpuQuotaPercent: number;
  diskQuotaMb: number;
  ioWeight: number;
  pidsLimit: number;
  backupLimit: number;
  databaseLimit: number;
  allocationLimit: number;
  oomKillDisable: boolean;
  updatedAt: string;
}

export interface IntegrationStatus {
  controlPlaneMode: 'independent';
  totalNodes: number;
  onlineNodes: number;
  dockerHealthyNodes: number;
  agentConnected: boolean;
  curseforgeConfigured: boolean;
  s3Configured: boolean;
  cloudflareConfigured: boolean;
}

export interface AuditLogRecord {
  id: number;
  actorEmail: string;
  action: string;
  resourceType: string;
  resourceId: string;
  details: Record<string, unknown>;
  createdAt: string;
}

export interface BackupRestoreCheck {
  key: string;
  label: string;
  passed: boolean;
  warning?: boolean;
  detail: string;
}

export interface BackupRestoreEligibility {
  eligible: boolean;
  deliveryMode: 'vps_local' | 'control_plane_stream' | 'control_plane_convert_stream' | 'none';
  requiresConversion: boolean;
  conversionTargetFormat: 'tar.gz' | null;
  minAgentVersion: string | null;
  checks: BackupRestoreCheck[];
  blockers: string[];
  warnings: string[];
  primaryReason: string | null;
}

export interface BackupRecord {
  id: number;
  serverId: number;
  name: string;
  description: string;
  scope: string;
  sizeBytes: number;
  checksum?: string;
  storagePath?: string;
  archiveFormat?: string;
  sourceType?: string;
  progressPercent?: number;
  errorMessage?: string;
  status: string;
  isAutomatic: boolean;
  createdAt: string;
  storageInfo?: {
    location: 'gcs' | 'control_plane' | 'vps_volume' | 'vps_agent_store' | 'empty' | 'invalid';
    state:
      | 'available'
      | 'remote_unverified'
      | 'missing'
      | 'symlink_blocked'
      | 'size_mismatch'
      | 'checksum_mismatch'
      | 'invalid_path';
    fileExists: boolean | null;
    isSymlink?: boolean;
    actualSizeBytes?: number | null;
    actualChecksum?: string | null;
    sizeMatches?: boolean | null;
    checksumMatches?: boolean | null;
    restorable: boolean;
    formatRestorable?: boolean;
    deliveryMode?: 'vps_local' | 'control_plane_stream' | 'control_plane_convert_stream' | 'none';
    requiresConversion?: boolean;
    conversionTargetFormat?: 'tar.gz' | null;
    minAgentVersion?: string | null;
    restoreBlockReason?: string;
    recoveryHint?: string;
  };
  restoreEligibility?: BackupRestoreEligibility;
}

export interface DatabaseRecord {
  id: number;
  serverId: number;
  name: string;
  hostname: string;
  port: number;
  username: string;
  remoteAccess: string;
  privileges: string;
  engineType?: string;
  status: string;
  errorMessage: string;
  sizeMb: number;
  hasStoredCredential?: boolean;
  backupCount?: number;
  lastHealthCheckAt?: string | null;
  lastBackupAt?: string | null;
  createdAt: string;
}

export interface DatabaseBackupRecord {
  id: number;
  databaseId: number;
  serverId: number;
  filename: string;
  sizeBytes: number;
  checksum: string;
  status: string;
  errorMessage: string;
  createdAt: string;
}

export interface ScheduleRecord {
  id: number;
  serverId: number;
  name: string;
  cronExpression: string;
  timezone: string;
  actionType: string;
  payload: string;
  isActive: boolean;
  lastRunAt: string | null;
  lastStatus: string;
}

export interface ScheduleRunRecord {
  id: number;
  scheduleId: number;
  serverId: number;
  status: string;
  message: string;
  operationId: number | null;
  executedAt: string;
}

export interface SubuserRecord {
  id: number;
  serverId: number;
  userEmail: string;
  userId: number | null;
  permissions: string[];
  status: string;
  createdAt: string;
}

export interface FileEntry {
  name: string;
  path: string;
  type: 'file' | 'directory';
  sizeBytes: number;
  modifiedAt: string;
  extension: string;
  editable: boolean;
}

export interface VersionEntry {
  id: string;
  type: 'release' | 'snapshot' | 'beta' | 'alpha' | 'other';
  supportStatus?: string;
  releaseDate?: string;
}

export interface VersionCatalogResponse {
  software: string;
  source: string;
  latest: string | null;
  latestSnapshot: string | null;
  versions: string[];
  releases: VersionEntry[];
  olderReleases: VersionEntry[];
  snapshots: VersionEntry[];
  autoInstallSupported: boolean;
  note: string;
  recommendedJava: number;
  fetchedAt: string;
}

export interface TicketRecord {
  id: number;
  subject: string;
  category: string;
  priority: string;
  status: string;
  createdAt: string;
  updatedAt: string;
}

export interface PlanRecord {
  id: number;
  name: string;
  description: string;
  priceCents: number;
  billingCycle: string;
  memoryMb: number;
  cpuLimit: number;
  diskMb: number;
  backupLimit: number;
  databaseLimit: number;
  enabled: boolean;
}

export interface ToastMessage {
  id: number;
  title: string;
  message?: string;
  type: 'info' | 'success' | 'warning' | 'error';
}

export interface CloudflareZone {
  id: string;
  name: string;
  status: string;
}

export interface CloudflareConnectionStatus {
  connected: boolean;
  status: 'connected' | 'invalid' | 'disconnected';
  label: string;
  tokenMask: string;
  selectedZoneIds: string[];
  zones: CloudflareZone[];
  envFallbackConfigured?: boolean;
  lastValidatedAt: string | null;
  lastError: string;
}

export interface DetectedServerEndpoint {
  serverId: number;
  serverName: string;
  serverStatus: string;
  nodeId: number | null;
  nodeName: string;
  nodeOnline: boolean;
  containerName: string;
  publicIp: string;
  ipSource: 'allocation' | 'node_ip' | 'node_fqdn_dns' | 'unresolved';
  ipRoutable: boolean;
  ipReason: string;
  port: number | null;
  containerPort: number | null;
  hostPort: number | null;
  portSource: 'allocation' | 'server_primary' | 'container_inspect' | 'unverified';
  allocationId: number | null;
  requiresSrv: boolean;
  externallyReachable: boolean;
  tcpReachable: boolean;
  minecraftPingOk: boolean;
  latencyMs: number | null;
  reachabilityNote: string;
  readyForDns: boolean;
  blockers: string[];
}

export interface CustomDomainRecord {
  id: number;
  serverId: number;
  serverName: string;
  zoneId: string;
  zoneName: string;
  subdomain: string;
  fqdn: string;
  publicIp: string;
  port: number;
  containerPort: number | null;
  hostPort: number | null;
  ipSource: string;
  portSource: string;
  requiresSrv: boolean;
  aRecordId: string;
  srvRecordId: string;
  proxied: boolean;
  dnsStatus: 'configuring' | 'dns_pending' | 'dns_verified' | 'failed';
  connectionStatus: 'unverified' | 'connection_verified' | 'unreachable' | 'failed';
  overallStatus: 'configuring' | 'dns_pending' | 'dns_verified' | 'connection_verified' | 'failed';
  aVerified: boolean;
  srvVerified: boolean;
  tcpReachable: boolean;
  lastLatencyMs: number | null;
  lastError: string;
  verificationDetails: Record<string, unknown>;
  lastVerifiedAt: string | null;
  createdAt: string;
  updatedAt: string;
  javaAddress: {
    primaryAddress: string;
    fallbackAddress: string;
    usesSrv: boolean;
    usingFallback: boolean;
  };
}

export const SERVER_ICONS = [
  '/src/assets/images/server_icon_survival_1798512763305.jpg',
  '/src/assets/images/server_icon_skyblock_1798512763815.jpg',
  '/src/assets/images/server_icon_modded_1798512767873.jpg',
];

export const HERO_BANNER = '/src/assets/images/hero_datacenter_banner_1798512764516.jpg';
export const BRAND_EMBLEM = '/src/assets/images/tm_hosting_emblem_1798512763991.jpg';
