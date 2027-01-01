import { relations } from 'drizzle-orm';
import {
  bigint,
  boolean,
  index,
  integer,
  jsonb,
  pgTable,
  serial,
  text,
  timestamp,
  uniqueIndex,
} from 'drizzle-orm/pg-core';

// 1. Roles & Permissions (RBAC)
export const roles = pgTable('roles', {
  id: serial('id').primaryKey(),
  name: text('name').notNull().unique(),
  description: text('description').notNull().default(''),
  isSystem: boolean('is_system').notNull().default(false),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const permissions = pgTable(
  'permissions',
  {
    id: serial('id').primaryKey(),
    roleId: integer('role_id')
      .references(() => roles.id, { onDelete: 'cascade' })
      .notNull(),
    scope: text('scope').notNull(), // e.g., servers.create, nodes.manage, billing.view
    allowed: boolean('allowed').notNull().default(true),
  },
  (t) => [uniqueIndex('permissions_role_scope_idx').on(t.roleId, t.scope)]
);

// 2. Users & Sessions
export const users = pgTable(
  'users',
  {
    id: serial('id').primaryKey(),
    uid: text('uid').notNull().unique(), // Firebase Auth UID
    email: text('email').notNull().unique(),
    displayName: text('display_name').notNull().default(''),
    avatarUrl: text('avatar_url').notNull().default(''),
    roleId: integer('role_id').references(() => roles.id, { onDelete: 'set null' }),
    isAdmin: boolean('is_admin').notNull().default(false),
    status: text('status').notNull().default('active'), // active | suspended
    twoFactorEnabled: boolean('two_factor_enabled').notNull().default(false),
    preferredTheme: text('preferred_theme').notNull().default('dark'),
    pterodactylUserId: integer('pterodactyl_user_id'),
    lastLoginAt: timestamp('last_login_at'),
    createdAt: timestamp('created_at').defaultNow().notNull(),
    updatedAt: timestamp('updated_at').defaultNow().notNull(),
  },
  (t) => [index('users_email_idx').on(t.email)]
);

export const sessions = pgTable(
  'sessions',
  {
    id: serial('id').primaryKey(),
    userId: integer('user_id')
      .references(() => users.id, { onDelete: 'cascade' })
      .notNull(),
    deviceLabel: text('device_label').notNull().default('Web Browser'),
    ipAddress: text('ip_address').notNull().default(''),
    userAgent: text('user_agent').notNull().default(''),
    revoked: boolean('revoked').notNull().default(false),
    lastActiveAt: timestamp('last_active_at').defaultNow().notNull(),
    createdAt: timestamp('created_at').defaultNow().notNull(),
  },
  (t) => [index('sessions_user_idx').on(t.userId)]
);

// 3. Nodes, Allocations & Eggs (Pterodactyl Infrastructure Mirror)
export const nodes = pgTable('nodes', {
  id: serial('id').primaryKey(),
  pterodactylNodeId: integer('pterodactyl_node_id').unique(),
  nodeUuid: text('node_uuid').unique(),
  name: text('name').notNull(),
  fqdn: text('fqdn').notNull(),
  location: text('location').notNull().default('Unknown'),
  ipAddress: text('ip_address').notNull().default(''),
  osName: text('os_name').notNull().default(''),
  agentVersion: text('agent_version').notNull().default(''),
  dockerVersion: text('docker_version').notNull().default(''),
  agentEndpoint: text('agent_endpoint').notNull().default(''),
  agentStatus: text('agent_status').notNull().default('not_configured'), // not_configured | pending_installation | awaiting_registration | connecting | online | offline | error
  tlsVerified: boolean('tls_verified').notNull().default(false),
  setupStep: integer('setup_step').notNull().default(1),
  memoryMb: integer('memory_mb').notNull().default(0),
  diskMb: integer('disk_mb').notNull().default(0),
  cpuPercentLimit: integer('cpu_percent_limit').notNull().default(0),
  status: text('status').notNull().default('not_configured'), // not_configured | pending_installation | awaiting_registration | connecting | online | offline | error | maintenance
  wingsStatus: text('wings_status').notNull().default('deprecated'),
  dockerStatus: text('docker_status').notNull().default('unknown'),
  maintenanceMode: boolean('maintenance_mode').notNull().default(false),
  labels: jsonb('labels').$type<string[]>().notNull().default([]),
  lastHeartbeatAt: timestamp('last_heartbeat_at'),
  lastSyncedAt: timestamp('last_synced_at'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const eggs = pgTable('eggs', {
  id: serial('id').primaryKey(),
  pterodactylEggId: integer('pterodactyl_egg_id').unique(),
  nestName: text('nest_name').notNull().default('Minecraft'),
  name: text('name').notNull(),
  edition: text('edition').notNull().default('java'), // java | bedrock
  software: text('software').notNull().default('paper'), // paper | purpur | spigot | vanilla | fabric | forge | neoforge | quilt | bedrock
  dockerImage: text('docker_image').notNull().default('ghcr.io/pterodactyl/yolks:java_21'),
  startupCommand: text('startup_command').notNull().default(''),
  description: text('description').notNull().default(''),
  enabled: boolean('enabled').notNull().default(true),
});

export const allocations = pgTable(
  'allocations',
  {
    id: serial('id').primaryKey(),
    nodeId: integer('node_id')
      .references(() => nodes.id, { onDelete: 'cascade' })
      .notNull(),
    pterodactylAllocationId: integer('pterodactyl_allocation_id'),
    ip: text('ip').notNull(),
    alias: text('alias').notNull().default(''),
    port: integer('port').notNull(),
    assignedServerId: integer('assigned_server_id'),
    isPrimary: boolean('is_primary').notNull().default(false),
    notes: text('notes').notNull().default(''),
    createdAt: timestamp('created_at').defaultNow().notNull(),
  },
  (t) => [uniqueIndex('allocations_node_ip_port_idx').on(t.nodeId, t.ip, t.port)]
);

// 4. Servers & Subusers
export const servers = pgTable(
  'servers',
  {
    id: serial('id').primaryKey(),
    pterodactylServerId: integer('pterodactyl_server_id').unique(),
    pterodactylIdentifier: text('pterodactyl_identifier').unique(),
    ownerId: integer('owner_id')
      .references(() => users.id, { onDelete: 'cascade' })
      .notNull(),
    nodeId: integer('node_id').references(() => nodes.id, { onDelete: 'set null' }),
    eggId: integer('egg_id').references(() => eggs.id, { onDelete: 'set null' }),
    name: text('name').notNull(),
    description: text('description').notNull().default(''),
    game: text('game').notNull().default('minecraft'),
    edition: text('edition').notNull().default('java'), // java | bedrock
    software: text('software').notNull().default('paper'),
    minecraftVersion: text('minecraft_version').notNull().default('1.21.4'),
    softwareBuild: text('software_build').notNull().default(''),
    javaVersion: integer('java_version').notNull().default(21),
    jvmFlags: text('jvm_flags').notNull().default(''),
    status: text('status').notNull().default('unconnected'), // running | offline | starting | stopping | suspended | unconnected
    memoryMb: integer('memory_mb').notNull().default(4096),
    cpuLimit: integer('cpu_limit').notNull().default(200),
    diskMb: integer('disk_mb').notNull().default(20480),
    primaryAddress: text('primary_address').notNull().default(''),
    primaryPort: integer('primary_port').notNull().default(25565),
    subdomain: text('subdomain').notNull().default(''),
    customDomain: text('custom_domain').notNull().default(''),
    startupCommand: text('startup_command').notNull().default(''),
    containerId: text('container_id').notNull().default(''),
    containerName: text('container_name').notNull().default(''),
    dockerImage: text('docker_image').notNull().default('eclipse-temurin:21-jre'),
    volumePath: text('volume_path').notNull().default(''),
    eulaAccepted: boolean('eula_accepted').notNull().default(false),
    eulaAcceptedAt: timestamp('eula_accepted_at'),
    agentSyncedAt: timestamp('agent_synced_at'),
    iconUrl: text('icon_url').notNull().default(''),
    isSuspended: boolean('is_suspended').notNull().default(false),
    createdAt: timestamp('created_at').defaultNow().notNull(),
    updatedAt: timestamp('updated_at').defaultNow().notNull(),
  },
  (t) => [index('servers_owner_idx').on(t.ownerId), index('servers_node_idx').on(t.nodeId)]
);

export const subusers = pgTable(
  'subusers',
  {
    id: serial('id').primaryKey(),
    serverId: integer('server_id')
      .references(() => servers.id, { onDelete: 'cascade' })
      .notNull(),
    userEmail: text('user_email').notNull(),
    userId: integer('user_id').references(() => users.id, { onDelete: 'set null' }),
    permissions: jsonb('permissions').$type<string[]>().notNull().default([]),
    status: text('status').notNull().default('invited'), // invited | active | revoked
    createdAt: timestamp('created_at').defaultNow().notNull(),
  },
  (t) => [uniqueIndex('subusers_server_email_idx').on(t.serverId, t.userEmail)]
);

// 5. Minecraft Studio Persistence (MOTD, Icons, server.properties Snapshots)
export const motdTemplates = pgTable('motd_templates', {
  id: serial('id').primaryKey(),
  ownerId: integer('owner_id').references(() => users.id, { onDelete: 'set null' }),
  title: text('title').notNull(),
  line1: text('line1').notNull(),
  line2: text('line2').notNull().default(''),
  targetVersion: text('target_version').notNull().default('1.21.4'),
  category: text('category').notNull().default('custom'),
  isPublic: boolean('is_public').notNull().default(false),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const serverIcons = pgTable('server_icons', {
  id: serial('id').primaryKey(),
  serverId: integer('server_id').references(() => servers.id, { onDelete: 'cascade' }),
  ownerId: integer('owner_id').references(() => users.id, { onDelete: 'set null' }),
  filename: text('filename').notNull().default('server-icon.png'),
  dataUrl: text('data_url').notNull(), // Validated 64x64 PNG base64 data URL
  width: integer('width').notNull().default(64),
  height: integer('height').notNull().default(64),
  sizeBytes: integer('size_bytes').notNull().default(0),
  isActive: boolean('is_active').notNull().default(false),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const propertySnapshots = pgTable('property_snapshots', {
  id: serial('id').primaryKey(),
  serverId: integer('server_id').references(() => servers.id, { onDelete: 'cascade' }),
  ownerId: integer('owner_id').references(() => users.id, { onDelete: 'set null' }),
  label: text('label').notNull().default('Snapshot'),
  properties: jsonb('properties').$type<Record<string, string>>().notNull(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

// 6. Backups & Storage
export const backupStorageConfigs = pgTable('backup_storage_configs', {
  id: serial('id').primaryKey(),
  name: text('name').notNull(),
  provider: text('provider').notNull().default('s3'), // s3 | minio | local
  endpoint: text('endpoint').notNull().default(''),
  bucket: text('bucket').notNull().default(''),
  region: text('region').notNull().default('us-east-1'),
  retentionDays: integer('retention_days').notNull().default(14),
  isDefault: boolean('is_default').notNull().default(false),
  configured: boolean('configured').notNull().default(false),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const backups = pgTable(
  'backups',
  {
    id: serial('id').primaryKey(),
    serverId: integer('server_id')
      .references(() => servers.id, { onDelete: 'cascade' })
      .notNull(),
    storageId: integer('storage_id').references(() => backupStorageConfigs.id, {
      onDelete: 'set null',
    }),
    pterodactylBackupUuid: text('pterodactyl_backup_uuid'),
    name: text('name').notNull(),
    description: text('description').notNull().default(''),
    scope: text('scope').notNull().default('full'), // full | world | plugins | config
    sizeBytes: bigint('size_bytes', { mode: 'number' }).notNull().default(0),
    checksum: text('checksum').notNull().default(''),
    storagePath: text('storage_path').notNull().default(''),
    archiveFormat: text('archive_format').notNull().default('zip'),
    sourceType: text('source_type').notNull().default('agent'), // agent | import | scheduled
    progressPercent: integer('progress_percent').notNull().default(0),
    errorMessage: text('error_message').notNull().default(''),
    status: text('status').notNull().default('pending'), // pending | in_progress | completed | failed | verified
    isAutomatic: boolean('is_automatic').notNull().default(false),
    createdAt: timestamp('created_at').defaultNow().notNull(),
  },
  (t) => [index('backups_server_idx').on(t.serverId)]
);

// 7. Server Databases
export const serverDatabases = pgTable(
  'server_databases',
  {
    id: serial('id').primaryKey(),
    serverId: integer('server_id')
      .references(() => servers.id, { onDelete: 'cascade' })
      .notNull(),
    pterodactylDbId: integer('pterodactyl_db_id'),
    name: text('name').notNull(),
    hostname: text('hostname').notNull().default(''),
    port: integer('port').notNull().default(3306),
    username: text('username').notNull().default(''),
    remoteAccess: text('remote_access').notNull().default('%'),
    privileges: text('privileges').notNull().default('ALL PRIVILEGES'),
    engineType: text('engine_type').notNull().default('mariadb'),
    status: text('status').notNull().default('requires_engine'), // requires_engine | active | error
    passwordHash: text('password_hash').notNull().default(''),
    encryptedPassword: text('encrypted_password').notNull().default(''),
    errorMessage: text('error_message').notNull().default(''),
    sizeMb: integer('size_mb').notNull().default(0),
    lastHealthCheckAt: timestamp('last_health_check_at'),
    lastBackupAt: timestamp('last_backup_at'),
    createdAt: timestamp('created_at').defaultNow().notNull(),
  },
  (t) => [index('server_dbs_server_idx').on(t.serverId)]
);

export const serverDatabaseBackups = pgTable(
  'server_database_backups',
  {
    id: serial('id').primaryKey(),
    databaseId: integer('database_id')
      .references(() => serverDatabases.id, { onDelete: 'cascade' })
      .notNull(),
    serverId: integer('server_id')
      .references(() => servers.id, { onDelete: 'cascade' })
      .notNull(),
    filename: text('filename').notNull(),
    sizeBytes: bigint('size_bytes', { mode: 'number' }).notNull().default(0),
    checksum: text('checksum').notNull().default(''),
    storagePath: text('storage_path').notNull().default(''),
    status: text('status').notNull().default('completed'), // pending | completed | failed
    errorMessage: text('error_message').notNull().default(''),
    createdAt: timestamp('created_at').defaultNow().notNull(),
  },
  (t) => [
    index('server_db_backups_db_idx').on(t.databaseId),
    index('server_db_backups_server_idx').on(t.serverId),
  ]
);

// 8. Marketplace Tracking (Plugins, Mods, Modpacks)
export const marketplaceItems = pgTable(
  'marketplace_items',
  {
    id: serial('id').primaryKey(),
    serverId: integer('server_id').references(() => servers.id, { onDelete: 'cascade' }),
    ownerId: integer('owner_id').references(() => users.id, { onDelete: 'set null' }),
    source: text('source').notNull(), // modrinth | hangar | curseforge | private
    externalId: text('external_id').notNull(),
    slug: text('slug').notNull(),
    name: text('name').notNull(),
    kind: text('kind').notNull().default('plugin'), // plugin | mod | modpack
    versionInstalled: text('version_installed').notNull().default(''),
    loader: text('loader').notNull().default('paper'),
    minecraftVersion: text('minecraft_version').notNull().default('1.21.4'),
    enabled: boolean('enabled').notNull().default(true),
    isFavorite: boolean('is_favorite').notNull().default(false),
    iconUrl: text('icon_url').notNull().default(''),
    createdAt: timestamp('created_at').defaultNow().notNull(),
  },
  (t) => [index('marketplace_server_idx').on(t.serverId)]
);

// 9. Schedules, Tasks & Webhooks
export const schedules = pgTable(
  'schedules',
  {
    id: serial('id').primaryKey(),
    serverId: integer('server_id')
      .references(() => servers.id, { onDelete: 'cascade' })
      .notNull(),
    name: text('name').notNull(),
    cronExpression: text('cron_expression').notNull(), // minute hour day month weekday
    timezone: text('timezone').notNull().default('UTC'),
    actionType: text('action_type').notNull().default('command'), // restart | backup | command | announcement | maintenance
    payload: text('payload').notNull().default(''),
    isActive: boolean('is_active').notNull().default(true),
    lastRunAt: timestamp('last_run_at'),
    lastStatus: text('last_status').notNull().default('never'),
    createdAt: timestamp('created_at').defaultNow().notNull(),
  },
  (t) => [index('schedules_server_idx').on(t.serverId)]
);

export const scheduleRuns = pgTable(
  'schedule_runs',
  {
    id: serial('id').primaryKey(),
    scheduleId: integer('schedule_id')
      .references(() => schedules.id, { onDelete: 'cascade' })
      .notNull(),
    serverId: integer('server_id')
      .references(() => servers.id, { onDelete: 'cascade' })
      .notNull(),
    status: text('status').notNull().default('queued'), // queued | completed | failed | skipped
    message: text('message').notNull().default(''),
    operationId: integer('operation_id'),
    executedAt: timestamp('executed_at').defaultNow().notNull(),
  },
  (t) => [index('schedule_runs_schedule_idx').on(t.scheduleId)]
);

export const tasks = pgTable('tasks', {
  id: serial('id').primaryKey(),
  scheduleId: integer('schedule_id')
    .references(() => schedules.id, { onDelete: 'cascade' })
    .notNull(),
  sequenceId: integer('sequence_id').notNull().default(1),
  action: text('action').notNull(),
  payload: text('payload').notNull().default(''),
  timeOffsetSeconds: integer('time_offset_seconds').notNull().default(0),
  continueOnFailure: boolean('continue_on_failure').notNull().default(false),
});

export const webhooks = pgTable('webhooks', {
  id: serial('id').primaryKey(),
  ownerId: integer('owner_id').references(() => users.id, { onDelete: 'set null' }),
  name: text('name').notNull(),
  url: text('url').notNull(),
  events: jsonb('events').$type<string[]>().notNull().default([]),
  isActive: boolean('is_active').notNull().default(true),
  lastTriggeredAt: timestamp('last_triggered_at'),
  lastStatusCode: integer('last_status_code'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

// 10. Notifications & Support Tickets
export const notifications = pgTable(
  'notifications',
  {
    id: serial('id').primaryKey(),
    userId: integer('user_id').references(() => users.id, { onDelete: 'cascade' }),
    title: text('title').notNull(),
    message: text('message').notNull(),
    severity: text('severity').notNull().default('info'), // info | success | warning | error
    isRead: boolean('is_read').notNull().default(false),
    createdAt: timestamp('created_at').defaultNow().notNull(),
  },
  (t) => [index('notifications_user_idx').on(t.userId)]
);

export const supportTickets = pgTable(
  'support_tickets',
  {
    id: serial('id').primaryKey(),
    userId: integer('user_id')
      .references(() => users.id, { onDelete: 'cascade' })
      .notNull(),
    assignedToUserId: integer('assigned_to_user_id').references(() => users.id, {
      onDelete: 'set null',
    }),
    subject: text('subject').notNull(),
    category: text('category').notNull().default('technical'),
    priority: text('priority').notNull().default('normal'), // low | normal | high | urgent
    status: text('status').notNull().default('open'), // open | pending | resolved | closed
    serverId: integer('server_id').references(() => servers.id, { onDelete: 'set null' }),
    createdAt: timestamp('created_at').defaultNow().notNull(),
    updatedAt: timestamp('updated_at').defaultNow().notNull(),
  },
  (t) => [index('tickets_user_idx').on(t.userId)]
);

export const ticketMessages = pgTable(
  'ticket_messages',
  {
    id: serial('id').primaryKey(),
    ticketId: integer('ticket_id')
      .references(() => supportTickets.id, { onDelete: 'cascade' })
      .notNull(),
    authorId: integer('author_id')
      .references(() => users.id, { onDelete: 'cascade' })
      .notNull(),
    body: text('body').notNull(),
    isInternalNote: boolean('is_internal_note').notNull().default(false),
    createdAt: timestamp('created_at').defaultNow().notNull(),
  },
  (t) => [index('ticket_messages_ticket_idx').on(t.ticketId)]
);

// 11. Billing & Plans (modular, toggleable)
export const plans = pgTable('plans', {
  id: serial('id').primaryKey(),
  name: text('name').notNull(),
  description: text('description').notNull().default(''),
  priceCents: integer('price_cents').notNull().default(0),
  billingCycle: text('billing_cycle').notNull().default('monthly'), // monthly | quarterly | annual
  memoryMb: integer('memory_mb').notNull().default(4096),
  cpuLimit: integer('cpu_limit').notNull().default(200),
  diskMb: integer('disk_mb').notNull().default(25600),
  backupLimit: integer('backup_limit').notNull().default(3),
  databaseLimit: integer('database_limit').notNull().default(2),
  enabled: boolean('enabled').notNull().default(true),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const orders = pgTable('orders', {
  id: serial('id').primaryKey(),
  userId: integer('user_id')
    .references(() => users.id, { onDelete: 'cascade' })
    .notNull(),
  planId: integer('plan_id')
    .references(() => plans.id, { onDelete: 'restrict' })
    .notNull(),
  couponCode: text('coupon_code').notNull().default(''),
  amountCents: integer('amount_cents').notNull().default(0),
  status: text('status').notNull().default('pending'), // pending | verified | cancelled
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const invoices = pgTable('invoices', {
  id: serial('id').primaryKey(),
  orderId: integer('order_id').references(() => orders.id, { onDelete: 'set null' }),
  userId: integer('user_id')
    .references(() => users.id, { onDelete: 'cascade' })
    .notNull(),
  invoiceNumber: text('invoice_number').notNull().unique(),
  amountCents: integer('amount_cents').notNull().default(0),
  status: text('status').notNull().default('unpaid'), // unpaid | paid | void
  dueDate: timestamp('due_date'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const payments = pgTable('payments', {
  id: serial('id').primaryKey(),
  invoiceId: integer('invoice_id')
    .references(() => invoices.id, { onDelete: 'cascade' })
    .notNull(),
  provider: text('provider').notNull().default('manual'),
  providerRef: text('provider_ref').notNull().default(''),
  amountCents: integer('amount_cents').notNull().default(0),
  status: text('status').notNull().default('pending'), // pending | confirmed | failed
  verifiedByUserId: integer('verified_by_user_id').references(() => users.id, {
    onDelete: 'set null',
  }),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

// 12. API Tokens, Audit Logs, Branding/Themes, Extensions, Settings, Dashboard Layout
export const apiTokens = pgTable('api_tokens', {
  id: serial('id').primaryKey(),
  userId: integer('user_id')
    .references(() => users.id, { onDelete: 'cascade' })
    .notNull(),
  name: text('name').notNull(),
  tokenPrefix: text('token_prefix').notNull(),
  tokenHash: text('token_hash').notNull(),
  scopes: jsonb('scopes').$type<string[]>().notNull().default([]),
  lastUsedAt: timestamp('last_used_at'),
  revoked: boolean('revoked').notNull().default(false),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const auditLogs = pgTable(
  'audit_logs',
  {
    id: serial('id').primaryKey(),
    userId: integer('user_id').references(() => users.id, { onDelete: 'set null' }),
    actorEmail: text('actor_email').notNull().default('system'),
    action: text('action').notNull(),
    resourceType: text('resource_type').notNull().default('system'),
    resourceId: text('resource_id').notNull().default(''),
    details: jsonb('details').$type<Record<string, unknown>>().notNull().default({}),
    ipAddress: text('ip_address').notNull().default(''),
    createdAt: timestamp('created_at').defaultNow().notNull(),
  },
  (t) => [index('audit_logs_created_idx').on(t.createdAt)]
);

export const themes = pgTable('themes', {
  id: serial('id').primaryKey(),
  name: text('name').notNull().unique(),
  mode: text('mode').notNull().default('dark'),
  accentColor: text('accent_color').notNull().default('#10B981'),
  isActive: boolean('is_active').notNull().default(false),
  config: jsonb('config').$type<Record<string, string>>().notNull().default({}),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const extensions = pgTable('extensions', {
  id: serial('id').primaryKey(),
  slug: text('slug').notNull().unique(),
  name: text('name').notNull(),
  version: text('version').notNull().default('1.0.0'),
  description: text('description').notNull().default(''),
  enabled: boolean('enabled').notNull().default(true),
  sandboxPermissions: jsonb('sandbox_permissions').$type<string[]>().notNull().default([]),
  settings: jsonb('settings').$type<Record<string, unknown>>().notNull().default({}),
  updatedAt: timestamp('updated_at').defaultNow().notNull(),
});

export const settings = pgTable('settings', {
  key: text('key').primaryKey(),
  value: jsonb('value').$type<unknown>().notNull(),
  category: text('category').notNull().default('general'),
  updatedAt: timestamp('updated_at').defaultNow().notNull(),
});

export const dashboardWidgets = pgTable('dashboard_widgets', {
  id: serial('id').primaryKey(),
  userId: integer('user_id')
    .references(() => users.id, { onDelete: 'cascade' })
    .notNull(),
  layout: jsonb('layout').$type<string[]>().notNull(),
  updatedAt: timestamp('updated_at').defaultNow().notNull(),
});

// 13. Independent TM Node Agent & Control Plane Infrastructure
export const nodeCredentials = pgTable(
  'node_credentials',
  {
    id: serial('id').primaryKey(),
    nodeId: integer('node_id')
      .references(() => nodes.id, { onDelete: 'cascade' })
      .notNull(),
    tokenType: text('token_type').notNull().default('registration'), // registration | agent_bearer
    tokenPrefix: text('token_prefix').notNull(),
    tokenHash: text('token_hash').notNull(),
    expiresAt: timestamp('expires_at'),
    usedAt: timestamp('used_at'),
    revoked: boolean('revoked').notNull().default(false),
    createdByUserId: integer('created_by_user_id').references(() => users.id, {
      onDelete: 'set null',
    }),
    createdAt: timestamp('created_at').defaultNow().notNull(),
  },
  (t) => [
    index('node_credentials_node_idx').on(t.nodeId),
    uniqueIndex('node_credentials_hash_idx').on(t.tokenHash),
  ]
);

export const nodeHealthSnapshots = pgTable(
  'node_health_snapshots',
  {
    id: serial('id').primaryKey(),
    nodeId: integer('node_id')
      .references(() => nodes.id, { onDelete: 'cascade' })
      .notNull(),
    cpuPercent: integer('cpu_percent').notNull().default(0),
    memoryUsedMb: integer('memory_used_mb').notNull().default(0),
    memoryTotalMb: integer('memory_total_mb').notNull().default(0),
    diskUsedMb: integer('disk_used_mb').notNull().default(0),
    diskTotalMb: integer('disk_total_mb').notNull().default(0),
    netRxBytes: integer('net_rx_bytes').notNull().default(0),
    netTxBytes: integer('net_tx_bytes').notNull().default(0),
    containerCount: integer('container_count').notNull().default(0),
    runningContainers: integer('running_containers').notNull().default(0),
    dockerHealthy: boolean('docker_healthy').notNull().default(false),
    loadAverage: text('load_average').notNull().default(''),
    recordedAt: timestamp('recorded_at').defaultNow().notNull(),
  },
  (t) => [index('node_health_node_time_idx').on(t.nodeId, t.recordedAt)]
);

export const resourceLimits = pgTable('resource_limits', {
  id: serial('id').primaryKey(),
  serverId: integer('server_id')
    .references(() => servers.id, { onDelete: 'cascade' })
    .notNull()
    .unique(),
  memoryMb: integer('memory_mb').notNull().default(4096),
  memorySwapMb: integer('memory_swap_mb').notNull().default(0),
  cpuQuotaPercent: integer('cpu_quota_percent').notNull().default(200),
  diskQuotaMb: integer('disk_quota_mb').notNull().default(20480),
  ioWeight: integer('io_weight').notNull().default(500),
  pidsLimit: integer('pids_limit').notNull().default(512),
  backupLimit: integer('backup_limit').notNull().default(5),
  databaseLimit: integer('database_limit').notNull().default(2),
  allocationLimit: integer('allocation_limit').notNull().default(3),
  oomKillDisable: boolean('oom_kill_disable').notNull().default(false),
  updatedAt: timestamp('updated_at').defaultNow().notNull(),
});

export const nodeOperations = pgTable(
  'node_operations',
  {
    id: serial('id').primaryKey(),
    nodeId: integer('node_id')
      .references(() => nodes.id, { onDelete: 'cascade' })
      .notNull(),
    serverId: integer('server_id').references(() => servers.id, { onDelete: 'set null' }),
    operationType: text('operation_type').notNull(), // docker.check | server.create | server.start | server.stop | server.restart | server.kill | server.delete | backup.create | backup.restore | agent.update
    status: text('status').notNull().default('queued'), // queued | dispatched | running | completed | failed | cancelled
    payload: jsonb('payload').$type<Record<string, unknown>>().notNull().default({}),
    resultMessage: text('result_message').notNull().default(''),
    resultData: jsonb('result_data').$type<Record<string, unknown> | null>(),
    exitCode: integer('exit_code'),
    requestedByUserId: integer('requested_by_user_id').references(() => users.id, {
      onDelete: 'set null',
    }),
    createdAt: timestamp('created_at').defaultNow().notNull(),
    startedAt: timestamp('started_at'),
    completedAt: timestamp('completed_at'),
  },
  (t) => [index('node_ops_node_status_idx').on(t.nodeId, t.status)]
);

export const installationLogs = pgTable(
  'installation_logs',
  {
    id: serial('id').primaryKey(),
    nodeId: integer('node_id')
      .references(() => nodes.id, { onDelete: 'cascade' })
      .notNull(),
    stepNumber: integer('step_number').notNull().default(1),
    stepTitle: text('step_title').notNull().default(''),
    source: text('source').notNull().default('control_plane'), // instruction | control_plane | agent_reported
    severity: text('severity').notNull().default('info'), // info | success | warning | error
    message: text('message').notNull(),
    createdAt: timestamp('created_at').defaultNow().notNull(),
  },
  (t) => [index('install_logs_node_idx').on(t.nodeId)]
);

// 14. Cloudflare API Integration & Custom Minecraft Domains
export const cloudflareConnections = pgTable(
  'cloudflare_connections',
  {
    id: serial('id').primaryKey(),
    userId: integer('user_id')
      .references(() => users.id, { onDelete: 'cascade' })
      .notNull()
      .unique(),
    label: text('label').notNull().default('Cloudflare Account'),
    encryptedToken: text('encrypted_token').notNull(), // AES-256-GCM encrypted API token (never exposed to frontend)
    tokenMask: text('token_mask').notNull().default(''),
    tokenId: text('token_id').notNull().default(''),
    status: text('status').notNull().default('connected'), // connected | invalid | disconnected
    selectedZoneIds: jsonb('selected_zone_ids').$type<string[]>().notNull().default([]),
    zonesCache: jsonb('zones_cache')
      .$type<Array<{ id: string; name: string; status: string }>>()
      .notNull()
      .default([]),
    lastValidatedAt: timestamp('last_validated_at'),
    lastError: text('last_error').notNull().default(''),
    createdAt: timestamp('created_at').defaultNow().notNull(),
    updatedAt: timestamp('updated_at').defaultNow().notNull(),
  },
  (t) => [index('cf_connections_user_idx').on(t.userId)]
);

export const customDomains = pgTable(
  'custom_domains',
  {
    id: serial('id').primaryKey(),
    userId: integer('user_id')
      .references(() => users.id, { onDelete: 'cascade' })
      .notNull(),
    serverId: integer('server_id')
      .references(() => servers.id, { onDelete: 'cascade' })
      .notNull(),
    connectionId: integer('connection_id').references(() => cloudflareConnections.id, {
      onDelete: 'set null',
    }),
    zoneId: text('zone_id').notNull(),
    zoneName: text('zone_name').notNull(),
    subdomain: text('subdomain').notNull(),
    fqdn: text('fqdn').notNull(),
    publicIp: text('public_ip').notNull(),
    port: integer('port').notNull(),
    containerPort: integer('container_port'),
    hostPort: integer('host_port'),
    ipSource: text('ip_source').notNull().default('unresolved'), // allocation | node_ip | node_fqdn_dns | unresolved
    portSource: text('port_source').notNull().default('server_primary'), // allocation | server_primary | container_inspect | unverified
    requiresSrv: boolean('requires_srv').notNull().default(false),
    aRecordId: text('a_record_id').notNull().default(''),
    srvRecordId: text('srv_record_id').notNull().default(''),
    proxied: boolean('proxied').notNull().default(false), // Always DNS Only (false) for Minecraft Java
    dnsStatus: text('dns_status').notNull().default('configuring'), // configuring | dns_pending | dns_verified | failed
    connectionStatus: text('connection_status').notNull().default('unverified'), // unverified | connection_verified | unreachable | failed
    overallStatus: text('overall_status').notNull().default('configuring'), // configuring | dns_pending | dns_verified | connection_verified | failed
    aVerified: boolean('a_verified').notNull().default(false),
    srvVerified: boolean('srv_verified').notNull().default(false),
    tcpReachable: boolean('tcp_reachable').notNull().default(false),
    lastLatencyMs: integer('last_latency_ms'),
    lastError: text('last_error').notNull().default(''),
    verificationDetails: jsonb('verification_details')
      .$type<Record<string, unknown>>()
      .notNull()
      .default({}),
    lastVerifiedAt: timestamp('last_verified_at'),
    createdAt: timestamp('created_at').defaultNow().notNull(),
    updatedAt: timestamp('updated_at').defaultNow().notNull(),
  },
  (t) => [
    uniqueIndex('custom_domains_fqdn_idx').on(t.fqdn),
    index('custom_domains_user_idx').on(t.userId),
    index('custom_domains_server_idx').on(t.serverId),
    index('custom_domains_zone_idx').on(t.zoneId),
  ]
);

// Relations
export const usersRelations = relations(users, ({ one, many }) => ({
  role: one(roles, { fields: [users.roleId], references: [roles.id] }),
  servers: many(servers),
  sessions: many(sessions),
  tickets: many(supportTickets),
  notifications: many(notifications),
  cloudflareConnection: one(cloudflareConnections, {
    fields: [users.id],
    references: [cloudflareConnections.userId],
  }),
  customDomains: many(customDomains),
}));

export const serversRelations = relations(servers, ({ one, many }) => ({
  owner: one(users, { fields: [servers.ownerId], references: [users.id] }),
  node: one(nodes, { fields: [servers.nodeId], references: [nodes.id] }),
  egg: one(eggs, { fields: [servers.eggId], references: [eggs.id] }),
  backups: many(backups),
  databases: many(serverDatabases),
  schedules: many(schedules),
  subusers: many(subusers),
  customDomains: many(customDomains),
}));

export const supportTicketsRelations = relations(supportTickets, ({ one, many }) => ({
  author: one(users, { fields: [supportTickets.userId], references: [users.id] }),
  messages: many(ticketMessages),
}));
