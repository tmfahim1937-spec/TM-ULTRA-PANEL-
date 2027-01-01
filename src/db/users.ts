import { eq, sql } from 'drizzle-orm';
import { db } from './index.ts';
import { auditLogs, roles, users } from './schema.ts';

export async function getOrCreateUser(
  uid: string,
  email: string,
  displayName = '',
  avatarUrl = ''
) {
  try {
    const initialAdminEmail = (process.env['INITIAL_ADMIN_EMAIL'] || '').trim().toLowerCase();
    const [{ count }] = await db
      .select({ count: sql<number>`count(*)::int` })
      .from(users);

    const existing = await db
      .select()
      .from(users)
      .where(eq(users.uid, uid))
      .limit(1);

    if (existing.length > 0) {
      const updated = await db
        .update(users)
        .set({
          email,
          displayName: displayName || existing[0].displayName,
          avatarUrl: avatarUrl || existing[0].avatarUrl,
          lastLoginAt: new Date(),
          updatedAt: new Date(),
        })
        .where(eq(users.uid, uid))
        .returning();
      return updated[0];
    }

    // First user ever or matching INITIAL_ADMIN_EMAIL becomes admin
    const shouldBeAdmin =
      count === 0 || (initialAdminEmail !== '' && email.toLowerCase() === initialAdminEmail);

    const roleName = shouldBeAdmin ? 'admin' : 'customer';
    let roleRows = await db.select().from(roles).where(eq(roles.name, roleName)).limit(1);
    if (roleRows.length === 0) {
      roleRows = await db
        .insert(roles)
        .values({
          name: roleName,
          description: shouldBeAdmin ? 'Full platform administrator' : 'Hosting customer account',
          isSystem: true,
        })
        .onConflictDoNothing()
        .returning();
      if (roleRows.length === 0) {
        roleRows = await db.select().from(roles).where(eq(roles.name, roleName)).limit(1);
      }
    }

    const result = await db
      .insert(users)
      .values({
        uid,
        email,
        displayName: displayName || email.split('@')[0] || 'User',
        avatarUrl,
        roleId: roleRows[0]?.id ?? null,
        isAdmin: shouldBeAdmin,
        lastLoginAt: new Date(),
      })
      .onConflictDoUpdate({
        target: users.uid,
        set: {
          email,
          lastLoginAt: new Date(),
          updatedAt: new Date(),
        },
      })
      .returning();

    return result[0];
  } catch (error) {
    console.error('Database user upsert failed:', error);
    throw new Error('Database query failed. Please try again later.', { cause: error });
  }
}

export async function recordAuditLog(params: {
  userId?: number | null;
  actorEmail?: string;
  action: string;
  resourceType?: string;
  resourceId?: string;
  details?: Record<string, unknown>;
  ipAddress?: string;
}) {
  try {
    await db.insert(auditLogs).values({
      userId: params.userId ?? null,
      actorEmail: params.actorEmail ?? 'system',
      action: params.action,
      resourceType: params.resourceType ?? 'system',
      resourceId: params.resourceId ?? '',
      details: params.details ?? {},
      ipAddress: params.ipAddress ?? '',
    });
  } catch (error) {
    console.error('Failed to record audit log:', error);
  }
}
