import { eq } from 'drizzle-orm';
import { db } from '../db/index.ts';
import { settings } from '../db/schema.ts';
import { decryptSecret } from './crypto.ts';

export interface PterodactylConfig {
  panelUrl: string;
  appApiKey: string;
  clientApiKey: string;
  source: 'env' | 'database' | 'none';
}

export function validateExternalUrl(rawUrl: string, allowHttp = false): { ok: boolean; url?: URL; error?: string } {
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol !== 'https:' && !(allowHttp && parsed.protocol === 'http:')) {
      return { ok: false, error: 'Only HTTPS URLs are permitted.' };
    }
    const host = parsed.hostname.toLowerCase();
    // Block loopback and cloud metadata endpoints
    if (
      host === 'localhost' ||
      host === '127.0.0.1' ||
      host === '::1' ||
      host === '0.0.0.0' ||
      host === '169.254.169.254' ||
      host.startsWith('169.254.') ||
      host.endsWith('.internal')
    ) {
      return { ok: false, error: 'Private or loopback addresses are blocked for security.' };
    }
    return { ok: true, url: parsed };
  } catch {
    return { ok: false, error: 'Invalid URL format.' };
  }
}

export async function getPterodactylConfig(): Promise<PterodactylConfig> {
  const envUrl = (process.env['PTERODACTYL_PANEL_URL'] || '').trim().replace(/\/+$/, '');
  const envAppKey = (process.env['PTERODACTYL_APP_API_KEY'] || '').trim();
  const envClientKey = (process.env['PTERODACTYL_CLIENT_API_KEY'] || '').trim();

  if (envUrl && (envAppKey || envClientKey)) {
    return {
      panelUrl: envUrl,
      appApiKey: envAppKey,
      clientApiKey: envClientKey,
      source: 'env',
    };
  }

  try {
    const rows = await db
      .select()
      .from(settings)
      .where(eq(settings.key, 'pterodactyl_integration'))
      .limit(1);

    if (rows.length > 0 && rows[0].value && typeof rows[0].value === 'object') {
      const val = rows[0].value as {
        panelUrl?: string;
        appApiKeyEncrypted?: string;
        clientApiKeyEncrypted?: string;
      };
      const panelUrl = (val.panelUrl || '').trim().replace(/\/+$/, '');
      const appApiKey = val.appApiKeyEncrypted ? decryptSecret(val.appApiKeyEncrypted) || '' : '';
      const clientApiKey = val.clientApiKeyEncrypted ? decryptSecret(val.clientApiKeyEncrypted) || '' : '';
      if (panelUrl && (appApiKey || clientApiKey)) {
        return { panelUrl, appApiKey, clientApiKey, source: 'database' };
      }
    }
  } catch (err) {
    console.error('Could not load Pterodactyl settings:', err);
  }

  return { panelUrl: '', appApiKey: '', clientApiKey: '', source: 'none' };
}

export async function pterodactylFetch(
  apiType: 'application' | 'client',
  endpoint: string,
  options: RequestInit = {}
): Promise<{ ok: boolean; status: number; data?: unknown; error?: string }> {
  const cfg = await getPterodactylConfig();
  if (!cfg.panelUrl) {
    return { ok: false, status: 503, error: 'Pterodactyl Panel URL is not configured.' };
  }
  const key = apiType === 'application' ? cfg.appApiKey : cfg.clientApiKey;
  if (!key) {
    return {
      ok: false,
      status: 503,
      error: `Pterodactyl ${apiType === 'application' ? 'Application' : 'Client'} API key is not configured.`,
    };
  }
  const safePath = endpoint.startsWith('/') ? endpoint : `/${endpoint}`;
  const fullUrl = `${cfg.panelUrl}/api/${apiType}${safePath}`;
  const check = validateExternalUrl(fullUrl, true);
  if (!check.ok) {
    return { ok: false, status: 400, error: check.error };
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 12000);
    const response = await fetch(fullUrl, {
      ...options,
      signal: controller.signal,
      headers: {
        Authorization: `Bearer ${key}`,
        Accept: 'application/json',
        'Content-Type': 'application/json',
        ...(options.headers || {}),
      },
    });
    clearTimeout(timer);

    const text = await response.text();
    let parsed: unknown = null;
    try {
      parsed = text ? JSON.parse(text) : null;
    } catch {
      parsed = text;
    }
    if (!response.ok) {
      return {
        ok: false,
        status: response.status,
        error: `Pterodactyl API returned HTTP ${response.status}`,
        data: parsed,
      };
    }
    return { ok: true, status: response.status, data: parsed };
  } catch (err) {
    return {
      ok: false,
      status: 502,
      error: err instanceof Error ? err.message : 'Unable to reach Pterodactyl panel.',
    };
  }
}
