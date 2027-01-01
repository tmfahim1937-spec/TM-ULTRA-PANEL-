import { auth, authFetch } from './firebase';

/**
 * Returns Bearer authorization headers using the active Firebase user's ID token.
 * Throws if the user is not signed in.
 */
export async function getAuthHeaders(extra?: Record<string, string>): Promise<Record<string, string>> {
  await auth.authStateReady();
  const user = auth.currentUser;
  if (!user) {
    throw new Error('User must be signed in.');
  }
  const token = await user.getIdToken();
  return {
    ...(extra || {}),
    Authorization: `Bearer ${token}`,
  };
}

/**
 * Typed JSON API helper backed by Firebase ID token authentication.
 * Throws an Error with the server-provided error message on non-2xx responses.
 */
export async function apiFetch<T = unknown>(input: string, init: RequestInit = {}): Promise<T> {
  const res = await authFetch(input, init);
  const contentType = res.headers.get('content-type') || '';
  let data: unknown = null;
  if (contentType.includes('application/json')) {
    data = await res.json().catch(() => null);
  } else {
    const text = await res.text().catch(() => '');
    data = text ? { message: text } : null;
  }

  if (!res.ok) {
    const obj = data && typeof data === 'object' ? (data as Record<string, unknown>) : {};
    const message =
      (typeof obj['error'] === 'string' && obj['error']) ||
      (typeof obj['message'] === 'string' && obj['message']) ||
      `Request failed (HTTP ${res.status})`;
    const err = new Error(message) as Error & { status?: number; payload?: unknown };
    err.status = res.status;
    err.payload = data;
    throw err;
  }

  return data as T;
}
