import type { WebSocket } from 'ws';

interface ConsoleClient {
  ws: WebSocket;
  serverId: number | null;
}

const clients = new Set<ConsoleClient>();

export function registerConsoleClient(ws: WebSocket): ConsoleClient {
  const client: ConsoleClient = { ws, serverId: null };
  clients.add(client);
  return client;
}

export function unregisterConsoleClient(client: ConsoleClient): void {
  clients.delete(client);
}

export function setConsoleClientServer(client: ConsoleClient, serverId: number | null): void {
  client.serverId = serverId;
}

export function broadcastConsoleEvent(serverId: number | null, payload: Record<string, unknown>): void {
  const encoded = JSON.stringify({ ...payload, serverId, timestamp: new Date().toISOString() });
  for (const client of clients) {
    if (client.ws.readyState !== 1) continue;
    if (serverId !== null && client.serverId !== null && client.serverId !== serverId) continue;
    try {
      client.ws.send(encoded);
    } catch {
      // Ignore closed socket races
    }
  }
}
