import express from 'express';
import http from 'node:http';
import path from 'node:path';
import dotenv from 'dotenv';
import { createServer as createViteServer } from 'vite';
import { WebSocketServer } from 'ws';
import { apiRouter } from './src/server/routes/api.ts';
import { infraRouter } from './src/server/routes/infrastructure.ts';
import { domainsRouter } from './src/server/routes/domains.ts';
import { backupsRouter } from './src/server/routes/backups.ts';
import { databasesRouter } from './src/server/routes/databases.ts';
import {
  registerConsoleClient,
  setConsoleClientServer,
  unregisterConsoleClient,
} from './src/server/consoleHub.ts';

dotenv.config();

const PORT = Number(process.env['PORT'] || 3000);
const isProduction = process.env['NODE_ENV'] === 'production';

async function bootstrap() {
  const app = express();
  app.set('trust proxy', 1);

  // Basic security headers (avoid X-Frame-Options because AI Studio renders in an iframe)
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    next();
  });

  const defaultJsonParser = express.json({ limit: '2mb' });
  const fileUploadJsonParser = express.json({ limit: '16mb' });
  const agentResultJsonParser = express.json({ limit: '4mb' });
  app.use((req, res, next) => {
    if (/^\/api\/servers\/\d+\/files\/upload$/.test(req.path)) {
      fileUploadJsonParser(req, res, next);
      return;
    }
    if (/^\/api\/agent\/operations\/\d+\/result$/.test(req.path)) {
      agentResultJsonParser(req, res, next);
      return;
    }
    defaultJsonParser(req, res, next);
  });
  app.use('/api', backupsRouter);
  app.use('/api', databasesRouter);
  app.use('/api', apiRouter);
  app.use('/api', infraRouter);
  app.use('/api', domainsRouter);

  const server = http.createServer(app);

  // Live WebSocket relay for TM Node Agent container console output
  const wss = new WebSocketServer({ server, path: '/ws/console' });
  wss.on('connection', (ws) => {
    const client = registerConsoleClient(ws);
    ws.send(
      JSON.stringify({
        type: 'status',
        connected: false,
        message: 'TM Node Agent console relay ready. Connect an Ubuntu VPS via the 8-step VPS Setup Wizard to stream live container output.',
        timestamp: new Date().toISOString(),
      })
    );
    ws.on('message', (raw) => {
      try {
        const msg = JSON.parse(raw.toString()) as { type?: string; serverId?: number | null };
        if (msg.type === 'ping') {
          ws.send(JSON.stringify({ type: 'pong', timestamp: new Date().toISOString() }));
        } else if (msg.type === 'subscribe') {
          setConsoleClientServer(client, typeof msg.serverId === 'number' ? msg.serverId : null);
        }
      } catch {
        // Ignore malformed client frames
      }
    });
    ws.on('close', () => unregisterConsoleClient(client));
  });

  if (!isProduction) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  server.listen(PORT, '0.0.0.0', () => {
    console.log(`TM HOSTING server listening on http://0.0.0.0:${PORT}`);
  });
}

bootstrap().catch((err) => {
  console.error('Failed to start TM HOSTING server:', err);
  process.exit(1);
});
