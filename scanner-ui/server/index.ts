import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import * as path from 'path';
import { loadRuns } from './lib/store';
import { ensureIndexes } from './lib/mongo';
import scansRouter     from './routes/scans';
import templatesRouter from './routes/templates';
import resultsRouter   from './routes/results';
import chatRouter      from './routes/chat';

const app  = express();
const PORT = parseInt(process.env.PORT ?? '3001', 10);
const IS_PROD = process.env.NODE_ENV === 'production';

// ---------------------------------------------------------------------------
// Middleware
// ---------------------------------------------------------------------------

app.use(express.json());

if (!IS_PROD) {
  app.use(cors({ origin: 'http://localhost:5173', credentials: true }));
}

// ---------------------------------------------------------------------------
// API Routes
// ---------------------------------------------------------------------------

app.use('/api/scans',     scansRouter);
app.use('/api/templates', templatesRouter);
app.use('/api/results',   resultsRouter);
app.use('/api/chat',      chatRouter);

// ---------------------------------------------------------------------------
// Serve built frontend in production
// ---------------------------------------------------------------------------

if (IS_PROD) {
  const distDir = path.resolve(process.cwd(), 'dist');
  app.use(express.static(distDir));
  app.get('*', (_req, res) => {
    res.sendFile(path.join(distDir, 'index.html'));
  });
}

// ---------------------------------------------------------------------------
// Error middleware
// ---------------------------------------------------------------------------

app.use((err: Error, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
  console.error('[server error]', err);
  res.status(500).json({ error: err.message ?? 'Internal server error' });
});

// ---------------------------------------------------------------------------
// Boot
// ---------------------------------------------------------------------------

loadRuns();
ensureIndexes().catch(err => console.warn('[mongo] index setup skipped:', err.message));

const host = IS_PROD ? '0.0.0.0' : '127.0.0.1';

app.listen(PORT, host, () => {
  console.log(`\nWanAware Scanner API`);
  console.log(`  http://${host}:${PORT}/api/scans/runs`);
  if (!IS_PROD) console.log(`  React UI: http://localhost:5173\n`);
});
