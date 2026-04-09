import { Router, Request, Response } from 'express';
import * as fs from 'fs';
import * as path from 'path';
import { parse as parseYaml } from 'yaml';
import * as runner from '../lib/runner';

const router = Router();

const REPO_ROOT = path.resolve(process.cwd(), '..');
const TEMPLATE_DIRS = ['API', 'Web', 'Network'];
const ALLOWED_TEMPLATE_DIRS = new Set(TEMPLATE_DIRS.map(d => path.resolve(REPO_ROOT, d)));

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

interface TemplateInfo {
  id: string;
  name: string;
  severity: string;
  tags: string[];
  description: string;
  path: string;
  directory: string;
}

function readTemplateInfo(filePath: string, directory: string): TemplateInfo | null {
  try {
    const content = fs.readFileSync(filePath, 'utf8');
    const doc = parseYaml(content) as Record<string, unknown>;
    const info = doc.info as Record<string, unknown> | undefined;

    return {
      id:          String(doc.id ?? ''),
      name:        String(info?.name ?? ''),
      severity:    String(info?.severity ?? 'info'),
      tags:        Array.isArray(info?.tags) ? (info.tags as unknown[]).map(String) : [],
      description: String(info?.description ?? ''),
      path:        path.relative(REPO_ROOT, filePath),
      directory,
    };
  } catch {
    return null;
  }
}

function walkDir(dir: string): string[] {
  const results: string[] = [];
  if (!fs.existsSync(dir)) return results;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...walkDir(full));
    } else if (entry.isFile() && entry.name.endsWith('.yaml')) {
      results.push(full);
    }
  }
  return results;
}

/** Assert a resolved path is inside one of the allowed template directories. */
function assertAllowedPath(filePath: string): boolean {
  const resolved = path.resolve(REPO_ROOT, filePath);
  for (const allowed of ALLOWED_TEMPLATE_DIRS) {
    if (resolved.startsWith(allowed + path.sep) || resolved === allowed) return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// GET /api/templates
// ---------------------------------------------------------------------------

router.get('/', (_req: Request, res: Response): void => {
  const templates: TemplateInfo[] = [];

  for (const dir of TEMPLATE_DIRS) {
    const fullDir = path.join(REPO_ROOT, dir);
    for (const filePath of walkDir(fullDir)) {
      const info = readTemplateInfo(filePath, dir);
      if (info) templates.push(info);
    }
  }

  res.json(templates);
});

// ---------------------------------------------------------------------------
// POST /api/templates/validate
// ---------------------------------------------------------------------------

router.post('/validate', (req: Request, res: Response): void => {
  const { path: templatePath } = req.body as { path?: string };

  if (!templatePath) {
    res.status(400).json({ error: 'path is required' });
    return;
  }
  if (templatePath.includes('..')) {
    res.status(400).json({ error: 'Path traversal not allowed' });
    return;
  }
  if (!assertAllowedPath(templatePath)) {
    res.status(400).json({ error: 'Path must be inside API/, Web/, or Network/' });
    return;
  }

  const runId = runner.spawnRun({
    label: `validate: ${templatePath}`,
    command: 'nuclei',
    args: ['-t', templatePath, '-validate'],
    env: {},
    outputFile: undefined,
  });

  // Collect output and return when done
  const record = runner.getRun(runId);
  // SSE streaming — client can subscribe to /api/scans/runs/:id/stream
  // Here we just return the run ID so client can poll or stream
  res.json({ runId });
});

// ---------------------------------------------------------------------------
// POST /api/templates/update
// ---------------------------------------------------------------------------

router.post('/update', (_req: Request, res: Response): void => {
  const runId = runner.spawnRun({
    label: 'git pull nuclei-templates',
    command: 'git',
    args: ['-C', 'nuclei-templates', 'pull', 'origin', 'main'],
    env: {},
    outputFile: undefined,
  });
  res.json({ runId });
});

// ---------------------------------------------------------------------------
// GET /api/templates/new-additions
// ---------------------------------------------------------------------------

router.get('/new-additions', (_req: Request, res: Response): void => {
  const filePath = path.join(REPO_ROOT, 'nuclei-templates', '.new-additions');
  try {
    const content = fs.readFileSync(filePath, 'utf8');
    res.json({ content });
  } catch {
    res.json({ content: null });
  }
});

export default router;
