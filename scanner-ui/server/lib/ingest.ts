import fs from 'fs';
import readline from 'readline';
import { getScanResultsCollection, getRunsCollection } from './mongo';

export interface IngestOptions {
  runId: string;
  scanType: string;
  target: string;
  outputPath: string;
  completedAt: Date;
}

export async function ingestScanResults(opts: IngestOptions): Promise<number> {
  const { runId, scanType, target, outputPath, completedAt } = opts;

  if (!fs.existsSync(outputPath)) {
    console.warn(`[ingest] output file not found: ${outputPath}`);
    return 0;
  }

  const collection = await getScanResultsCollection();
  const runsCollection = await getRunsCollection();

  const lines: object[] = [];
  const rl = readline.createInterface({
    input: fs.createReadStream(outputPath),
    crlfDelay: Infinity,
  });

  for await (const line of rl) {
    if (!line.trim()) continue;
    try {
      const parsed = JSON.parse(line);
      lines.push({
        ...parsed,
        run_id: runId,
        scan_type: scanType,
        target,
        completed_at: completedAt,
        severity: (parsed.info?.severity || parsed.severity || 'unknown').toLowerCase(),
        finding_name: parsed.info?.name || parsed['template-id'] || 'unknown',
        status: parsed.matched ? 'open' : 'passed',
      });
    } catch {
      console.warn(`[ingest] skipping malformed line in ${outputPath}`);
    }
  }

  if (lines.length > 0) {
    await collection.insertMany(lines);
  }

  const severityCounts = lines.reduce((acc: Record<string, number>, doc: any) => {
    acc[doc.severity] = (acc[doc.severity] || 0) + 1;
    return acc;
  }, {});

  await runsCollection.insertOne({
    run_id: runId,
    scan_type: scanType,
    target,
    completed_at: completedAt,
    total_findings: lines.length,
    severity_counts: severityCounts,
    output_path: outputPath,
  });

  console.log(`[ingest] saved ${lines.length} findings for run ${runId}`);
  return lines.length;
}
