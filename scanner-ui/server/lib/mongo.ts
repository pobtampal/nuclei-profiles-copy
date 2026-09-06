import { MongoClient, Collection } from 'mongodb';

const DB_NAME = 'wanaware';

let client: MongoClient | null = null;

async function getClient(): Promise<MongoClient> {
  if (!client) {
    const candidate = new MongoClient(process.env.MONGODB_URI || 'mongodb://localhost:27017');
    try {
      await candidate.connect();
      client = candidate;
      console.log('[mongo] connected');
    } catch (err) {
      // Don't cache a failed client — let the next call retry a fresh connection
      await candidate.close().catch(() => {});
      throw err;
    }
  }
  return client;
}

export async function getScanResultsCollection(): Promise<Collection> {
  const c = await getClient();
  return c.db(DB_NAME).collection('scan_results');
}

export async function getRunsCollection(): Promise<Collection> {
  const c = await getClient();
  return c.db(DB_NAME).collection('runs');
}

export async function getChatHistoryCollection(): Promise<Collection> {
  const c = await getClient();
  return c.db(DB_NAME).collection('chat_history');
}

export async function ensureIndexes(): Promise<void> {
  const results = await getScanResultsCollection();
  await results.createIndex({ run_id: 1 });
  await results.createIndex({ scan_type: 1 });
  await results.createIndex({ target: 1 });
  await results.createIndex({ severity: 1 });
  await results.createIndex({ status: 1 });
  await results.createIndex({ completed_at: -1 });

  const runs = await getRunsCollection();
  await runs.createIndex({ completed_at: -1 });
  await runs.createIndex({ scan_type: 1 });

  const chat = await getChatHistoryCollection();
  await chat.createIndex({ timestamp: 1 });

  console.log('[mongo] indexes ensured');
}
