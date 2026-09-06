# WanAware Scanner UI — Usage Guide

## Prerequisites

1. **Node.js** v18+ installed
2. **MongoDB** running locally or accessible via URI
3. **Anthropic API key** for the AI chatbot feature

## Setup

### 1. Install dependencies

```bash
cd scanner-ui
npm install
```

### 2. Configure environment variables

Copy the example file and fill in your values:

```bash
cp .env.example .env
```

Edit `.env`:

```
MONGODB_URI=mongodb://localhost:27017
ANTHROPIC_API_KEY=sk-ant-...
```

| Variable | Required | Default |
|----------|----------|---------|
| `MONGODB_URI` | No | `mongodb://localhost:27017` |
| `ANTHROPIC_API_KEY` | Yes (for chatbot) | — |

### 3. Start MongoDB

If running locally with Homebrew:

```bash
brew services start mongodb-community
```

Or with Docker:

```bash
docker run -d -p 27017:27017 --name wanaware-mongo mongo:7
```

### 4. Start the app

```bash
npm run dev
```

This launches both the Express API (port 3001) and the React UI (port 5173).

Open **http://localhost:5173** in your browser.

---

## Features

### Automatic Scan Ingestion

Every time a scan completes successfully (exit code 0), its JSONL output file is automatically parsed and stored in MongoDB.

Two collections are populated:

- **`scan_results`** — one document per finding, with normalized fields for severity, target, scan type, and status
- **`runs`** — one summary document per scan run, with total finding counts and severity breakdowns

No manual action is needed. Launch a scan from the UI as usual, and results will be ingested automatically.

### Scan Intelligence Chatbot

Navigate to **Intelligence** in the sidebar (or go to `/chat` directly).

The chatbot uses a two-step RAG process:

1. Your question is sent to Claude, which generates a MongoDB query matching the scan data schema
2. The query runs against your stored results (max 20 documents), and Claude summarizes the findings in plain English

#### Example Questions

| Question | What it does |
|----------|-------------|
| "What critical findings did we find this week?" | Queries for severity=critical in the last 7 days |
| "Show me all open issues on api.example.com" | Filters by target and status=open |
| "Any exposed admin panels from TCP scans?" | Searches TCP scan results for admin panel findings |
| "Summarize last month's OWASP results" | Queries OWASP scan type within the date range |
| "How many high-severity findings do we have?" | Counts findings with severity=high |
| "Which targets have the most vulnerabilities?" | Aggregates findings across targets |

#### Tips

- The chatbot maintains context from the **last 3 exchanges**, so you can ask follow-up questions
- If results are empty, it will attempt a text-based fallback search
- Severity levels in responses are formatted in CAPS (e.g., CRITICAL, HIGH)

---

## Safety

- MongoDB queries are validated against an operator allowlist before execution — dangerous operators like `$where` and `$function` are rejected
- The Anthropic API key is read from the environment and never stored in code or sent to the browser
- Ingestion failures are logged but never crash the scanner — scans always complete normally

---

## Troubleshooting

| Symptom | Cause | Fix |
|---------|-------|-----|
| Chatbot returns "Chat request failed" | Missing or invalid `ANTHROPIC_API_KEY` | Check your `.env` file |
| No results in chatbot despite completed scans | MongoDB not running | Start MongoDB and restart the server |
| "Thinking..." never resolves | Network or API timeout | Check your internet connection and API key |
| Scan completes but no data in MongoDB | Output file path mismatch | Check server logs for `[ingest]` warnings |

### Verifying data in MongoDB

```bash
mongosh wanaware
db.scan_results.countDocuments()
db.runs.find().sort({ completed_at: -1 }).limit(5).pretty()
```
