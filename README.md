# CovertScope — nDPI Covert Channel Detection System

A research-grade platform for detecting covert network channels (timing
channels, DNS tunneling, HTTP header stuffing, ICMP payload abuse) using
**nDPI** for protocol classification, a hybrid **statistical + ML (Isolation
Forest)** detection engine, and a live multi-page dashboard.

Every layer described in the original design doc is implemented and has
been built/tested in this environment:

| Layer | Status | Notes |
|---|---|---|
| nDPI C engine (`ndpi-engine/`) | ✅ built & smoke-tested | Compiles against a real nDPI checkout; verified against a synthetic pcap — correctly classified a DNS flow and computed IAT/entropy stats, streamed as JSON over TCP :9999 |
| Detection engine (`detection/`) | ✅ built & tested | Statistical rules + Isolation Forest; verified against 200 synthetic flows (40 alerts raised, correct reasoning) |
| Backend (`backend/`) | ✅ built | FastAPI, Postgres via SQLAlchemy async, WebSocket broadcast, TCP ingest listener |
| Database (`database/schema.sql`) | ✅ built | Flows, alerts, thresholds, capture sessions, views |
| Dashboard (`frontend/`) | ✅ built & compiled | React + Recharts, 5 pages, production build passes |
| Test-traffic generator (`generator/`) | ✅ built & tested | **Hard-restricted to loopback** — see Security notes below |

---

## Architecture

```
┌────────────┐   TCP :9999 (JSON/line)   ┌──────────────────┐   Postgres    ┌──────────┐
│ nDPI C      │ ────────────────────────▶ │  FastAPI backend │ ────────────▶ │ Postgres │
│ engine      │                            │  + detectors     │               └──────────┘
│ (libpcap)   │                            │  + WebSocket     │
└────────────┘                            └────────┬─────────┘
                                                     │ WS :8000/ws + REST
                                                     ▼
                                            ┌──────────────────┐
                                            │ React dashboard  │
                                            │ (5 pages)        │
                                            └──────────────────┘
```

The dashboard works two ways:
- **Connected to the backend** (`npm run dev` with the API running): live flows/alerts stream over WebSocket.
- **Standalone / demo mode** (no backend reachable): falls back automatically to an in-browser synthetic traffic generator so every page, chart, and interaction is explorable immediately.

Backend ingestion durably stages incoming records in PostgreSQL in batches,
then uses a bounded in-memory queue (1,024 entries) and drains up to 100 flows
or waits up to 25 ms before persisting each flow/alert batch in one transaction.
Live flow and alert events are sent in one WebSocket `batch` message per
transaction; incoming flow fields are bounded and normalized before they
reach detection or storage, and individual alert rows remain available for
history and audit. When the dashboard reconnects, it backfills flows and
alerts by database ID so events sent during the outage are not silently missed.
Accepted flows are first written in batches to a bounded PostgreSQL queue
(1,124 records: the in-memory queue plus one processing batch). When full,
ingest applies backpressure. On startup, pending rows are recovered; flow
persistence and queue removal happen in the same transaction, and a unique
ingest ID prevents duplicate flow rows after an ambiguous commit.
`/api/health` reports both in-memory and durable queue depth plus database
retry state. Records are not durably accepted until PostgreSQL commits them,
so a PostgreSQL outage applies upstream backpressure rather than providing an
independent offline spool. Isolation Forest refits run on a dedicated
background worker while scoring continues with the last fitted model.

---

## Quick start

### 1. Detection engine (pure Python, no infra needed)
```bash
cd detection
python3 -c "
from feature_extractor import extract_features
from statistical_detector import StatisticalDetector
sd = StatisticalDetector()
# see the smoke test in project history for a full example
"
```

### 2. Full stack via Docker
```bash
cp .env.example .env   # fill in real secrets — see comments in the file
docker-compose up -d
# Dashboard: http://localhost:3000   (paste your COVERTSCOPE_API_KEY when prompted)
# API:       http://localhost:8000/docs
```

### 3. C nDPI engine (lab VM, real capture)
```bash
cd ndpi-engine
git clone --depth 1 https://github.com/ntop/nDPI.git nDPI-dev   # if not already present
make            # builds nDPI (if needed) + covert_detector
sudo COVERTSCOPE_INGEST_SECRET=<same value as backend's .env> ./covert_detector eth0 "not port 22"
```
This streams classified flow JSON to the backend on `127.0.0.1:9999`, authenticating
with `COVERTSCOPE_INGEST_SECRET` (must match the backend's env var of the same name).
Point `BACKEND_HOST`/`BACKEND_PORT` at a remote backend by editing the `#define`s
at the top of `covert_channel_detector.c` if the backend isn't local.

The engine currently initializes nDPI with `NDPI_LICENSE_FOR_PROFIT_LGPL`.
nDPI therefore skips dissectors restricted to its dual-license components;
those "incompatible license" messages indicate reduced protocol coverage, not
failed packet capture. Do not change the license mode unless the project's
use qualifies under nDPI's current terms or a commercial license is in place.
Review `ndpi-engine/nDPI-dev/README.license.md` before changing it.

### 4. Frontend dev server (hot reload)
```bash
cd frontend
npm install
npm run dev      # http://localhost:3000, proxies /api and /ws to :8000
```

---

## Dashboard pages

- **Dashboard** — live stat cards, packet/anomaly timeline, covert-ratio & entropy gauges, protocol pie chart, recent alerts feed.
- **Flows** — full searchable/filterable flow table with per-flow anomaly score, a "BLOCKED" badge on any flow matching an active blocklist entry, and a per-row Block/Unblock action.
- **Alerts** — confidence-tiered incident groups (CRITICAL/HIGH/MEDIUM/LOW), grouped by source IP + detection type within five minutes. Detections remain stored individually; expanded groups list the events currently loaded in the dashboard, and group acknowledgement applies to those events. Block-source-IP actions remain confirmation-gated.
- **Analysis** — covert-type bar chart, protocol radar (packets/bytes/duration), entropy histogram, IAT-vs-entropy anomaly scatter.
- **Control** — start/stop capture (simulated or live), replay authorized Ethernet PCAP/PCAPNG files offline, lab-only test generator (gated behind an explicit "I'm in my isolated lab VM" checkbox), live threshold tuning, an active-blocklist panel (raise/lift blocks, see who's blocked and why), JSON report export.

The alerts API supports `min_confidence`, `covert_type`, `limit` (1–1000),
and zero-based `offset` query parameters. Filters are applied before
pagination; results are ordered by creation time and ID, newest first. For
example: `/api/alerts?min_confidence=HIGH&limit=100&offset=0`.
Both `/api/flows` and `/api/alerts` also accept `after_id` for incremental
backfill; when present, results are returned in ascending ID order. For
example: `/api/alerts?after_id=123&limit=1000`.

PCAP replay accepts files up to 25 MiB (100,000 packets and 5,000 directional
flows). It parses IPv4 and IPv6 packets, uses common service ports for basic
protocol labels, and sends extracted flows through the same statistical and
ML detectors as live ingest. It is an offline analysis path: it does not
transmit packets, and its protocol labels are heuristic rather than nDPI
classifications. Non-Ethernet captures and malformed or unsupported packets
are rejected or counted as skipped.

The whole UI follows one signature visual motif — a scrolling oscilloscope waveform (`components/Waveform.jsx`) — reused in the topbar traffic ticker, tying the "signal analysis" identity together instead of using generic dashboard-template styling.

### Taking action on an alert: the blocklist

Alerts and Flows both have a **Block** action for a flow's source IP. Read
this before you rely on it operationally:

**CovertScope is a passive monitor. It does not sit inline on the network
path, so blocking an IP here does not itself drop any packets.** What it
does:
1. Persists the IP to the `blocked_ips` table and flags any future flow
   from/to it — a re-offending source is immediately visible (a red
   "BLOCKED" badge) instead of blending back into the flow list.
2. Exposes the list at `GET /api/blocklist` for a real enforcement point —
   your edge firewall, router ACL, or WAF — to poll and actually apply.

We deliberately did not have the backend shell out to `iptables`/`nftables`
directly: that needs root/`CAP_NET_ADMIN`, which would undo the non-root,
read-only container hardening described in SECURITY.md, and it turns a
detection tool into an active-response one with a command-execution surface
to match. If you want real inline enforcement, the clean way to add it is a
small separate service (with the elevated privileges scoped to just that
service) that polls `/api/blocklist` and applies/removes rules — not a
change to the backend container.

---

## Security & research use

> ⚠️ **Research/authorized-testing use only.** Always get proper authorization before running packet capture or generating test traffic on any network, even your own.

- **API authentication.** Every route except `/api/health` requires an `X-API-Key` header (or `?key=` on the WebSocket), checked against `COVERTSCOPE_API_KEY`. The dashboard prompts for it at runtime and keeps it only in `sessionStorage` — it is never baked into the built JS.
- **The generator (`generator/generator.py`) is hard-restricted to loopback targets**, independently re-checked by the backend before it ever spawns the subprocess. It resolves and re-validates the target IP before sending anything and will refuse (exit code 2) on any non-loopback address — it's a detector self-test harness, not a general exfiltration/tunneling tool. The Control page also gates it behind an explicit lab-VM acknowledgment checkbox.
- The C engine performs **read-only packet inspection**: it does not inject, modify, or forward traffic. Its flow-ingest connection to the backend (`:9999`) is authenticated with a shared secret (`COVERTSCOPE_INGEST_SECRET`) to stop arbitrary hosts from injecting fake flow records.
- Live capture requires root/CAP_NET_RAW+CAP_NET_ADMIN, matching standard pcap tooling requirements (tcpdump, Wireshark, etc).
- All generator transmissions are logged to `generator/transmissions.jsonl`.
- Secrets (DB password, API key, ingest secret) are sourced from a gitignored `.env` — `docker-compose up` fails fast with a clear message if they're unset. See `.env.example`.
- Full threat model, residual risks, and a pre-deployment checklist: see **[SECURITY.md](SECURITY.md)**.
- Line-level code review with severity-rated findings: see **[CODE_REVIEW.md](CODE_REVIEW.md)**.

---

## Testing

Frontend unit tests and the production build:
```bash
cd frontend
npm ci
npm test
npm run build
```

Browser end-to-end tests require the Docker Compose stack to be running and
healthy, plus Node.js. Install the Playwright-managed Chromium browser once:
```bash
cd frontend
npm ci
npx playwright install chromium
```

On PowerShell, set the API key from the running backend without printing it,
then run the serial browser suite:
```powershell
cd frontend
$env:COVERTSCOPE_API_KEY = (docker compose -f ..\docker-compose.yml exec -T backend sh -lc 'printf %s "$COVERTSCOPE_API_KEY"').Trim()
npm run test:e2e
Remove-Item Env:COVERTSCOPE_API_KEY
```

The E2E tests cover API-key authentication, alert acknowledgement, blocklist
persistence, and capture/dashboard behavior. The capture test uses deterministic
browser fixtures for flow/stat rendering while exercising the real capture
start/stop API; it does not start native packet capture or generate traffic.
See [the runtime validation report](docs/runtime-validation-report.md) for
test results and coverage boundaries.

### Alert-threshold calibration

The default alert threshold is not changed automatically: meaningful tuning
requires locally labeled benign and covert samples. Create a JSONL file with
one flow per line; `ml_score` is optional and defaults to zero:
```jsonl
{"label":"benign","flow":{"protocol":"HTTPS","packets":12,"bytes":6400}}
{"label":"covert","flow":{"protocol":"DNS","dns_qlen":80,"dns_entropy":4.1},"ml_score":0.72}
```

Compare candidate thresholds against that labeled set:
```bash
python detection/calibrate_alerts.py labeled-flows.jsonl --thresholds 0.30,0.35,0.40,0.45,0.50
```

The report includes confusion counts, precision, recall, and F1. For combined
statistical + ML evaluation, provide `ml_score` values produced by a frozen
model; otherwise the report evaluates the statistical contribution only.
Use representative, authorized captures and keep sensitive samples local.

For a reproducible offline smoke test, generate the reserved-address synthetic
capture and its labeled flow sidecar, then run the same evaluator:
```bash
python backend/tests/generate_calibration_capture.py
python detection/calibrate_alerts.py backend/tests/fixtures/synthetic_alert_calibration.jsonl
```

This fixture is synthetic and deliberately small; its metrics are not a basis
for changing production thresholds.

---

## What to extend next

- Validate all four generator signatures through live capture on the
  isolated Linux lab VM before deployment.
- Add idle-flow eviction to the C engine if very high concurrent flow
  counts become a practical visibility issue.
- Add per-user accounts / RBAC and shared rate-limiting only if the tool
  expands beyond its current single-operator deployment model.
- Configure TLS termination via a reverse proxy for anything beyond
  localhost — see `docs/enforce-https.md` for ready-to-use Caddy/nginx configs.
