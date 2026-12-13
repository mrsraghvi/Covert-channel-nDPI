# CovertScope Project Overview

## 1. Purpose and scope

CovertScope is a research and lab-oriented network-flow monitoring application. It combines protocol classification, flow-level statistical analysis, an online machine-learning anomaly score, alert management, persistent storage, and a live web dashboard. Its detection focus is covert-channel-like behavior associated with:

- Unusually regular or periodic packet timing.
- High-entropy or unusually long DNS labels and elevated DNS query rates.
- Long or high-entropy HTTP URLs and User-Agent values.
- Large or high-entropy ICMP payloads.
- High-entropy payload samples without a more specific signature.

The application is a **passive monitor**. It analyzes traffic metadata and does not forward, modify, or drop packets. Its blocklist records analyst decisions, annotates matching future flows, and exposes entries for an external enforcement system; it does not itself configure a firewall.

The repository is a **full-stack application with a separately built native capture engine**. The principal runtime consists of:

1. A C capture/classification process using nDPI and libpcap.
2. A Python API, flow-ingestion pipeline, and detector modules.
3. PostgreSQL for flows, alerts, blocklist entries, and thresholds.
4. A React dashboard served as static files.

For development, simulation, and offline analysis, the Python backend also accepts synthetic flow metadata and uploaded PCAP/PCAPNG files. These modes exercise the same detector and persistence path without requiring live packet capture.

## 2. Repository map

| Path | Responsibility |
|---|---|
| `backend/app/` | FastAPI application, asynchronous database access, schemas, authentication, flow ingestion, and capture/test controls. |
| `backend/migrations/` | Alembic environment and versioned PostgreSQL schema migrations. |
| `backend/tests/` | Python tests for detector coverage, API endpoints, replay, simulation, and blocklist persistence. |
| `detection/` | Shared feature extraction, rule-based detector, Isolation Forest detector, and alert scoring/recommendation logic. |
| `database/schema.sql` | Standalone PostgreSQL schema and initial threshold values. |
| `frontend/src/` | React application shell, page components, API client, live-data hook, and unit tests. |
| `frontend/e2e/` | Playwright end-to-end coverage for authentication, alerts, blocklist persistence, and capture/dashboard behavior. |
| `generator/` | Loopback-only test-traffic generator and its transmission metadata log. |
| `ndpi-engine/covert_channel_detector.c` | Native C flow capture, nDPI classification, feature sampling, and TCP JSON sender. |
| `ndpi-engine/Makefile` | Build rules for the capture executable and the nDPI checkout. |
| `docker-compose.yml` | Local deployment of PostgreSQL, backend, and static frontend. The capture engine is intentionally run separately on the host. |
| `docs/` | Project documentation and validation reports. |

### First-party source inventory

The current source layout contains approximately:

- 9 Python files in `backend/app/` and 6 Python test files in `backend/tests/`.
- 4 Python detection modules.
- 24 JavaScript/JSX source files in `frontend/src/`, including frontend tests, and 5 Playwright E2E files.
- 1 Python traffic generator.
- 1 C capture-engine source file.

These are source-file counts, not counts of generated build output or vendored dependencies. The repository also contains `frontend/node_modules`, a local Python virtual environment, a built frontend distribution, and an nDPI development checkout; these are not application source modules.

## 3. Runtime architecture and data flow

### Live capture path

1. The native process opens a selected network interface through libpcap and passes packets into nDPI for protocol detection.
2. The C engine tracks directional flows and collects packet/byte counts, duration, inter-arrival-time samples, a bounded payload sample, and protocol metadata. It emits a flow after the flow has been idle for the configured interval.
3. The engine sends newline-delimited JSON to the backend's TCP ingest listener on port `9999`. When `COVERTSCOPE_INGEST_SECRET` is configured, the client authenticates with an initial `AUTH <secret>` line.
4. The backend sanitizes the incoming record, extracts a feature vector, runs statistical and ML scoring, checks the active in-memory blocklist, and stores the flow and any corresponding alert in PostgreSQL.
5. The backend broadcasts flow and alert events to connected dashboard clients over `/ws`. The dashboard also periodically refreshes aggregate statistics through the REST API.

The backend's live-capture control endpoint does not itself start the native packet sniffer. In live mode it marks capture as active and waits for the operator to start `ndpi-engine/covert_detector` separately with the required interface permissions.

### Simulation path

The backend's simulator creates synthetic **flow metadata**; it does not create packets or read a network interface. It produces benign and covert-signature-shaped records at a paced interval and sends them into the same `IngestEngine` used by the native feed. This makes database writes, detection, WebSocket events, and dashboard state usable in environments without raw-socket privileges.

The browser has a separate demo mode. If the backend cannot be reached, the frontend generates synthetic data locally for display. Browser demo mode is not evidence that the API or database is operating.

### PCAP replay path

The authenticated `POST /api/capture/replay` endpoint accepts an uploaded offline capture and sends extracted flow records through the regular ingest pipeline. The parser:

- Accepts Ethernet PCAP and PCAPNG captures containing IPv4/IPv6 traffic.
- Has limits of 25 MiB per upload, 100,000 packets, and 5,000 directional flows.
- Uses transport ports for basic application labels (for example DNS, HTTP, TLS, NTP, and SSH); these labels are heuristic and are not nDPI classifications.
- Samples payload data for entropy and extracts available DNS/HTTP metadata.
- Skips unsupported or malformed packets where possible and reports a skipped-packet count.

Replay is offline analysis: the endpoint does not transmit the uploaded packets.

## 4. Backend application

### Framework and structure

The backend is Python 3.12 in the supplied Dockerfile. It uses FastAPI and Uvicorn, Pydantic request/response models, SQLAlchemy's async API with `asyncpg`, and Alembic migrations. The main entry point is `backend/app/main.py`; application lifespan runs database migrations, loads active blocklist rows into the in-memory ingest engine, and starts the TCP ingest server.

Key responsibilities are split across:

- `main.py`: REST and WebSocket routes, CORS and request middleware, application startup, simulator and generator controls, and report export.
- `engine.py`: input sanitization, flow ingestion, detector invocation, database persistence, in-memory rate counters and blocklist state, TCP ingest protocol, and WebSocket broadcast management.
- `database.py`: SQLAlchemy models, async engine/session setup, and session dependency.
- `schemas.py`: Pydantic API contracts and validation for capture controls, thresholds, generator requests, and blocklist writes.
- `security.py`: API-key authentication, one-time WebSocket tickets, audit log helper, and per-process rate limiter.
- `pcap_replay.py`: bounded offline packet parsing and conversion into flow records.
- `simulator.py`: synthetic flow-metadata generation.
- `migrations.py` and `backend/migrations/`: database upgrade orchestration and migration history.

### HTTP API

All API paths except `GET /api/health` require the `X-API-Key` header. The API includes:

| Method and path | Purpose |
|---|---|
| `GET /api/health` | Public health/status probe, including capture mode and process counters. |
| `GET /api/stats` | Flow/alert counts, distributions, mean payload entropy, capture state, and current packet/byte rates. |
| `GET /api/flows` | Recent flows; supports `protocol`, `covert_only`, and a maximum `limit` of 1,000. |
| `GET /api/alerts` | Recent alerts; supports `min_confidence`, `covert_type`, and a maximum `limit` of 1,000. |
| `POST /api/alerts/{alert_id}/ack` | Mark an alert acknowledged. |
| `GET /api/blocklist` | Read blocklist entries; supports `active_only` and a maximum `limit` of 1,000. |
| `POST /api/blocklist` | Create or reactivate an IP entry, optionally with a reason and alert reference. |
| `DELETE /api/blocklist/{ip}` | Deactivate a blocklist entry. |
| `POST /api/capture/replay` | Upload and analyze a bounded PCAP/PCAPNG file. |
| `POST /api/capture/start` | Start synthetic simulation or set live-capture state for an externally launched C engine. |
| `POST /api/capture/stop` | Stop the active simulated/live capture state. |
| `POST /api/generator/start` | Start the lab-only traffic generator for a bounded duration. |
| `POST /api/generator/stop` | Stop a running generator subprocess. |
| `GET /api/thresholds` | Read persisted detection threshold values and descriptions. |
| `PUT /api/thresholds` | Update a known threshold and apply it to the relevant in-memory detector setting. |
| `GET /api/report` | Return recent flow and alert data as JSON; the report is limited to the newest 500 of each. |
| `POST /api/ws-ticket` | Exchange an authenticated request for a single-use, short-lived WebSocket ticket. |
| `WS /ws` | Receive flow, alert, and blocklist change events. |

Write operations and traffic controls have route-specific rate limits. The backend also applies request-body limits, CORS origin configuration, security response headers, and input validation. The PCAP upload has separate size handling from ordinary API requests.

### Authentication and shared state

`COVERTSCOPE_API_KEY` is the dashboard/API credential. If it is absent in local development, the backend generates a random temporary key and logs a warning; Docker Compose requires the operator to configure a key. The frontend asks for the key at runtime and stores it in browser `sessionStorage`, not in the built static bundle.

For WebSockets, the frontend normally requests a single-use ticket with a 30-second lifetime rather than placing its durable API key in the URL. The WebSocket handler also supports an API key in its header or query string for compatible clients.

`COVERTSCOPE_INGEST_SECRET` is a separate shared secret for the native engine's TCP feed. It should be configured consistently on the backend and capture process. If it is unset, the ingest listener accepts records from any host that can reach the port; the backend logs a warning.

The rate limiter and WebSocket-ticket store are in-memory and per backend process. The in-memory active blocklist is loaded from PostgreSQL at startup and updated by blocklist API operations.

## 5. Detection pipeline

### Feature extraction

`detection/feature_extractor.py` converts flow metadata into a `FlowFeatures` object. The Isolation Forest uses a fixed 21-value vector comprising:

- Timing: mean and variance of inter-arrival times, coefficient of variation, lag-1 autocorrelation, and a bimodal timing ratio.
- Volume: packet count, byte count, duration, average packet length, packet rate, and byte rate.
- Payload: sampled payload entropy.
- DNS: query-label entropy, query length, and query rate.
- HTTP: User-Agent entropy and length, URL entropy and length.
- ICMP: payload length and payload entropy.

Some values may arrive precomputed from the C engine or simulator; others are calculated from available packet/app metadata. The feature extractor is math over metadata and does not perform packet capture.

### Rule-based detector

`StatisticalDetector` evaluates five rule families: timing, DNS, HTTP, ICMP, and generic payload entropy. Each family yields a score between 0 and 1, a type, and human-readable reasons. The detector uses the highest family score as the statistical score while combining reasons from fired checks.

Thresholds are initialized in the detector and also stored in PostgreSQL. The Control page can tune a subset of values; the API accepts the known threshold keys defined by `KNOWN_THRESHOLD_KEYS`. Alert-score and ML-contamination settings are routed to their respective components rather than the statistical-threshold dictionary.

### Machine-learning score and alert creation

`MLDetector` applies a `StandardScaler` and an online `IsolationForest`. It collects up to 2,000 feature vectors, begins fitting after 50 samples, and refits every 100 further observations by default. Its state is persisted using joblib at `COVERTSCOPE_ML_MODEL_PATH` when configured; the Docker Compose setup mounts a persistent model volume. Before the minimum training window is available, the ML score is zero.

`AlertManager` combines scores as:

`final_score = 0.6 × statistical_score + 0.4 × ML_score`

By default, scores at or above `0.40` meet the alert threshold. Confidence labels are `LOW`, `MEDIUM`, `HIGH`, and `CRITICAL`, with higher tiers assigned at scores of `0.45`, `0.65`, and `0.85`. Alerts include the detected type, both component scores, final score, confidence, reasons, and a type-specific recommendation. The manager suppresses repeat alerts for the same flow identifier during its 30-second cooldown.

These outputs are anomaly indicators for investigation, not proof that a flow is malicious.

## 6. Frontend dashboard

The frontend is a React 18 single-page application built with Vite. Its current route pages are:

- **Dashboard (`/`)**: summary cards, traffic/anomaly views, protocol distribution, and recent alerts.
- **Flows (`/flows`)**: flow table, protocol/covert filtering, and block/unblock actions.
- **Alerts (`/alerts`)**: confidence-tiered alerts, reasons/recommendations, acknowledgement, and source-IP actions.
- **Analysis (`/analysis`)**: visual analysis of covert types, protocols, entropy, and timing features.
- **Control (`/control`)**: capture controls, offline PCAP replay, lab generator control, threshold tuning, blocklist management, and JSON report download.
- **Fallback (`*`)**: not-found page for unmatched routes.

Shared components include the navigation/sidebar, top bar, API-key gate, visual primitives, gauges, waveform, and block-confirmation modal. `useLiveData` loads initial REST data, maintains WebSocket-updated flow/alert/blocklist state, refreshes statistics periodically, and switches to browser-local demo data when the backend is unavailable. The UI limits retained live history to 300 flows and 200 alerts.

In the Docker setup, Nginx serves the compiled static dashboard on port `3000` and proxies `/api` and `/ws` to the backend service. During Vite development, the dev server proxies the same paths to `localhost:8000`.

## 7. Data model

The SQLAlchemy models in `backend/app/database.py`, bootstrap migration, and `database/schema.sql` describe four PostgreSQL tables:

### `flows`

One persisted directional flow record with a generated primary key and nDPI/source flow identifier. It stores source/destination IP addresses and ports, transport and detected application protocol, packet/byte counts, duration, timing statistics, entropy and average packet length, DNS fields, HTTP fields, ICMP fields, covert flags, anomaly score, covert classification, blocklist match state, and first/last/create timestamps.

### `alerts`

One detection alert with a nullable flow reference (`flow_id` references `flows.id` with `ON DELETE CASCADE`), covert type, statistical/ML/final scores, confidence, reason, recommendation, acknowledgement state, and creation timestamp. The API joins alerts to flows to include endpoint IPs in alert responses.

### `blocked_ips`

An analyst-managed advisory IP list with a unique IP string, optional reason, optional source-alert reference (`alert_id` references `alerts.id` with `ON DELETE SET NULL`), active state, and created/updated timestamps. It is not a packet-filtering table managed by the host firewall.

### `thresholds`

A key/value table for numeric detector settings with a description and update timestamp. The schema seeds the currently supported timing, entropy, DNS, HTTP, ICMP, alert-score, and ML-contamination keys.

The schema includes indexes for recent flows and alerts, protocol, covert state, anomaly score, alert confidence/type, and active blocklist state. `database/schema.sql` documents PostgreSQL 14+ compatibility; the supplied Compose deployment uses PostgreSQL 16 Alpine. Alembic applies migrations at backend startup.

## 8. Native nDPI engine and test generator

### Native engine

`ndpi-engine/covert_channel_detector.c` is a standalone C program linked against nDPI, libpcap, and system libraries. It supports live interface capture and offline PCAP mode. The code tracks flow endpoints, counters, IAT samples, payload samples, and ICMP payload size; nDPI supplies protocol classification. It sends line-delimited JSON to the backend on port `9999`.

Live capture needs operating-system packet-capture privileges such as root or the relevant Linux capabilities. The Compose stack deliberately does not run this executable in the backend container: the backend is unprivileged and handles flow records, not raw packet sockets. The Makefile builds against `ndpi-engine/nDPI-dev`, cloning/building nDPI if that checkout/library is absent.

### Lab test generator

`generator/generator.py` is intended to validate detector behavior using timing, DNS-shaped, HTTP-header, and ICMP test signatures. It independently restricts its destination to loopback addresses; the backend validates the target before launching it as a subprocess. The API further limits the requested duration to 1–300 seconds. ICMP raw-socket testing may require elevated privileges. Transmission metadata is appended to `generator/transmissions.jsonl`.

## 9. Configuration and deployment

The standard local deployment runs three Compose services:

- `db`: PostgreSQL 16, persistent `pgdata` volume, health check, and no host-published database port by default.
- `backend`: FastAPI service on host port `8000`, TCP ingest on host port `9999`, persistent ML-model volume, non-root user, read-only container filesystem, and a `/tmp` tmpfs.
- `frontend`: multi-stage Node build and Nginx static server on host port `3000`.

Key environment settings include:

| Setting | Use |
|---|---|
| `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB` | Compose database initialization and backend connection. |
| `DATABASE_URL` | SQLAlchemy async PostgreSQL connection. Compose constructs it for the backend. |
| `COVERTSCOPE_API_KEY` | API/dashboard authentication. |
| `COVERTSCOPE_INGEST_SECRET` | Optional but expected shared authentication for the native flow feed. |
| `CORS_ORIGINS` | Comma-separated browser origins allowed by FastAPI. |
| `COVERTSCOPE_ML_MODEL_PATH` | Persistent location for the fitted ML detector state. |
| `COVERTSCOPE_INGEST_HOST` | Optional ingest bind address; defaults to `0.0.0.0`. |

`.env.example` lists the Compose variables and describes how to provide local secrets. `.env` is intentionally untracked and should contain deployment-specific values, not be copied into documentation or source control. For non-local deployments, TLS termination is addressed separately in `docs/enforce-https.md`.

## 10. Development and verification

### Start the Docker stack

1. Copy `.env.example` to `.env` and replace its example credentials with unique values.
2. From the repository root, run `docker compose up -d`.
3. Open `http://localhost:3000` and enter the configured API key. The API's interactive documentation is available at `http://localhost:8000/docs`.
4. For live capture, build and run the native engine separately on an authorized Linux lab host, setting the same ingest secret as the backend.

### Frontend

From `frontend/`, install the lockfile-pinned packages with `npm ci`; use `npm run dev` for Vite, `npm test` for Vitest, `npm run build` for a production build, and `npm run test:e2e` for Playwright. E2E tests require the running stack and Playwright's browser installation as described in the root README.

### Backend and detector

The backend dependencies are pinned in `backend/requirements.txt`. The test suite is under `backend/tests/`; it covers blocklist persistence, detector behavior/coverage, endpoints, PCAP replay, and simulation. The root README also documents a direct Python smoke-test example for the detection modules.

The root README and `docs/runtime-validation-report.md` describe the project's prior validation scope. This document inventories available test commands and source coverage; it does not claim that those commands were run as part of this documentation change.

## 11. Operational constraints and interpretation

- Obtain authorization before capturing or replaying network traffic, even in a lab.
- Treat live capture as read-only observation; the application does not enforce blocks.
- Treat the blocklist as an advisory feed and UI annotation until an external enforcement point applies it.
- Keep the API key and ingest secret separate, unique, and configured on their intended services.
- Configure the ingest secret when the backend's TCP port is reachable beyond a trusted local process.
- Use PCAP replay with the understanding that application-protocol labels are port-based heuristics and unsupported packets may be skipped.
- Interpret statistical/ML alerts as signals for analyst review. Detection scores and confidence labels are not a ground-truth verdict.
- Browser demo mode, backend simulation, offline replay, and native live capture are distinct data sources and should not be conflated in test results.

## 12. Useful source references

- Backend routes and lifecycle: `backend/app/main.py`
- Flow ingestion and TCP wire protocol: `backend/app/engine.py`
- Persisted models: `backend/app/database.py`
- Request/response validation: `backend/app/schemas.py`
- Authentication and rate limiting: `backend/app/security.py`
- Detection algorithms: `detection/`
- PostgreSQL schema: `database/schema.sql`
- Frontend routes: `frontend/src/App.jsx`
- Frontend API and WebSocket client: `frontend/src/lib/api.js`
- Native capture engine: `ndpi-engine/covert_channel_detector.c`
- Compose deployment: `docker-compose.yml`
- Existing setup and test instructions: `README.md`
