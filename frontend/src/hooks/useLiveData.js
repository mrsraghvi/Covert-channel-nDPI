import { useEffect, useRef, useState, useCallback } from "react";
import { api, connectSocket, ApiAuthError, getApiKey, ipFromHostPort, normalizeFlow } from "../lib/api";
import {
  DEMO_ALERT_INTERVAL_FLOWS,
  DEMO_INITIAL_FLOW_COUNT,
  DEMO_FLOW_INTERVAL_MS,
  genBenignFlow,
  genCovertFlow,
  genAlert,
  makeInitialHistory,
} from "../lib/demoData";

const MAX_FLOWS = 300;
const MAX_ALERTS = 200;
const RECONNECT_BASE_DELAY_MS = 1000;
const RECONNECT_MAX_DELAY_MS = 30000;

export function useLiveData() {
  const [connected, setConnected] = useState(false);
  const [demoMode, setDemoMode] = useState(false);
  const [needsApiKey, setNeedsApiKey] = useState(false);
  const [demoTotalFlows, setDemoTotalFlows] = useState(0);
  const [demoCovertFlows, setDemoCovertFlows] = useState(0);
  const [demoTotalAlerts, setDemoTotalAlerts] = useState(0);
  const [flows, setFlows] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [stats, setStats] = useState(null);
  // Map<ip, { reason, alertId, createdAt }> — the active soft-blocklist.
  // Backed by the DB in live mode (fetched once, then kept in sync over the
  // WS "blocklist" broadcast so every open tab agrees); local-state-only
  // in demo mode, same as alert acknowledgement.
  const [blockedIps, setBlockedIps] = useState(() => new Map());
  const demoTimer = useRef(null);
  const [attempt, setAttempt] = useState(0);
  const [skipAuth, setSkipAuth] = useState(false);

  const retry = useCallback(() => {
    setSkipAuth(false);
    setAttempt((n) => n + 1);
  }, []);

  const useDemoInstead = useCallback(() => {
    setSkipAuth(true);
    setNeedsApiKey(false);
  }, []);

  const blockIp = useCallback(async (ip, reason, alertId) => {
    if (!ip) return;
    setBlockedIps((prev) => new Map(prev).set(ip, { reason, alertId, createdAt: Date.now() }));
    try {
      await api.blockIp(ip, reason, alertId);
    } catch {
      /* demo mode / offline — local-only block still reflects in the UI;
         nothing is actually enforced anywhere in that case either way. */
    }
  }, []);

  const unblockIp = useCallback(async (ip) => {
    if (!ip) return;
    setBlockedIps((prev) => {
      const next = new Map(prev);
      next.delete(ip);
      return next;
    });
    try {
      await api.unblockIp(ip);
    } catch {
      /* demo mode / offline */
    }
  }, []);

  const acknowledgeAlert = useCallback((alertId) => {
    setAlerts((prev) => prev.map((alert) => (
      alert.id === alertId ? { ...alert, acknowledged: true } : alert
    )));
  }, []);

  useEffect(() => {
    let cancelled = false;
    let ws = null;
    let statsPoll = null;
    let reconnectTimer = null;
    let reconnectAttempt = 0;
    let flowCursor = 0;
    let alertCursor = 0;

    function mergeById(current, incoming, limit) {
      const byId = new Map(current.map((item) => [item.id, item]));
      for (const item of incoming) {
        if (item?.id != null) byId.set(item.id, item);
      }
      return [...byId.values()]
        .sort((a, b) => a.id - b.id)
        .slice(-limit);
    }

    async function backfillFlows() {
      let afterId = flowCursor;
      while (!cancelled) {
        const page = await api.flows({ after_id: afterId, limit: 1000 });
        if (cancelled) return;
        const normalized = page.map(normalizeFlow);
        const lastId = normalized.reduce((max, flow) => Math.max(max, flow.id || 0), afterId);
        if (lastId > afterId) {
          flowCursor = Math.max(flowCursor, lastId);
          setFlows((prev) => mergeById(prev, normalized, MAX_FLOWS));
        }
        if (page.length < 1000 || lastId <= afterId) return;
        afterId = lastId;
      }
    }

    async function backfillAlerts() {
      let afterId = alertCursor;
      while (!cancelled) {
        const page = await api.alerts({ after_id: afterId, limit: 1000 });
        if (cancelled) return;
        const lastId = page.reduce((max, alert) => Math.max(max, alert.id || 0), afterId);
        if (lastId > afterId) {
          alertCursor = Math.max(alertCursor, lastId);
          setAlerts((prev) => mergeById(prev, page, MAX_ALERTS));
        }
        if (page.length < 1000 || lastId <= afterId) return;
        afterId = lastId;
      }
    }

    async function backfillMissedEvents(socket) {
      try {
        await Promise.all([backfillFlows(), backfillAlerts()]);
      } catch (error) {
        if (cancelled || ws !== socket) return;
        if (error instanceof ApiAuthError) setNeedsApiKey(true);
        console.error("Unable to resynchronize live events after reconnect", error);
        socket.close();
      }
    }

    function scheduleReconnect() {
      if (cancelled || reconnectTimer) return;
      const delay = Math.min(
        RECONNECT_BASE_DELAY_MS * (2 ** reconnectAttempt),
        RECONNECT_MAX_DELAY_MS,
      );
      reconnectAttempt = Math.min(reconnectAttempt + 1, 5);
      reconnectTimer = setTimeout(() => {
        reconnectTimer = null;
        openSocket();
      }, delay);
    }

    function handleSocketMessage(msg) {
      if (cancelled) return;
      const events = msg.type === "batch" && Array.isArray(msg.events) ? msg.events : [msg];
      const nextFlows = [];
      const nextAlerts = [];
      const blocklistEvents = [];
      for (const event of events) {
        if (event.type === "flow") {
          nextFlows.push(event.flow);
          flowCursor = Math.max(flowCursor, event.flow?.id || 0);
        } else if (event.type === "alert") {
          nextAlerts.push(event.alert);
          alertCursor = Math.max(alertCursor, event.alert?.id || 0);
        } else if (event.type === "blocklist") blocklistEvents.push(event);
      }
      if (nextFlows.length) {
        setFlows((prev) => mergeById(prev, nextFlows, MAX_FLOWS));
      }
      if (nextAlerts.length) {
        setAlerts((prev) => mergeById(prev, nextAlerts, MAX_ALERTS));
      }
      if (blocklistEvents.length) {
        setBlockedIps((prev) => {
          const next = new Map(prev);
          for (const event of blocklistEvents) {
            if (event.action === "block") next.set(event.ip, { reason: event.reason, createdAt: event.ts * 1000 });
            else next.delete(event.ip);
          }
          return next;
        });
      }
    }

    async function openSocket() {
      if (cancelled || ws) return;
      try {
        const socket = await connectSocket(handleSocketMessage);
        if (cancelled) {
          socket?.close();
          return;
        }
        if (!socket) {
          scheduleReconnect();
          return;
        }
        ws = socket;
        socket.onopen = () => {
          if (cancelled || ws !== socket) return;
          reconnectAttempt = 0;
          setConnected(true);
          backfillMissedEvents(socket);
        };
        const handleDisconnect = () => {
          if (ws !== socket) return;
          ws = null;
          if (!cancelled) {
            setConnected(false);
            scheduleReconnect();
          }
        };
        socket.onclose = handleDisconnect;
        socket.onerror = () => {
          handleDisconnect();
          socket.close();
        };
        if (socket.readyState === 1) {
          reconnectAttempt = 0;
          setConnected(true);
          backfillMissedEvents(socket);
        }
      } catch {
        if (!cancelled) {
          setConnected(false);
          scheduleReconnect();
        }
      }
    }

    async function tryBackend() {
      if (skipAuth) {
        startDemo();
        return;
      }
      try {
        await api.health();
        if (cancelled) return;

        // The backend is reachable. If no key is stored yet, ask for one
        // before hitting any of the authenticated routes below — this is
        // the expected first-run state, not a connectivity failure, so it
        // shouldn't fall through to demo mode.
        if (!getApiKey()) {
          setNeedsApiKey(true);
          return;
        }

        const [initFlows, initAlerts, initStats, initBlocklist] = await Promise.all([
          api.flows({ limit: 100 }),
          api.alerts({ limit: 100 }),
          api.stats(),
          api.blocklist().catch(() => []),
        ]);
        if (cancelled) return;
        setNeedsApiKey(false);
        setConnected(false);
        setDemoMode(false);
        flowCursor = initFlows.reduce((max, flow) => Math.max(max, flow.id || 0), 0);
        alertCursor = initAlerts.reduce((max, alert) => Math.max(max, alert.id || 0), 0);
        setFlows(initFlows.map(normalizeFlow).reverse());
        setAlerts(initAlerts.reverse());
        setStats(initStats);
        setBlockedIps(new Map(
          initBlocklist.filter((b) => b.active).map((b) => [b.ip, { reason: b.reason, alertId: b.alert_id, createdAt: b.created_at }])
        ));

        await openSocket();
        if (cancelled) return;

        statsPoll = setInterval(() => {
          api.stats().then((nextStats) => {
            if (!cancelled) setStats(nextStats);
          }).catch(() => {});
        }, 4000);
      } catch (e) {
        if (cancelled) return;
        if (e instanceof ApiAuthError) {
          // Backend is up but the stored key is wrong/rotated — prompt
          // again rather than silently degrading to demo mode, which would
          // mask what's actually a fixable auth problem.
          setNeedsApiKey(true);
          return;
        }
        startDemo();
      }
    }

    function startDemo() {
      setNeedsApiKey(false);
      setDemoMode(true);
      setConnected(false);
      const { flows: hf, alerts: ha } = makeInitialHistory(DEMO_INITIAL_FLOW_COUNT);
      setFlows(hf);
      setDemoTotalFlows(hf.length);
      setDemoCovertFlows(hf.filter((flow) => flow.is_covert).length);
      setAlerts(ha);
      setDemoTotalAlerts(ha.length);
      let generatedFlows = hf.length;
      demoTimer.current = setInterval(() => {
        generatedFlows += 1;
        const isCovert = generatedFlows % DEMO_ALERT_INTERVAL_FLOWS === 0;
        const flow = isCovert ? genCovertFlow() : genBenignFlow();
        setFlows((prev) => [...prev.slice(-MAX_FLOWS + 1), flow]);
        setDemoTotalFlows((total) => total + 1);
        if (isCovert) setDemoCovertFlows((total) => total + 1);
        if (isCovert) {
          const alert = genAlert(flow);
          setAlerts((prev) => [...prev.slice(-MAX_ALERTS + 1), alert]);
          setDemoTotalAlerts((total) => total + 1);
        }
      }, DEMO_FLOW_INTERVAL_MS);
    }

    tryBackend();

    return () => {
      cancelled = true;
      if (statsPoll) clearInterval(statsPoll);
      if (reconnectTimer) clearTimeout(reconnectTimer);
      if (ws) ws.close();
      if (demoTimer.current) clearInterval(demoTimer.current);
    };
  }, [attempt, skipAuth]);

  // Annotate flows/alerts with a live `blocked` flag derived from the
  // current blocklist, so a re-offending source lights up immediately even
  // on rows that were fetched/rendered before the block was raised.
  const annotatedFlows = flows.map((f) => ({
    ...f,
    blocked: f.blocked || blockedIps.has(ipFromHostPort(f.src)) || blockedIps.has(ipFromHostPort(f.dst)),
  }));
  const annotatedAlerts = alerts.map((a) => ({
    ...a,
    src_ip: a.src_ip ?? ipFromHostPort(a.src),
    blocked: blockedIps.has(a.src_ip ?? ipFromHostPort(a.src)),
  }));

  // derive live stats in demo mode from local flow/alert history
  const derivedStats = demoMode
    ? deriveStats(flows, alerts, demoTotalFlows, demoCovertFlows, demoTotalAlerts)
    : stats;

  return {
    connected, demoMode, needsApiKey, retry, useDemoInstead,
    flows: annotatedFlows, alerts: annotatedAlerts, stats: derivedStats,
    blockedIps, blockIp, unblockIp, acknowledgeAlert,
  };
}

function deriveStats(flows, alerts, totalFlowCount, covertFlowCount, totalAlertCount) {
  const protocol_distribution = {};
  let entropySum = 0;
  for (const f of flows) {
    protocol_distribution[f.protocol] = (protocol_distribution[f.protocol] || 0) + 1;
    entropySum += f.payload_entropy || 0;
  }
  const confidence_distribution = {};
  const covert_type_distribution = {};
  for (const a of alerts) {
    confidence_distribution[a.confidence] = (confidence_distribution[a.confidence] || 0) + 1;
    covert_type_distribution[a.covert_type] = (covert_type_distribution[a.covert_type] || 0) + 1;
  }
  const recentFlows = flows.slice(-10);
  const firstTimestamp = recentFlows.length > 1 ? toTimestamp(recentFlows[0].ts) : NaN;
  const lastTimestamp = recentFlows.length > 1 ? toTimestamp(recentFlows[recentFlows.length - 1].ts) : NaN;
  const elapsedSeconds = Number.isFinite(firstTimestamp) && Number.isFinite(lastTimestamp)
    ? (lastTimestamp - firstTimestamp) / 1000
    : 0;
  const flowPackets = recentFlows.reduce((sum, flow) => sum + (flow.packets || 0), 0);
  const flowBytes = recentFlows.reduce((sum, flow) => sum + (flow.bytes || 0), 0);
  return {
    total_flows: totalFlowCount,
    total_alerts: totalAlertCount,
    covert_flows: covertFlowCount,
    active_capture: true,
    protocol_distribution,
    confidence_distribution,
    covert_type_distribution,
    avg_entropy: flows.length ? entropySum / flows.length : 0,
    packets_per_sec: elapsedSeconds > 0 ? flowPackets / elapsedSeconds : 0,
    bytes_per_sec: elapsedSeconds > 0 ? flowBytes / elapsedSeconds : 0,
  };
}

function toTimestamp(value) {
  const timestamp = typeof value === "number" ? value : Date.parse(value);
  return Number.isFinite(timestamp) ? timestamp : NaN;
}
