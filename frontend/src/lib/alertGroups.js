export const ALERT_GROUP_WINDOW_MS = 5 * 60 * 1000;

function alertTimestamp(alert) {
  const value = alert.created_at ?? alert.ts;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) return null;
    return value < 1e12 ? value * 1000 : value;
  }
  if (typeof value !== "string") return null;
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) ? parsed : null;
}

function alertIdentity(alert) {
  return alert.id ?? alert.flow_id ?? `${alertTimestamp(alert)}:${alert.covert_type}`;
}

export function formatAlertTimestamp(alert) {
  const timestamp = alertTimestamp(alert);
  return timestamp === null ? "Time unavailable" : new Date(timestamp).toLocaleString();
}

export function groupAlerts(alerts, windowMs = ALERT_GROUP_WINDOW_MS) {
  const sorted = alerts
    .map((alert, index) => ({ alert, index, timestamp: alertTimestamp(alert) }))
    .sort((a, b) => {
      if (a.timestamp === null) return b.timestamp === null ? a.index - b.index : 1;
      if (b.timestamp === null) return -1;
      return b.timestamp - a.timestamp || a.index - b.index;
    });
  const groups = [];
  const groupsByKey = new Map();

  for (const { alert, timestamp } of sorted) {
    const sourceIp = typeof alert.src_ip === "string" ? alert.src_ip.trim() : "";
    if (!sourceIp || timestamp === null) {
      groups.push({
        key: `single:${alertIdentity(alert)}:${groups.length}`,
        sourceIp: alert.src_ip,
        covertType: alert.covert_type,
        events: [alert],
      });
      continue;
    }

    const incidentKey = `${sourceIp.toLowerCase()}:${alert.covert_type}`;
    const matchingGroups = groupsByKey.get(incidentKey) || [];
    let group = matchingGroups[matchingGroups.length - 1];
    if (!group || group.latestTimestamp - timestamp > windowMs) {
      group = {
        key: null,
        sourceIp,
        covertType: alert.covert_type,
        latestTimestamp: timestamp,
        events: [],
      };
      matchingGroups.push(group);
      groupsByKey.set(incidentKey, matchingGroups);
      groups.push(group);
    }
    group.events.push(alert);
  }

  return groups.map((group) => ({
    ...group,
    key: group.key ?? `incident:${group.sourceIp}:${group.covertType}:${alertIdentity(group.events[group.events.length - 1])}`,
    latest: group.events[0],
    eventCount: group.events.length,
  }));
}
