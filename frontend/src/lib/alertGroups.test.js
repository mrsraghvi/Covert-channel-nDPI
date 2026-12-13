import { describe, expect, it } from "vitest";
import { groupAlerts } from "./alertGroups";

describe("groupAlerts", () => {
  it("groups same-source, same-type events within five minutes", () => {
    const groups = groupAlerts([
      { id: 1, src_ip: "192.0.2.10", covert_type: "DNS", ts: 1_700_000_000_000 },
      { id: 2, src_ip: "192.0.2.10", covert_type: "DNS", ts: 1_700_000_240_000 },
      { id: 3, src_ip: "192.0.2.10", covert_type: "HTTP", ts: 1_700_000_240_000 },
      { id: 4, src_ip: "192.0.2.11", covert_type: "DNS", ts: 1_700_000_240_000 },
    ]);

    expect(groups).toHaveLength(3);
    expect(groups[0].events.map((event) => event.id)).toEqual([2, 1]);
    expect(groups[0].eventCount).toBe(2);
    expect(groups[0].latest.id).toBe(2);
  });

  it("starts a separate group when the event span exceeds five minutes", () => {
    const groups = groupAlerts([
      { id: 1, src_ip: "192.0.2.10", covert_type: "DNS", ts: 1_700_000_000_000 },
      { id: 2, src_ip: "192.0.2.10", covert_type: "DNS", ts: 1_700_000_300_001 },
    ]);

    expect(groups).toHaveLength(2);
    expect(groups.map((group) => group.eventCount)).toEqual([1, 1]);
  });

  it("does not group alerts missing a source address or timestamp", () => {
    const groups = groupAlerts([
      { id: 1, src_ip: null, covert_type: "DNS", ts: 1_700_000_000_000 },
      { id: 2, src_ip: null, covert_type: "DNS", ts: 1_700_000_001_000 },
      { id: 3, src_ip: "192.0.2.10", covert_type: "DNS" },
      { id: 4, src_ip: "192.0.2.10", covert_type: "DNS" },
    ]);

    expect(groups).toHaveLength(4);
    expect(groups.every((group) => group.eventCount === 1)).toBe(true);
  });
});
