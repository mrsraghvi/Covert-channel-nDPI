import { afterEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, renderHook } from "@testing-library/react";
import { api, connectSocket, getApiKey } from "../lib/api";
import { useLiveData } from "./useLiveData";

vi.mock("../lib/api", () => ({
  api: {
    health: vi.fn().mockResolvedValue(undefined),
    flows: vi.fn(),
    alerts: vi.fn(),
    stats: vi.fn(),
    blocklist: vi.fn(),
  },
  connectSocket: vi.fn(),
  ApiAuthError: class ApiAuthError extends Error {},
  getApiKey: vi.fn(() => null),
  ipFromHostPort: vi.fn((endpoint) => endpoint),
  normalizeFlow: vi.fn((flow) => flow),
}));

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  vi.restoreAllMocks();
  vi.useRealTimers();
});

describe("useLiveData demo flow totals", () => {
  it("paces demo flows and alerts while keeping cumulative totals and a 300-flow window", () => {
    vi.useFakeTimers();
    vi.spyOn(Math, "random").mockReturnValue(0.99);
    const { result } = renderHook(() => useLiveData());

    act(() => result.current.useDemoInstead());

    expect(result.current.stats.total_flows).toBe(10);
    expect(result.current.flows).toHaveLength(10);
    expect(result.current.stats.total_alerts).toBe(0);
    const seedPacketRate = result.current.flows.reduce((sum, flow) => sum + flow.packets, 0) / 27;
    expect(result.current.stats.packets_per_sec).toBeCloseTo(seedPacketRate);

    act(() => vi.advanceTimersByTime(2999));
    expect(result.current.stats.total_flows).toBe(10);

    act(() => vi.advanceTimersByTime(1));

    expect(result.current.stats.total_flows).toBe(11);
    expect(result.current.stats.covert_flows).toBe(0);
    expect(result.current.stats.total_alerts).toBe(0);

    act(() => vi.advanceTimersByTime(3000 * 9));
    expect(result.current.stats.total_flows).toBe(20);
    expect(result.current.stats.covert_flows).toBe(1);
    expect(result.current.stats.total_alerts).toBe(1);
    expect(result.current.alerts).toHaveLength(1);

    act(() => vi.advanceTimersByTime(3000 * 300));

    expect(result.current.stats.total_flows).toBe(320);
    expect(result.current.flows).toHaveLength(300);
    expect(result.current.stats.total_alerts).toBe(16);
    expect(result.current.alerts).toHaveLength(16);
  });
});

describe("useLiveData live connection cleanup", () => {
  it("clears stats polling and closes the socket on unmount", async () => {
    vi.useFakeTimers();
    api.flows.mockResolvedValue([]);
    api.alerts.mockResolvedValue([]);
    api.stats.mockResolvedValue({ total_flows: 0 });
    api.blocklist.mockResolvedValue([]);
    getApiKey.mockReturnValue("test-key");
    const socket = { close: vi.fn() };
    connectSocket.mockResolvedValue(socket);

    const { unmount } = renderHook(() => useLiveData());
    await act(async () => {
      for (let i = 0; i < 10; i += 1) await Promise.resolve();
    });

    expect(api.stats).toHaveBeenCalledTimes(1);
    act(() => vi.advanceTimersByTime(4000));
    expect(api.stats).toHaveBeenCalledTimes(2);

    unmount();
    expect(socket.close).toHaveBeenCalledTimes(1);
    act(() => vi.advanceTimersByTime(8000));
    expect(api.stats).toHaveBeenCalledTimes(2);
  });

  it("closes a socket that connects after the effect has been cancelled", async () => {
    vi.useFakeTimers();
    api.flows.mockResolvedValue([]);
    api.alerts.mockResolvedValue([]);
    api.stats.mockResolvedValue({ total_flows: 0 });
    api.blocklist.mockResolvedValue([]);
    getApiKey.mockReturnValue("test-key");

    let resolveSocket;
    connectSocket.mockReturnValue(new Promise((resolve) => {
      resolveSocket = resolve;
    }));

    const { unmount } = renderHook(() => useLiveData());
    await act(async () => {
      for (let i = 0; i < 10; i += 1) await Promise.resolve();
    });
    expect(connectSocket).toHaveBeenCalledTimes(1);

    unmount();
    const socket = { close: vi.fn() };
    await act(async () => {
      resolveSocket(socket);
      for (let i = 0; i < 10; i += 1) await Promise.resolve();
    });

    expect(socket.close).toHaveBeenCalledTimes(1);
    act(() => vi.advanceTimersByTime(8000));
    expect(api.stats).toHaveBeenCalledTimes(1);
  });

  it("applies flow and alert events delivered in one websocket batch", async () => {
    api.flows.mockResolvedValue([]);
    api.alerts.mockResolvedValue([]);
    api.stats.mockResolvedValue({ total_flows: 0 });
    api.blocklist.mockResolvedValue([]);
    getApiKey.mockReturnValue("test-key");
    const socket = { close: vi.fn() };
    let receiveMessage;
    connectSocket.mockImplementation(async (onMessage) => {
      receiveMessage = onMessage;
      return socket;
    });

    const { result } = renderHook(() => useLiveData());
    await act(async () => {
      for (let i = 0; i < 10; i += 1) await Promise.resolve();
    });

    act(() => receiveMessage({
      type: "batch",
      events: [
        { type: "flow", flow: { id: 1 } },
        { type: "flow", flow: { id: 2 } },
        { type: "alert", alert: { id: 3 } },
      ],
    }));

    expect(result.current.flows.map((flow) => flow.id)).toEqual([1, 2]);
    expect(result.current.alerts.map((alert) => alert.id)).toEqual([3]);
  });

  it("backfills missed events after the socket opens and deduplicates live races", async () => {
    api.flows.mockImplementation(async ({ after_id } = {}) => (
      after_id == null ? [{ id: 5 }] : [{ id: 6 }]
    ));
    api.alerts.mockImplementation(async ({ after_id } = {}) => (
      after_id == null ? [{ id: 7 }] : [{ id: 8 }]
    ));
    api.stats.mockResolvedValue({ total_flows: 5 });
    api.blocklist.mockResolvedValue([]);
    getApiKey.mockReturnValue("test-key");
    const socket = { close: vi.fn(), readyState: 0 };
    let receiveMessage;
    connectSocket.mockImplementation(async (onMessage) => {
      receiveMessage = onMessage;
      return socket;
    });

    const { result } = renderHook(() => useLiveData());
    await act(async () => {
      for (let i = 0; i < 10; i += 1) await Promise.resolve();
    });
    expect(result.current.flows.map((flow) => flow.id)).toEqual([5]);
    expect(result.current.alerts.map((alert) => alert.id)).toEqual([7]);

    await act(async () => {
      socket.onopen();
      for (let i = 0; i < 10; i += 1) await Promise.resolve();
    });
    expect(api.flows).toHaveBeenCalledWith({ after_id: 5, limit: 1000 });
    expect(api.alerts).toHaveBeenCalledWith({ after_id: 7, limit: 1000 });
    expect(result.current.flows.map((flow) => flow.id)).toEqual([5, 6]);
    expect(result.current.alerts.map((alert) => alert.id)).toEqual([7, 8]);

    act(() => receiveMessage({ type: "flow", flow: { id: 6 } }));
    expect(result.current.flows.map((flow) => flow.id)).toEqual([5, 6]);
  });

  it("reconnects after a dropped socket and cancels pending retries on unmount", async () => {
    vi.useFakeTimers();
    api.flows.mockResolvedValue([]);
    api.alerts.mockResolvedValue([]);
    api.stats.mockResolvedValue({ total_flows: 0 });
    api.blocklist.mockResolvedValue([]);
    getApiKey.mockReturnValue("test-key");
    const sockets = [
      { close: vi.fn(), readyState: 0 },
      { close: vi.fn(), readyState: 0 },
    ];
    connectSocket.mockImplementation(async () => sockets[connectSocket.mock.calls.length - 1]);

    const { unmount } = renderHook(() => useLiveData());
    await act(async () => {
      for (let i = 0; i < 10; i += 1) await Promise.resolve();
    });
    expect(connectSocket).toHaveBeenCalledTimes(1);

    act(() => sockets[0].onclose());
    act(() => vi.advanceTimersByTime(999));
    expect(connectSocket).toHaveBeenCalledTimes(1);

    await act(async () => {
      vi.advanceTimersByTime(1);
      for (let i = 0; i < 10; i += 1) await Promise.resolve();
    });
    expect(connectSocket).toHaveBeenCalledTimes(2);
    act(() => sockets[1].onopen());

    act(() => sockets[1].onclose());
    unmount();
    act(() => vi.advanceTimersByTime(60000));
    expect(connectSocket).toHaveBeenCalledTimes(2);
  });
});
