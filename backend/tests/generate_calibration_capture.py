"""Generate a small, offline-only labeled PCAP fixture for detector smoke tests."""
from __future__ import annotations

import argparse
import io
import json
import random
import socket
import string
import sys
from pathlib import Path
from typing import Any

import dpkt

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPOSITORY_ROOT / "backend"))

from app.pcap_replay import parse_pcap  # noqa: E402


def _ipv4_frame(protocol: int, src: str, dst: str, transport: Any) -> bytes:
    packet = dpkt.ip.IP( src=socket.inet_aton(src), dst=socket.inet_aton(dst), p=protocol, ttl=64, data=transport,)
    packet.len = len(packet)
    return bytes(dpkt.ethernet.Ethernet(type=dpkt.ethernet.ETH_TYPE_IP, data=packet))


def _tcp_frame(src: str, dst: str, src_port: int, dst_port: int, payload: bytes) -> bytes:
    tcp = dpkt.tcp.TCP(
        sport=src_port,
        dport=dst_port,
        seq=1,
        flags=dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH,
        data=payload,
    )
    return _ipv4_frame(dpkt.ip.IP_PROTO_TCP, src, dst, tcp)


def _dns_frame(src: str, dst: str, src_port: int, name: str, query_id: int) -> bytes:
    dns = dpkt.dns.DNS(
        id=query_id,
        qd=[dpkt.dns.DNS.Q(name=name, type=dpkt.dns.DNS_A)],
    )
    udp = dpkt.udp.UDP(sport=src_port, dport=53, data=bytes(dns))
    udp.ulen = len(udp)
    return _ipv4_frame(dpkt.ip.IP_PROTO_UDP, src, dst, udp)


def _icmp_frame(src: str, dst: str, payload: bytes) -> bytes:
    echo = dpkt.icmp.ICMP.Echo(id=1, seq=1, data=payload)
    icmp = dpkt.icmp.ICMP(type=dpkt.icmp.ICMP_ECHO, data=echo)
    return _ipv4_frame(dpkt.ip.IP_PROTO_ICMP, src, dst, icmp)


def build_labeled_capture() -> tuple[bytes, list[dict[str, Any]]]:
    packets: list[tuple[float, bytes]] = []
    labels: list[str] = []
    timestamp = 1_700_000_000.0

    def add_flow(label: str, frames: list[tuple[float, bytes]]) -> None:
        packets.extend(frames)
        labels.append(label)

    benign_intervals = [40, 60, 90, 120, 55, 80, 150, 35, 110, 70, 95, 130]
    frames = []
    for interval in benign_intervals:
        timestamp += interval / 1000
        frames.append((timestamp, _tcp_frame(
            "192.0.2.10", "203.0.113.10", 41000, 443, b"ordinary",
        )))
    add_flow("benign", frames)

    frames = []
    for interval in [50, 150] * 8:
        timestamp += interval / 1000
        frames.append((timestamp, _tcp_frame(
            "198.51.100.10", "203.0.113.10", 41001, 443, b"ordinary",
        )))
    add_flow("covert", frames)

    add_flow("benign", [(timestamp + 1, _dns_frame(
        "192.0.2.11", "203.0.113.53", 42000, "www.example.test", 1,
    ))])
    dns_label = "".join(random.Random(41).choices(string.ascii_lowercase + string.digits, k=58))
    add_flow("covert", [(timestamp + 2, _dns_frame(
        "198.51.100.11", "203.0.113.53", 42001, f"{dns_label}.tunnel.test", 2,
    ))])

    benign_http = (
        b"GET /index.html HTTP/1.1\r\n"
        b"Host: example.test\r\nUser-Agent: Mozilla/5.0\r\n\r\n"
    )
    add_flow("benign", [(timestamp + 3, _tcp_frame(
        "192.0.2.12", "203.0.113.80", 43000, 80, benign_http,
    ))])
    token = "".join(random.Random(73).choices(string.ascii_letters + string.digits, k=140))
    covert_http = (
        f"GET /sync?token={token} HTTP/1.1\r\n"
        f"Host: lab.example.test\r\nUser-Agent: X-{token}\r\n\r\n"
    ).encode()
    add_flow("covert", [(timestamp + 4, _tcp_frame(
        "198.51.100.12", "203.0.113.80", 43001, 80, covert_http,
    ))])

    add_flow("benign", [(timestamp + 5, _icmp_frame(
        "192.0.2.13", "203.0.113.13", b"ping" * 8,
    ))])
    pseudo_random_payload = bytes((index * 73 + 19) % 256 for index in range(300))
    add_flow("covert", [(timestamp + 6, _icmp_frame(
        "198.51.100.13", "203.0.113.13", pseudo_random_payload,
    ))])

    stream = io.BytesIO()
    writer = dpkt.pcap.Writer(stream)
    for packet_time, frame in packets:
        writer.writepkt(frame, ts=packet_time)

    flows, skipped_packets = parse_pcap(stream.getvalue())
    if skipped_packets or len(flows) != len(labels):
        raise RuntimeError( f"generated capture parsed as {len(flows)} flows with {skipped_packets} skipped packets; " f"expected {len(labels)} flows and no skipped packets")
    samples = [
        {"label": label, "flow": flow}
        for label, flow in zip(labels, flows)
    ]
    return stream.getvalue(), samples


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path(__file__).parent / "fixtures" / "synthetic_alert_calibration.pcap", help="destination for the generated PCAP; a matching JSONL file is written beside it", )
    args = parser.parse_args()

    capture, samples = build_labeled_capture()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(capture)
    labels_path = args.output.with_suffix(".jsonl")
    labels_path.write_text("".join(json.dumps(sample) + "\n" for sample in samples), encoding="utf-8", )
    print(f"wrote {len(samples)} offline synthetic flows to {args.output}")
    print(f"wrote calibration labels to {labels_path}")
    print("These fixtures are for smoke testing only, not representative threshold calibration.")


if __name__ == "__main__":
    main()
