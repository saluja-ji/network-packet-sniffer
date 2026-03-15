"""
=============================================================
  NETWORK PACKET SNIFFER — Minor Project in Networking
  Author  : Your Name
  Language: Python 3 (Raw Sockets — no Scapy!)
  Run as  : sudo python3 sniffer.py [OPTIONS]
=============================================================

HOW RAW SOCKETS WORK (educational note):
  A normal socket (e.g. TCP socket) only sees the *payload*
  of packets — the OS strips headers before handing data to
  your program.  A RAW socket bypasses this stripping and
  gives you the entire packet, starting from the IP header
  (or even the Ethernet frame on Linux with AF_PACKET).

  This is exactly how Wireshark works under the hood.
"""

import socket
import struct
import argparse
import signal
import sys
import time
from datetime import datetime

from protocols import (
    parse_ethernet,
    parse_ip,
    parse_tcp,
    parse_udp,
    parse_dns,
    parse_http,
    IPV4
)
from display import Display

# ── Global stats counters ─────────────────────────────────
stats = {"total": 0, "tcp": 0, "udp": 0, "dns": 0, "http": 0}
start_time = time.time()

def signal_handler(sig, frame):
    """Graceful shutdown on Ctrl+C — print a summary table."""
    elapsed = time.time() - start_time
    Display.summary(stats, elapsed)
    sys.exit(0)


def create_raw_socket():
    """
    Create a raw socket that captures ALL incoming packets.

    socket.AF_PACKET  → Linux-level: gives full Ethernet frames
    socket.SOCK_RAW   → Raw mode: no header stripping
    socket.htons(0x0003) → ETH_P_ALL: capture every protocol
    """
    try:
        # htons() converts the protocol number to network byte order
        # (big-endian).  Always required for protocol constants.
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
        return s
    except PermissionError:
        Display.error("Permission denied. Run with: sudo python3 sniffer.py")
        sys.exit(1)
    except OSError as e:
        Display.error(f"Socket creation failed: {e}")
        sys.exit(1)


def process_packet(raw_data, filters, verbose):
    """
    Entry point for each captured packet.
    This function walks DOWN the protocol stack, layer by layer:
        Layer 2 → Ethernet
        Layer 3 → IP
        Layer 4 → TCP / UDP
        Layer 7 → DNS / HTTP
    """
    stats["total"] += 1

    # ── Layer 2: Ethernet Frame ───────────────────────────
    # Every packet on a LAN begins with a 14-byte Ethernet header:
    # [ Dest MAC (6B) | Src MAC (6B) | EtherType (2B) | Payload ]
    eth = parse_ethernet(raw_data)
    if eth is None:
        return

    # EtherType 0x0800 = IPv4; skip ARP, IPv6, etc. for this project
    if eth["ethertype"] != IPV4:
        return

    # ── Layer 3: IP Packet ────────────────────────────────
    # IP header is at minimum 20 bytes (can be more with Options):
    # [ Version/IHL | DSCP | Length | ID | Flags/Frag | TTL |
    #   Protocol | Checksum | Src IP (4B) | Dst IP (4B) | Options? ]
    ip = parse_ip(eth["payload"])
    if ip is None:
        return

    # Apply IP filter if user specified --host
    if filters.get("host") and filters["host"] not in (ip["src"], ip["dst"]):
        return

    proto = ip["protocol"]

    # ── Layer 4: TCP ──────────────────────────────────────
    if proto == 6:  # Protocol number 6 = TCP (IANA assigned)
        if filters.get("proto") and filters["proto"] != "tcp":
            return
        stats["tcp"] += 1
        tcp = parse_tcp(ip["payload"])
        if tcp is None:
            return

        # Apply port filter if user specified --port
        if filters.get("port"):
            if filters["port"] not in (tcp["src_port"], tcp["dst_port"]):
                return

        Display.tcp_packet(ip, tcp)

        # ── Layer 7: HTTP (rides on top of TCP port 80/8080) ──
        if tcp["src_port"] in (80, 8080) or tcp["dst_port"] in (80, 8080):
            http = parse_http(tcp["payload"])
            if http:
                stats["http"] += 1
                Display.http_packet(http, verbose)

    # ── Layer 4: UDP ──────────────────────────────────────
    elif proto == 17:  # Protocol number 17 = UDP
        if filters.get("proto") and filters["proto"] != "udp":
            return
        stats["udp"] += 1
        udp = parse_udp(ip["payload"])
        if udp is None:
            return

        if filters.get("port"):
            if filters["port"] not in (udp["src_port"], udp["dst_port"]):
                return

        Display.udp_packet(ip, udp)

        # ── Layer 7: DNS (rides on top of UDP port 53) ────
        if udp["src_port"] == 53 or udp["dst_port"] == 53:
            dns = parse_dns(udp["payload"])
            if dns:
                stats["dns"] += 1
                Display.dns_packet(dns)


def main():
    parser = argparse.ArgumentParser(
        description="🔬 Network Packet Sniffer — Raw Sockets Edition",
        formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument(
        "--host", type=str, default=None,
        help="Filter by IP address (e.g. --host 192.168.1.1)"
    )
    parser.add_argument(
        "--port", type=int, default=None,
        help="Filter by port number  (e.g. --port 443)"
    )
    parser.add_argument(
        "--proto", choices=["tcp", "udp"], default=None,
        help="Filter by protocol    (e.g. --proto tcp)"
    )
    parser.add_argument(
        "--count", type=int, default=0,
        help="Stop after N packets  (e.g. --count 50). 0 = unlimited"
    )
    parser.add_argument(
        "--verbose", action="store_true",
        help="Show HTTP body / DNS answers in detail"
    )
    args = parser.parse_args()

    filters = {"host": args.host, "port": args.port, "proto": args.proto}

    # Register Ctrl+C handler
    signal.signal(signal.SIGINT, signal_handler)

    Display.banner()
    Display.info(f"Started at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    if any(filters.values()):
        Display.info(f"Active filters → {filters}")
    Display.info("Press Ctrl+C to stop and see summary\n")

    # Create the raw socket — this is where the magic begins
    sock = create_raw_socket()
    captured = 0

    while True:
        # recvfrom() blocks until a packet arrives.
        # 65535 bytes = max possible IP packet size (IP length field is 16-bit)
        raw_data, addr = sock.recvfrom(65535)
        process_packet(raw_data, filters, args.verbose)
        captured += 1

        if args.count and captured >= args.count:
            signal_handler(None, None)


if __name__ == "__main__":
    main()
