# 🔬 Network Packet Sniffer — Minor Project Report

**Technology:** Python 3 · Raw Sockets · No third-party libraries  
**Protocols Covered:** Ethernet (L2) · IP (L3) · TCP & UDP (L4) · DNS & HTTP (L7)

---

## What is a Packet Sniffer?

A packet sniffer (also called a **protocol analyzer**) is a tool that captures network
packets as they travel through a network interface. Every time your browser loads a
webpage, every DNS lookup, every file download — all of these generate packets that
pass through your network adapter. Normally, the OS only delivers the *data* part of
those packets to your program. A raw socket bypasses this filtering and hands you the
entire packet, headers and all.

This is exactly how professional tools like **Wireshark** and **tcpdump** work.

---

## Project Structure

```
packet_sniffer/
├── sniffer.py      ← Main entry point: creates the socket, main capture loop
├── protocols.py    ← All protocol parsers (Ethernet, IP, TCP, UDP, DNS, HTTP)
├── display.py      ← Colored terminal output with ANSI escape codes
└── README.md       ← This file
```

---

## How to Run

> **⚠ Root privileges required** — raw sockets need `sudo` because they bypass
> OS-level packet filtering, which is a privileged operation.

**Basic — capture everything:**
```bash
sudo python3 sniffer.py
```

**Filter by IP address:**
```bash
sudo python3 sniffer.py --host 192.168.1.1
```

**Filter by port:**
```bash
sudo python3 sniffer.py --port 80
```

**Filter by protocol:**
```bash
sudo python3 sniffer.py --proto tcp
```

**Capture exactly 50 packets then stop:**
```bash
sudo python3 sniffer.py --count 50
```

**Show verbose HTTP headers & DNS answers:**
```bash
sudo python3 sniffer.py --verbose
```

**Combine filters:**
```bash
sudo python3 sniffer.py --proto udp --port 53 --verbose
```

Press **Ctrl+C** at any time to stop and see a summary table.

---

## The Protocol Stack — Layer by Layer

The key insight of this project is that the network stack is like a set of **Russian
nesting dolls**. Each layer wraps the layer above it in its own header. When your
sniffer receives a packet, it must unwrap these layers one by one.

```
[ Ethernet Header | IP Header | TCP Header | HTTP Data ]
                    ↑                                      Layer 2 (Link)
                              ↑                            Layer 3 (Network)
                                          ↑                Layer 4 (Transport)
                                                    ↑      Layer 7 (Application)
```

### Layer 2 — Ethernet Frame
The outermost wrapper. Contains source & destination **MAC addresses** (hardware
addresses burned into your network card) and an EtherType field that tells us what
kind of packet is inside (0x0800 = IPv4).

### Layer 3 — IP Packet
Contains source & destination **IP addresses**, TTL (hop counter), and the **protocol
number** that tells us what's inside (6 = TCP, 17 = UDP, 1 = ICMP).
The IP header is variably sized: the **IHL (Internet Header Length)** field tells us
how many 32-bit words make up the header, so `IHL × 4 = header size in bytes`.

### Layer 4 — TCP Segment
TCP is the "reliable" protocol. It has sequence numbers, acknowledgment numbers, and
**control flags** (SYN, ACK, FIN, RST, PSH) that manage the connection lifecycle.
The three-way handshake (`SYN → SYN-ACK → ACK`) you can watch with this sniffer!

### Layer 4 — UDP Datagram
UDP is the "fast but unreliable" protocol. Its header is just 8 bytes:
source port, destination port, length, checksum. No handshakes, no retransmits.
Great for DNS, video streaming, gaming.

### Layer 7 — DNS
DNS runs over UDP port 53. It converts human-readable names (`google.com`) into IP
addresses. A DNS packet has a 12-byte header followed by question records (what we're
asking) and answer records (the IP addresses that came back).

DNS uses a clever **name compression scheme** where repeated domain parts are replaced
by pointers to earlier occurrences in the packet, saving space.

### Layer 7 — HTTP
HTTP/1.x is plain ASCII text — no binary parsing needed! A request looks like:
```
GET /index.html HTTP/1.1\r\n
Host: example.com\r\n
\r\n
```
The parser simply splits on `\r\n` and reads line by line.

---

## Key Concepts Demonstrated

**struct.unpack()** is the workhorse of this project. It maps raw bytes to Python
variables according to a format string. The `!` prefix means "network byte order"
(big-endian), which is the standard byte order for all internet protocols.

**Bit manipulation** is used heavily in the IP and TCP parsers. For example, the
first byte of an IP header packs two 4-bit fields together:
```
ver_ihl = 0x45   →   binary: 0100 0101
version = ver_ihl >> 4   →   0000 0100 = 4  (IPv4)
ihl     = ver_ihl & 0x0F →   0000 0101 = 5  (header is 5×4=20 bytes)
```

**Raw Socket with AF_PACKET** gives us frames starting from the Ethernet header,
which is more low-level than `AF_INET` (which would start from the IP header).

---

## Sample Output

```
╔══════════════════════════════════════════════════════════════╗
║          🔬  NETWORK PACKET SNIFFER  v1.0                    ║
╚══════════════════════════════════════════════════════════════╝

14:32:01.421 [ TCP ] 192.168.1.5:52341  →  142.250.80.46:443  [SYN]  seq=0 win=64240 ttl=64
14:32:01.450 [ TCP ] 142.250.80.46:443  →  192.168.1.5:52341  [SYN ACK]  seq=... win=...
14:32:01.453 [ TCP ] 192.168.1.5:52341  →  142.250.80.46:443  [ACK]
14:32:05.102 [ UDP ] 192.168.1.5:54321  →  8.8.8.8:53  len=45 ttl=64
             [ DNS ] Query  →  google.com  type=A
14:32:05.155 [ UDP ] 8.8.8.8:53         →  192.168.1.5:54321  len=61 ttl=57
             [ DNS ] Answer ←  google.com  type=A  →  142.250.80.46
```

---

## Limitations & Possible Extensions

This sniffer has some intentional simplifications for clarity. For a more advanced
version, you could add **HTTPS/TLS decryption** (requires capturing the session keys),
**PCAP file saving** (write packets in Wireshark-compatible format), a **real-time
graph** of packets per second, or **ARP poisoning detection** (alert when the ARP
table changes unexpectedly). You could also support **IPv6** by handling EtherType
0x86DD.

---

## References

- RFC 791 — Internet Protocol (IP)  
- RFC 793 — Transmission Control Protocol (TCP)  
- RFC 768 — User Datagram Protocol (UDP)  
- RFC 1035 — Domain Names (DNS)  
- RFC 2616 — HTTP/1.1  
- Python `struct` module documentation: https://docs.python.org/3/library/struct.html
