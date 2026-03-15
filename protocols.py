"""
protocols.py — Layer-by-layer packet parsers
=============================================
Each function takes raw bytes and returns a clean Python dict
(or None if parsing fails).  Reading these functions teaches
you exactly how each protocol header is laid out in memory.

KEY TOOL: struct.unpack()
  The 'struct' module interprets raw bytes as C-style data.
  Format string characters you'll see below:
    !  = network byte order (big-endian)  — ALWAYS use this for packets
    B  = unsigned char  (1 byte)
    H  = unsigned short (2 bytes)
    I  = unsigned int   (4 bytes)
    4s = 4-byte string  (used for IP addresses)
"""

import struct
import socket

# EtherType constants (what's inside the Ethernet frame)
IPV4 = 0x0800
ARP  = 0x0806
IPV6 = 0x86DD


# ═══════════════════════════════════════════════════════════
# LAYER 2 — ETHERNET FRAME
# ═══════════════════════════════════════════════════════════
# Frame layout (14 bytes total header):
#
#  0        5        11      13      14 ...
#  ┌────────┬────────┬───────┬───────────────┐
#  │Dst MAC │Src MAC │EthTyp │   Payload     │
#  │ 6 bytes│ 6 bytes│ 2 B   │  (variable)   │
#  └────────┴────────┴───────┴───────────────┘

ETHERNET_HEADER_LEN = 14

def parse_ethernet(raw):
    if len(raw) < ETHERNET_HEADER_LEN:
        return None

    # Unpack 6 bytes (dst MAC) + 6 bytes (src MAC) + 2 bytes (EtherType)
    dst_mac, src_mac, ethertype = struct.unpack("!6s6sH", raw[:ETHERNET_HEADER_LEN])

    return {
        "dst_mac"  : format_mac(dst_mac),
        "src_mac"  : format_mac(src_mac),
        "ethertype": ethertype,
        "payload"  : raw[ETHERNET_HEADER_LEN:]   # Everything after the header
    }

def format_mac(mac_bytes):
    """Convert 6 raw bytes into human-readable AA:BB:CC:DD:EE:FF format."""
    return ":".join(f"{b:02X}" for b in mac_bytes)


# ═══════════════════════════════════════════════════════════
# LAYER 3 — IPv4 PACKET
# ═══════════════════════════════════════════════════════════
# Header layout (minimum 20 bytes):
#
#  Bits:  0      3 4     7 8           15 16                31
#         ┌──────┬────────┬──────────────┬───────────────────┐
#  Byte 0:│ Ver  │  IHL   │     DSCP     │   Total Length    │
#         ├──────┴────────┴──────────────┴───────────────────┤
#  Byte 4:│  Identification               │Flags│Frag Offset │
#         ├───────────────────────────────┼─────┴────────────┤
#  Byte 8:│       TTL        │  Protocol  │  Header Checksum │
#         ├──────────────────┴────────────┴──────────────────┤
#  Byte12:│                  Source IP (4 bytes)             │
#         ├───────────────────────────────────────────────────┤
#  Byte16:│               Destination IP (4 bytes)           │
#         └───────────────────────────────────────────────────┘
#  Bytes 20+: Options (if IHL > 5) then payload

def parse_ip(raw):
    if len(raw) < 20:
        return None

    # Unpack the first 20 bytes of the IP header
    # B=ver+IHL, B=DSCP, H=length, H=id, H=flags+frag,
    # B=TTL, B=protocol, H=checksum, 4s=src_ip, 4s=dst_ip
    (ver_ihl, dscp, total_len, pkt_id,
     flags_frag, ttl, protocol, checksum,
     src_ip, dst_ip) = struct.unpack("!BBHHHBBH4s4s", raw[:20])

    # Version is stored in the upper 4 bits, IHL in the lower 4 bits
    version = ver_ihl >> 4
    ihl     = ver_ihl & 0x0F   # IHL = Internet Header Length (in 32-bit words)

    # IHL * 4 gives the header size in bytes.
    # E.g. IHL=5 → 5×4=20 bytes (no Options field)
    header_len = ihl * 4

    return {
        "version"   : version,
        "ihl"       : ihl,
        "ttl"       : ttl,
        "protocol"  : protocol,   # 6=TCP, 17=UDP, 1=ICMP
        "src"       : socket.inet_ntoa(src_ip),   # bytes → "x.x.x.x"
        "dst"       : socket.inet_ntoa(dst_ip),
        "length"    : total_len,
        "payload"   : raw[header_len:]            # Starts right after IP header
    }


# ═══════════════════════════════════════════════════════════
# LAYER 4 — TCP SEGMENT
# ═══════════════════════════════════════════════════════════
# Header layout (minimum 20 bytes):
#
#  ┌─────────────────┬────────────────────┐
#  │  Source Port    │  Destination Port  │  2+2 bytes
#  ├─────────────────┴────────────────────┤
#  │           Sequence Number            │  4 bytes
#  ├──────────────────────────────────────┤
#  │         Acknowledgment Number        │  4 bytes
#  ├────────┬─────┬──┬──┬──┬──┬──┬───────┤
#  │DataOff │Rsvd │U │A │P │R │S │ Window│  1+1+2 bytes
#  ├────────┴─────┴──┴──┴──┴──┴──┴───────┤
#  │  Checksum  │  Urgent Pointer         │  2+2 bytes
#  └────────────────────────────────────-─┘
#  Options (if data offset > 5) → then Payload

def parse_tcp(raw):
    if len(raw) < 20:
        return None

    (src_port, dst_port, seq, ack,
     offset_flags, window, checksum, urgent) = struct.unpack("!HHIIHHHH", raw[:20])

    # Data offset is upper 4 bits; lower 12 bits = control flags
    data_offset = (offset_flags >> 12) * 4   # in bytes

    # Extract TCP control flags from the lower byte
    flags = offset_flags & 0x1FF
    flag_map = {
        "URG": bool(flags & 0x020),
        "ACK": bool(flags & 0x010),
        "PSH": bool(flags & 0x008),
        "RST": bool(flags & 0x004),
        "SYN": bool(flags & 0x002),
        "FIN": bool(flags & 0x001),
    }
    # Build a short flag string like "SYN ACK" for display
    active_flags = " ".join(k for k, v in flag_map.items() if v) or "NONE"

    return {
        "src_port"  : src_port,
        "dst_port"  : dst_port,
        "seq"       : seq,
        "ack"       : ack,
        "flags"     : active_flags,
        "window"    : window,
        "payload"   : raw[data_offset:]
    }


# ═══════════════════════════════════════════════════════════
# LAYER 4 — UDP DATAGRAM
# ═══════════════════════════════════════════════════════════
# Much simpler than TCP — just 8 bytes of header:
#
#  ┌─────────────────┬────────────────────┐
#  │  Source Port    │  Destination Port  │  2+2 bytes
#  ├─────────────────┼────────────────────┤
#  │     Length      │     Checksum       │  2+2 bytes
#  └─────────────────┴────────────────────┘
#  Then the payload

UDP_HEADER_LEN = 8

def parse_udp(raw):
    if len(raw) < UDP_HEADER_LEN:
        return None

    src_port, dst_port, length, checksum = struct.unpack("!HHHH", raw[:UDP_HEADER_LEN])

    return {
        "src_port" : src_port,
        "dst_port" : dst_port,
        "length"   : length,
        "payload"  : raw[UDP_HEADER_LEN:]
    }


# ═══════════════════════════════════════════════════════════
# LAYER 7 — DNS (RFC 1035)
# ═══════════════════════════════════════════════════════════
# DNS runs over UDP port 53 (usually).
#
# Header (12 bytes):
#  ┌──────────────┬───────────────────────────────────────────┐
#  │ Transaction  │QR│Opcode│AA│TC│RD│RA│Z│AD│CD│  RCODE     │
#  │     ID       │                  FLAGS                     │
#  ├──────────────┴───────────────────────────────────────────┤
#  │ QDCOUNT (questions)  │ ANCOUNT (answers)                 │
#  ├──────────────────────┼───────────────────────────────────┤
#  │ NSCOUNT (authority)  │ ARCOUNT (additional)              │
#  └──────────────────────┴───────────────────────────────────┘

def parse_dns(raw):
    if len(raw) < 12:
        return None

    try:
        (txn_id, flags, qdcount,
         ancount, nscount, arcount) = struct.unpack("!HHHHHH", raw[:12])

        # QR bit: 0 = Query, 1 = Response
        qr = (flags >> 15) & 0x1

        questions = []
        offset = 12   # Start reading after the 12-byte header

        # Parse each question entry
        for _ in range(qdcount):
            name, offset = _decode_dns_name(raw, offset)
            if offset + 4 > len(raw):
                break
            qtype, qclass = struct.unpack("!HH", raw[offset:offset+4])
            offset += 4
            questions.append({
                "name" : name,
                "type" : _dns_type_name(qtype),
                "class": qclass
            })

        answers = []
        # Parse each answer entry (present only in DNS responses)
        for _ in range(ancount):
            if offset >= len(raw):
                break
            name, offset = _decode_dns_name(raw, offset)
            if offset + 10 > len(raw):
                break
            rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", raw[offset:offset+10])
            offset += 10
            rdata = _parse_rdata(raw, offset, rtype, rdlength)
            offset += rdlength
            answers.append({
                "name" : name,
                "type" : _dns_type_name(rtype),
                "data" : rdata
            })

        return {
            "id"       : txn_id,
            "qr"       : "Response" if qr else "Query",
            "questions": questions,
            "answers"  : answers
        }
    except Exception:
        return None


def _decode_dns_name(raw, offset):
    """
    DNS uses a compressed name format.  Each label is preceded by its
    length byte.  A zero byte terminates the name.
    A byte starting with 0xC0 is a pointer (compression) that
    redirects to another position in the packet — very clever!
    """
    labels = []
    visited = set()

    while offset < len(raw):
        length = raw[offset]

        if length == 0:             # End of name
            offset += 1
            break

        if (length & 0xC0) == 0xC0:  # Compression pointer
            if offset + 1 >= len(raw):
                break
            ptr = ((length & 0x3F) << 8) | raw[offset + 1]
            offset += 2
            if ptr in visited:      # Prevent infinite loops
                break
            visited.add(ptr)
            sub_name, _ = _decode_dns_name(raw, ptr)
            labels.append(sub_name)
            return ".".join(labels), offset

        offset += 1
        labels.append(raw[offset:offset + length].decode("utf-8", errors="replace"))
        offset += length

    return ".".join(labels), offset


def _parse_rdata(raw, offset, rtype, rdlength):
    """Parse the resource data based on record type."""
    if rtype == 1 and rdlength == 4:   # A record = IPv4 address
        return socket.inet_ntoa(raw[offset:offset+4])
    elif rtype == 28 and rdlength == 16:  # AAAA = IPv6 address
        return socket.inet_ntop(socket.AF_INET6, raw[offset:offset+16])
    elif rtype in (2, 5, 12):  # NS, CNAME, PTR — all contain domain names
        name, _ = _decode_dns_name(raw, offset)
        return name
    else:
        return f"<{rdlength} bytes>"

def _dns_type_name(qtype):
    types = {1:"A", 2:"NS", 5:"CNAME", 12:"PTR", 15:"MX", 16:"TXT", 28:"AAAA", 255:"ANY"}
    return types.get(qtype, str(qtype))


# ═══════════════════════════════════════════════════════════
# LAYER 7 — HTTP (very simple, text-based protocol)
# ═══════════════════════════════════════════════════════════
# HTTP/1.x is a plain text protocol, so no struct unpacking needed.
# Format:
#   REQUEST:  METHOD path HTTP/version\r\n  HEADERS\r\n\r\n  [body]
#   RESPONSE: HTTP/version status msg\r\n   HEADERS\r\n\r\n  [body]

def parse_http(payload):
    if not payload:
        return None
    try:
        text = payload.decode("utf-8", errors="replace")
        if not text.strip():
            return None

        lines  = text.split("\r\n")
        first  = lines[0]
        result = {"raw_first_line": first, "headers": {}}

        # Detect if this is a Request or a Response
        if first.startswith("HTTP/"):
            parts = first.split(" ", 2)
            result["type"]    = "Response"
            result["version"] = parts[0]
            result["status"]  = parts[1] if len(parts) > 1 else "?"
            result["reason"]  = parts[2] if len(parts) > 2 else ""

        elif any(first.startswith(m) for m in
                 ("GET","POST","PUT","DELETE","HEAD","OPTIONS","PATCH","CONNECT")):
            parts = first.split(" ", 2)
            result["type"]    = "Request"
            result["method"]  = parts[0]
            result["path"]    = parts[1] if len(parts) > 1 else "/"
            result["version"] = parts[2] if len(parts) > 2 else "HTTP/1.x"

        else:
            return None   # Not recognisable as HTTP

        # Parse headers (Key: Value pairs between first line and blank line)
        for line in lines[1:]:
            if line == "":
                break
            if ":" in line:
                k, v = line.split(":", 1)
                result["headers"][k.strip()] = v.strip()

        return result

    except Exception:
        return None
