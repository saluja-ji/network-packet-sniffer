"""
display.py — Colored Terminal Output
=====================================
Uses ANSI escape codes to color-code different protocol layers.
The color scheme follows a logical rule:
  - CYAN    → TCP (connection-oriented, "cool and reliable")
  - YELLOW  → UDP (lightweight, fast, "warm and breezy")
  - GREEN   → DNS (name resolution, "go find it")
  - MAGENTA → HTTP (application data, "rich content")
  - RED     → Errors
  - WHITE   → Banner / headers

ANSI escape code format:  \033[<code>m
  0 = reset, 1 = bold, 3 = italic
  30-37 = foreground colors, 40-47 = background colors
  90-97 = bright/intense foreground colors
"""

from datetime import datetime


class Colors:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    DIM     = "\033[2m"
    ITALIC  = "\033[3m"

    # Standard colors
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    BLUE    = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    GRAY    = "\033[90m"

    # Backgrounds (used for protocol badges)
    BG_CYAN    = "\033[46m"
    BG_YELLOW  = "\033[43m"
    BG_GREEN   = "\033[42m"
    BG_MAGENTA = "\033[45m"
    BG_RED     = "\033[41m"
    BG_BLUE    = "\033[44m"


C = Colors  # Shorthand alias

def _ts():
    """Return a dim gray timestamp for log lines."""
    return f"{C.GRAY}{datetime.now().strftime('%H:%M:%S.%f')[:-3]}{C.RESET}"

def _badge(text, fg, bg):
    """Create a colored protocol badge like  [ TCP ] ."""
    return f"{C.BOLD}{bg}{fg} {text} {C.RESET}"


class Display:

    @staticmethod
    def banner():
        print(f"""
{C.CYAN}{C.BOLD}
╔══════════════════════════════════════════════════════════════╗
║          🔬  NETWORK PACKET SNIFFER  v1.0                    ║
║          Minor Project — Computer Networks                   ║
║          Python Raw Sockets | TCP · UDP · DNS · HTTP         ║
╚══════════════════════════════════════════════════════════════╝
{C.RESET}""")

    @staticmethod
    def info(msg):
        print(f"  {C.BLUE}ℹ  {C.RESET}{msg}")

    @staticmethod
    def error(msg):
        print(f"  {C.RED}✖  ERROR: {msg}{C.RESET}")

    # ── TCP Packet ─────────────────────────────────────────
    @staticmethod
    def tcp_packet(ip, tcp):
        badge = _badge("TCP", "\033[30m", C.BG_CYAN)   # black text on cyan
        flags = f"{C.CYAN}[{tcp['flags']}]{C.RESET}"
        print(
            f"{_ts()} {badge} "
            f"{C.CYAN}{ip['src']}:{tcp['src_port']}{C.RESET}"
            f"  →  "
            f"{C.CYAN}{ip['dst']}:{tcp['dst_port']}{C.RESET}"
            f"  {flags}"
            f"  {C.DIM}seq={tcp['seq']} win={tcp['window']} ttl={ip['ttl']}{C.RESET}"
        )

    # ── UDP Packet ─────────────────────────────────────────
    @staticmethod
    def udp_packet(ip, udp):
        badge = _badge("UDP", "\033[30m", C.BG_YELLOW)
        print(
            f"{_ts()} {badge} "
            f"{C.YELLOW}{ip['src']}:{udp['src_port']}{C.RESET}"
            f"  →  "
            f"{C.YELLOW}{ip['dst']}:{udp['dst_port']}{C.RESET}"
            f"  {C.DIM}len={udp['length']} ttl={ip['ttl']}{C.RESET}"
        )

    # ── DNS Packet ─────────────────────────────────────────
    @staticmethod
    def dns_packet(dns):
        badge = _badge("DNS", "\033[30m", C.BG_GREEN)
        qr    = dns["qr"]

        # Show questions
        for q in dns["questions"]:
            arrow = "→" if qr == "Query" else "←"
            print(
                f"  {'':3} {badge} "
                f"{C.GREEN}{qr}{C.RESET} {arrow} "
                f"{C.BOLD}{q['name']}{C.RESET} "
                f"{C.DIM}type={q['type']}{C.RESET}"
            )

        # Show answers (only in responses)
        for a in dns["answers"]:
            print(
                f"  {'':3} {badge} "
                f"{C.GREEN}Answer{C.RESET}  ← "
                f"{C.BOLD}{a['name']}{C.RESET} "
                f"{C.DIM}type={a['type']}{C.RESET} "
                f"{C.GREEN}→ {a['data']}{C.RESET}"
            )

    # ── HTTP Packet ────────────────────────────────────────
    @staticmethod
    def http_packet(http, verbose=False):
        badge = _badge("HTTP", "\033[30m", C.BG_MAGENTA)
        ptype = http.get("type", "?")

        if ptype == "Request":
            method_color = C.RED if http["method"] == "POST" else C.MAGENTA
            print(
                f"  {'':3} {badge} "
                f"{method_color}{C.BOLD}{http['method']}{C.RESET} "
                f"{C.MAGENTA}{http.get('path','/')}{C.RESET} "
                f"{C.DIM}{http.get('version','')}{C.RESET}"
            )
            host = http["headers"].get("Host", "")
            if host:
                print(f"  {'':11} {C.DIM}Host: {C.RESET}{C.MAGENTA}{host}{C.RESET}")

        elif ptype == "Response":
            code = http.get("status", "?")
            # Color code HTTP status: 2xx green, 3xx yellow, 4xx/5xx red
            code_color = (C.GREEN  if code.startswith("2") else
                          C.YELLOW if code.startswith("3") else C.RED)
            print(
                f"  {'':3} {badge} "
                f"{code_color}{C.BOLD}{code} {http.get('reason','')}{C.RESET} "
                f"{C.DIM}{http.get('version','')}{C.RESET}"
            )
            ct = http["headers"].get("Content-Type", "")
            if ct:
                print(f"  {'':11} {C.DIM}Content-Type: {C.RESET}{C.MAGENTA}{ct}{C.RESET}")

        if verbose and http.get("headers"):
            for k, v in http["headers"].items():
                print(f"  {'':12} {C.DIM}  {k}: {v}{C.RESET}")

    # ── Summary Table (shown on Ctrl+C) ───────────────────
    @staticmethod
    def summary(stats, elapsed):
        print(f"\n{C.WHITE}{C.BOLD}")
        print("╔══════════════════════════════════════╗")
        print("║           CAPTURE SUMMARY            ║")
        print("╠══════════════════════════════════════╣")
        print(f"║  Duration   : {elapsed:>6.1f} seconds          ║")
        print(f"║  Total pkts : {stats['total']:>6}                 ║")
        print(f"║  TCP        : {stats['tcp']:>6}                 ║")
        print(f"║  UDP        : {stats['udp']:>6}                 ║")
        print(f"║  DNS        : {stats['dns']:>6}                 ║")
        print(f"║  HTTP       : {stats['http']:>6}                 ║")
        pps = stats["total"] / elapsed if elapsed > 0 else 0
        print(f"║  Pkts/sec   : {pps:>6.1f}                 ║")
        print("╚══════════════════════════════════════╝")
        print(C.RESET)
