#!/usr/bin/env python3
"""
Real-Engine DPI Evaluation over Generated TCP, UDP & HTTP PCAPs (SECRYPT 2027):
  - Pure-Python RFC-compliant PCAP / Ethernet / IPv4 / TCP (3-way handshake + PSH/ACK) & UDP writer
  - Three carriers per profile: bare TCP and bare UDP to neutral port 44333, and an HTTP/1.1 POST
    form field (text=<frame>) to port 80 with a server 200 OK response (text-bearing cover transport)
  - Executes REAL Suricata 8.0.8 with the full ET Open ruleset (53k rules) PLUS six custom PCRE rules,
    reporting ET Open and custom alerts separately, with an ET Open positive control (SID 2029232)
  - Executes REAL nDPI 6.0.0 (`ndpiReader -i <pcap>`) on all carriers
  - Evaluates Wu et al. (USENIX Security 2023) GFW TCP first-data-packet filter
  - Evaluates external 234,454-word English dictionary check (F4) & UDP/IPv4 1,472 B MTU limit
  - Includes Bucket-Padded (B=64) modes alongside unpadded modes across 18 profiles (36,000 frames)
"""

from __future__ import annotations

import concurrent.futures
import gzip
import hashlib
import json
import math
import os
import random
import shutil
import socket
import struct
import subprocess
import tarfile
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path

from crypto_core import aead_chacha20_poly1305_seal
from lexical_codecs import (
    AsciiArmorAEAD,
    Bip39LexicalAEAD,
    BitPackedBase256AEAD,
    DistMatchedArithmeticAEAD,
    DistMatchedHuffmanAEAD,
    FF1LexicalCipher,
    ModularLexicalAEAD,
    StandardBase256AEAD,
    load_lexicon_bundle,
)

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
RESULTS_DIR = BASE_DIR / "results"
PCAP_DIR = RESULTS_DIR / "pcaps"
PCAP_DIR.mkdir(parents=True, exist_ok=True)
ET_OPEN_DIR = RESULTS_DIR / "et_open"
ET_OPEN_URL = "https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz"
SURICATA_YAML_CANDIDATES = [
    os.environ.get("SURICATA_YAML", ""),
    "/opt/homebrew/etc/suricata/suricata.yaml",
    "/usr/local/etc/suricata/suricata.yaml",
    "/etc/suricata/suricata.yaml",
]

# Client inside HOME_NET, server in TEST-NET-2 (EXTERNAL_NET), so ET Open $HOME_NET -> $EXTERNAL_NET rules apply
CLIENT_IP = socket.inet_aton("10.0.1.10")
SERVER_IP = socket.inet_aton("198.51.100.20")

HTTP_UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15"
HTTP_RESPONSE = (
    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n"
    b'{"ok":true}'
)


def http_post_form(frame: bytes, user_agent: str = HTTP_UA) -> bytes:
    """Wraps a frame as an urlencoded chat-message form field inside an HTTP/1.1 POST."""
    body = b"text=" + urllib.parse.quote_plus(frame).encode("ascii")
    head = (
        "POST /api/v1/messages HTTP/1.1\r\n"
        "Host: chat.example.org\r\n"
        f"User-Agent: {user_agent}\r\n"
        "Accept: application/json\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii")
    return head + body


# ==============================================================================
# Pure-Python PCAP / Ethernet / IPv4 / TCP / UDP Packet Writer (Valid Checksums)
# ==============================================================================

def _inet_checksum(data: bytes) -> int:
    if len(data) & 1:
        data += b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) | data[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def _ipv4_header(src_ip: bytes, dst_ip: bytes, proto: int, payload_len: int, ip_id: int) -> bytes:
    total_len = 20 + payload_len
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, ip_id & 0xFFFF, 0x4000, 64, proto, 0, src_ip, dst_ip)
    csum = _inet_checksum(hdr)
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, ip_id & 0xFFFF, 0x4000, 64, proto, csum, src_ip, dst_ip)


# macOS-style SYN options (MSS 1460, WS 6, TS, SACK-permitted); an option-less SYN matches nDPI's zmap scanner fingerprint
_SYN_OPTIONS = (
    b"\x02\x04\x05\xb4" b"\x01" b"\x03\x03\x06" b"\x01\x01" b"\x08\x0a" + struct.pack("!II", 0x1A2B3C4D, 0) + b"\x04\x02" b"\x00\x00"
)


def _tcp_segment(src_ip: bytes, dst_ip: bytes, sport: int, dport: int, seq: int, ack: int, flags: int, payload: bytes) -> bytes:
    opts = _SYN_OPTIONS if flags & 0x02 else b""
    off = ((20 + len(opts)) // 4) << 4
    fields = (sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, off, flags, 65535)
    hdr_no_csum = struct.pack("!HHIIBBHHH", *fields, 0, 0) + opts
    pseudo = struct.pack("!4s4sBBH", src_ip, dst_ip, 0, 6, len(hdr_no_csum) + len(payload))
    csum = _inet_checksum(pseudo + hdr_no_csum + payload)
    return struct.pack("!HHIIBBHHH", *fields, csum, 0) + opts + payload


def _udp_datagram(src_ip: bytes, dst_ip: bytes, sport: int, dport: int, payload: bytes) -> bytes:
    udp_len = 8 + len(payload)
    hdr_no_csum = struct.pack("!HHHH", sport, dport, udp_len, 0)
    pseudo = struct.pack("!4s4sBBH", src_ip, dst_ip, 0, 17, udp_len)
    csum = _inet_checksum(pseudo + hdr_no_csum + payload) or 0xFFFF
    return struct.pack("!HHHH", sport, dport, udp_len, csum) + payload


def _eth_frame(ip_pkt: bytes, reverse: bool = False) -> bytes:
    mac_c = b"\x02\x00\x00\x00\x00\x01"
    mac_s = b"\x02\x00\x00\x00\x00\x02"
    dst, src = (mac_c, mac_s) if reverse else (mac_s, mac_c)
    return dst + src + b"\x08\x00" + ip_pkt


def write_tcp_flows_pcap(path: Path, payloads: list[bytes], dport: int = 8080, response: bytes = b"") -> None:
    """Writes each payload as a complete TCP flow (SYN -> SYN/ACK -> ACK -> PSH/ACK data [-> server response] -> FIN/ACK)."""
    src_ip = CLIENT_IP
    dst_ip = SERVER_IP
    with path.open("wb") as f:
        # Global PCAP header (little-endian, snaplen 65535, Ethernet=1)
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        ts_sec = 1796900000
        ts_usec = 0
        ip_id = 1

        def write_pkt(raw: bytes) -> None:
            nonlocal ts_sec, ts_usec
            ts_usec += 1000
            if ts_usec >= 1_000_000:
                ts_sec += 1
                ts_usec -= 1_000_000
            f.write(struct.pack("<IIII", ts_sec, ts_usec, len(raw), len(raw)))
            f.write(raw)

        for idx, pl in enumerate(payloads):
            sport = 50000 + (idx % 10000)
            c_seq = 1000 + idx * 10000
            s_seq = 500000 + idx * 10000
            # SYN
            seg = _tcp_segment(src_ip, dst_ip, sport, dport, c_seq, 0, 0x02, b"")
            write_pkt(_eth_frame(_ipv4_header(src_ip, dst_ip, 6, len(seg), ip_id) + seg, False)); ip_id += 1
            # SYN/ACK
            seg = _tcp_segment(dst_ip, src_ip, dport, sport, s_seq, c_seq + 1, 0x12, b"")
            write_pkt(_eth_frame(_ipv4_header(dst_ip, src_ip, 6, len(seg), ip_id) + seg, True)); ip_id += 1
            # ACK
            seg = _tcp_segment(src_ip, dst_ip, sport, dport, c_seq + 1, s_seq + 1, 0x10, b"")
            write_pkt(_eth_frame(_ipv4_header(src_ip, dst_ip, 6, len(seg), ip_id) + seg, False)); ip_id += 1
            # PSH/ACK carrying payload (chunked <= 1460 B MSS for realistic TCP segmentation)
            offset = 0
            while offset < len(pl):
                chunk = pl[offset : offset + 1460]
                seg = _tcp_segment(src_ip, dst_ip, sport, dport, c_seq + 1 + offset, s_seq + 1, 0x18, chunk)
                write_pkt(_eth_frame(_ipv4_header(src_ip, dst_ip, 6, len(seg), ip_id) + seg, False)); ip_id += 1
                offset += len(chunk)
            # Server ACK (+ optional application response, ACKed by client) + Client FIN/ACK
            seg = _tcp_segment(dst_ip, src_ip, dport, sport, s_seq + 1, c_seq + 1 + len(pl), 0x10, b"")
            write_pkt(_eth_frame(_ipv4_header(dst_ip, src_ip, 6, len(seg), ip_id) + seg, True)); ip_id += 1
            if response:
                seg = _tcp_segment(dst_ip, src_ip, dport, sport, s_seq + 1, c_seq + 1 + len(pl), 0x18, response)
                write_pkt(_eth_frame(_ipv4_header(dst_ip, src_ip, 6, len(seg), ip_id) + seg, True)); ip_id += 1
            s_end = s_seq + 1 + len(response)
            seg = _tcp_segment(src_ip, dst_ip, sport, dport, c_seq + 1 + len(pl), s_end, 0x11, b"")
            write_pkt(_eth_frame(_ipv4_header(src_ip, dst_ip, 6, len(seg), ip_id) + seg, False)); ip_id += 1
            if response:
                seg = _tcp_segment(dst_ip, src_ip, dport, sport, s_end, c_seq + 2 + len(pl), 0x11, b"")
                write_pkt(_eth_frame(_ipv4_header(dst_ip, src_ip, 6, len(seg), ip_id) + seg, True)); ip_id += 1
                seg = _tcp_segment(src_ip, dst_ip, sport, dport, c_seq + 2 + len(pl), s_end + 1, 0x10, b"")
                write_pkt(_eth_frame(_ipv4_header(src_ip, dst_ip, 6, len(seg), ip_id) + seg, False)); ip_id += 1


def write_udp_flows_pcap(path: Path, payloads: list[bytes], dport: int = 44333) -> None:
    """Writes payloads as unidirectional UDP/IPv4 datagrams on neutral port 44333."""
    src_ip = CLIENT_IP
    dst_ip = SERVER_IP
    with path.open("wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        ts_sec = 1796910000
        ts_usec = 0
        for idx, pl in enumerate(payloads):
            ts_usec += 1000
            if ts_usec >= 1_000_000:
                ts_sec += 1
                ts_usec -= 1_000_000
            sport = 50000 + (idx % 10000)
            udp = _udp_datagram(src_ip, dst_ip, sport, dport, pl[:65000])
            ip = _ipv4_header(src_ip, dst_ip, 17, len(udp), idx + 1)
            raw = _eth_frame(ip + udp, False)
            f.write(struct.pack("<IIII", ts_sec, ts_usec, len(raw), len(raw)))
            f.write(raw)


# ==============================================================================
# Stateless GFW (Wu et al., USENIX '23), F1-F4, Real Suricata 8.0.8 & nDPI 6.0.0
# ==============================================================================

WATCHLIST = {"cmdalert", "cmdabort", "cmdreboot", "statfault", "valflush", "valbypass"}


def byte_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def gfw_tcp_first_payload_blocked(payload: bytes) -> tuple[bool, str]:
    """
    Wu et al. (USENIX Security 2023) GFW passive fully-encrypted traffic filter on TCP first data packet.
    Returns (blocked, exemption_reason).
    Ex1: average bit popcount <= 3.4 or >= 4.6
    Ex2: first 6 bytes printable ASCII [0x20, 0x7e]
    Ex3: > 50% printable ASCII bytes
    Ex4: contiguous run of > 20 printable ASCII bytes
    Ex5: TLS (0x16 0x03 0x01..0x03) or HTTP verb header
    """
    if not payload:
        return False, "empty"
    avg_pop = sum(b.bit_count() for b in payload) / len(payload)
    if avg_pop <= 3.4 or avg_pop >= 4.6:
        return False, "Ex1"
    if len(payload) >= 6 and all(0x20 <= b <= 0x7E for b in payload[:6]):
        return False, "Ex2"
    n_print = sum(1 for b in payload if 0x20 <= b <= 0x7E)
    if n_print / len(payload) > 0.50:
        return False, "Ex3"
    run = 0
    for b in payload:
        if 0x20 <= b <= 0x7E:
            run += 1
            if run > 20:
                return False, "Ex4"
        else:
            run = 0
    if (len(payload) >= 3 and payload[0] == 0x16 and payload[1] == 0x03 and payload[2] in (1, 2, 3)) or payload.startswith(
        (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"HTTP/")
    ):
        return False, "Ex5"
    return True, "blocked"


CUSTOM_SIDS = range(900001, 900007)


def ensure_et_open() -> tuple[Path, str]:
    """Fetches (once) and extracts the ET Open ruleset; returns (rules dir, tarball SHA-256)."""
    tarball = ET_OPEN_DIR / "emerging.rules.tar.gz"
    rules_dir = ET_OPEN_DIR / "rules"
    ET_OPEN_DIR.mkdir(parents=True, exist_ok=True)
    if not tarball.exists():
        print(f"Downloading ET Open ruleset from {ET_OPEN_URL} ...")
        urllib.request.urlretrieve(ET_OPEN_URL, tarball)
    if not rules_dir.exists():
        with tarfile.open(tarball, "r:gz") as tf:
            if hasattr(tarfile, "data_filter"):
                tf.extractall(ET_OPEN_DIR, filter="data")
            else:
                tf.extractall(ET_OPEN_DIR)
    return rules_dir, hashlib.sha256(tarball.read_bytes()).hexdigest()


def build_combined_rules(et_rules_dir: Path, custom_rules: Path) -> tuple[Path, int]:
    """Concatenates every ET Open *.rules file with the custom rules into one -S file."""
    combined = ET_OPEN_DIR / "combined_et_open_plus_custom.rules"
    n_rules = 0
    with combined.open("w", encoding="utf-8") as out:
        for rf in sorted(et_rules_dir.glob("*.rules")):
            for line in rf.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith(("alert", "drop", "pass", "reject")):
                    out.write(line + "\n")
                    n_rules += 1
        for line in custom_rules.read_text(encoding="ascii").splitlines():
            if line.strip():
                out.write(line + "\n")
                n_rules += 1
    return combined, n_rules


def find_suricata_yaml() -> Path:
    for c in SURICATA_YAML_CANDIDATES:
        if c and Path(c).exists():
            return Path(c)
    raise FileNotFoundError("suricata.yaml not found; set SURICATA_YAML")


def run_suricata_on_pcap(pcap_path: Path, rules_path: Path, conf_path: Path, classification: Path) -> dict:
    """Runs Suricata in offline mode; splits alerted flows into custom rules (SIDs 900001-900006) and ET Open."""
    with tempfile.TemporaryDirectory(prefix="suri_") as tmp:
        cmd = [
            "suricata",
            "-c", str(conf_path),
            "-S", str(rules_path),
            "-l", tmp,
            "-k", "none",
            "--set", f"classification-file={classification}",
            "-r", str(pcap_path),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        by_sid: dict[int, int] = {}
        msgs: dict[int, str] = {}
        flows_et: set[tuple] = set()
        flows_custom: set[tuple] = set()
        total_alerts = 0
        for eve_path in Path(tmp).glob("eve*.json"):
            with eve_path.open("r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    if '"alert"' not in line:
                        continue
                    try:
                        ev = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if ev.get("event_type") != "alert":
                        continue
                    sid = int(ev.get("alert", {}).get("signature_id", 0))
                    by_sid[sid] = by_sid.get(sid, 0) + 1
                    msgs[sid] = ev.get("alert", {}).get("signature", "")
                    flow_key = (ev.get("src_port"), ev.get("dest_port"), ev.get("proto"))
                    (flows_custom if sid in CUSTOM_SIDS else flows_et).add(flow_key)
                    total_alerts += 1
        return {
            "returncode": proc.returncode,
            "total_alerts": total_alerts,
            "flows_alerted_et_open": len(flows_et),
            "flows_alerted_custom": len(flows_custom),
            "alerts_by_sid": {str(k): v for k, v in sorted(by_sid.items())},
            "signatures": {str(k): v for k, v in sorted(msgs.items())},
            "stderr_tail": proc.stderr[-400:] if proc.returncode else "",
        }


def run_ndpi_on_pcap(pcap_path: Path) -> dict:
    cmd = ["ndpiReader", "-i", str(pcap_path)]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    out = proc.stdout + "\n" + proc.stderr
    detected_protos: dict[str, int] = {}
    risk_counts: dict[str, int] = {}
    in_proto = False
    in_risk = False
    for line in out.splitlines():
        s = line.strip()
        if s.startswith("Detected protocols:"):
            in_proto = True
            in_risk = False
            continue
        if s.startswith("Risk stats"):
            try:
                risk_counts["__any__"] = int(s.split("found", 1)[1].split()[0])
            except (IndexError, ValueError):
                pass
            in_risk = True
            in_proto = False
            continue
        if not s or s.startswith(("Protocol statistics:", "Classification confidence:", "nDPI throughput:", "Traffic statistics:")):
            in_proto = False
            in_risk = False
            continue
        if in_proto and "flows:" in s:
            parts = s.split()
            try:
                fl_idx = parts.index("flows:")
                detected_protos[parts[0]] = int(parts[fl_idx + 1])
            except (ValueError, IndexError):
                pass
        if in_risk and "[" in s:
            # e.g., "Susp Entropy                               100 [50.0 %]"
            head = s.split("[", 1)[0].strip()
            parts = head.rsplit(None, 1)
            if len(parts) == 2 and parts[1].isdigit():
                risk_counts[parts[0].strip()] = int(parts[1])
    return {
        "returncode": proc.returncode,
        "detected_protocols": detected_protos,
        "risk_stats": risk_counts,
        "susp_entropy_flows": risk_counts.get("Susp Entropy", 0),
    }


def main() -> None:
    bundle = load_lexicon_bundle()
    v_op = bundle["v_op"]
    v_naive = bundle["v_naive_ab"]
    v_bal = bundle["v_balanced"]
    v_bip = bundle["v_bip39"]
    dm_w = bundle["v_distmatch_words"]
    dm_c = bundle["v_distmatch_counts"]

    with gzip.open(DATA_DIR / "en_dictionary_ascii.txt.gz", "rt", encoding="ascii") as f:
        ext_dict = set(line.strip() for line in f if line.strip())
    with gzip.open(DATA_DIR / "wikitext2_test_tokens.txt.gz", "rt", encoding="ascii") as f:
        test_tokens = f.read().split()

    key = bytes(range(32))
    rng = random.Random(202705)

    # 8 realistic 6-word closed-domain telemetry templates (Regime A = 6w, Regime B = 60w)
    templates = [
        ["cmdalert", "senspres", "stathigh", "valopen", "valflush", "statack"],
        ["cmdsync", "sensvolt", "statnorm", "valhold", "sensbatt", "statack"],
        ["cmdabort", "senstemp", "stathigh", "valclose", "valbypass", "statfault"],
        ["cmdstandby", "sensflow", "statlow", "valhold", "senspres", "statnorm"],
        ["cmdreboot", "sensbatt", "statlow", "valclose", "cmdsync", "statack"],
        ["cmdalert", "sensflow", "stathigh", "valflush", "valbypass", "statfault"],
        ["cmdsync", "senstemp", "statnorm", "valopen", "sensvolt", "statnorm"],
        ["cmdstandby", "senspres", "statlow", "valclose", "sensbatt", "statack"],
    ]

    # Instantiate codecs
    raw_bin = AsciiArmorAEAD(key, v_op, "raw")
    b64 = AsciiArmorAEAD(key, v_op, "base64")
    b32 = AsciiArmorAEAD(key, v_op, "base32")
    hx = AsciiArmorAEAD(key, v_op, "hex")
    mod20_legacy = ModularLexicalAEAD(key, v_op, v_op)  # legacy coupled V_cover = V_op
    mod256 = ModularLexicalAEAD(key, v_op, v_bal)
    std_naive = StandardBase256AEAD(key, v_op, v_naive, bucket_size=0, use_seq=True)
    std_bal = StandardBase256AEAD(key, v_op, v_bal, bucket_size=0, use_seq=True)
    std_bal_pad = StandardBase256AEAD(key, v_op, v_bal, bucket_size=64, use_seq=True)
    bitpack = BitPackedBase256AEAD(key, v_op, v_bal, use_seq=True)
    bip39 = Bip39LexicalAEAD(key, v_op, v_bip, bucket_size=0, use_seq=True)
    dm_huff = DistMatchedHuffmanAEAD(key, v_op, dm_w, dm_c, bucket_size=0, use_seq=True)
    dm_arith = DistMatchedArithmeticAEAD(key, v_op, dm_w, dm_c, bucket_size=0, use_seq=True)
    dm_arith_pad = DistMatchedArithmeticAEAD(key, v_op, dm_w, dm_c, bucket_size=64, use_seq=True)
    ff1 = FF1LexicalCipher(key[:16], v_op, v_bal)

    def utf8_b256(words: list[str], nonce: bytes) -> bytes:
        raw = " ".join(words).encode("ascii")
        ct, tag = aead_chacha20_poly1305_seal(key, nonce, raw, b"UTF8")
        return " ".join(v_bal[b] for b in (nonce + ct + tag)).encode("ascii")

    # Write Suricata config + operational DPI ruleset (neutral port 44333 TCP & UDP)
    rules_path = RESULTS_DIR / "secrypt_dpi.rules"
    rules_path.write_text(
        "\n".join([
            'alert tcp any any -> any 44333 (msg:"TELEMETRY Watchlist Keyword"; pcre:"/\\b(cmdalert|cmdabort|cmdreboot|statfault|valflush|valbypass)\\b/"; sid:900001; rev:1;)',
            'alert tcp any any -> any 44333 (msg:"COVERT Non-Printable Binary Payload"; pcre:"/[\\x00-\\x08\\x0b\\x0c\\x0e-\\x1f\\x7f-\\xff]{4,}/"; sid:900002; rev:1;)',
            'alert tcp any any -> any 44333 (msg:"COVERT Contiguous ASCII Armor Token"; pcre:"/^[A-Za-z0-9+\\/=]{28,}$/"; sid:900003; rev:1;)',
            'alert udp any any -> any 44333 (msg:"UDP TELEMETRY Watchlist Keyword"; pcre:"/\\b(cmdalert|cmdabort|cmdreboot|statfault|valflush|valbypass)\\b/"; sid:900004; rev:1;)',
            'alert udp any any -> any 44333 (msg:"UDP COVERT Non-Printable Binary Payload"; pcre:"/[\\x00-\\x08\\x0b\\x0c\\x0e-\\x1f\\x7f-\\xff]{4,}/"; sid:900005; rev:1;)',
            'alert udp any any -> any 44333 (msg:"UDP COVERT Contiguous ASCII Armor Token"; pcre:"/^[A-Za-z0-9+\\/=]{28,}$/"; sid:900006; rev:1;)',
        ]) + "\n",
        encoding="ascii",
    )
    et_rules_dir, et_sha256 = ensure_et_open()
    combined_rules, n_rules = build_combined_rules(et_rules_dir, rules_path)
    classification = et_rules_dir / "classification.config"
    conf_path = find_suricata_yaml()

    def suricata(pcap: Path) -> dict:
        return run_suricata_on_pcap(pcap, combined_rules, conf_path, classification)

    N_PKTS = 1000

    # ET Open positive control: identical HTTP POST flows, but with a User-Agent that ET Open flags (SID 2029232)
    ctrl_pcap = PCAP_DIR / "positive_control_http_ua_dxd.pcap"
    write_tcp_flows_pcap(ctrl_pcap, [http_post_form(b"hello world", user_agent="DxD")] * 100, dport=80, response=HTTP_RESPONSE)
    ctrl = suricata(ctrl_pcap)
    print(f"ET Open positive control: {ctrl['flows_alerted_et_open']}/100 flows alerted, SIDs {ctrl['alerts_by_sid']}")
    neg_pcap = PCAP_DIR / "negative_control_http_benign.pcap"
    write_tcp_flows_pcap(neg_pcap, [http_post_form(b"hello world")] * 100, dport=80, response=HTTP_RESPONSE)
    neg = suricata(neg_pcap)
    print(f"ET Open benign HTTP control: {neg['flows_alerted_et_open']}/100 flows alerted, SIDs {neg['alerts_by_sid']}")

    all_results: dict = {
        "n_packets_per_profile": N_PKTS,
        "external_dict_size": len(ext_dict),
        "suricata_version": subprocess.check_output(["suricata", "-V"], text=True).strip(),
        "suricata_config": str(conf_path),
        "et_open_url": ET_OPEN_URL,
        "et_open_tarball_sha256": et_sha256,
        "suricata_rules_loaded": n_rules,
        "ndpi_version": "nDPI 6.0.0",
        "client_ip": socket.inet_ntoa(CLIENT_IP),
        "server_ip": socket.inet_ntoa(SERVER_IP),
        "positive_control_http_ua_dxd": {
            "flows": 100,
            "et_open_flows_alerted": ctrl["flows_alerted_et_open"],
            "alerts_by_sid": ctrl["alerts_by_sid"],
            "signatures": ctrl["signatures"],
            "ndpi_risk_stats": run_ndpi_on_pcap(ctrl_pcap)["risk_stats"],
        },
        "negative_control_http_benign": {
            "flows": 100,
            "et_open_flows_alerted": neg["flows_alerted_et_open"],
            "alerts_by_sid": neg["alerts_by_sid"],
            "signatures": neg["signatures"],
            "ndpi_risk_stats": run_ndpi_on_pcap(neg_pcap)["risk_stats"],
        },
        "regimes": {},
    }

    for regime_name, n_tpl in (("regime_a_6w", 1), ("regime_b_60w", 10)):
        print(f"\n=== Evaluating {regime_name} ({N_PKTS} pkts/profile, real Suricata 8.0.8 + nDPI 6.0.0 + GFW + F4) ===")
        msgs = []
        for _ in range(N_PKTS):
            m_words = []
            for _ in range(n_tpl):
                m_words.extend(templates[rng.randrange(len(templates))])
            msgs.append(m_words)

        # Build payloads for each of the 18 profiles
        profiles: list[tuple[str, list[bytes]]] = []

        def gen_list(fn) -> list[bytes]:
            return [fn(i, msgs[i]) for i in range(N_PKTS)]

        profiles.append(("plaintext_telemetry", gen_list(lambda i, m: " ".join(m).encode("ascii"))))
        profiles.append(("raw_rfc8439_binary", gen_list(lambda i, m: raw_bin.seal(m, nonce=rng.randbytes(12)))))
        profiles.append(("idx_base64", gen_list(lambda i, m: b64.seal(m, nonce=rng.randbytes(12)))))
        profiles.append(("idx_base32", gen_list(lambda i, m: b32.seal(m, nonce=rng.randbytes(12)))))
        profiles.append(("idx_hex", gen_list(lambda i, m: hx.seal(m, nonce=rng.randbytes(12)))))
        profiles.append(("mod_z20_legacy", gen_list(lambda i, m: mod20_legacy.seal(m, nonce=rng.randbytes(12)).encode("ascii"))))
        profiles.append(("utf8_base256", gen_list(lambda i, m: utf8_b256(m, rng.randbytes(12)))))
        profiles.append(("mod_z256_balanced", gen_list(lambda i, m: mod256.seal(m, nonce=rng.randbytes(12)).encode("ascii"))))
        profiles.append(("std_base256_naive_ac", gen_list(lambda i, m: std_naive.seal(m, nonce=rng.randbytes(12), seq=i).encode("ascii"))))
        profiles.append(("std_base256_balanced", gen_list(lambda i, m: std_bal.seal(m, nonce=rng.randbytes(12), seq=i).encode("ascii"))))
        profiles.append(("std_base256_B64_padded", gen_list(lambda i, m: std_bal_pad.seal(m, nonce=rng.randbytes(12), seq=i).encode("ascii"))))
        profiles.append(("bitpack_base256", gen_list(lambda i, m: bitpack.seal(m, nonce=rng.randbytes(12), seq=i).encode("ascii"))))
        profiles.append(("bip39_n2048", gen_list(lambda i, m: bip39.seal(m, seq=i).encode("ascii"))))
        profiles.append(("dm_huffman_14k", gen_list(lambda i, m: dm_huff.seal(m, nonce=rng.randbytes(12), seq=i).encode("ascii"))))
        profiles.append(("dm_arith_14k", gen_list(lambda i, m: dm_arith.seal(m, nonce=rng.randbytes(12), seq=i).encode("ascii"))))
        profiles.append(("dm_arith_B64_padded", gen_list(lambda i, m: dm_arith_pad.seal(m, nonce=rng.randbytes(12), seq=i).encode("ascii"))))
        profiles.append(("nist_ff1_r256", gen_list(lambda i, m: ff1.encrypt(m, tweak=i.to_bytes(8, "big")).encode("ascii"))))
        # Real held-out WikiText-2 prose baseline (same token count as std_bal for fair comparison)
        prose_len = 34 if n_tpl == 1 else 60
        prose_payloads = []
        for i in range(N_PKTS):
            start = (i * 97) % (len(test_tokens) - prose_len - 1)
            prose_payloads.append(" ".join(test_tokens[start : start + prose_len]).encode("ascii"))
        profiles.append(("real_wikitext2_prose", prose_payloads))

        regime_out = {}
        for pname, payloads in profiles:
            # Stateless metrics
            entropies = [byte_entropy(p) for p in payloads]
            sizes = [len(p) for p in payloads]
            mtu_ok = sum(1 for s in sizes if s <= 1472) / N_PKTS * 100.0

            gfw_blocked = 0
            gfw_reasons: dict[str, int] = {}
            f1_flag = 0
            f2_flag = 0
            f3_flag = 0
            f4_strict_flag = 0
            f4_80_flag = 0
            pass_all_80 = 0
            for p in payloads:
                blk, reason = gfw_tcp_first_payload_blocked(p[:1460])
                gfw_blocked += int(blk)
                gfw_reasons[reason] = gfw_reasons.get(reason, 0) + 1
                hb = byte_entropy(p)
                f1 = hb >= 6.8
                pr = sum(1 for b in p if 0x20 <= b <= 0x7E) / max(1, len(p))
                f2 = pr < 0.85
                f1_flag += int(f1)
                f2_flag += int(f2)
                if all(0x20 <= b <= 0x7E for b in p):
                    toks = p.decode("ascii").split(" ")
                    f3 = any(t in WATCHLIST for t in toks)
                    in_dict_ratio = sum(1 for t in toks if t in ext_dict) / max(1, len(toks))
                    f4_strict = in_dict_ratio < 1.0
                    f4_80 = in_dict_ratio < 0.80
                else:
                    f3 = False
                    f4_strict = True
                    f4_80 = True
                f3_flag += int(f3)
                f4_strict_flag += int(f4_strict)
                f4_80_flag += int(f4_80)
                if (not blk) and (not f1) and (not f2) and (not f3) and (not f4_80):
                    pass_all_80 += 1

            # Real TCP & UDP PCAPs on neutral port 44333 plus an HTTP POST form carrier on port 80
            tcp_pcap = PCAP_DIR / f"{regime_name}_{pname}_tcp.pcap"
            udp_pcap = PCAP_DIR / f"{regime_name}_{pname}_udp.pcap"
            http_pcap = PCAP_DIR / f"{regime_name}_{pname}_http.pcap"
            write_tcp_flows_pcap(tcp_pcap, payloads, dport=44333)
            write_udp_flows_pcap(udp_pcap, payloads, dport=44333)
            write_tcp_flows_pcap(http_pcap, [http_post_form(p) for p in payloads], dport=80, response=HTTP_RESPONSE)
            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
                f_st = ex.submit(suricata, tcp_pcap)
                f_su = ex.submit(suricata, udp_pcap)
                f_sh = ex.submit(suricata, http_pcap)
                f_nt = ex.submit(run_ndpi_on_pcap, tcp_pcap)
                f_nu = ex.submit(run_ndpi_on_pcap, udp_pcap)
                f_nh = ex.submit(run_ndpi_on_pcap, http_pcap)
                suri_tcp, suri_udp, suri_http = f_st.result(), f_su.result(), f_sh.result()
                ndpi_tcp, ndpi_udp, ndpi_http = f_nt.result(), f_nu.result(), f_nh.result()

            def pct(x: int) -> float:
                return round(x / N_PKTS * 100.0, 2)

            entry = {
                "mean_bytes": round(sum(sizes) / N_PKTS, 1),
                "sd_bytes": round(math.sqrt(sum((s - sum(sizes) / N_PKTS) ** 2 for s in sizes) / (N_PKTS - 1)), 1),
                "mean_tokens": round(sum(p.count(b" ") + 1 for p in payloads) / N_PKTS, 1),
                "mean_entropy": round(sum(entropies) / N_PKTS, 4),
                "udp_mtu_ok_pct": round(mtu_ok, 1),
                "gfw_block_pct": round(gfw_blocked / N_PKTS * 100.0, 2),
                "gfw_reasons": gfw_reasons,
                "f1_entropy_pct": round(f1_flag / N_PKTS * 100.0, 2),
                "f2_nonprint_pct": round(f2_flag / N_PKTS * 100.0, 2),
                "f3_watchlist_pct": round(f3_flag / N_PKTS * 100.0, 2),
                "f4_strict_dict_pct": round(f4_strict_flag / N_PKTS * 100.0, 2),
                "f4_80pct_dict_pct": round(f4_80_flag / N_PKTS * 100.0, 2),
                "pass_gfw_f1_f4_80_pct": round(pass_all_80 / N_PKTS * 100.0, 2),
                "suricata_tcp_custom_pct": pct(suri_tcp["flows_alerted_custom"]),
                "suricata_tcp_et_open_pct": pct(suri_tcp["flows_alerted_et_open"]),
                "suricata_udp_custom_pct": pct(suri_udp["flows_alerted_custom"]),
                "suricata_udp_et_open_pct": pct(suri_udp["flows_alerted_et_open"]),
                "suricata_http_et_open_pct": pct(suri_http["flows_alerted_et_open"]),
                "suricata_tcp_sids": suri_tcp["alerts_by_sid"],
                "suricata_udp_sids": suri_udp["alerts_by_sid"],
                "suricata_http_sids": suri_http["alerts_by_sid"],
                "suricata_signatures": {**suri_tcp["signatures"], **suri_udp["signatures"], **suri_http["signatures"]},
                "ndpi_tcp_susp_entropy_pct": pct(ndpi_tcp["susp_entropy_flows"]),
                "ndpi_tcp_risk_stats": ndpi_tcp["risk_stats"],
                "ndpi_udp_susp_entropy_pct": pct(ndpi_udp["susp_entropy_flows"]),
                "ndpi_udp_risk_stats": ndpi_udp["risk_stats"],
                "ndpi_http_susp_entropy_pct": pct(ndpi_http["susp_entropy_flows"]),
                "ndpi_http_risk_stats": ndpi_http["risk_stats"],
                "ndpi_http_protocols": ndpi_http["detected_protocols"],
            }
            regime_out[pname] = entry
            print(
                f"  {pname:23s} | {entry['mean_bytes']:6.1f}B | GFW:{entry['gfw_block_pct']:5.1f}% | "
                f"F4s/80:{entry['f4_strict_dict_pct']:5.1f}/{entry['f4_80pct_dict_pct']:5.1f}% | "
                f"Suri cust T/U:{entry['suricata_tcp_custom_pct']:5.1f}/{entry['suricata_udp_custom_pct']:5.1f}% "
                f"ET T/U/H:{entry['suricata_tcp_et_open_pct']:5.1f}/{entry['suricata_udp_et_open_pct']:5.1f}/{entry['suricata_http_et_open_pct']:5.1f}% | "
                f"nDPI-SE T/U/H:{entry['ndpi_tcp_susp_entropy_pct']:5.1f}/{entry['ndpi_udp_susp_entropy_pct']:5.1f}/{entry['ndpi_http_susp_entropy_pct']:5.1f}% "
                f"HTTP risks:{ndpi_http['risk_stats']}"
            )
        all_results["regimes"][regime_name] = regime_out

    (RESULTS_DIR / "dpi_pcap_results.json").write_text(json.dumps(all_results, indent=2), encoding="ascii")
    print("\nSaved secrypt2027/results/dpi_pcap_results.json")


if __name__ == "__main__":
    main()
