#!/usr/bin/env python3
"""
Real-Engine DPI Evaluation over Generated TCP & UDP PCAPs (SECRYPT 2027):
  - Pure-Python RFC-compliant PCAP / Ethernet / IPv4 / TCP (3-way handshake + PSH/ACK) & UDP writer
  - Executes REAL Suricata 8.0.8 (`suricata -r <pcap> -S <rules>`)
  - Executes REAL nDPI 6.0.0 (`ndpiReader -i <pcap>`) on BOTH TCP and UDP PCAPs
  - Evaluates Wu et al. (USENIX Security 2023) GFW TCP first-data-packet filter
  - Evaluates external 234,454-word English dictionary check (F4) & UDP/IPv4 1,472 B MTU limit
  - Includes Bucket-Padded (B=64) modes alongside unpadded modes across 18 profiles (36,000 packets)
"""

from __future__ import annotations

import gzip
import json
import math
import os
import random
import shutil
import socket
import struct
import subprocess
import tempfile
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


def _tcp_segment(src_ip: bytes, dst_ip: bytes, sport: int, dport: int, seq: int, ack: int, flags: int, payload: bytes) -> bytes:
    hdr_no_csum = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 0x50, flags, 65535, 0, 0)
    pseudo = struct.pack("!4s4sBBH", src_ip, dst_ip, 0, 6, len(hdr_no_csum) + len(payload))
    csum = _inet_checksum(pseudo + hdr_no_csum + payload)
    return struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 0x50, flags, 65535, csum, 0) + payload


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


def write_tcp_flows_pcap(path: Path, payloads: list[bytes], dport: int = 8080) -> None:
    """Writes each payload as a complete TCP flow (SYN -> SYN/ACK -> ACK -> PSH/ACK data -> FIN/ACK) for Suricata & nDPI."""
    src_ip = socket.inet_aton("10.0.1.10")
    dst_ip = socket.inet_aton("10.0.2.20")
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
            # Server ACK + Client FIN/ACK
            seg = _tcp_segment(dst_ip, src_ip, dport, sport, s_seq + 1, c_seq + 1 + len(pl), 0x10, b"")
            write_pkt(_eth_frame(_ipv4_header(dst_ip, src_ip, 6, len(seg), ip_id) + seg, True)); ip_id += 1
            seg = _tcp_segment(src_ip, dst_ip, sport, dport, c_seq + 1 + len(pl), s_seq + 1, 0x11, b"")
            write_pkt(_eth_frame(_ipv4_header(src_ip, dst_ip, 6, len(seg), ip_id) + seg, False)); ip_id += 1


def write_udp_flows_pcap(path: Path, payloads: list[bytes], dport: int = 44333) -> None:
    """Writes payloads as unidirectional UDP/IPv4 datagrams on neutral port 44333."""
    src_ip = socket.inet_aton("10.0.1.10")
    dst_ip = socket.inet_aton("10.0.2.20")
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


def run_suricata_on_pcap(pcap_path: Path, rules_path: Path, conf_path: Path) -> dict:
    with tempfile.TemporaryDirectory(prefix="suri_") as tmp:
        cmd = [
            "suricata",
            "-c", str(conf_path),
            "-S", str(rules_path),
            "-r", str(pcap_path),
            "-l", tmp,
            "--set", "outputs.0.fast.enabled=no",
            "--set", "outputs.1.eve-log.enabled=yes",
            "--set", "outputs.1.eve-log.filetype=regular",
            "--set", "outputs.1.eve-log.filename=eve.json",
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        eve_path = Path(tmp) / "eve.json"
        by_sid: dict[int, int] = {}
        flows_alerted: set[tuple] = set()
        total_alerts = 0
        if eve_path.exists():
            with eve_path.open("r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    try:
                        ev = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if ev.get("event_type") == "alert":
                        sid = int(ev.get("alert", {}).get("signature_id", 0))
                        by_sid[sid] = by_sid.get(sid, 0) + 1
                        flows_alerted.add((ev.get("src_port"), ev.get("dest_port"), ev.get("proto")))
                        total_alerts += 1
        return {
            "returncode": proc.returncode,
            "total_alerts": total_alerts,
            "flows_alerted": len(flows_alerted),
            "alerts_by_sid": by_sid,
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
    conf_path = RESULTS_DIR / "suricata_minimal.yaml"
    conf_path.write_text(
        "%YAML 1.1\n---\n"
        "vars:\n  address-groups:\n    HOME_NET: \"[10.0.0.0/8]\"\n    EXTERNAL_NET: \"any\"\n"
        "af-packet:\n  - interface: default\n"
        "stream:\n  checksum-validation: yes\n  midstream: false\n"
        "outputs:\n"
        "  - fast:\n      enabled: no\n"
        "  - eve-log:\n      enabled: yes\n      filetype: regular\n      filename: eve.json\n"
        "      types:\n        - alert\n",
        encoding="ascii",
    )

    N_PKTS = 1000
    all_results: dict = {
        "n_packets_per_profile": N_PKTS,
        "external_dict_size": len(ext_dict),
        "suricata_version": subprocess.check_output(["suricata", "-V"], text=True).strip(),
        "ndpi_version": "nDPI 6.0.0",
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

            # Generate real TCP & UDP PCAPs on neutral port 44333 -> run REAL Suricata 8.0.8 & REAL nDPI 6.0.0
            tcp_pcap = PCAP_DIR / f"{regime_name}_{pname}_tcp.pcap"
            udp_pcap = PCAP_DIR / f"{regime_name}_{pname}_udp.pcap"
            write_tcp_flows_pcap(tcp_pcap, payloads, dport=44333)
            write_udp_flows_pcap(udp_pcap, payloads, dport=44333)
            suri_tcp = run_suricata_on_pcap(tcp_pcap, rules_path, conf_path)
            suri_udp = run_suricata_on_pcap(udp_pcap, rules_path, conf_path)
            ndpi_tcp = run_ndpi_on_pcap(tcp_pcap)
            ndpi_udp = run_ndpi_on_pcap(udp_pcap)

            entry = {
                "mean_bytes": round(sum(sizes) / N_PKTS, 1),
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
                "suricata_tcp_alert_pct": round(suri_tcp["flows_alerted"] / N_PKTS * 100.0, 2),
                "suricata_tcp_sids": suri_tcp["alerts_by_sid"],
                "suricata_udp_alert_pct": round(suri_udp["flows_alerted"] / N_PKTS * 100.0, 2),
                "ndpi_tcp_susp_entropy_pct": round(ndpi_tcp["susp_entropy_flows"] / N_PKTS * 100.0, 2),
                "ndpi_tcp_risk_stats": ndpi_tcp["risk_stats"],
                "ndpi_udp_susp_entropy_pct": round(ndpi_udp["susp_entropy_flows"] / N_PKTS * 100.0, 2),
                "ndpi_udp_risk_stats": ndpi_udp["risk_stats"],
            }
            regime_out[pname] = entry
            print(
                f"  {pname:23s} | {entry['mean_bytes']:6.1f}B | MTU:{entry['udp_mtu_ok_pct']:5.1f}% | "
                f"GFW:{entry['gfw_block_pct']:5.1f}% | F4s/80:{entry['f4_strict_dict_pct']:5.1f}/{entry['f4_80pct_dict_pct']:5.1f}% | "
                f"Suri:{entry['suricata_tcp_alert_pct']:5.1f}% | nDPI-TCP/UDP:{entry['ndpi_tcp_susp_entropy_pct']:5.1f}/{entry['ndpi_udp_susp_entropy_pct']:5.1f}%"
            )
        all_results["regimes"][regime_name] = regime_out

    (RESULTS_DIR / "dpi_pcap_results.json").write_text(json.dumps(all_results, indent=2), encoding="ascii")
    print("\nSaved secrypt2027/results/dpi_pcap_results.json")


if __name__ == "__main__":
    main()
