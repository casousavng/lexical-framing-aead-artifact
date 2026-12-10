#!/usr/bin/env python3
"""
Multi-Trial Throughput, Latency, Wire-Size, and Bucket-Padding Benchmark (SECRYPT 2027).
Measures R=30 trials (after 3 warmups) via time.perf_counter() across all 12 schemes,
including BIP-39 (N=2048), DM-Huffman, DM-Arithmetic, Bucket-Padded (B=64), and NIST FF1.
"""

from __future__ import annotations

import json
import platform
import random
import statistics
import sys
import time
from pathlib import Path

from crypto_core import aead_chacha20_poly1305_open, aead_chacha20_poly1305_seal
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

RESULTS_DIR = Path(__file__).resolve().parent.parent / "results"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)


def measure_codec(enc_fn, dec_fn, m_tokens: int, trials: int = 30, warmups: int = 3) -> dict:
    for _ in range(warmups):
        w = enc_fn()
        dec_fn(w)

    enc_times = []
    dec_times = []
    sizes = []
    tok_counts = []
    for _ in range(trials):
        t0 = time.perf_counter()
        w = enc_fn()
        t1 = time.perf_counter()
        dec_fn(w)
        t2 = time.perf_counter()
        enc_times.append(t1 - t0)
        dec_times.append(t2 - t1)
        if isinstance(w, str):
            sizes.append(len(w.encode("ascii")))
            tok_counts.append(len(w.split(" ")))
        else:
            sizes.append(len(w))
            tok_counts.append(0)

    enc_rates = [m_tokens / dt for dt in enc_times]
    dec_rates = [m_tokens / dt for dt in dec_times]
    return {
        "m_tokens": m_tokens,
        "enc_us_mean": round(statistics.mean(enc_times) * 1e6, 2),
        "enc_us_std": round(statistics.stdev(enc_times) * 1e6, 2),
        "dec_us_mean": round(statistics.mean(dec_times) * 1e6, 2),
        "dec_us_std": round(statistics.stdev(dec_times) * 1e6, 2),
        "enc_ktok_s_mean": round(statistics.mean(enc_rates) / 1e3, 2),
        "enc_ktok_s_std": round(statistics.stdev(enc_rates) / 1e3, 2),
        "dec_ktok_s_mean": round(statistics.mean(dec_rates) / 1e3, 2),
        "dec_ktok_s_std": round(statistics.stdev(dec_rates) / 1e3, 2),
        "wire_bytes_mean": round(statistics.mean(sizes), 1),
        "wire_tokens_mean": round(statistics.mean(tok_counts), 1),
    }


def main() -> None:
    bundle = load_lexicon_bundle()
    v_op = bundle["v_op"]
    v_bal = bundle["v_balanced"]
    v_bip = bundle["v_bip39"]
    dm_w = bundle["v_distmatch_words"]
    dm_c = bundle["v_distmatch_counts"]

    key = bytes(range(32))
    nonce = bytes(range(12))
    pre_bip = [11, 22, 33, 44, 55, 66, 77, 88, 99]
    rng = random.Random(202704)

    # Pre-instantiate codecs
    raw_bin = AsciiArmorAEAD(key, v_op, "raw")
    b64 = AsciiArmorAEAD(key, v_op, "base64")
    mod20 = ModularLexicalAEAD(key, v_op, v_bal[:20])
    mod256 = ModularLexicalAEAD(key, v_op, v_bal)
    std256 = StandardBase256AEAD(key, v_op, v_bal, bucket_size=0, use_seq=True)
    std256_pad = StandardBase256AEAD(key, v_op, v_bal, bucket_size=64, use_seq=True)
    bitpack = BitPackedBase256AEAD(key, v_op, v_bal, use_seq=True)
    bip39 = Bip39LexicalAEAD(key, v_op, v_bip, bucket_size=0, use_seq=True)
    dm_huff = DistMatchedHuffmanAEAD(key, v_op, dm_w, dm_c, bucket_size=0, use_seq=True)
    dm_arith = DistMatchedArithmeticAEAD(key, v_op, dm_w, dm_c, bucket_size=0, use_seq=True)
    dm_arith_pad = DistMatchedArithmeticAEAD(key, v_op, dm_w, dm_c, bucket_size=64, use_seq=True)
    ff1_256 = FF1LexicalCipher(key[:16], v_op, v_bal)

    # Naive UTF-8 + Base-256 baseline helper
    bal_to_id = {w: i for i, w in enumerate(v_bal)}
    def utf8_seal(words: list[str]) -> str:
        raw = " ".join(words).encode("ascii")
        ct, tag = aead_chacha20_poly1305_seal(key, nonce, raw, b"UTF8")
        return " ".join(v_bal[b] for b in (nonce + ct + tag))
    def utf8_open(wire: str) -> list[str]:
        blob = bytes(bal_to_id[t] for t in wire.split(" "))
        pt = aead_chacha20_poly1305_open(key, blob[:12], blob[12:-16], blob[-16:], b"UTF8")
        return pt.decode("ascii").split(" ")

    results: dict = {
        "environment": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "machine": platform.machine(),
            "trials": 30,
            "warmups": 3,
        },
        "throughput_by_length": {},
        "bucket_padding_overhead": {},
    }

    # 1. Throughput & wire size across m in {6, 60, 500, 2000}
    for m in (6, 60, 500, 2000):
        words = [v_op[rng.randrange(20)] for _ in range(m)]
        print(f"Benchmarking m={m} operational words (R=30)...")
        entries = {}
        entries["raw_binary"] = measure_codec(
            lambda w=words: raw_bin.seal(w, nonce=nonce), lambda x: raw_bin.open(x), m
        )
        entries["idx_base64"] = measure_codec(
            lambda w=words: b64.seal(w, nonce=nonce), lambda x: b64.open(x), m
        )
        entries["utf8_base256"] = measure_codec(
            lambda w=words: utf8_seal(w), lambda x: utf8_open(x), m
        )
        entries["mod_z20"] = measure_codec(
            lambda w=words: mod20.seal(w, nonce=nonce), lambda x: mod20.open(x), m
        )
        entries["mod_z256"] = measure_codec(
            lambda w=words: mod256.seal(w, nonce=nonce), lambda x: mod256.open(x), m
        )
        entries["std_base256_seq"] = measure_codec(
            lambda w=words: std256.seal(w, nonce=nonce, seq=42), lambda x: std256.open(x), m
        )
        entries["bitpack_base256_seq"] = measure_codec(
            lambda w=words: bitpack.seal(w, nonce=nonce, seq=42), lambda x: bitpack.open(x), m
        )
        entries["bip39_n2048_seq"] = measure_codec(
            lambda w=words: bip39.seal(w, pre_indices=pre_bip, seq=42), lambda x: bip39.open(x), m
        )
        entries["dm_huffman_seq"] = measure_codec(
            lambda w=words: dm_huff.seal(w, nonce=nonce, seq=42), lambda x: dm_huff.open(x), m
        )
        entries["dm_arith_seq"] = measure_codec(
            lambda w=words: dm_arith.seal(w, nonce=nonce, seq=42), lambda x: dm_arith.open(x), m
        )
        # NIST FF1 is O(n^2) in Python big-int base conversion; run R=30 for m<=60 and R=10 for m=500 (skip m=2000 as impractical)
        if m <= 60:
            entries["nist_ff1_r256"] = measure_codec(
                lambda w=words: ff1_256.encrypt(w, b"tweak01"), lambda x: ff1_256.decrypt(x, b"tweak01"), m, trials=30
            )
        elif m == 500:
            entries["nist_ff1_r256"] = measure_codec(
                lambda w=words: ff1_256.encrypt(w, b"tweak01"), lambda x: ff1_256.decrypt(x, b"tweak01"), m, trials=10, warmups=1
            )
        results["throughput_by_length"][str(m)] = entries

    # 2. Explicit Bucket Padding (B=64, capacity 62 words) Overhead Evaluation at m=6 and m=60
    print("Benchmarking Bucket Padding (B=64) overhead at m=6 and m=60...")
    for m in (6, 60):
        words = [v_op[rng.randrange(20)] for _ in range(m)]
        results["bucket_padding_overhead"][f"m={m}"] = {
            "std_base256_B64_seq": measure_codec(
                lambda w=words: std256_pad.seal(w, nonce=nonce, seq=42), lambda x: std256_pad.open(x), m
            ),
            "dm_arith_B64_seq": measure_codec(
                lambda w=words: dm_arith_pad.seal(w, nonce=nonce, seq=42), lambda x: dm_arith_pad.open(x), m
            ),
        }

    # Print crisp summary table
    print("\n=== SUMMARY AT m=60 (1-packet latency / wire size) & m=2000 (throughput) ===")
    for name in (
        "raw_binary", "idx_base64", "utf8_base256", "mod_z20", "mod_z256",
        "std_base256_seq", "bitpack_base256_seq", "bip39_n2048_seq",
        "dm_huffman_seq", "dm_arith_seq", "nist_ff1_r256"
    ):
        r60 = results["throughput_by_length"]["60"].get(name)
        r2k = results["throughput_by_length"]["2000"].get(name)
        if r60:
            s2k = f"{r2k['enc_ktok_s_mean']:6.1f}/{r2k['dec_ktok_s_mean']:6.1f} k/s" if r2k else "   O(n^2) n/a"
            print(
                f"{name:22s} | m=60: {r60['wire_bytes_mean']:6.1f} B ({r60['wire_tokens_mean']:5.1f} tok) "
                f"{r60['enc_us_mean']:7.1f} us enc | m=2000: {s2k}"
            )
    print("\n=== BUCKET PADDING B=64 ===")
    for k, v in results["bucket_padding_overhead"].items():
        for name, mres in v.items():
            print(f"{k:4s} {name:22s} | {mres['wire_bytes_mean']:6.1f} B ({mres['wire_tokens_mean']:5.1f} tok) | {mres['enc_us_mean']:7.1f} us enc")

    (RESULTS_DIR / "benchmark_results.json").write_text(json.dumps(results, indent=2), encoding="ascii")
    print("Saved secrypt2027/results/benchmark_results.json")


if __name__ == "__main__":
    main()
