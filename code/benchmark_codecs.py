#!/usr/bin/env python3
"""
Multi-Trial Throughput, Latency, Wire-Size, and Bucket-Padding Benchmark (SECRYPT 2027).
Measures R=30 distinct randomized (message, nonce) trials (after 5 warmups, GC-isolated via
time.perf_counter()) across all evaluated codecs, using the exact same legacy coupled cover
lexicon (V_cover = V_op) for Modular Z_20 as eval_dpi_and_pcap.py.
"""

from __future__ import annotations

import gc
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


def measure_codec_multi(
    enc_fn,
    dec_fn,
    inputs: list[tuple[list[str], bytes, list[int], int]],
    warmups: int = 5,
) -> dict:
    """
    Times R = len(inputs) distinct (words, nonce, bip_pre, seq) tuples after warmups.
    Disables cyclic GC during the timed batch to prevent spurious background pauses.
    """
    m_tokens = len(inputs[0][0])
    for i in range(warmups):
        item = inputs[i % len(inputs)]
        w = enc_fn(item)
        dec_fn(w, item)

    enc_times: list[float] = []
    dec_times: list[float] = []
    sizes: list[int] = []
    tok_counts: list[int] = []

    gc.collect()
    gc_was_enabled = gc.isenabled()
    gc.disable()
    try:
        for item in inputs:
            t0 = time.perf_counter()
            w = enc_fn(item)
            t1 = time.perf_counter()
            dec_fn(w, item)
            t2 = time.perf_counter()
            enc_times.append(t1 - t0)
            dec_times.append(t2 - t1)
            if isinstance(w, str):
                sizes.append(len(w.encode("ascii")))
                tok_counts.append(len(w.split(" ")))
            else:
                sizes.append(len(w))
                tok_counts.append(0)
    finally:
        if gc_was_enabled:
            gc.enable()

    enc_rates = [m_tokens / dt for dt in enc_times]
    dec_rates = [m_tokens / dt for dt in dec_times]
    return {
        "m_tokens": m_tokens,
        "trials": len(inputs),
        "enc_us_mean": round(statistics.mean(enc_times) * 1e6, 2),
        "enc_us_std": round(statistics.stdev(enc_times) * 1e6, 2),
        "enc_us_median": round(statistics.median(enc_times) * 1e6, 2),
        "dec_us_mean": round(statistics.mean(dec_times) * 1e6, 2),
        "dec_us_std": round(statistics.stdev(dec_times) * 1e6, 2),
        "dec_us_median": round(statistics.median(dec_times) * 1e6, 2),
        "enc_ktok_s_mean": round(statistics.mean(enc_rates) / 1e3, 2),
        "enc_ktok_s_std": round(statistics.stdev(enc_rates) / 1e3, 2),
        "dec_ktok_s_mean": round(statistics.mean(dec_rates) / 1e3, 2),
        "dec_ktok_s_std": round(statistics.stdev(dec_rates) / 1e3, 2),
        "wire_bytes_mean": round(statistics.mean(sizes), 1),
        "wire_tokens_mean": round(statistics.mean(tok_counts), 1),
    }


def make_inputs(rng: random.Random, v_op: list[str], m: int, count: int) -> list[tuple[list[str], bytes, list[int], int]]:
    out = []
    for i in range(count):
        words = [v_op[rng.randrange(20)] for _ in range(m)]
        nonce = rng.randbytes(12)
        bip_pre = [rng.randrange(2048) for _ in range(9)]
        out.append((words, nonce, bip_pre, i + 1))
    return out


def main() -> None:
    bundle = load_lexicon_bundle()
    v_op = bundle["v_op"]
    v_bal = bundle["v_balanced"]
    v_bip = bundle["v_bip39"]
    dm_w = bundle["v_distmatch_words"]
    dm_c = bundle["v_distmatch_counts"]

    key = bytes(range(32))
    rng = random.Random(202704)

    # Pre-instantiate codecs (Mod Z_20 uses V_cover = V_op consistently with eval_dpi_and_pcap.py)
    raw_bin = AsciiArmorAEAD(key, v_op, "raw")
    b64 = AsciiArmorAEAD(key, v_op, "base64")
    mod20 = ModularLexicalAEAD(key, v_op, v_op)
    mod256 = ModularLexicalAEAD(key, v_op, v_bal)
    std256 = StandardBase256AEAD(key, v_op, v_bal, bucket_size=0, use_seq=True)
    std256_pad = StandardBase256AEAD(key, v_op, v_bal, bucket_size=64, use_seq=True)
    bitpack = BitPackedBase256AEAD(key, v_op, v_bal, use_seq=True)
    bip39 = Bip39LexicalAEAD(key, v_op, v_bip, bucket_size=0, use_seq=True)
    dm_huff = DistMatchedHuffmanAEAD(key, v_op, dm_w, dm_c, bucket_size=0, use_seq=True)
    dm_arith = DistMatchedArithmeticAEAD(key, v_op, dm_w, dm_c, bucket_size=0, use_seq=True)
    dm_arith_pad = DistMatchedArithmeticAEAD(key, v_op, dm_w, dm_c, bucket_size=64, use_seq=True)
    ff1_256 = FF1LexicalCipher(key[:16], v_op, v_bal)

    bal_to_id = {w: i for i, w in enumerate(v_bal)}

    def utf8_seal(words: list[str], nonce: bytes) -> str:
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
            "warmups": 5,
            "distinct_nonces_and_messages": True,
            "gc_isolated": True,
        },
        "throughput_by_length": {},
        "bucket_padding_overhead": {},
    }

    for m in (6, 60, 500, 2000):
        inputs = make_inputs(rng, v_op, m, 30)
        print(f"Benchmarking m={m} operational words (R=30 distinct nonces/messages)...")
        entries = {}
        entries["raw_binary"] = measure_codec_multi(
            lambda it: raw_bin.seal(it[0], nonce=it[1]), lambda x, it: raw_bin.open(x), inputs
        )
        entries["idx_base64"] = measure_codec_multi(
            lambda it: b64.seal(it[0], nonce=it[1]), lambda x, it: b64.open(x), inputs
        )
        entries["utf8_base256"] = measure_codec_multi(
            lambda it: utf8_seal(it[0], it[1]), lambda x, it: utf8_open(x), inputs
        )
        entries["mod_z20"] = measure_codec_multi(
            lambda it: mod20.seal(it[0], nonce=it[1]), lambda x, it: mod20.open(x), inputs
        )
        entries["mod_z256"] = measure_codec_multi(
            lambda it: mod256.seal(it[0], nonce=it[1]), lambda x, it: mod256.open(x), inputs
        )
        entries["std_base256_seq"] = measure_codec_multi(
            lambda it: std256.seal(it[0], nonce=it[1], seq=it[3]), lambda x, it: std256.open(x), inputs
        )
        entries["bitpack_base256_seq"] = measure_codec_multi(
            lambda it: bitpack.seal(it[0], nonce=it[1], seq=it[3]), lambda x, it: bitpack.open(x), inputs
        )
        entries["bip39_n2048_seq"] = measure_codec_multi(
            lambda it: bip39.seal(it[0], pre_indices=it[2], seq=it[3]), lambda x, it: bip39.open(x), inputs
        )
        entries["dm_huffman_seq"] = measure_codec_multi(
            lambda it: dm_huff.seal(it[0], nonce=it[1], seq=it[3]), lambda x, it: dm_huff.open(x), inputs
        )
        entries["dm_arith_seq"] = measure_codec_multi(
            lambda it: dm_arith.seal(it[0], nonce=it[1], seq=it[3]), lambda x, it: dm_arith.open(x), inputs
        )
        if m <= 60:
            entries["nist_ff1_r256"] = measure_codec_multi(
                lambda it: ff1_256.encrypt(it[0], it[3].to_bytes(8, "big")),
                lambda x, it: ff1_256.decrypt(x, it[3].to_bytes(8, "big")),
                inputs,
            )
        elif m == 500:
            entries["nist_ff1_r256"] = measure_codec_multi(
                lambda it: ff1_256.encrypt(it[0], it[3].to_bytes(8, "big")),
                lambda x, it: ff1_256.decrypt(x, it[3].to_bytes(8, "big")),
                inputs[:10],
                warmups=2,
            )
        results["throughput_by_length"][str(m)] = entries

    # Explicit Bucket Padding (B=64, capacity 62 words) Overhead Evaluation at m=6 and m=60 (R=30 distinct nonces)
    print("Benchmarking Bucket Padding (B=64) overhead at m=6 and m=60 (R=30 distinct nonces)...")
    for m in (6, 60):
        inputs = make_inputs(rng, v_op, m, 30)
        results["bucket_padding_overhead"][f"m={m}"] = {
            "std_base256_B64_seq": measure_codec_multi(
                lambda it: std256_pad.seal(it[0], nonce=it[1], seq=it[3]), lambda x, it: std256_pad.open(x), inputs
            ),
            "dm_arith_B64_seq": measure_codec_multi(
                lambda it: dm_arith_pad.seal(it[0], nonce=it[1], seq=it[3]), lambda x, it: dm_arith_pad.open(x), inputs
            ),
        }

    print("\n=== SUMMARY AT m=60 (30-sample mean size / latency) & m=2000 (throughput) ===")
    for name in (
        "raw_binary", "idx_base64", "utf8_base256", "mod_z20", "mod_z256",
        "std_base256_seq", "bitpack_base256_seq", "bip39_n2048_seq",
        "dm_huffman_seq", "dm_arith_seq", "nist_ff1_r256",
    ):
        r60 = results["throughput_by_length"]["60"].get(name)
        r2k = results["throughput_by_length"]["2000"].get(name)
        if r60:
            s2k = f"{r2k['enc_ktok_s_mean']:6.1f}/{r2k['dec_ktok_s_mean']:6.1f} k/s" if r2k else "   O(n^2) n/a"
            print(
                f"{name:22s} | m=60: {r60['wire_bytes_mean']:6.1f} B ({r60['wire_tokens_mean']:5.1f} tok) "
                f"{r60['enc_us_mean']:7.1f}±{r60['enc_us_std']:5.1f} us enc | m=2000: {s2k}"
            )
    print("\n=== BUCKET PADDING B=64 ===")
    for k, v in results["bucket_padding_overhead"].items():
        for name, mres in v.items():
            print(
                f"{k:4s} {name:22s} | {mres['wire_bytes_mean']:6.1f} B ({mres['wire_tokens_mean']:5.1f} tok) "
                f"| {mres['enc_us_mean']:7.1f}±{mres['enc_us_std']:5.1f} us enc"
            )

    (RESULTS_DIR / "benchmark_results.json").write_text(json.dumps(results, indent=2), encoding="ascii")
    print("Saved secrypt2027/results/benchmark_results.json")


if __name__ == "__main__":
    main()
