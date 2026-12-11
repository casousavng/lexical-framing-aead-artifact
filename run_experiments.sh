#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "========================================================================"
echo " SECRYPT 2027 Reproducible Artifact Pipeline"
echo "========================================================================"

echo "[Phase 1/5] Building WikiText-2 corpus & lexicons (zero test leakage)..."
python3 code/build_corpus_lexicons.py

echo "[Phase 2/5] Running RFC 5869 HKDF, RFC 8439, OpenSSL 3.6.5 diff, FF1, KAT, 9-class tamper/oracle..."
python3 code/verify_openssl_and_kat.py

echo "[Phase 3/5] Running multi-trial throughput, wire-size & bucket-padding benchmarks..."
python3 code/benchmark_codecs.py

echo "[Phase 4/5] Generating TCP/UDP/HTTP PCAPs & running Suricata 8.0.8 (ET Open + custom), nDPI 6.0, GFW, F4..."
python3 code/eval_dpi_and_pcap.py

echo "[Phase 5/5] Running 8 blind detectors + 5-fold joint classifier on disjoint WikiText-2 test prose..."
python3 code/eval_blind_detectors.py

echo "========================================================================"
echo " All 5 phases completed cleanly. Results stored in secrypt2027/results/."
echo "========================================================================"
