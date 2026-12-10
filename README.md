# SECRYPT 2027 Artifact (Double-Blind Submission Package)

**Title:** *Canonical and Distribution-Matched Lexical Framing over ChaCha20-Poly1305: Encoding Pitfalls, Real DPI Evaluation, and Blind Detection Boundaries*
**Format:** SCITEPRESS Regular Paper (12 pages, A4, double-blind)

## Repository Layout

- `code/build_corpus_lexicons.py` — Downloads standard WikiText-2 train/test splits, builds `/usr/share/dict/words` external dictionary (234,454 words), and constructs all evaluated cover lexicons (`V_naive_ab`, `V_balanced`, `V_bip39`, and full 14,602-word `V_distmatch`) strictly from the training split.
- `code/crypto_core.py` — Zero-dependency pure-Python RFC 8439 ChaCha20-Poly1305 (`hmac.compare_digest`), 64-slot sliding-window `ReplayWindow`, FIPS 197 AES-128, and NIST SP 800-38G FF1.
- `code/lexical_codecs.py` — Implements Modular $(\mathbb{Z}_N, +)$, Standard RFC 8439 + Base-256 (with optional $\mathcal{B}=64$ bucket padding and 32-bit encrypted replay counter), Bit-Packed Base-256, BIP-39 ($N=2{,}048$, 99-bit nonce-KDF + 132-bit deterministic-tail tag), DM-Huffman, 32-bit integer DM-Arithmetic, NIST FF1, and ASCII-armor baselines.
- `code/verify_openssl_and_kat.py` — 5 RFC 8439 vectors, 1,000 OpenSSL 3.6.5 differential trials, 3 NIST FF1 sample vectors, standalone OpenSSL KATs, 1,200 eight-class tamper/replay tests, and 2,000-packet MSB audit.
- `code/benchmark_codecs.py` — Multi-trial ($R=30$) latency, throughput, wire-size, and bucket-padding ($\mathcal{B}=64$) benchmarks.
- `code/eval_dpi_and_pcap.py` — Generates valid TCP and UDP PCAPs across 18 profiles $\times$ 2 regimes (36,000 packets) and runs real Suricata 8.0.8, nDPI 6.0.0, Wu et al. (2023) GFW TCP rules, and external dictionary F4 checks.
- `code/eval_blind_detectors.py` — Trains 6 blind statistical detectors strictly on WikiText-2 train and evaluates against 1,000 disjoint held-out WikiText-2 test excerpts.
- `run_experiments.sh` — Reproduces all 5 experimental phases end to end.
- `data/` — Standard WikiText-2 train/test splits, external English dictionary, official BIP-39 wordlist, and derived `lexicons.json`.
- `results/` — Saved JSON outputs, Suricata rules (`secrypt_dpi.rules`), and minimal Suricata configuration (PCAPs are regenerated on demand by `eval_dpi_and_pcap.py`).

## Reproducibility

```bash
bash run_experiments.sh
```

**Requirements:** Python 3.10+ (zero third-party Python packages), OpenSSL `libcrypto`, `suricata`, and `ndpiReader` (`nDPI`).
