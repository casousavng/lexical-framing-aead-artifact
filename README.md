# SECRYPT 2027 Artifact (Double-Blind Submission Package)

**Title:** *Lexical Framing over ChaCha20-Poly1305: Encoding Pitfalls, Fixed-Length Distribution Matching, and Blind Detection Boundaries*
**Format:** SCITEPRESS Regular Paper (12 pages, A4, double-blind)

## Repository Layout

- `code/build_corpus_lexicons.py` — Downloads standard WikiText-2 train/test splits, builds `/usr/share/dict/words` external dictionary (234,454 words), and constructs all evaluated cover lexicons (`V_naive_ab`, Hamilton-apportioned `V_balanced`, official `V_bip39`, and full 14,602-word `V_distmatch`) strictly from the training split.
- `code/crypto_core.py` — Zero-dependency pure-Python RFC 8439 ChaCha20-Poly1305 (`hmac.compare_digest`), RFC 5869 HKDF-SHA256 per-codec subkey derivation, uniform `AuthenticationError`, 64-slot sliding-window `ReplayWindow`, FIPS 197 AES-128, and NIST SP 800-38G FF1.
- `code/lexical_codecs.py` — Implements Modular $(\mathbb{Z}_N, +)$, Standard RFC 8439 + Base-256 (with optional $\mathcal{B}=64$ bucket padding and 32-bit encrypted replay counter), Bit-Packed Base-256, BIP-39 ($N=2{,}048$, 99-bit nonce-KDF + 0--10-bit deterministic tail verified post-MAC), DM-Huffman and 32-bit integer DM-Arithmetic (default: public fixed word count $R(8|\mathrm{Blob}|)$ from a $2^{-40}$ Chernoff bound; legacy renewal stopping kept as `stopping="renewal"` for the audit), NIST FF1, and ASCII-armor baselines, with MAC-first verification and uniform error handling across all `open()` paths.
- `code/verify_openssl_and_kat.py` — RFC 5869 App. A.1 HKDF check, 5 RFC 8439 vectors, 1,000 OpenSSL 3.6.5 differential trials, 3 NIST FF1 sample vectors, zero-shared-code standalone OpenSSL KAT verifier, 1,350 nine-class tamper/replay/pre-MAC-oracle checks, 2,000-packet MSB audit, and Kerckhoffs boundary distinguisher measurement for both renewal (legacy) and fixed-count stopping, with 95% CIs.
- `code/benchmark_codecs.py` — Multi-trial ($R=30$ distinct nonces/messages, GC-isolated) latency, throughput, and bucket-padding ($\mathcal{B}=64$) benchmarks. Wire sizes reported in the paper come from the 1,000-packet DPI run.
- `code/eval_dpi_and_pcap.py` — Generates valid TCP, UDP, and HTTP/1.1 POST (form field `text=`, server 200 OK) PCAPs across 18 profiles $\times$ 2 regimes (36,000 frames per carrier) and runs real Suricata 8.0.8 with the full ET Open ruleset plus six custom PCRE rules (reported separately, with a `DxD` User-Agent positive control), real nDPI 6.0.0, Wu et al. (2023) GFW TCP rules, and external dictionary F4 checks. The ET Open tarball is downloaded once into `results/et_open/` (git-ignored; SHA-256 recorded in the results JSON). Suricata uses the system `suricata.yaml` (override with `SURICATA_YAML`).
- `code/eval_blind_detectors.py` — Trains 8 blind statistical detectors (D0 OOV purity, D1 first-letter, D2 word-length, D3 stopwords, D4 unigram Zipf, D5 char-bigram, D6 Type-Token Ratio, D7 word-bigram) plus a 5-fold cross-validated joint L2 logistic regression classifier strictly on intact WikiText-2 train, and evaluates against strictly disjoint non-overlapping held-out WikiText-2 test excerpts (plus an in-dict support control), reporting Hanley-McNeil 95% CIs.
- `run_experiments.sh` — Reproduces all 5 experimental phases end to end.
- `data/` — Standard WikiText-2 train/test splits, external English dictionary, official BIP-39 wordlist, and derived `lexicons.json`.
- `results/` — Saved JSON outputs, and the six custom Suricata PCRE rules (`secrypt_dpi.rules`) (PCAPs are regenerated on demand by `eval_dpi_and_pcap.py`).

## Reproducibility

```bash
bash run_experiments.sh
```

**Requirements:** Python 3.10+ (zero third-party Python packages), OpenSSL `libcrypto`, `suricata`, and `ndpiReader` (`nDPI`).
