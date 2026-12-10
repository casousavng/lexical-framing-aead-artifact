#!/usr/bin/env python3
"""
Builds reproducible real-world English corpora and lexicons for the SECRYPT 2027 study:
  1. Downloads standard WikiText-2 train and held-out test splits (Merity et al., ICLR 2017).
  2. Builds external ASCII-only English dictionary from /usr/share/dict/words (zero manual additions).
  3. Produces four evaluated lexicons + empirical unigram distribution (train split only):
       - V_op (M=20): closed-domain industrial/SCADA telemetry commands (disjoint from cover sets)
       - V_naive_ab (N=256): alphabetically truncated first 256 BIP-39 words (alphabet-bias pitfall)
       - V_balanced (N=256): stratified a-z common English words (Hamilton apportionment on train initial-letter share)
       - V_bip39 (N=2048): official BIP-39 English wordlist
       - V_distmatch (N=14,602): full WikiText-2 train dictionary vocabulary (all in external dict) with empirical counts
"""

from __future__ import annotations

import collections
import gzip
import hashlib
import json
import re
import urllib.request
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)

WT2_BASE = "https://raw.githubusercontent.com/pytorch/examples/main/word_language_model/data/wikitext-2"

# M=20 closed-domain SCADA/field telemetry operational vocabulary (strictly disjoint from cover sets)
V_OP = [
    "cmdalert", "cmdabort", "cmdreboot", "cmdsync", "cmdstandby",
    "valopen", "valclose", "valflush", "valhold", "valbypass",
    "sensvolt", "senspres", "senstemp", "sensflow", "sensbatt",
    "statnorm", "stathigh", "statlow", "statack", "statfault",
]

WORD_RE = re.compile(r"^[a-z]{1,20}$")


def sha256_lines(items: list[str]) -> str:
    payload = ("\n".join(items) + "\n").encode("ascii")
    return hashlib.sha256(payload).hexdigest()


def fetch_wikitext_split(split_name: str) -> list[str]:
    url = f"{WT2_BASE}/{split_name}.txt"
    req = urllib.request.Request(url, headers={"User-Agent": "Secrypt2027CorpusBuilder/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        raw = resp.read().decode("utf-8", errors="ignore")
    tokens: list[str] = []
    for line in raw.splitlines():
        s = line.strip()
        # Skip empty lines and WikiText section headers ("= Title =")
        if not s or (s.startswith("=") and s.endswith("=")):
            continue
        for tok in s.split():
            if tok in ("<unk>", "@-@", "@.@", "@,@"):
                continue
            low = tok.lower()
            if WORD_RE.match(low):
                tokens.append(low)
    return tokens


def load_system_dictionary() -> set[str]:
    dict_path = Path("/usr/share/dict/words")
    if not dict_path.exists():
        raise FileNotFoundError("/usr/share/dict/words not found")
    words = set()
    with dict_path.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            w = line.strip().lower()
            if w and w.isascii() and w.isalpha():
                words.add(w)
    return words


def main() -> None:
    print("[1/5] Loading external English dictionary (/usr/share/dict/words)...")
    ext_dict = load_system_dictionary()
    sorted_dict = sorted(ext_dict)
    dict_gz = DATA_DIR / "en_dictionary_ascii.txt.gz"
    with gzip.open(dict_gz, "wt", encoding="ascii", compresslevel=9) as f:
        for w in sorted_dict:
            f.write(w + "\n")
    dict_sha = sha256_lines(sorted_dict)
    print(f"      External dictionary: {len(sorted_dict):,} words (SHA-256: {dict_sha[:16]}...)")

    print("[2/5] Loading official BIP-39 English wordlist (N=2048)...")
    bip39_path = DATA_DIR / "bip39_english.txt"
    bip39 = [line.strip() for line in bip39_path.read_text(encoding="ascii").splitlines() if line.strip()]
    assert len(bip39) == 2048 and len(set(bip39)) == 2048
    bip39_in_dict = sum(1 for w in bip39 if w in ext_dict)
    print(f"      BIP-39: {len(bip39)} words ({bip39_in_dict}/2048 in /usr/share/dict/words)")

    print("[3/5] Downloading standard WikiText-2 train and held-out test splits...")
    train_tokens = fetch_wikitext_split("train")
    test_tokens = fetch_wikitext_split("test")
    print(f"      WikiText-2 train clean tokens: {len(train_tokens):,}")
    print(f"      WikiText-2 test  clean tokens: {len(test_tokens):,}")

    with gzip.open(DATA_DIR / "wikitext2_train_tokens.txt.gz", "wt", encoding="ascii", compresslevel=6) as f:
        f.write(" ".join(train_tokens) + "\n")
    with gzip.open(DATA_DIR / "wikitext2_test_tokens.txt.gz", "wt", encoding="ascii", compresslevel=6) as f:
        f.write(" ".join(test_tokens) + "\n")

    print("[4/5] Constructing lexicons (train split only; zero leakage from test split)...")
    op_set = set(V_OP)
    assert len(op_set) == 20 and op_set.isdisjoint(set(bip39))

    train_counts = collections.Counter(train_tokens)
    valid_train_counts = {
        w: c for w, c in train_counts.items()
        if w in ext_dict and w not in op_set
    }

    # 1. Naive alphabetically truncated cover list (N=256): first 256 BIP-39 words present in ext_dict (a-b only!)
    v_naive_ab = [w for w in bip39 if w in ext_dict and w not in op_set][:256]
    assert len(v_naive_ab) == 256

    # 2. Balanced a-z uniform cover list (N=256): stratified by WikiText-2 train initial-letter distribution
    #    using common >=3-char content words in ext_dict
    first_letter_counts = collections.Counter(w[0] for w in train_tokens if w in valid_train_counts)
    total_fl = sum(first_letter_counts.values())
    candidates_by_letter: dict[str, list[str]] = {chr(c): [] for c in range(ord("a"), ord("z") + 1)}
    for w, _ in sorted(valid_train_counts.items(), key=lambda kv: (-kv[1], kv[0])):
        if len(w) >= 3:
            candidates_by_letter[w[0]].append(w)

    # Hamilton largest-remainder apportionment matching train initial-letter probabilities
    # (no artificial floor=1 on ultra-rare letters x/z whose expected quota is < 0.1)
    quotas = {}
    remainders = {}
    for ch in sorted(candidates_by_letter):
        exact = 256.0 * first_letter_counts[ch] / total_fl
        base = min(len(candidates_by_letter[ch]), int(exact))
        quotas[ch] = base
        remainders[ch] = exact - base
    while sum(quotas.values()) > 256:
        ch = min((c for c in quotas if quotas[c] > 0), key=lambda c: remainders[c])
        quotas[ch] -= 1
    while sum(quotas.values()) < 256:
        ch = max((c for c in quotas if quotas[c] < len(candidates_by_letter[c])), key=lambda c: remainders[c])
        quotas[ch] += 1
        remainders[ch] = -1.0

    v_balanced = []
    for ch in sorted(quotas):
        v_balanced.extend(candidates_by_letter[ch][:quotas[ch]])
    v_balanced = sorted(v_balanced)
    assert len(v_balanced) == 256 and len(set(v_balanced)) == 256
    assert set(v_balanced).isdisjoint(op_set)

    # 3. Distribution-Matched Real-Corpus Codebook (FULL WikiText-2 train dictionary vocab, including stopwords)
    #    Keep exact empirical counts from TRAIN split only (zero leakage from held-out test split).
    top_all = sorted(valid_train_counts.items(), key=lambda kv: (-kv[1], kv[0]))
    v_distmatch_words = [w for w, _ in top_all]
    v_distmatch_counts = [c for _, c in top_all]
    total_valid_train = sum(valid_train_counts.values())
    coverage_train = sum(v_distmatch_counts) / total_valid_train
    dm_set = set(v_distmatch_words)
    test_valid = [w for w in test_tokens if w in ext_dict]
    coverage_test = sum(1 for w in test_valid if w in dm_set) / len(test_valid)

    # Compute Shannon entropy of the empirical full-dictionary unigram distribution
    import math
    total_dm = sum(v_distmatch_counts)
    h_unigram = -sum((c / total_dm) * math.log2(c / total_dm) for c in v_distmatch_counts)

    print(f"      V_naive_ab:  256 words (letters: {sorted(set(w[0] for w in v_naive_ab))}, range: {v_naive_ab[0]}..{v_naive_ab[-1]})")
    print(f"      V_balanced:  256 words ({len(set(w[0] for w in v_balanced))}/26 letters, mean len: {sum(len(w) for w in v_balanced)/256:.2f})")
    print(f"      V_distmatch: {len(v_distmatch_words):,} words (H_unigram = {h_unigram:.3f} bits/word, train cov: {coverage_train*100:.2f}%, test cov: {coverage_test*100:.2f}%)")
    print(f"      Top-12 distmatch words: {v_distmatch_words[:12]}")

    print("[5/5] Saving secrypt2027/data/lexicons.json...")
    bundle = {
        "corpus": "WikiText-2 (Merity et al., ICLR 2017)",
        "external_dict_source": "/usr/share/dict/words (ASCII lowercase alphabetic)",
        "external_dict_size": len(sorted_dict),
        "external_dict_sha256": dict_sha,
        "train_total_tokens": len(train_tokens),
        "test_total_tokens": len(test_tokens),
        "v_op": V_OP,
        "v_op_sha256": sha256_lines(V_OP),
        "v_naive_ab": v_naive_ab,
        "v_naive_ab_sha256": sha256_lines(v_naive_ab),
        "v_balanced": v_balanced,
        "v_balanced_sha256": sha256_lines(v_balanced),
        "v_bip39": bip39,
        "v_bip39_sha256": sha256_lines(bip39),
        "bip39_in_ext_dict": bip39_in_dict,
        "v_distmatch_words": v_distmatch_words,
        "v_distmatch_counts": v_distmatch_counts,
        "v_distmatch_sha256": sha256_lines(v_distmatch_words),
        "distmatch_h_unigram_bits": round(h_unigram, 4),
        "distmatch_train_coverage": round(coverage_train, 6),
        "distmatch_test_coverage": round(coverage_test, 6),
    }
    (DATA_DIR / "lexicons.json").write_text(json.dumps(bundle, indent=2), encoding="ascii")
    print("Done.")


if __name__ == "__main__":
    main()
