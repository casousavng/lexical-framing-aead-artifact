#!/usr/bin/env python3
"""
Blind Statistical & Linguistic Red-Team Suite against Real Held-Out WikiText-2 Prose (SECRYPT 2027).
All six detectors are trained EXCLUSIVELY on WikiText-2 train (1.60M tokens) with ZERO knowledge
of any cover lexicon, and evaluated on 1,000 encrypted packets vs. 1,000 disjoint held-out
WikiText-2 test prose excerpts (179.7k tokens):
  D1: Blind First-Letter Distribution (chi-square / negative log-likelihood vs. train a-z shares)
  D2: Blind Word-Length Distribution (negative log-likelihood vs. train word lengths 1..20)
  D3: Blind Stopword Density (fraction of top-30 English function words)
  D4: Blind Empirical Unigram / Zipf Log-Likelihood (Laplace-smoothed train unigram model)
  D5: Blind Character-Bigram Markov Log-Likelihood (27x27 a-z + space transitions)
  D6: Blind Word-Bigram Markov Log-Likelihood (2nd-order syntax/phrase model -> Parrot-is-Dead frontier)
"""

from __future__ import annotations

import collections
import gzip
import json
import math
import random
from pathlib import Path

from lexical_codecs import (
    Bip39LexicalAEAD,
    BitPackedBase256AEAD,
    DistMatchedArithmeticAEAD,
    DistMatchedHuffmanAEAD,
    FF1LexicalCipher,
    StandardBase256AEAD,
    load_lexicon_bundle,
)

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
RESULTS_DIR = BASE_DIR / "results"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)


def roc_auc_signed(pos_scores: list[float], neg_scores: list[float]) -> tuple[float, float]:
    """Returns (signed_auc = P(pos > neg), two_sided_auc = max(s, 1-s))."""
    combined = [(s, 1) for s in pos_scores] + [(s, 0) for s in neg_scores]
    combined.sort(key=lambda x: x[0])
    n_pos = len(pos_scores)
    n_neg = len(neg_scores)
    rank_sum_pos = 0.0
    i = 0
    n = len(combined)
    while i < n:
        j = i
        while j < n and combined[j][0] == combined[i][0]:
            j += 1
        avg_rank = 0.5 * (i + 1 + j)
        for k in range(i, j):
            if combined[k][1] == 1:
                rank_sum_pos += avg_rank
        i = j
    s_auc = (rank_sum_pos - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg)
    return s_auc, max(s_auc, 1.0 - s_auc)


def best_balanced_acc(pos_scores: list[float], neg_scores: list[float]) -> float:
    """Best threshold balanced accuracy (TPR+TNR)/2 over both directions."""
    # Check both higher=pos and lower=pos
    best = 0.5
    n_p = len(pos_scores)
    n_n = len(neg_scores)
    for sign in (1.0, -1.0):
        pts = sorted([(sign * s, 1) for s in pos_scores] + [(sign * s, 0) for s in neg_scores], key=lambda x: x[0])
        tp = n_p
        tn = 0
        i = 0
        while i < len(pts):
            j = i
            while j < len(pts) and pts[j][0] == pts[i][0]:
                if pts[j][1] == 1:
                    tp -= 1
                else:
                    tn += 1
                j += 1
            acc = 0.5 * (tp / n_p + tn / n_n)
            if acc > best:
                best = acc
            i = j
    return best


class BlindCorpusDetectors:
    """Six blind statistical detectors trained strictly on WikiText-2 train."""

    def __init__(self, train_tokens: list[str], ext_dict: set[str]) -> None:
        # Filter train tokens to ext_dict so real prose comparison is on the same lexical support
        clean = [w for w in train_tokens if w in ext_dict]
        n_tok = len(clean)
        word_counts = collections.Counter(clean)
        self.vocab_size = len(word_counts)

        # D1: First-letter log-probs (a..z)
        fl_counts = collections.Counter(w[0] for w in clean)
        self.fl_probs = {chr(c): (fl_counts[chr(c)] + 1.0) / (n_tok + 26.0) for c in range(ord("a"), ord("z") + 1)}

        # D2: Word-length log-probs (1..20)
        wl_counts = collections.Counter(len(w) for w in clean)
        self.wl_probs = {L: (wl_counts[L] + 1.0) / (n_tok + 20.0) for L in range(1, 21)}

        # D3: Top-30 English function/stop words from train
        self.stopwords = set(w for w, _ in word_counts.most_common(30))

        # D4: Blind Empirical Unigram NLL (Laplace-smoothed over train vocab + OOV mass)
        denom_u = n_tok + self.vocab_size + 1.0
        self.unigram_nll = {w: -math.log2((c + 1.0) / denom_u) for w, c in word_counts.items()}
        self.unigram_oov_nll = -math.log2(1.0 / denom_u)

        # D5: Blind Character-Bigram NLL (27 chars: a..z + space)
        chars = "abcdefghijklmnopqrstuvwxyz "
        c2i = {c: i for i, c in enumerate(chars)}
        self.c2i = c2i
        # Sample first 250k words for fast char-bigram training (1.4M chars)
        text_sample = " ".join(clean[:250_000])
        bg = [[1] * 27 for _ in range(27)]
        prev = 26
        for ch in text_sample:
            idx = c2i.get(ch, 26)
            bg[prev][idx] += 1
            prev = idx
        self.char_bg_nll = []
        for row in bg:
            s = sum(row)
            self.char_bg_nll.append([-math.log2(v / s) for v in row])

        # D6: Blind Word-Bigram Markov NLL (interpolated add-alpha with unigram backoff)
        self.word_counts = word_counts
        self.n_tok = n_tok
        bigrams = collections.Counter()
        for a, b in zip(clean, clean[1:]):
            bigrams[(a, b)] += 1
        self.bigrams = bigrams
        # Keep unigram probability lookup for Jelinek-Mercer interpolation (lambda=0.65)
        self.uni_p = {w: (c + 1.0) / denom_u for w, c in word_counts.items()}
        self.uni_oov_p = 1.0 / denom_u

    def score_all(self, tokens: list[str]) -> dict[str, float]:
        n = max(1, len(tokens))
        # D1: First-letter chi-square / Pearson divergence from real English initial-letter frequencies
        fl_c = collections.Counter(w[0] for w in tokens)
        d1_chi2 = sum(((fl_c[ch] - n * p) ** 2) / (n * p) for ch, p in self.fl_probs.items())

        # D2: Word-length mean NLL + chi-square against real English lengths
        wl_c = collections.Counter(min(20, len(w)) for w in tokens)
        d2_chi2 = sum(((wl_c[L] - n * p) ** 2) / (n * p) for L, p in self.wl_probs.items())

        # D3: Stopword fraction (real prose ~0.35, uniform cover ~0.00-0.02 -> negate so higher = encrypted)
        d3_neg_stop = -(sum(1 for w in tokens if w in self.stopwords) / n)

        # D4: Mean empirical unigram negative log-likelihood (bits/word)
        u_nll = self.unigram_nll
        oov = self.unigram_oov_nll
        d4_unigram = sum(u_nll.get(w, oov) for w in tokens) / n

        # D5: Mean character-bigram NLL (bits/char)
        s = " ".join(tokens)
        c2i = self.c2i
        cbg = self.char_bg_nll
        prev = 26
        tot_c = 0.0
        for ch in s:
            idx = c2i.get(ch, 26)
            tot_c += cbg[prev][idx]
            prev = idx
        d5_charbg = tot_c / max(1, len(s))

        # D6: Mean word-bigram Jelinek-Mercer NLL (bits/transition)
        wc = self.word_counts
        bg = self.bigrams
        up = self.uni_p
        uoov = self.uni_oov_p
        lam = 0.65
        tot_wb = 0.0
        for a, b in zip(tokens, tokens[1:]):
            ca = wc.get(a, 0)
            p_bg = (bg.get((a, b), 0) / ca) if ca > 0 else 0.0
            p_u = up.get(b, uoov)
            p = lam * p_bg + (1.0 - lam) * p_u
            tot_wb += -math.log2(p)
        d6_wordbg = tot_wb / max(1, n - 1)

        return {
            "D1_first_letter": d1_chi2,
            "D2_word_length": d2_chi2,
            "D3_stopword_ratio": d3_neg_stop,
            "D4_unigram_zipf": d4_unigram,
            "D5_char_bigram": d5_charbg,
            "D6_word_bigram": d6_wordbg,
        }


def main() -> None:
    bundle = load_lexicon_bundle()
    v_op = bundle["v_op"]
    v_naive = bundle["v_naive_ab"]
    v_bal = bundle["v_balanced"]
    v_bip = bundle["v_bip39"]
    dm_w = bundle["v_distmatch_words"]
    dm_c = bundle["v_distmatch_counts"]

    print("Loading WikiText-2 train/test splits and external dictionary...")
    with gzip.open(DATA_DIR / "en_dictionary_ascii.txt.gz", "rt", encoding="ascii") as f:
        ext_dict = set(line.strip() for line in f if line.strip())
    with gzip.open(DATA_DIR / "wikitext2_train_tokens.txt.gz", "rt", encoding="ascii") as f:
        train_tokens = f.read().split()
    with gzip.open(DATA_DIR / "wikitext2_test_tokens.txt.gz", "rt", encoding="ascii") as f:
        test_tokens_raw = f.read().split()
    # Disjoint held-out real prose tokens (filtered to dictionary words to avoid proper-noun skew)
    test_tokens = [w for w in test_tokens_raw if w in ext_dict]

    print(f"Training 6 blind detectors strictly on WikiText-2 train ({len(train_tokens):,} tokens)...")
    detectors = BlindCorpusDetectors(train_tokens, ext_dict)
    print(f"Top-10 blind stopwords learned from train: {sorted(detectors.stopwords)[:10]} (30 total)")

    key = bytes(range(32))
    rng = random.Random(202706)

    std_naive = StandardBase256AEAD(key, v_op, v_naive, bucket_size=0, use_seq=True)
    std_bal = StandardBase256AEAD(key, v_op, v_bal, bucket_size=0, use_seq=True)
    bitpack = BitPackedBase256AEAD(key, v_op, v_bal, use_seq=True)
    bip39 = Bip39LexicalAEAD(key, v_op, v_bip, bucket_size=0, use_seq=True)
    dm_huff = DistMatchedHuffmanAEAD(key, v_op, dm_w, dm_c, bucket_size=0, use_seq=True)
    dm_arith = DistMatchedArithmeticAEAD(key, v_op, dm_w, dm_c, bucket_size=0, use_seq=True)
    ff1 = FF1LexicalCipher(key[:16], v_op, v_bal)

    N_TRIALS = 1000
    det_names = [
        "D1_first_letter",
        "D2_word_length",
        "D3_stopword_ratio",
        "D4_unigram_zipf",
        "D5_char_bigram",
        "D6_word_bigram",
    ]

    # Evaluate at Regime B operational length m=60 (realistic single-packet) AND long window m=200 (multi-packet flow!)
    all_out: dict = {"n_trials": N_TRIALS, "held_out_test_tokens": len(test_tokens), "experiments": {}}

    for exp_label, m_ops in (("packet_m60", 60), ("flow_m200", 200)):
        print(f"\n=== Blind Red-Team Evaluation: {exp_label} ({N_TRIALS} encrypted vs. {N_TRIALS} real WikiText-2 test excerpts) ===")
        schemes = [
            ("std_base256_naive_ac", lambda i, msg: std_naive.seal(msg, nonce=rng.randbytes(12), seq=i).split(" ")),
            ("std_base256_balanced", lambda i, msg: std_bal.seal(msg, nonce=rng.randbytes(12), seq=i).split(" ")),
            ("bitpack_base256", lambda i, msg: bitpack.seal(msg, nonce=rng.randbytes(12), seq=i).split(" ")),
            ("bip39_n2048", lambda i, msg: bip39.seal(msg, seq=i).split(" ")),
            ("nist_ff1_r256", lambda i, msg: ff1.encrypt(msg, tweak=i.to_bytes(8, "big")).split(" ")),
            ("dm_huffman_14k", lambda i, msg: dm_huff.seal(msg, nonce=rng.randbytes(12), seq=i).split(" ")),
            ("dm_arith_14k", lambda i, msg: dm_arith.seal(msg, nonce=rng.randbytes(12), seq=i).split(" ")),
        ]
        # Skip FF1 at m=200 only if slow? No, 1000 calls at m=200 in pure Python FF1 would be ~30s; run FF1 at m=60 (1000 trials) and m=200 (200 trials)
        exp_res = {}
        for sname, sfn in schemes:
            n_cur = 200 if (sname == "nist_ff1_r256" and m_ops == 200) else N_TRIALS
            pos_scores: dict[str, list[float]] = {d: [] for d in det_names}
            neg_scores: dict[str, list[float]] = {d: [] for d in det_names}
            tok_lens = []
            for i in range(n_cur):
                msg = [v_op[rng.randrange(20)] for _ in range(m_ops)]
                ct_toks = sfn(i, msg)
                w_len = len(ct_toks)
                tok_lens.append(w_len)
                # Match EXACT word-length window from disjoint held-out WikiText-2 test prose!
                start = rng.randrange(0, len(test_tokens) - w_len - 1)
                prose_toks = test_tokens[start : start + w_len]

                sc_pos = detectors.score_all(ct_toks)
                sc_neg = detectors.score_all(prose_toks)
                for d in det_names:
                    pos_scores[d].append(sc_pos[d])
                    neg_scores[d].append(sc_neg[d])

            metrics = {"mean_tokens": round(sum(tok_lens) / len(tok_lens), 1), "n_trials": n_cur, "detectors": {}}
            line = f"  {sname:21s} ({metrics['mean_tokens']:5.1f}w) |"
            for d in det_names:
                s_auc, ts_auc = roc_auc_signed(pos_scores[d], neg_scores[d])
                acc = best_balanced_acc(pos_scores[d], neg_scores[d])
                m_pos = sum(pos_scores[d]) / len(pos_scores[d])
                m_neg = sum(neg_scores[d]) / len(neg_scores[d])
                metrics["detectors"][d] = {
                    "signed_auc": round(s_auc, 4),
                    "roc_auc": round(ts_auc, 4),
                    "balanced_acc": round(acc, 4),
                    "mean_enc": round(m_pos, 4),
                    "mean_prose": round(m_neg, 4),
                }
                sign_ch = "+" if s_auc >= 0.5 else "-"
                line += f" {d[:2]}:{ts_auc:.3f}({sign_ch})"
            print(line)
            exp_res[sname] = metrics
        all_out["experiments"][exp_label] = exp_res

    (RESULTS_DIR / "blind_detector_results.json").write_text(json.dumps(all_out, indent=2), encoding="ascii")
    print("\nSaved secrypt2027/results/blind_detector_results.json")


if __name__ == "__main__":
    main()
