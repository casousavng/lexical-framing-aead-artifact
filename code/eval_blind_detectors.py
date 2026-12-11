#!/usr/bin/env python3
"""
Blind Statistical & Linguistic Red-Team Suite against Real Held-Out WikiText-2 Prose (SECRYPT 2027).
All detectors are trained EXCLUSIVELY on intact (unfiltered) WikiText-2 train (1,596,168 tokens)
with ZERO knowledge of any cover lexicon, and evaluated against STRICTLY DISJOINT non-overlapping
excerpts from held-out WikiText-2 test (179,702 tokens):
  D0: Blind Dictionary-Purity / OOV Rate (negated fraction outside /usr/share/dict/words)
  D1: Blind First-Letter Pearson Chi-Square (a..z vs. train shares)
  D2: Blind Word-Length Pearson Chi-Square (lengths 1..20 vs. train shares)
  D3: Blind Stopword Density (fraction of top-30 English function words from train)
  D4: Blind Empirical Unigram / Zipf NLL (Laplace-smoothed train unigram model)
  D5: Blind Character-Bigram Markov NLL (27x27 a-z + space on intact train text)
  D6: Blind Type-Token Ratio (TTR = |unique(w)| / |w|, direct topical-repetition detector)
  D7: Blind Word-Bigram Markov NLL (2nd-order syntax on intact train prose -> Parrot-is-Dead frontier)
  DJ: 5-Fold Cross-Validated Joint L2 Logistic Regression combining non-bigram features (D1..D6)

Also reports a dictionary-matched support control (filtering test prose to /usr/share/dict/words)
to separate OOV/proper-noun shift from intrinsic unigram matching.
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


def auc_ci95(auc: float, n_pos: int, n_neg: int) -> float:
    """Hanley-McNeil (1982) 95% half-width for a ROC-AUC estimate."""
    q1 = auc / (2.0 - auc)
    q2 = 2.0 * auc * auc / (1.0 + auc)
    var = (auc * (1.0 - auc) + (n_pos - 1) * (q1 - auc * auc) + (n_neg - 1) * (q2 - auc * auc)) / (n_pos * n_neg)
    return 1.96 * math.sqrt(max(0.0, var))


def logistic_5fold_auc(
    pos_feats: list[list[float]],
    neg_feats: list[list[float]],
    l2: float = 1e-2,
    steps: int = 120,
    lr: float = 0.25,
) -> float:
    """Zero-dependency 5-fold cross-validated L2-regularized logistic regression ROC-AUC."""
    n_pos = len(pos_feats)
    n_neg = len(neg_feats)
    d = len(pos_feats[0])
    # Deterministic fold assignment preserving class balance
    pos_oof: list[float] = []
    neg_oof: list[float] = []

    for fold in range(5):
        tr_x: list[list[float]] = []
        tr_y: list[float] = []
        te_pos: list[list[float]] = []
        te_neg: list[list[float]] = []
        for idx, x in enumerate(pos_feats):
            if idx % 5 == fold:
                te_pos.append(x)
            else:
                tr_x.append(x)
                tr_y.append(1.0)
        for idx, x in enumerate(neg_feats):
            if idx % 5 == fold:
                te_neg.append(x)
            else:
                tr_x.append(x)
                tr_y.append(0.0)

        # Standardize strictly using training fold statistics
        n_tr = len(tr_x)
        means = [sum(row[j] for row in tr_x) / n_tr for j in range(d)]
        stds = [
            max(1e-8, math.sqrt(sum((row[j] - means[j]) ** 2 for row in tr_x) / n_tr))
            for j in range(d)
        ]
        tr_z = [[(row[j] - means[j]) / stds[j] for j in range(d)] for row in tr_x]

        w = [0.0] * d
        b = 0.0
        for _ in range(steps):
            gw = [l2 * w[j] for j in range(d)]
            gb = 0.0
            for row, y in zip(tr_z, tr_y):
                z = b + sum(w[j] * row[j] for j in range(d))
                z = max(-30.0, min(30.0, z))
                p = 1.0 / (1.0 + math.exp(-z))
                err = p - y
                gb += err
                for j in range(d):
                    gw[j] += err * row[j]
            inv_n = 1.0 / n_tr
            b -= lr * gb * inv_n
            for j in range(d):
                w[j] -= lr * gw[j] * inv_n

        for row in te_pos:
            z = b + sum(w[j] * (row[j] - means[j]) / stds[j] for j in range(d))
            pos_oof.append(z)
        for row in te_neg:
            z = b + sum(w[j] * (row[j] - means[j]) / stds[j] for j in range(d))
            neg_oof.append(z)

    _, ts_auc = roc_auc_signed(pos_oof, neg_oof)
    return ts_auc


class BlindCorpusDetectors:
    """Eight blind statistical detectors trained strictly on intact WikiText-2 train."""

    def __init__(self, train_tokens: list[str], ext_dict: set[str]) -> None:
        self.ext_dict = ext_dict
        n_tok = len(train_tokens)
        word_counts = collections.Counter(train_tokens)
        self.vocab_size = len(word_counts)

        # D1: First-letter probs (a..z) on intact train prose
        fl_counts = collections.Counter(w[0] for w in train_tokens)
        self.fl_probs = {chr(c): (fl_counts[chr(c)] + 1.0) / (n_tok + 26.0) for c in range(ord("a"), ord("z") + 1)}

        # D2: Word-length probs (1..20) on intact train prose
        wl_counts = collections.Counter(min(20, len(w)) for w in train_tokens)
        self.wl_probs = {L: (wl_counts[L] + 1.0) / (n_tok + 20.0) for L in range(1, 21)}

        # D3: Top-30 English function/stop words learned from intact train
        self.stopwords = set(w for w, _ in word_counts.most_common(30))

        # D4: Blind Empirical Unigram NLL (Laplace-smoothed over full train vocab)
        denom_u = n_tok + self.vocab_size + 1.0
        self.unigram_nll = {w: -math.log2((c + 1.0) / denom_u) for w, c in word_counts.items()}
        self.unigram_oov_nll = -math.log2(1.0 / denom_u)

        # D5: Blind Character-Bigram NLL (27 chars: a..z + space) on intact train sentences
        chars = "abcdefghijklmnopqrstuvwxyz "
        self.c2i = {c: i for i, c in enumerate(chars)}
        text_sample = " ".join(train_tokens[:300_000])
        bg = [[1] * 27 for _ in range(27)]
        prev = 26
        for ch in text_sample:
            idx = self.c2i.get(ch, 26)
            bg[prev][idx] += 1
            prev = idx
        self.char_bg_nll = []
        for row in bg:
            s = sum(row)
            self.char_bg_nll.append([-math.log2(v / s) for v in row])

        # D7: Blind Word-Bigram Markov NLL on intact train prose (no deleted words!)
        self.word_counts = word_counts
        bigrams = collections.Counter()
        for a, b in zip(train_tokens, train_tokens[1:]):
            bigrams[(a, b)] += 1
        self.bigrams = bigrams
        self.uni_p = {w: (c + 1.0) / denom_u for w, c in word_counts.items()}
        self.uni_oov_p = 1.0 / denom_u

    def score_all(self, tokens: list[str]) -> dict[str, float]:
        n = max(1, len(tokens))
        # D0: Negated OOV rate (encrypted dict codecs = 0.0, intact prose ~ -0.131 -> higher = encrypted)
        oov_rate = sum(1 for w in tokens if w not in self.ext_dict) / n
        d0_neg_oov = -oov_rate

        # D1: First-letter Pearson chi-square
        fl_c = collections.Counter(w[0] for w in tokens)
        d1_chi2 = sum(((fl_c[ch] - n * p) ** 2) / (n * p) for ch, p in self.fl_probs.items())

        # D2: Word-length Pearson chi-square
        wl_c = collections.Counter(min(20, len(w)) for w in tokens)
        d2_chi2 = sum(((wl_c[L] - n * p) ** 2) / (n * p) for L, p in self.wl_probs.items())

        # D3: Negated stopword fraction
        d3_neg_stop = -(sum(1 for w in tokens if w in self.stopwords) / n)

        # D4: Mean empirical unigram NLL (bits/word)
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

        # D6: Type-Token Ratio (unique words / total words -> higher = i.i.d., lower = topical repetition)
        d6_ttr = len(set(tokens)) / n

        # D7: Mean word-bigram Jelinek-Mercer NLL (bits/transition)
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
            tot_wb += -math.log2(lam * p_bg + (1.0 - lam) * p_u)
        d7_wordbg = tot_wb / max(1, n - 1)

        return {
            "D0_oov_purity": d0_neg_oov,
            "D1_first_letter": d1_chi2,
            "D2_word_length": d2_chi2,
            "D3_stopword_ratio": d3_neg_stop,
            "D4_unigram_zipf": d4_unigram,
            "D5_char_bigram": d5_charbg,
            "D6_ttr": d6_ttr,
            "D7_word_bigram": d7_wordbg,
        }


def build_disjoint_slices(corpus: list[str], lengths: list[int]) -> list[list[str]]:
    """Extracts strictly non-overlapping contiguous excerpts matching exact lengths."""
    slices: list[list[str]] = []
    pos = 0
    total = len(corpus)
    for w_len in lengths:
        if pos + w_len > total:
            raise RuntimeError(f"Insufficient test corpus ({total}) for non-overlapping slices at pos={pos}, w_len={w_len}")
        slices.append(corpus[pos : pos + w_len])
        pos += w_len
    return slices


def main() -> None:
    bundle = load_lexicon_bundle()
    v_op = bundle["v_op"]
    v_naive = bundle["v_naive_ab"]
    v_bal = bundle["v_balanced"]
    v_bip = bundle["v_bip39"]
    dm_w = bundle["v_distmatch_words"]
    dm_c = bundle["v_distmatch_counts"]

    print("Loading intact WikiText-2 train/test splits and external dictionary...")
    with gzip.open(DATA_DIR / "en_dictionary_ascii.txt.gz", "rt", encoding="ascii") as f:
        ext_dict = set(line.strip() for line in f if line.strip())
    with gzip.open(DATA_DIR / "wikitext2_train_tokens.txt.gz", "rt", encoding="ascii") as f:
        train_tokens = f.read().split()
    with gzip.open(DATA_DIR / "wikitext2_test_tokens.txt.gz", "rt", encoding="ascii") as f:
        test_tokens_intact = f.read().split()
    test_tokens_indict = [w for w in test_tokens_intact if w in ext_dict]

    print(
        f"Training 8 blind detectors on INTACT WikiText-2 train ({len(train_tokens):,} tokens); "
        f"held-out test: {len(test_tokens_intact):,} intact ({len(test_tokens_indict):,} in-dict, "
        f"{(1 - len(test_tokens_indict)/len(test_tokens_intact))*100:.2f}% OOV)..."
    )
    detectors = BlindCorpusDetectors(train_tokens, ext_dict)

    key = bytes(range(32))
    rng = random.Random(202706)

    std_naive = StandardBase256AEAD(key, v_op, v_naive, bucket_size=0, use_seq=True)
    std_bal = StandardBase256AEAD(key, v_op, v_bal, bucket_size=0, use_seq=True)
    bitpack = BitPackedBase256AEAD(key, v_op, v_bal, use_seq=True)
    bip39 = Bip39LexicalAEAD(key, v_op, v_bip, bucket_size=0, use_seq=True)
    dm_huff = DistMatchedHuffmanAEAD(key, v_op, dm_w, dm_c, bucket_size=0, use_seq=True)
    dm_arith = DistMatchedArithmeticAEAD(key, v_op, dm_w, dm_c, bucket_size=0, use_seq=True)
    dm_arith_b64 = DistMatchedArithmeticAEAD(key, v_op, dm_w, dm_c, bucket_size=64, use_seq=True)
    ff1 = FF1LexicalCipher(key[:16], v_op, v_bal)

    det_names = [
        "D0_oov_purity",
        "D1_first_letter",
        "D2_word_length",
        "D3_stopword_ratio",
        "D4_unigram_zipf",
        "D5_char_bigram",
        "D6_ttr",
        "D7_word_bigram",
    ]
    joint_cols = ["D1_first_letter", "D2_word_length", "D3_stopword_ratio", "D4_unigram_zipf", "D5_char_bigram", "D6_ttr"]

    all_out: dict = {
        "train_tokens_intact": len(train_tokens),
        "test_tokens_intact": len(test_tokens_intact),
        "test_tokens_indict": len(test_tokens_indict),
        "test_oov_pct": round((1.0 - len(test_tokens_indict) / len(test_tokens_intact)) * 100.0, 2),
        "disjoint_non_overlapping_test_slices": True,
        "experiments": {},
        "indict_support_control_m60": {},
    }

    # Evaluate at m=60 (1,000 strictly disjoint slices) AND m=200 (700 strictly disjoint slices: 700*254=177.8k < 179.7k)
    for exp_label, m_ops, n_trials in (("packet_m60", 60, 1000), ("flow_m200", 200, 700)):
        print(f"\n=== Blind Red-Team (INTACT disjoint test): {exp_label} (n={n_trials}) ===")
        schemes = [
            ("std_base256_naive_ac", lambda i, msg: std_naive.seal(msg, nonce=rng.randbytes(12), seq=i).split(" ")),
            ("std_base256_balanced", lambda i, msg: std_bal.seal(msg, nonce=rng.randbytes(12), seq=i).split(" ")),
            ("bitpack_base256", lambda i, msg: bitpack.seal(msg, nonce=rng.randbytes(12), seq=i).split(" ")),
            ("bip39_n2048", lambda i, msg: bip39.seal(msg, seq=i).split(" ")),
            ("nist_ff1_r256", lambda i, msg: ff1.encrypt(msg, tweak=i.to_bytes(8, "big")).split(" ")),
            ("dm_huffman_14k", lambda i, msg: dm_huff.seal(msg, nonce=rng.randbytes(12), seq=i).split(" ")),
            ("dm_arith_14k", lambda i, msg: dm_arith.seal(msg, nonce=rng.randbytes(12), seq=i).split(" ")),
        ]
        if m_ops == 60:
            schemes.append(
                ("dm_arith_B64_padded", lambda i, msg: dm_arith_b64.seal(msg, nonce=rng.randbytes(12), seq=i).split(" "))
            )

        exp_res = {}
        for sname, sfn in schemes:
            n_cur = 200 if (sname == "nist_ff1_r256" and m_ops == 200) else n_trials
            enc_frames: list[list[str]] = []
            for i in range(n_cur):
                msg = [v_op[rng.randrange(20)] for _ in range(m_ops)]
                enc_frames.append(sfn(i, msg))
            lens = [len(f) for f in enc_frames]
            prose_slices = build_disjoint_slices(test_tokens_intact, lens)

            pos_scores: dict[str, list[float]] = {d: [] for d in det_names}
            neg_scores: dict[str, list[float]] = {d: [] for d in det_names}
            pos_joint: list[list[float]] = []
            neg_joint: list[list[float]] = []

            for ct_toks, pr_toks in zip(enc_frames, prose_slices):
                sp = detectors.score_all(ct_toks)
                sn = detectors.score_all(pr_toks)
                for d in det_names:
                    pos_scores[d].append(sp[d])
                    neg_scores[d].append(sn[d])
                pos_joint.append([sp[c] for c in joint_cols])
                neg_joint.append([sn[c] for c in joint_cols])

            joint_auc = logistic_5fold_auc(pos_joint, neg_joint)
            metrics = {
                "mean_tokens": round(sum(lens) / len(lens), 1),
                "n_trials": n_cur,
                "detectors": {},
                "joint_D1_to_D6_5fold_auc": round(joint_auc, 4),
                "joint_D1_to_D6_ci95": round(auc_ci95(joint_auc, n_cur, n_cur), 4),
            }
            line = f"  {sname:21s} ({metrics['mean_tokens']:5.1f}w) |"
            for d in det_names:
                s_auc, ts_auc = roc_auc_signed(pos_scores[d], neg_scores[d])
                m_pos = sum(pos_scores[d]) / len(pos_scores[d])
                m_neg = sum(neg_scores[d]) / len(neg_scores[d])
                metrics["detectors"][d] = {
                    "signed_auc": round(s_auc, 4),
                    "roc_auc": round(ts_auc, 4),
                    "ci95": round(auc_ci95(ts_auc, n_cur, n_cur), 4),
                    "mean_enc": round(m_pos, 4),
                    "mean_prose": round(m_neg, 4),
                }
                sign_ch = "+" if s_auc >= 0.5 else "-"
                line += f" {d[:2]}:{ts_auc:.3f}({sign_ch})"
            line += f" | Joint(D1-6):{joint_auc:.3f}"
            print(line)
            exp_res[sname] = metrics

            # Also compute dictionary-matched support control at m=60 for DM codecs
            if m_ops == 60 and sname in ("dm_huffman_14k", "dm_arith_14k"):
                ctrl_slices = build_disjoint_slices(test_tokens_indict, lens)
                ctrl_det = {}
                cp: dict[str, list[float]] = {d: [] for d in det_names}
                cn: dict[str, list[float]] = {d: [] for d in det_names}
                for ct_toks, pr_toks in zip(enc_frames, ctrl_slices):
                    sp = detectors.score_all(ct_toks)
                    sn = detectors.score_all(pr_toks)
                    for d in det_names:
                        cp[d].append(sp[d])
                        cn[d].append(sn[d])
                for d in det_names:
                    s_a, ts_a = roc_auc_signed(cp[d], cn[d])
                    ctrl_det[d] = {
                        "signed_auc": round(s_a, 4),
                        "roc_auc": round(ts_a, 4),
                        "ci95": round(auc_ci95(ts_a, len(cp[d]), len(cn[d])), 4),
                        "mean_enc": round(sum(cp[d]) / len(cp[d]), 4),
                        "mean_prose": round(sum(cn[d]) / len(cn[d]), 4),
                    }
                all_out["indict_support_control_m60"][sname] = ctrl_det

        all_out["experiments"][exp_label] = exp_res

    print("\n=== In-Dict Support Control at m=60 (removes OOV proper-noun shift) ===")
    for sname, cdet in all_out["indict_support_control_m60"].items():
        s = f"  {sname:16s} |"
        for d in det_names[1:]:
            s += f" {d[:2]}:{cdet[d]['roc_auc']:.3f}"
        print(s)

    (RESULTS_DIR / "blind_detector_results.json").write_text(json.dumps(all_out, indent=2), encoding="ascii")
    print("\nSaved secrypt2027/results/blind_detector_results.json")


if __name__ == "__main__":
    main()
