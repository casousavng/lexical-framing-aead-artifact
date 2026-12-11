#!/usr/bin/env python3
"""
Unified Lexical Authenticated Encryption Codecs for SECRYPT 2027 Study:
  1. ModularLexicalAEAD         : Additive (Z_N, +) framing (N=20 legacy pitfall, N=256 reference)
  2. StandardBase256AEAD        : Unmodified RFC 8439 + Base-256 (naive a-c OR balanced a-z,
                                  HKDF-SHA256 subkey, optional 32-bit encrypted replay seq & B=64 pad)
  3. BitPackedBase256AEAD       : Base-20 bit-packed + unmodified RFC 8439 + Balanced Base-256
  4. Bip39LexicalAEAD           : Positive N != 256 (N=2048 BIP-39) with 99-bit Nonce-KDF + 0..10-bit det-tail
  5. DistMatchedHuffmanAEAD     : Prefix-free Canonical Huffman over WikiText-2 train unigrams (N=14,602)
  6. DistMatchedArithmeticAEAD  : Exact 32-bit Integer Arithmetic coding over WikiText-2 unigrams (N=14,602)
  7. FF1LexicalCipher           : External NIST SP 800-38G FF1 baseline (radix 256)
  8. AsciiArmorAEAD             : Standard Base64 / Base32 / Hex baselines over indexed RFC 8439

Security Hardening:
  - Per-codec HKDF-SHA256 (RFC 5869) subkeys (K_aead, K_hdr) for all AEAD framing codecs.
  - Strict MAC-before-tail/re-encode verification and uniform AuthenticationError on all open() failures.
  - Distribution-matched codecs emit a public fixed word count r = R(8|Blob|) (stopping="fixed", default)
    instead of stopping at the first word covering 8|Blob| bits (stopping="renewal", legacy pitfall).
"""

from __future__ import annotations

import base64
import bisect
import hashlib
import heapq
import hmac
import json
import math
import os
import struct
from pathlib import Path
from typing import Optional

from crypto_core import (
    AuthenticationError,
    NIST_FF1,
    ReplayWindow,
    aead_chacha20_poly1305_open,
    aead_chacha20_poly1305_seal,
    chacha20_block,
    chacha20_xor,
    derive_codec_subkeys,
    poly1305_aead_input,
    poly1305_key_gen,
    poly1305_mac,
)

DATA_DIR = Path(__file__).resolve().parent.parent / "data"


def load_lexicon_bundle() -> dict:
    return json.loads((DATA_DIR / "lexicons.json").read_text(encoding="ascii"))


FIXED_COUNT_SEC_BITS = 40
_SEAL_RETRIES = 8


class FixedWordCount:
    """
    Public word-count schedule r = R(n) for distribution-matched framing.

    R(n) is the smallest r such that the Chernoff bound on
        Pr[ sum_{i<r} cost(w_i) < n + slack ],  w_i i.i.d. ~ Q,
    is at most 2^-sec_bits, where cost(w) is the Huffman code length or the
    arithmetic self-information -log2 Q(w). Because r depends only on the public
    blob length, emitted frames are exactly r i.i.d. Q-words except on the
    (<= 2^-sec_bits) event that r words do not cover the blob, which seal() handles
    by resampling the nonce.
    """

    def __init__(self, costs_probs: list[tuple[float, float]], slack_bits: int = 0, sec_bits: int = FIXED_COUNT_SEC_BITS) -> None:
        grouped: dict[float, float] = {}
        for c, p in costs_probs:
            grouped[c] = grouped.get(c, 0.0) + p
        thetas = [k / 160.0 for k in range(1, 241)]
        self._grid = [
            (th, math.log(sum(p * math.exp(-th * c) for c, p in grouped.items()))) for th in thetas
        ]
        self.slack_bits = slack_bits
        self.sec_bits = sec_bits
        self._cache: dict[int, int] = {}

    def log2_tail_bound(self, nbits: int, r: int) -> float:
        target = nbits + self.slack_bits
        return min(th * target + r * lm for th, lm in self._grid) / math.log(2.0)

    def __call__(self, nbits: int) -> int:
        cached = self._cache.get(nbits)
        if cached is not None:
            return cached
        hi = 1
        while self.log2_tail_bound(nbits, hi) > -self.sec_bits:
            hi *= 2
        lo = hi // 2 + 1 if hi > 1 else 1
        while lo < hi:
            mid = (lo + hi) // 2
            if self.log2_tail_bound(nbits, mid) <= -self.sec_bits:
                hi = mid
            else:
                lo = mid + 1
        self._cache[nbits] = lo
        return lo


def hdr_keystream(k_hdr: bytes, nonce: bytes, nbytes: int, first_counter: int = 1) -> bytes:
    n_blocks = (nbytes + 63) // 64
    return b"".join(chacha20_block(k_hdr, first_counter + i, nonce) for i in range(n_blocks))[:nbytes]


class LazyTailStream:
    """Blob || ChaCha20(K_hdr, counters 1.., nonce), extended one 64-byte block at a time on demand."""

    __slots__ = ("buf", "k_hdr", "nonce", "ctr")

    def __init__(self, prefix: bytes, k_hdr: bytes, nonce: bytes) -> None:
        self.buf = bytearray(prefix)
        self.k_hdr = k_hdr
        self.nonce = nonce
        self.ctr = 1

    def byte(self, i: int) -> int:
        while i >= len(self.buf):
            self.buf += chacha20_block(self.k_hdr, self.ctr, self.nonce)
            self.ctr += 1
        return self.buf[i]


def strict_split_ascii(wire: str) -> list[str]:
    """Strict canonical wire parser: pure lowercase ASCII, single space separator, no edge/control whitespace."""
    if not isinstance(wire, str) or not wire:
        raise ValueError("Wire frame must be a non-empty string.")
    if not wire.isascii():
        raise ValueError("Non-ASCII characters rejected.")
    if wire[0] == " " or wire[-1] == " ":
        raise ValueError("Leading or trailing whitespace rejected.")
    for ch in wire:
        if not ("a" <= ch <= "z" or ch == " "):
            raise ValueError("Non-canonical character rejected.")
    tokens = wire.split(" ")
    if any(t == "" for t in tokens):
        raise ValueError("Consecutive spaces rejected.")
    return tokens


# ==============================================================================
# Shared Payload Indexing, Bucket Padding, and Encrypted Sequence Framing
# ==============================================================================

def pack_operational_indices(
    words: list[str],
    op_to_id: dict[str, int],
    seq: Optional[int] = None,
    bucket_size: int = 0,
) -> bytes:
    """
    Packs operational command words into compact 1-byte indices:
      - If seq is provided (0..2^32-1), prepends 4-byte big-endian sequence number.
      - If bucket_size >= 2, pads payload to fixed bucket_size bytes:
          [len_lo, len_hi, idx_0, ..., idx_{m-1}, 0, ..., 0]
        (capacity bucket_size - 2 words).
    """
    indices = []
    for w in words:
        if w not in op_to_id:
            raise ValueError(f"Operational token OOV: {w!r}")
        indices.append(op_to_id[w])

    if bucket_size > 0:
        if bucket_size < 4:
            raise ValueError("Bucket size must be >= 4.")
        cap = bucket_size - 2
        if len(indices) > cap:
            raise ValueError(f"Payload length {len(indices)} exceeds bucket capacity {cap}.")
        body = bytes([len(indices) & 0xFF, (len(indices) >> 8) & 0xFF]) + bytes(indices) + bytes(cap - len(indices))
    else:
        body = bytes(indices)

    if seq is not None:
        return struct.pack(">I", seq) + body
    return body


def unpack_operational_indices(
    plain: bytes,
    v_op: list[str],
    has_seq: bool = False,
    bucket_size: int = 0,
    replay_window: Optional[ReplayWindow] = None,
) -> tuple[list[str], Optional[int]]:
    seq: Optional[int] = None
    body = plain
    if has_seq:
        if len(plain) < 4:
            raise ValueError("Truncated sequence header.")
        seq = struct.unpack(">I", plain[:4])[0]
        body = plain[4:]
        if replay_window is not None:
            replay_window.check_and_accept(seq)

    if bucket_size > 0:
        if len(body) != bucket_size:
            raise ValueError("Bucket length mismatch.")
        m = body[0] | (body[1] << 8)
        if m > bucket_size - 2:
            raise ValueError("Invalid padded length.")
        idx_bytes = body[2 : 2 + m]
    else:
        idx_bytes = body

    n_op = len(v_op)
    out = []
    for b in idx_bytes:
        if b >= n_op:
            raise ValueError("Out-of-range operational index.")
        out.append(v_op[b])
    return out, seq


def pack_base20_bits(words: list[str], op_to_id: dict[str, int], seq: Optional[int] = None) -> bytes:
    """Lossless base-20 big-integer packing (~4.322 bits/word)."""
    m = len(words)
    if m > 65535:
        raise ValueError("Message too long for uint16 count header.")
    val = 0
    for w in words:
        if w not in op_to_id:
            raise ValueError(f"OOV operational word: {w!r}")
        val = val * 20 + op_to_id[w]
    nbytes = 0 if m == 0 else max(1, (math.ceil(m * math.log2(20)) + 7) // 8)
    packed = struct.pack(">H", m) + val.to_bytes(nbytes, "big")
    if seq is not None:
        return struct.pack(">I", seq) + packed
    return packed


def unpack_base20_bits(
    plain: bytes,
    v_op: list[str],
    has_seq: bool = False,
    replay_window: Optional[ReplayWindow] = None,
) -> tuple[list[str], Optional[int]]:
    seq: Optional[int] = None
    body = plain
    if has_seq:
        if len(plain) < 4:
            raise ValueError("Truncated sequence header.")
        seq = struct.unpack(">I", plain[:4])[0]
        body = plain[4:]
        if replay_window is not None:
            replay_window.check_and_accept(seq)
    if len(body) < 2:
        raise ValueError("Truncated base-20 header.")
    m = struct.unpack(">H", body[:2])[0]
    exp_bytes = 0 if m == 0 else max(1, (math.ceil(m * math.log2(20)) + 7) // 8)
    if len(body) - 2 != exp_bytes:
        raise ValueError("Base-20 packed length mismatch.")
    val = int.from_bytes(body[2:], "big")
    if val >= 20 ** m:
        raise ValueError("Base-20 packed overflow.")
    digits = [0] * m
    for i in range(m - 1, -1, -1):
        val, digits[i] = divmod(val, 20)
    return [v_op[d] for d in digits], seq


# ==============================================================================
# 1. Modular (Z_N, +) Lexical Framing (Arbitrary N; Pitfall & Benchmark Reference)
# ==============================================================================

class ModularLexicalAEAD:
    """
    Additive modular framing in (Z_N, +) authenticating the canonical ASCII string C_utf8.
    Demonstrates overflow bounds (+2^96/+2^128), MSB skew for N=20, and Poly1305 overhead vs RFC 8439.
    """

    def __init__(self, key: bytes, v_op: list[str], v_cover: list[str]) -> None:
        if len(key) != 32:
            raise ValueError("Key must be 32 bytes.")
        self.key = key
        self.v_op = list(v_op)
        self.v_cover = list(v_cover)
        self.n = len(self.v_cover)
        self.op_to_id = {w: i for i, w in enumerate(self.v_op)}
        self.cover_to_id = {w: i for i, w in enumerate(self.v_cover)}
        self.k_nonce = math.ceil(96 / math.log2(self.n))
        self.t_tag = math.ceil(128 / math.log2(self.n))

    def _bytes_to_tokens(self, raw: bytes, count: int) -> list[str]:
        val = int.from_bytes(raw, "little")
        out = []
        for _ in range(count):
            val, d = divmod(val, self.n)
            out.append(self.v_cover[d])
        return out

    def _tokens_to_bytes_canonical(self, tokens: list[str], nbytes: int, label: str) -> bytes:
        val = 0
        for tok in reversed(tokens):
            if tok not in self.cover_to_id:
                raise ValueError(f"Invalid cover token in {label}.")
            val = val * self.n + self.cover_to_id[tok]
        if val >= (1 << (8 * nbytes)):
            raise ValueError(f"Non-canonical overflow in {label}.")
        return val.to_bytes(nbytes, "little")

    def _shifts(self, nonce: bytes, count: int) -> list[int]:
        if 256 % self.n == 0:
            mask = self.n - 1
            n_blocks = (count + 63) // 64
            ks = b"".join(chacha20_block(self.key, 1 + b, nonce) for b in range(n_blocks))
            return [ks[i] & mask for i in range(count)]
        limit = 65536 - (65536 % self.n)
        shifts: list[int] = []
        ctr = 1
        while len(shifts) < count:
            blk = chacha20_block(self.key, ctr, nonce)
            ctr += 1
            for i in range(0, 64, 2):
                v = (blk[i] << 8) | blk[i + 1]
                if v < limit:
                    shifts.append(v % self.n)
                    if len(shifts) == count:
                        break
        return shifts

    def seal(self, words: list[str], aad: bytes = b"", nonce: Optional[bytes] = None) -> str:
        nonce = os.urandom(12) if nonce is None else nonce
        indices = [self.op_to_id[w] for w in words]
        shifts = self._shifts(nonce, len(indices))
        ct_tokens = [self.v_cover[(idx + sh) % self.n] for idx, sh in zip(indices, shifts)]
        ct_utf8 = " ".join(ct_tokens).encode("ascii")
        aad_eff = f"MODLEX|N={self.n}|".encode("ascii") + aad
        otk = poly1305_key_gen(self.key, nonce)
        tag = poly1305_mac(poly1305_aead_input(aad_eff, ct_utf8), otk)
        pre = self._bytes_to_tokens(nonce, self.k_nonce)
        tag_toks = self._bytes_to_tokens(tag, self.t_tag)
        return " ".join(pre + ct_tokens + tag_toks)

    def open(self, wire: str, aad: bytes = b"") -> list[str]:
        try:
            tokens = strict_split_ascii(wire)
            if len(tokens) < self.k_nonce + self.t_tag:
                raise AuthenticationError("Authentication failed.")
            pre = tokens[: self.k_nonce]
            ct_tokens = tokens[self.k_nonce : len(tokens) - self.t_tag]
            tag_toks = tokens[len(tokens) - self.t_tag :]
            nonce = self._tokens_to_bytes_canonical(pre, 12, "nonce")
            tag = self._tokens_to_bytes_canonical(tag_toks, 16, "tag")
            for tok in ct_tokens:
                if tok not in self.cover_to_id:
                    raise AuthenticationError("Authentication failed.")
            ct_utf8 = " ".join(ct_tokens).encode("ascii")
            aad_eff = f"MODLEX|N={self.n}|".encode("ascii") + aad
            otk = poly1305_key_gen(self.key, nonce)
            expected = poly1305_mac(poly1305_aead_input(aad_eff, ct_utf8), otk)
            if not hmac.compare_digest(expected, tag):
                raise AuthenticationError("Authentication failed.")
            shifts = self._shifts(nonce, len(ct_tokens))
            out = []
            for tok, sh in zip(ct_tokens, shifts):
                idx = (self.cover_to_id[tok] - sh) % self.n
                if idx >= len(self.v_op):
                    raise AuthenticationError("Authentication failed.")
                out.append(self.v_op[idx])
            return out
        except ValueError as exc:
            raise AuthenticationError("Authentication failed.") from exc


# ==============================================================================
# 2. Unmodified RFC 8439 + Base-256 Cover (Naive a-b OR Balanced a-z, Replay + Padding)
# ==============================================================================

class StandardBase256AEAD:
    """
    Recommended baseline for uniform Base-256:
    Unmodified RFC 8439 over compact 1-byte indices (with optional 32-bit encrypted seq
    and bucket padding B), mapped bijectively byte-by-byte through a 256-word lexicon.
    """

    def __init__(
        self,
        master_key: bytes,
        v_op: list[str],
        v_cover_256: list[str],
        bucket_size: int = 0,
        use_seq: bool = False,
        tag_label: str = "STD256",
    ) -> None:
        if len(v_cover_256) != 256:
            raise ValueError("Base-256 cover list must have 256 words.")
        self.k_aead, _ = derive_codec_subkeys(master_key, tag_label)
        self.v_op = list(v_op)
        self.v_cover = list(v_cover_256)
        self.op_to_id = {w: i for i, w in enumerate(self.v_op)}
        self.cover_to_id = {w: i for i, w in enumerate(self.v_cover)}
        self.bucket_size = bucket_size
        self.use_seq = use_seq
        self.tag_label = tag_label

    def seal(
        self,
        words: list[str],
        aad: bytes = b"",
        nonce: Optional[bytes] = None,
        seq: Optional[int] = None,
    ) -> str:
        nonce = os.urandom(12) if nonce is None else nonce
        if self.use_seq and seq is None:
            raise ValueError("seq required when use_seq=True.")
        plain = pack_operational_indices(
            words, self.op_to_id, seq=seq if self.use_seq else None, bucket_size=self.bucket_size
        )
        aad_eff = f"{self.tag_label}|B={self.bucket_size}|S={int(self.use_seq)}|".encode("ascii") + aad
        ct, tag = aead_chacha20_poly1305_seal(self.k_aead, nonce, plain, aad_eff)
        blob = nonce + ct + tag
        return " ".join(self.v_cover[b] for b in blob)

    def open(
        self,
        wire: str,
        aad: bytes = b"",
        replay_window: Optional[ReplayWindow] = None,
    ) -> tuple[list[str], Optional[int]]:
        try:
            tokens = strict_split_ascii(wire)
            if len(tokens) < 28:
                raise AuthenticationError("Authentication failed.")
            blob = bytes(self.cover_to_id[t] for t in tokens)
            nonce = blob[:12]
            ct = blob[12:-16]
            tag = blob[-16:]
            aad_eff = f"{self.tag_label}|B={self.bucket_size}|S={int(self.use_seq)}|".encode("ascii") + aad
            plain = aead_chacha20_poly1305_open(self.k_aead, nonce, ct, tag, aad_eff)
            return unpack_operational_indices(
                plain, self.v_op, has_seq=self.use_seq, bucket_size=self.bucket_size, replay_window=replay_window
            )
        except (KeyError, ValueError) as exc:
            raise AuthenticationError("Authentication failed.") from exc


# ==============================================================================
# 3. Bit-Packed Base-20 + Unmodified RFC 8439 + Balanced Base-256
# ==============================================================================

class BitPackedBase256AEAD:
    def __init__(self, master_key: bytes, v_op: list[str], v_cover_256: list[str], use_seq: bool = False) -> None:
        self.k_aead, _ = derive_codec_subkeys(master_key, "PACK256")
        self.v_op = list(v_op)
        self.v_cover = list(v_cover_256)
        self.op_to_id = {w: i for i, w in enumerate(self.v_op)}
        self.cover_to_id = {w: i for i, w in enumerate(self.v_cover)}
        self.use_seq = use_seq

    def seal(self, words: list[str], aad: bytes = b"", nonce: Optional[bytes] = None, seq: Optional[int] = None) -> str:
        nonce = os.urandom(12) if nonce is None else nonce
        plain = pack_base20_bits(words, self.op_to_id, seq=seq if self.use_seq else None)
        aad_eff = f"PACK256|S={int(self.use_seq)}|".encode("ascii") + aad
        ct, tag = aead_chacha20_poly1305_seal(self.k_aead, nonce, plain, aad_eff)
        return " ".join(self.v_cover[b] for b in (nonce + ct + tag))

    def open(self, wire: str, aad: bytes = b"", replay_window: Optional[ReplayWindow] = None) -> tuple[list[str], Optional[int]]:
        try:
            tokens = strict_split_ascii(wire)
            if len(tokens) < 28:
                raise AuthenticationError("Authentication failed.")
            blob = bytes(self.cover_to_id[t] for t in tokens)
            aad_eff = f"PACK256|S={int(self.use_seq)}|".encode("ascii") + aad
            plain = aead_chacha20_poly1305_open(self.k_aead, blob[:12], blob[12:-16], blob[-16:], aad_eff)
            return unpack_base20_bits(plain, self.v_op, has_seq=self.use_seq, replay_window=replay_window)
        except (KeyError, ValueError) as exc:
            raise AuthenticationError("Authentication failed.") from exc


# ==============================================================================
# 4. Positive N != 256 Construction: Official BIP-39 (N = 2048 = 2^11)
#    Solves 11 !| 96 and 11 !| 128 via Nonce-KDF (99-bit uniform preamble)
#    and deterministic pseudorandom 0..10-bit padding tail verified post-MAC.
# ==============================================================================

class Bip39LexicalAEAD:
    """
    Constructive framing for official BIP-39 (N = 2048, 11 bits/word):
      - Preamble: 9 uniform random BIP-39 words (99 bits, ZERO MSB skew across all 2048 words).
        96-bit ChaCha20 nonce derived via SHA-256("BIP39-NONCE-V1|" || raw_99b)[:12].
      - Body + Tag: 2-byte encrypted length + ciphertext + 16-byte Poly1305 tag, padded to an
        exact multiple of 11 bits with deterministic 0..10-bit pseudorandom tail from K_hdr.
      - Strict MAC-first verification (Poly1305 runs before tail check) + uniform AuthenticationError.
    """

    def __init__(
        self,
        master_key: bytes,
        v_op: list[str],
        v_bip39: list[str],
        bucket_size: int = 0,
        use_seq: bool = False,
    ) -> None:
        if len(v_bip39) != 2048:
            raise ValueError("BIP-39 list must contain 2048 words.")
        self.k_aead, self.k_hdr = derive_codec_subkeys(master_key, "BIP39")
        self.v_op = list(v_op)
        self.v_cover = list(v_bip39)
        self.op_to_id = {w: i for i, w in enumerate(self.v_op)}
        self.cover_to_id = {w: i for i, w in enumerate(self.v_cover)}
        self.bucket_size = bucket_size
        self.use_seq = use_seq

    @staticmethod
    def _derive_nonce(pre_indices: list[int]) -> bytes:
        val = 0
        for idx in pre_indices:
            val = (val << 11) | idx
        raw_13 = val.to_bytes(13, "big")
        return hashlib.sha256(b"BIP39-NONCE-V1|" + raw_13).digest()[:12]

    @staticmethod
    def _bytes_to_11bit_words(data: bytes, tail_byte: int, v_cover: list[str]) -> list[str]:
        total_bits = len(data) * 8
        rem = (-total_bits) % 11
        val = int.from_bytes(data, "big")
        if rem:
            tail_bits = tail_byte & ((1 << rem) - 1)
            val = (val << rem) | tail_bits
        n_words = (total_bits + rem) // 11
        out = [""] * n_words
        for i in range(n_words - 1, -1, -1):
            out[i] = v_cover[val & 0x7FF]
            val >>= 11
        return out

    def seal(
        self,
        words: list[str],
        aad: bytes = b"",
        pre_indices: Optional[list[int]] = None,
        seq: Optional[int] = None,
    ) -> str:
        if pre_indices is None:
            rnd = int.from_bytes(os.urandom(13), "big")
            pre_indices = [(rnd >> (11 * i)) & 0x7FF for i in range(9)]
        else:
            if len(pre_indices) != 9 or any(not (0 <= x < 2048) for x in pre_indices):
                raise ValueError("pre_indices must be 9 integers in [0, 2047].")
        nonce = self._derive_nonce(pre_indices)
        hdr_ks = chacha20_block(self.k_hdr, 0, nonce)
        plain = pack_operational_indices(
            words, self.op_to_id, seq=seq if self.use_seq else None, bucket_size=self.bucket_size
        )
        len_masked = bytes([
            ((len(plain) >> 8) & 0xFF) ^ hdr_ks[0],
            (len(plain) & 0xFF) ^ hdr_ks[1],
        ])
        aad_eff = f"BIP39|B={self.bucket_size}|S={int(self.use_seq)}|".encode("ascii") + len_masked + aad
        ct, tag = aead_chacha20_poly1305_seal(self.k_aead, nonce, plain, aad_eff)
        payload = len_masked + ct + tag
        tail_byte = (hdr_ks[2] << 8) | hdr_ks[3]
        pre_words = [self.v_cover[i] for i in pre_indices]
        body_words = self._bytes_to_11bit_words(payload, tail_byte, self.v_cover)
        return " ".join(pre_words + body_words)

    def open(
        self,
        wire: str,
        aad: bytes = b"",
        replay_window: Optional[ReplayWindow] = None,
    ) -> tuple[list[str], Optional[int]]:
        try:
            tokens = strict_split_ascii(wire)
            if len(tokens) < 9 + 14:
                raise AuthenticationError("Authentication failed.")
            ids = [self.cover_to_id[t] for t in tokens]
            pre_indices = ids[:9]
            body_ids = ids[9:]
            nonce = self._derive_nonce(pre_indices)
            hdr_ks = chacha20_block(self.k_hdr, 0, nonce)

            val = 0
            for idx in body_ids:
                val = (val << 11) | idx
            total_bits = len(body_ids) * 11
            top16 = val >> (total_bits - 16)
            len_masked = bytes([(top16 >> 8) & 0xFF, top16 & 0xFF])
            ct_len = ((len_masked[0] ^ hdr_ks[0]) << 8) | (len_masked[1] ^ hdr_ks[1])
            payload_bytes = 2 + ct_len + 16
            rem = total_bits - payload_bytes * 8
            len_ok = 0 <= rem < 11

            if len_ok:
                payload = (val >> rem).to_bytes(payload_bytes, "big")
                ct = payload[2:-16]
                tag = payload[-16:]
                tail_expected = ((hdr_ks[2] << 8) | hdr_ks[3]) & ((1 << rem) - 1) if rem else 0
                tail_actual = val & ((1 << rem) - 1) if rem else 0
            else:
                # MAC-first dummy evaluation matching received wire length (blocks length-header oracle)
                fb_bytes = max(18, total_bits // 8)
                ct = bytes(fb_bytes - 18)
                tag = bytes(16)
                tail_expected = 1
                tail_actual = 0

            aad_eff = f"BIP39|B={self.bucket_size}|S={int(self.use_seq)}|".encode("ascii") + len_masked + aad
            otk = poly1305_key_gen(self.k_aead, nonce)
            expected_tag = poly1305_mac(poly1305_aead_input(aad_eff, ct), otk)
            mac_ok = hmac.compare_digest(expected_tag, tag)
            tail_ok = hmac.compare_digest(tail_actual.to_bytes(2, "big"), tail_expected.to_bytes(2, "big"))
            if not (len_ok and mac_ok and tail_ok):
                raise AuthenticationError("Authentication failed.")

            plain = chacha20_xor(self.k_aead, 1, nonce, ct)
            return unpack_operational_indices(
                plain, self.v_op, has_seq=self.use_seq, bucket_size=self.bucket_size, replay_window=replay_window
            )
        except (KeyError, ValueError) as exc:
            raise AuthenticationError("Authentication failed.") from exc


# ==============================================================================
# 5. Distribution-Matched Canonical Huffman Codec (N = 14,602 WikiText-2 unigrams)
# ==============================================================================

class _HuffNode:
    __slots__ = ("left", "right", "sym")

    def __init__(self, sym: Optional[int] = None, left: Optional["_HuffNode"] = None, right: Optional["_HuffNode"] = None) -> None:
        self.sym = sym
        self.left = left
        self.right = right


def build_canonical_huffman(words: list[str], counts: list[int]) -> tuple[dict[str, tuple[int, int]], _HuffNode, int, float]:
    """
    Builds canonical prefix-free Huffman tree from integer empirical frequencies.
    Returns:
      - word_to_code: {word: (code_int, bit_len)}
      - root: binary trie for O(d) bit-by-bit decoding of uniform bits into words
      - max_depth: maximum code length
      - kl_div: D_KL(Q_huff || P_emp) in bits/word
    """
    heap: list[tuple[int, int, object]] = [(c, i, i) for i, c in enumerate(counts)]
    heapq.heapify(heap)
    uid = len(counts)
    while len(heap) > 1:
        c1, _, n1 = heapq.heappop(heap)
        c2, _, n2 = heapq.heappop(heap)
        heapq.heappush(heap, (c1 + c2, uid, (n1, n2)))
        uid += 1

    depths = [0] * len(words)

    def _walk(node: object, d: int) -> None:
        if isinstance(node, int):
            depths[node] = max(1, d)
        else:
            left, right = node  # type: ignore[misc]
            _walk(left, d + 1)
            _walk(right, d + 1)

    _walk(heap[0][2], 0)
    # Canonical assignment sorted by (depth, symbol_index)
    order = sorted(range(len(words)), key=lambda i: (depths[i], i))
    word_to_code: dict[str, tuple[int, int]] = {}
    root = _HuffNode()
    code = 0
    prev_d = depths[order[0]]
    for sym in order:
        d = depths[sym]
        code <<= (d - prev_d)
        prev_d = d
        word_to_code[words[sym]] = (code, d)
        cur = root
        for shift in range(d - 1, -1, -1):
            bit = (code >> shift) & 1
            if bit == 0:
                if cur.left is None:
                    cur.left = _HuffNode()
                cur = cur.left
            else:
                if cur.right is None:
                    cur.right = _HuffNode()
                cur = cur.right
        cur.sym = sym
        code += 1

    total = sum(counts)
    kl_div = 0.0
    for i, c in enumerate(counts):
        p = c / total
        q = 2.0 ** (-depths[i])
        kl_div += q * math.log2(q / p)
    return word_to_code, root, max(depths), kl_div


class DistMatchedHuffmanAEAD:
    """
    Distribution-Matched Canonical Huffman AEAD:
      - Inner layer: unmodified RFC 8439 ChaCha20-Poly1305 with per-codec HKDF-SHA256 subkeys,
        encrypted 2-byte length (K_hdr), and optional encrypted 32-bit replay seq + bucket padding B.
      - Outer layer: decodes uniform ciphertext+tag bitstream through canonical Huffman tree
        matched to WikiText-2 train unigram probabilities (N=14,602).
      - Strict MAC-first verification (Poly1305 runs even on masked-length mismatch) + post-MAC
        canonical re-encoding check + uniform AuthenticationError.
      - stopping="fixed" (default): emits exactly R(8|Blob|) words from Blob || tau;
        stopping="renewal": legacy first-word-covering-8|Blob| stop (Kerckhoffs boundary leak).
    """

    def __init__(
        self,
        master_key: bytes,
        v_op: list[str],
        dm_words: list[str],
        dm_counts: list[int],
        bucket_size: int = 0,
        use_seq: bool = False,
        stopping: str = "fixed",
        sec_bits: int = FIXED_COUNT_SEC_BITS,
    ) -> None:
        if stopping not in ("fixed", "renewal"):
            raise ValueError("stopping must be 'fixed' or 'renewal'.")
        self.k_aead, self.k_hdr = derive_codec_subkeys(master_key, "DMHUFF")
        self.v_op = list(v_op)
        self.op_to_id = {w: i for i, w in enumerate(self.v_op)}
        self.dm_words = list(dm_words)
        self.word_to_code, self.root, self.max_depth, self.kl_div = build_canonical_huffman(dm_words, dm_counts)
        self.bucket_size = bucket_size
        self.use_seq = use_seq
        self.stopping = stopping
        self.word_count = FixedWordCount(
            [(float(d), 2.0 ** (-d)) for _, d in self.word_to_code.values()], slack_bits=0, sec_bits=sec_bits
        )
        mode = f"W=FIX{sec_bits}|" if stopping == "fixed" else ""
        self._aad_prefix = f"DMHUFF|B={bucket_size}|S={int(use_seq)}|{mode}".encode("ascii")

    def _fixed_words(self, blob: bytes, nonce: bytes, r: int) -> tuple[list[str], bool]:
        """Decodes exactly r words from Blob || tau; returns (words, covered) with covered = all blob bits consumed."""
        stream = LazyTailStream(blob, self.k_hdr, nonce)
        blob_bits = len(blob) * 8
        out: list[str] = []
        cur = self.root
        pos = 0
        i = 0
        while True:
            b = stream.byte(i)
            i += 1
            for shift in (7, 6, 5, 4, 3, 2, 1, 0):
                cur = cur.right if ((b >> shift) & 1) else cur.left  # type: ignore[assignment]
                pos += 1
                if cur.sym is not None:
                    out.append(self.dm_words[cur.sym])
                    cur = self.root
                    if len(out) == r:
                        return out, pos >= blob_bits

    def _bytes_to_words(self, blob: bytes, tail_bytes: bytes) -> list[str]:
        out: list[str] = []
        cur = self.root
        total_bits = len(blob) * 8
        # Walk blob bits
        for b in blob:
            for shift in (7, 6, 5, 4, 3, 2, 1, 0):
                cur = cur.right if ((b >> shift) & 1) else cur.left  # type: ignore[assignment]
                if cur.sym is not None:
                    out.append(self.dm_words[cur.sym])
                    cur = self.root
        # Finish partial final leaf with deterministic pseudorandom tail bits
        if cur is not self.root:
            for b in tail_bytes:
                for shift in (7, 6, 5, 4, 3, 2, 1, 0):
                    cur = cur.right if ((b >> shift) & 1) else cur.left  # type: ignore[assignment]
                    if cur.sym is not None:
                        out.append(self.dm_words[cur.sym])
                        return out
            raise RuntimeError("Insufficient tail bytes for Huffman leaf.")
        return out

    def _words_to_bitint(self, tokens: list[str]) -> tuple[int, int]:
        acc = 0
        total_bits = 0
        w2c = self.word_to_code
        for tok in tokens:
            if tok not in w2c:
                raise ValueError("Invalid distribution-matched token.")
            code, d = w2c[tok]
            acc = (acc << d) | code
            total_bits += d
        return acc, total_bits

    def seal(
        self,
        words: list[str],
        aad: bytes = b"",
        nonce: Optional[bytes] = None,
        seq: Optional[int] = None,
    ) -> str:
        plain = pack_operational_indices(
            words, self.op_to_id, seq=seq if self.use_seq else None, bucket_size=self.bucket_size
        )
        fixed_nonce = nonce
        for _ in range(_SEAL_RETRIES):
            nonce = os.urandom(12) if fixed_nonce is None else fixed_nonce
            hdr_ks = chacha20_block(self.k_hdr, 0, nonce)
            len_masked = bytes([
                ((len(plain) >> 8) & 0xFF) ^ hdr_ks[0],
                (len(plain) & 0xFF) ^ hdr_ks[1],
            ])
            aad_eff = self._aad_prefix + len_masked + aad
            ct, tag = aead_chacha20_poly1305_seal(self.k_aead, nonce, plain, aad_eff)
            blob = nonce + len_masked + ct + tag
            if self.stopping == "renewal":
                return " ".join(self._bytes_to_words(blob, hdr_ks[2:10]))
            out, covered = self._fixed_words(blob, nonce, self.word_count(len(blob) * 8))
            if covered:
                return " ".join(out)
            if fixed_nonce is not None:
                break
        raise RuntimeError("Fixed word count did not cover the blob; resample the nonce.")

    def open(
        self,
        wire: str,
        aad: bytes = b"",
        replay_window: Optional[ReplayWindow] = None,
    ) -> tuple[list[str], Optional[int]]:
        try:
            tokens = strict_split_ascii(wire)
            acc, total_bits = self._words_to_bitint(tokens)
            # 240 bits = 12B nonce + 2B len_masked + 0B ct + 16B tag (public wire-length minimum)
            if total_bits < 240:
                raise AuthenticationError("Authentication failed.")
            hdr_14 = (acc >> (total_bits - 112)).to_bytes(14, "big")
            nonce = hdr_14[:12]
            len_masked = hdr_14[12:14]
            hdr_ks = chacha20_block(self.k_hdr, 0, nonce)
            ct_len = ((len_masked[0] ^ hdr_ks[0]) << 8) | (len_masked[1] ^ hdr_ks[1])
            blob_bytes = 14 + ct_len + 16
            blob_bits = blob_bytes * 8
            extra = total_bits - blob_bits
            if self.stopping == "renewal":
                len_ok = 0 <= extra < self.max_depth
            else:
                len_ok = extra >= 0 and len(tokens) == self.word_count(blob_bits)

            if len_ok:
                blob = (acc >> extra).to_bytes(blob_bytes, "big")
                ct = blob[14:-16]
                tag = blob[-16:]
            else:
                # MAC-first dummy evaluation matching received wire bytes (blocks length-header oracle)
                fb_ct_len = max(0, (total_bits // 8) - 30)
                blob = b""
                ct = bytes(fb_ct_len)
                tag = bytes(16)

            aad_eff = self._aad_prefix + len_masked + aad
            otk = poly1305_key_gen(self.k_aead, nonce)
            expected = poly1305_mac(poly1305_aead_input(aad_eff, ct), otk)
            mac_ok = hmac.compare_digest(expected, tag)
            if not (len_ok and mac_ok):
                raise AuthenticationError("Authentication failed.")

            # Canonical trailing-bit re-encode check strictly post-MAC
            if self.stopping == "renewal":
                reencoded = self._bytes_to_words(blob, hdr_ks[2:10])
            else:
                reencoded, _ = self._fixed_words(blob, nonce, len(tokens))
            if reencoded != tokens:
                raise AuthenticationError("Authentication failed.")
            plain = chacha20_xor(self.k_aead, 1, nonce, ct)
            return unpack_operational_indices(
                plain, self.v_op, has_seq=self.use_seq, bucket_size=self.bucket_size, replay_window=replay_window
            )
        except ValueError as exc:
            raise AuthenticationError("Authentication failed.") from exc


# ==============================================================================
# 6. Distribution-Matched Exact 32-Bit Arithmetic Codec (KL ~ 0 vs WikiText-2)
# ==============================================================================

_ARITH_PREC = 32
_ARITH_FULL = 1 << _ARITH_PREC
_ARITH_HALF = 1 << (_ARITH_PREC - 1)
_ARITH_QUARTER = 1 << (_ARITH_PREC - 2)
_ARITH_THREE_Q = 3 * _ARITH_QUARTER
_ARITH_TOTAL_FREQ = 1 << 20  # 1,048,576 (< 2^30 = QUARTER)


def build_arithmetic_cdf(counts: list[int]) -> tuple[list[int], float]:
    """Scales empirical counts to exact sum 2^20 (every symbol >= 1) and computes KL divergence."""
    n = len(counts)
    total_raw = sum(counts)
    # Allocate >= 1 per symbol and distribute remainder by largest fractional part
    scaled = [max(1, int(c * _ARITH_TOTAL_FREQ / total_raw)) for c in counts]
    diff = _ARITH_TOTAL_FREQ - sum(scaled)
    if diff > 0:
        fracs = sorted(range(n), key=lambda i: (counts[i] * _ARITH_TOTAL_FREQ / total_raw - scaled[i]), reverse=True)
        for i in range(diff):
            scaled[fracs[i % n]] += 1
    elif diff < 0:
        order = sorted(range(n), key=lambda i: scaled[i], reverse=True)
        rem = -diff
        idx = 0
        while rem > 0:
            s_i = order[idx % n]
            if scaled[s_i] > 1:
                scaled[s_i] -= 1
                rem -= 1
            idx += 1
    assert sum(scaled) == _ARITH_TOTAL_FREQ
    cum = [0] * (n + 1)
    acc = 0
    for i, f in enumerate(scaled):
        acc += f
        cum[i + 1] = acc
    kl_div = 0.0
    for i, c in enumerate(counts):
        p = c / total_raw
        q = scaled[i] / _ARITH_TOTAL_FREQ
        kl_div += q * math.log2(q / p)
    return cum, kl_div


class DistMatchedArithmeticAEAD:
    """
    Exact 32-bit Integer Arithmetic Distribution-Matched AEAD (N=14,602 WikiText-2 unigrams):
      - Maps uniform RFC 8439 ciphertext+tag bitstream onto WikiText-2 empirical unigram
        probabilities with D_KL = 1.37e-4 bits/word (eliminating Huffman dyadic rounding).
      - Per-codec HKDF-SHA256 subkeys (K_aead, K_hdr), MAC-first length verification (blocking
        pre-MAC header-length oracles), post-MAC canonical re-encode check, uniform AuthenticationError.
      - stopping="fixed" (default): emits exactly R(8|Blob|) words (Chernoff on -log2 Q with a
        40-bit coder-lag slack); stopping="renewal": legacy stop once emitted bits reach 8|Blob|.
    """

    _ARITH_SLACK_BITS = 40

    def __init__(
        self,
        master_key: bytes,
        v_op: list[str],
        dm_words: list[str],
        dm_counts: list[int],
        bucket_size: int = 0,
        use_seq: bool = False,
        stopping: str = "fixed",
        sec_bits: int = FIXED_COUNT_SEC_BITS,
    ) -> None:
        if stopping not in ("fixed", "renewal"):
            raise ValueError("stopping must be 'fixed' or 'renewal'.")
        self.k_aead, self.k_hdr = derive_codec_subkeys(master_key, "DMARITH")
        self.v_op = list(v_op)
        self.op_to_id = {w: i for i, w in enumerate(self.v_op)}
        self.dm_words = list(dm_words)
        self.word_to_id = {w: i for i, w in enumerate(self.dm_words)}
        self.cum, self.kl_div = build_arithmetic_cdf(dm_counts)
        self.bucket_size = bucket_size
        self.use_seq = use_seq
        self.stopping = stopping
        freqs = [self.cum[i + 1] - self.cum[i] for i in range(len(self.dm_words))]
        self.max_cost_bits = max(-math.log2(f / _ARITH_TOTAL_FREQ) for f in freqs)
        self.word_count = FixedWordCount(
            [(-math.log2(f / _ARITH_TOTAL_FREQ), f / _ARITH_TOTAL_FREQ) for f in freqs],
            slack_bits=self._ARITH_SLACK_BITS,
            sec_bits=sec_bits,
        )
        mode = f"W=FIX{sec_bits}|" if stopping == "fixed" else ""
        self._aad_prefix = f"DMARITH|B={bucket_size}|S={int(use_seq)}|{mode}".encode("ascii")

    def _bits_to_words(self, blob: bytes, tail_bytes: bytes, n_words: Optional[int] = None) -> list[str]:
        out, _ = self._decode_words(blob, tail_bytes, n_words)
        return out

    def _decode_words(
        self, blob: bytes, tail_bytes: Optional[bytes], n_words: Optional[int], nonce: Optional[bytes] = None
    ) -> tuple[list[str], int]:
        """Inverse arithmetic decoding of Blob || tail (tail_bytes=None: lazy K_hdr keystream); returns (words, bits emitted)."""
        target_bits = len(blob) * 8
        if tail_bytes is None:
            lazy = LazyTailStream(blob, self.k_hdr, nonce)  # type: ignore[arg-type]
            n_stream_bits = 1 << 62

            def get_bit(idx: int) -> int:
                return (lazy.byte(idx >> 3) >> (7 - (idx & 7))) & 1

        else:
            stream = blob + tail_bytes
            n_stream_bits = len(stream) * 8

            def get_bit(idx: int) -> int:
                if idx >= n_stream_bits:
                    return 0
                return (stream[idx >> 3] >> (7 - (idx & 7))) & 1

        low = 0
        high = _ARITH_FULL - 1
        code = 0
        for i in range(_ARITH_PREC):
            code = (code << 1) | get_bit(i)
        bit_pos = _ARITH_PREC
        emitted = 0
        pending = 0
        cum = self.cum
        out: list[str] = []

        while (emitted < target_bits) if n_words is None else (len(out) < n_words):
            rng = high - low + 1
            scaled = ((code - low + 1) * _ARITH_TOTAL_FREQ - 1) // rng
            sym = bisect.bisect_right(cum, scaled) - 1
            out.append(self.dm_words[sym])
            high = low + (rng * cum[sym + 1]) // _ARITH_TOTAL_FREQ - 1
            low = low + (rng * cum[sym]) // _ARITH_TOTAL_FREQ
            while True:
                if high < _ARITH_HALF:
                    emitted += 1 + pending
                    pending = 0
                    low <<= 1
                    high = (high << 1) | 1
                    code = (code << 1) | get_bit(bit_pos)
                    bit_pos += 1
                elif low >= _ARITH_HALF:
                    emitted += 1 + pending
                    pending = 0
                    low = (low - _ARITH_HALF) << 1
                    high = ((high - _ARITH_HALF) << 1) | 1
                    code = ((code - _ARITH_HALF) << 1) | get_bit(bit_pos)
                    bit_pos += 1
                elif low >= _ARITH_QUARTER and high < _ARITH_THREE_Q:
                    pending += 1
                    low = (low - _ARITH_QUARTER) << 1
                    high = ((high - _ARITH_QUARTER) << 1) | 1
                    code = ((code - _ARITH_QUARTER) << 1) | get_bit(bit_pos)
                    bit_pos += 1
                else:
                    break
        if bit_pos > n_stream_bits:
            raise RuntimeError("Insufficient tail keystream for arithmetic decoding.")
        return out, emitted

    def _words_to_bytes_prefix(self, tokens: list[str]) -> bytes:
        low = 0
        high = _ARITH_FULL - 1
        pending = 0
        cum = self.cum
        w2i = self.word_to_id
        out_bytes = bytearray()
        cur_byte = 0
        cur_len = 0

        def emit_bit(b: int) -> None:
            nonlocal cur_byte, cur_len
            cur_byte = (cur_byte << 1) | b
            cur_len += 1
            if cur_len == 8:
                out_bytes.append(cur_byte)
                cur_byte = 0
                cur_len = 0

        for tok in tokens:
            if tok not in w2i:
                raise ValueError("Invalid arithmetic cover token.")
            sym = w2i[tok]
            rng = high - low + 1
            high = low + (rng * cum[sym + 1]) // _ARITH_TOTAL_FREQ - 1
            low = low + (rng * cum[sym]) // _ARITH_TOTAL_FREQ
            while True:
                if high < _ARITH_HALF:
                    emit_bit(0)
                    for _ in range(pending):
                        emit_bit(1)
                    pending = 0
                    low <<= 1
                    high = (high << 1) | 1
                elif low >= _ARITH_HALF:
                    emit_bit(1)
                    for _ in range(pending):
                        emit_bit(0)
                    pending = 0
                    low = (low - _ARITH_HALF) << 1
                    high = ((high - _ARITH_HALF) << 1) | 1
                elif low >= _ARITH_QUARTER and high < _ARITH_THREE_Q:
                    pending += 1
                    low = (low - _ARITH_QUARTER) << 1
                    high = ((high - _ARITH_QUARTER) << 1) | 1
                else:
                    break
        return bytes(out_bytes)

    def _tail_stream(self, nonce: bytes) -> bytes:
        # 128 deterministic pseudorandom tail bytes (more than enough for 32-bit lookahead + any E3 pending)
        return chacha20_block(self.k_hdr, 1, nonce) + chacha20_block(self.k_hdr, 2, nonce)

    def seal(
        self,
        words: list[str],
        aad: bytes = b"",
        nonce: Optional[bytes] = None,
        seq: Optional[int] = None,
    ) -> str:
        plain = pack_operational_indices(
            words, self.op_to_id, seq=seq if self.use_seq else None, bucket_size=self.bucket_size
        )
        fixed_nonce = nonce
        for _ in range(_SEAL_RETRIES):
            nonce = os.urandom(12) if fixed_nonce is None else fixed_nonce
            hdr_ks = chacha20_block(self.k_hdr, 0, nonce)
            len_masked = bytes([
                ((len(plain) >> 8) & 0xFF) ^ hdr_ks[0],
                (len(plain) & 0xFF) ^ hdr_ks[1],
            ])
            aad_eff = self._aad_prefix + len_masked + aad
            ct, tag = aead_chacha20_poly1305_seal(self.k_aead, nonce, plain, aad_eff)
            blob = nonce + len_masked + ct + tag
            if self.stopping == "renewal":
                return " ".join(self._bits_to_words(blob, self._tail_stream(nonce)))
            r = self.word_count(len(blob) * 8)
            out, emitted = self._decode_words(blob, None, r, nonce)
            if emitted >= len(blob) * 8 or len(self._words_to_bytes_prefix(out)) >= len(blob):
                return " ".join(out)
            if fixed_nonce is not None:
                break
        raise RuntimeError("Fixed word count did not cover the blob; resample the nonce.")

    def open(
        self,
        wire: str,
        aad: bytes = b"",
        replay_window: Optional[ReplayWindow] = None,
    ) -> tuple[list[str], Optional[int]]:
        try:
            tokens = strict_split_ascii(wire)
            rec = self._words_to_bytes_prefix(tokens)
            # 30 bytes = 12B nonce + 2B len_masked + 0B ct + 16B tag (public wire-length minimum)
            if len(rec) < 30:
                raise AuthenticationError("Authentication failed.")
            nonce = rec[:12]
            len_masked = rec[12:14]
            hdr_ks = chacha20_block(self.k_hdr, 0, nonce)
            ct_len = ((len_masked[0] ^ hdr_ks[0]) << 8) | (len_masked[1] ^ hdr_ks[1])
            blob_bytes = 14 + ct_len + 16
            len_ok = len(rec) >= blob_bytes
            if self.stopping == "fixed":
                len_ok = len_ok and len(tokens) == self.word_count(blob_bytes * 8)

            if len_ok:
                blob = rec[:blob_bytes]
                ct = blob[14:-16]
                tag = blob[-16:]
            else:
                # MAC-first dummy evaluation matching received wire bytes (blocks length-header oracle)
                blob = b""
                ct = rec[14:-16]
                tag = rec[-16:]

            aad_eff = self._aad_prefix + len_masked + aad
            otk = poly1305_key_gen(self.k_aead, nonce)
            expected = poly1305_mac(poly1305_aead_input(aad_eff, ct), otk)
            mac_ok = hmac.compare_digest(expected, tag)
            if not (len_ok and mac_ok):
                raise AuthenticationError("Authentication failed.")

            # Canonical wire verification strictly post-MAC (rejects appended/altered trailing words)
            if self.stopping == "renewal":
                reencoded = self._bits_to_words(blob, self._tail_stream(nonce))
            else:
                reencoded, _ = self._decode_words(blob, None, len(tokens), nonce)
            if reencoded != tokens:
                raise AuthenticationError("Authentication failed.")
            plain = chacha20_xor(self.k_aead, 1, nonce, ct)
            return unpack_operational_indices(
                plain, self.v_op, has_seq=self.use_seq, bucket_size=self.bucket_size, replay_window=replay_window
            )
        except ValueError as exc:
            raise AuthenticationError("Authentication failed.") from exc


# ==============================================================================
# 7. External Baseline: NIST SP 800-38G FF1 Lexical Cipher (Radix 256 / 20)
# ==============================================================================

class FF1LexicalCipher:
    """
    NIST SP 800-38G FF1 Format-Preserving Encryption mapped to a cover lexicon.
    Note: FF1 provides deterministic/tweakable PRP confidentiality WITHOUT built-in AEAD
    (no ciphertext expansion, no authentication tag unless paired with an external MAC).
    """

    def __init__(self, key16: bytes, v_op: list[str], v_cover: list[str]) -> None:
        self.ff1 = NIST_FF1(key16, radix=len(v_cover))
        self.v_op = list(v_op)
        self.v_cover = list(v_cover)
        self.op_to_id = {w: i for i, w in enumerate(self.v_op)}
        self.cover_to_id = {w: i for i, w in enumerate(self.v_cover)}

    def encrypt(self, words: list[str], tweak: bytes = b"") -> str:
        digits = [self.op_to_id[w] for w in words]
        ct_digits = self.ff1.encrypt_digits(digits, tweak=tweak)
        return " ".join(self.v_cover[d] for d in ct_digits)

    def decrypt(self, wire: str, tweak: bytes = b"") -> list[str]:
        tokens = strict_split_ascii(wire)
        ct_digits = [self.cover_to_id[t] for t in tokens]
        pt_digits = self.ff1.decrypt_digits(ct_digits, tweak=tweak)
        return [self.v_op[d] for d in pt_digits]


# ==============================================================================
# 8. ASCII Armor Baselines (Base64 / Base32 / Hex over Indexed RFC 8439)
# ==============================================================================

class AsciiArmorAEAD:
    def __init__(self, key: bytes, v_op: list[str], mode: str = "base64") -> None:
        assert mode in ("base64", "base32", "hex", "raw")
        self.key = key
        self.v_op = list(v_op)
        self.op_to_id = {w: i for i, w in enumerate(self.v_op)}
        self.mode = mode

    def seal(self, words: list[str], aad: bytes = b"", nonce: Optional[bytes] = None) -> bytes:
        nonce = os.urandom(12) if nonce is None else nonce
        plain = pack_operational_indices(words, self.op_to_id)
        ct, tag = aead_chacha20_poly1305_seal(self.key, nonce, plain, aad)
        blob = nonce + ct + tag
        if self.mode == "raw":
            return blob
        if self.mode == "base64":
            return base64.b64encode(blob)
        if self.mode == "base32":
            return base64.b32encode(blob)
        return blob.hex().encode("ascii")

    def open(self, wire: bytes, aad: bytes = b"") -> list[str]:
        if self.mode == "raw":
            blob = wire
        elif self.mode == "base64":
            blob = base64.b64decode(wire, validate=True)
        elif self.mode == "base32":
            blob = base64.b32decode(wire)
        else:
            blob = bytes.fromhex(wire.decode("ascii"))
        plain = aead_chacha20_poly1305_open(self.key, blob[:12], blob[12:-16], blob[-16:], aad)
        words, _ = unpack_operational_indices(plain, self.v_op)
        return words


def run_codec_self_tests() -> None:
    bundle = load_lexicon_bundle()
    v_op = bundle["v_op"]
    v_bal = bundle["v_balanced"]
    v_bip = bundle["v_bip39"]
    dm_w = bundle["v_distmatch_words"]
    dm_c = bundle["v_distmatch_counts"]
    key = bytes(range(32))
    sample = v_op[:6] * 10  # 60 operational commands

    # 1. Modular Z_20 & Z_256
    for cover in (v_bal[:20], v_bal):
        mod = ModularLexicalAEAD(key, v_op, cover)
        w = mod.seal(sample, aad=b"hdr")
        assert mod.open(w, aad=b"hdr") == sample

    # 2. Standard Base-256 with ReplayWindow + Bucket Padding B=64
    std = StandardBase256AEAD(key, v_op, v_bal, bucket_size=64, use_seq=True)
    rw = ReplayWindow(64)
    w0 = std.seal(sample[:12], aad=b"s", seq=10)
    dec, seq = std.open(w0, aad=b"s", replay_window=rw)
    assert dec == sample[:12] and seq == 10
    try:
        std.open(w0, aad=b"s", replay_window=rw)
        raise AssertionError("Replay not rejected!")
    except ValueError:
        pass

    # 3. BitPacked Base-256
    bp = BitPackedBase256AEAD(key, v_op, v_bal, use_seq=True)
    wb = bp.seal(sample, aad=b"bp", seq=1)
    dec, seq = bp.open(wb, aad=b"bp", replay_window=ReplayWindow(64))
    assert dec == sample and seq == 1

    # 4. BIP-39 (N=2048)
    bip = Bip39LexicalAEAD(key, v_op, v_bip, use_seq=True)
    for m in (0, 1, 6, 17, 60):
        wbip = bip.seal(sample[:m], aad=b"bip", seq=m + 1)
        dec, seq = bip.open(wbip, aad=b"bip", replay_window=ReplayWindow(64))
        assert dec == sample[:m] and seq == m + 1
    # Verify trailing-word flip rejection on BIP-39
    parts = wbip.split(" ")
    parts[-1] = v_bip[(v_bip.index(parts[-1]) + 1) % 2048]
    try:
        bip.open(" ".join(parts), aad=b"bip")
        raise AssertionError("BIP-39 trailing flip not rejected!")
    except ValueError:
        pass

    # 5. DM-Huffman (N=14,602), fixed word count (default) and legacy renewal stopping
    for stopping in ("renewal", "fixed"):
        huff = DistMatchedHuffmanAEAD(key, v_op, dm_w, dm_c, use_seq=True, stopping=stopping)
        for m in (1, 6, 15, 60):
            wh = huff.seal(sample[:m], aad=b"huff", seq=m)
            dec, seq = huff.open(wh, aad=b"huff", replay_window=ReplayWindow(64))
            assert dec == sample[:m] and seq == m
        for mutated in (wh + " the", " ".join(wh.split(" ")[:-1])):
            try:
                huff.open(mutated, aad=b"huff")
                raise AssertionError("DM-Huffman appended/truncated token not rejected!")
            except AuthenticationError:
                pass

    # 6. DM-Arithmetic (N=14,602), fixed word count (default) and legacy renewal stopping
    for stopping in ("renewal", "fixed"):
        arith = DistMatchedArithmeticAEAD(key, v_op, dm_w, dm_c, use_seq=True, stopping=stopping)
        for m in (1, 6, 15, 60):
            wa = arith.seal(sample[:m], aad=b"arith", seq=m)
            dec, seq = arith.open(wa, aad=b"arith", replay_window=ReplayWindow(64))
            assert dec == sample[:m] and seq == m
        for mutated in (
            wa + " the",
            " ".join(wa.split(" ")[:-1]),
            " ".join(["and" if i == 0 else t for i, t in enumerate(wa.split(" "))]),
        ):
            if mutated != wa:
                try:
                    arith.open(mutated, aad=b"arith")
                    raise AssertionError("DM-Arithmetic mutation not rejected!")
                except AuthenticationError:
                    pass

    # 7. NIST FF1 (radix 256)
    ff1 = FF1LexicalCipher(key[:16], v_op, v_bal)
    wf = ff1.encrypt(sample[:6], tweak=b"tweak01")
    assert ff1.decrypt(wf, tweak=b"tweak01") == sample[:6]

    print(
        f"lexical_codecs.py ALL self-tests PASSED!\n"
        f"  DM-Huffman KL(Q||P)    = {huff.kl_div:.6f} bits/word (max_depth={huff.max_depth})\n"
        f"  DM-Arithmetic KL(Q||P) = {arith.kl_div:.8f} bits/word\n"
        f"  Fixed word count R(8|Blob|) at m=60 (94 B): Huffman {huff.word_count(752)}, "
        f"Arithmetic {arith.word_count(752)} words (2^-{FIXED_COUNT_SEC_BITS} coverage failure)\n"
        f"  Sample 60w sizes -> Std256: {len(std.seal(sample[:60], seq=1))} B (B=64), "
        f"BitPack: {len(wb)} B, BIP-39: {len(wbip)} B, "
        f"DM-Huff: {len(wh)} B, DM-Arith: {len(wa)} B"
    )
    print(f"  DM-Arith sample preview (first 16 words): {' '.join(wa.split()[:16])}")


if __name__ == "__main__":
    run_codec_self_tests()
