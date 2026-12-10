#!/usr/bin/env python3
"""
Pure-Python Cryptographic Primitives for SECRYPT 2027 Study (Zero Third-Party Dependencies):
  - RFC 8439 ChaCha20 & Poly1305 AEAD (using stdlib hmac.compare_digest)
  - RFC 5869 HKDF-SHA256 per-codec domain-separated subkey derivation
  - RFC 6479-style 64-slot Sliding-Window Replay Protection (state updated only post-MAC)
  - Pure-Python AES-128 & NIST SP 800-38G FF1 (external arbitrary-radix FPE baseline)
"""

from __future__ import annotations

import hashlib
import hmac
import math
import os
import struct
from typing import Iterable

# ==============================================================================
# 1. RFC 8439 ChaCha20-Poly1305
# ==============================================================================

CHACHA_CONSTANTS = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)
POLY1305_P = (1 << 130) - 5


class AuthenticationError(ValueError):
    """Uniform authentication/parsing/replay failure exception preventing error-message oracles."""


def rotl32(v: int, c: int) -> int:
    v &= 0xFFFFFFFF
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    if len(key) != 32:
        raise ValueError("ChaCha20 key must be 32 bytes.")
    if len(nonce) != 12:
        raise ValueError("ChaCha20 nonce must be 12 bytes.")
    if not (0 <= counter <= 0xFFFFFFFF):
        raise OverflowError("ChaCha20 block counter must fit in uint32.")

    k = struct.unpack("<8I", key)
    n = struct.unpack("<3I", nonce)
    state = [
        CHACHA_CONSTANTS[0], CHACHA_CONSTANTS[1], CHACHA_CONSTANTS[2], CHACHA_CONSTANTS[3],
        k[0], k[1], k[2], k[3],
        k[4], k[5], k[6], k[7],
        counter, n[0], n[1], n[2],
    ]
    w = state[:]
    for _ in range(10):
        # Column rounds
        for a, b, c, d in ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15)):
            wa, wb, wc, wd = w[a], w[b], w[c], w[d]
            wa = (wa + wb) & 0xFFFFFFFF; wd ^= wa; wd = ((wd << 16) & 0xFFFFFFFF) | (wd >> 16)
            wc = (wc + wd) & 0xFFFFFFFF; wb ^= wc; wb = ((wb << 12) & 0xFFFFFFFF) | (wb >> 20)
            wa = (wa + wb) & 0xFFFFFFFF; wd ^= wa; wd = ((wd << 8) & 0xFFFFFFFF) | (wd >> 24)
            wc = (wc + wd) & 0xFFFFFFFF; wb ^= wc; wb = ((wb << 7) & 0xFFFFFFFF) | (wb >> 25)
            w[a], w[b], w[c], w[d] = wa, wb, wc, wd
        # Diagonal rounds
        for a, b, c, d in ((0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)):
            wa, wb, wc, wd = w[a], w[b], w[c], w[d]
            wa = (wa + wb) & 0xFFFFFFFF; wd ^= wa; wd = ((wd << 16) & 0xFFFFFFFF) | (wd >> 16)
            wc = (wc + wd) & 0xFFFFFFFF; wb ^= wc; wb = ((wb << 12) & 0xFFFFFFFF) | (wb >> 20)
            wa = (wa + wb) & 0xFFFFFFFF; wd ^= wa; wd = ((wd << 8) & 0xFFFFFFFF) | (wd >> 24)
            wc = (wc + wd) & 0xFFFFFFFF; wb ^= wc; wb = ((wb << 7) & 0xFFFFFFFF) | (wb >> 25)
            w[a], w[b], w[c], w[d] = wa, wb, wc, wd

    out = [(w[i] + state[i]) & 0xFFFFFFFF for i in range(16)]
    return struct.pack("<16I", *out)


def chacha20_xor(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    if not data:
        return b""
    out = bytearray(len(data))
    n_blocks = (len(data) + 63) // 64
    if counter + n_blocks - 1 > 0xFFFFFFFF:
        raise OverflowError("ChaCha20 counter overflow.")
    pos = 0
    for blk in range(n_blocks):
        ks = chacha20_block(key, counter + blk, nonce)
        end = min(pos + 64, len(data))
        for i in range(pos, end):
            out[i] = data[i] ^ ks[i - pos]
        pos = end
    return bytes(out)


def poly1305_key_gen(key: bytes, nonce: bytes) -> bytes:
    return chacha20_block(key, 0, nonce)[:32]


def poly1305_mac(msg: bytes, otk: bytes) -> bytes:
    if len(otk) != 32:
        raise ValueError("Poly1305 OTK must be 32 bytes.")
    r_bytes = bytearray(otk[:16])
    r_bytes[3] &= 15
    r_bytes[7] &= 15
    r_bytes[11] &= 15
    r_bytes[15] &= 15
    r_bytes[4] &= 252
    r_bytes[8] &= 252
    r_bytes[12] &= 252
    r = int.from_bytes(r_bytes, "little")
    s = int.from_bytes(otk[16:32], "little")

    acc = 0
    for i in range(0, len(msg), 16):
        chunk = msg[i : i + 16]
        n = int.from_bytes(chunk + b"\x01", "little")
        acc = ((acc + n) * r) % POLY1305_P
    acc = (acc + s) & ((1 << 128) - 1)
    return acc.to_bytes(16, "little")


def _pad16(n: int) -> bytes:
    rem = n & 15
    return b"" if rem == 0 else b"\x00" * (16 - rem)


def poly1305_aead_input(aad: bytes, ciphertext: bytes) -> bytes:
    return (
        aad
        + _pad16(len(aad))
        + ciphertext
        + _pad16(len(ciphertext))
        + struct.pack("<QQ", len(aad), len(ciphertext))
    )


def aead_chacha20_poly1305_seal(
    key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b""
) -> tuple[bytes, bytes]:
    otk = poly1305_key_gen(key, nonce)
    ct = chacha20_xor(key, 1, nonce, plaintext)
    mac_data = poly1305_aead_input(aad, ct)
    tag = poly1305_mac(mac_data, otk)
    return ct, tag


def aead_chacha20_poly1305_open(
    key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b""
) -> bytes:
    if len(tag) != 16:
        raise AuthenticationError("Authentication failed.")
    otk = poly1305_key_gen(key, nonce)
    expected = poly1305_mac(poly1305_aead_input(aad, ciphertext), otk)
    if not hmac.compare_digest(expected, tag):
        raise AuthenticationError("Authentication failed.")
    return chacha20_xor(key, 1, nonce, ciphertext)


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    """RFC 5869 HKDF-Extract using HMAC-SHA256."""
    if not salt:
        salt = bytes(32)
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    """RFC 5869 HKDF-Expand using HMAC-SHA256."""
    if length < 0 or length > 255 * 32:
        raise ValueError("Invalid HKDF output length.")
    n = (length + 31) // 32
    okm = bytearray()
    t = b""
    for i in range(1, n + 1):
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm.extend(t)
    return bytes(okm[:length])


def hkdf_sha256(ikm: bytes, length: int, salt: bytes = b"", info: bytes = b"") -> bytes:
    """Full RFC 5869 HKDF-SHA256 (Extract + Expand)."""
    return hkdf_expand(hkdf_extract(salt, ikm), info, length)


def derive_codec_subkeys(master_key: bytes, codec_id: str) -> tuple[bytes, bytes]:
    """Per-codec domain-separated subkeys (K_aead, K_hdr) via RFC 5869 HKDF-SHA256."""
    if len(master_key) != 32:
        raise ValueError("Master key must be 32 bytes.")
    if not codec_id or not codec_id.isascii():
        raise ValueError("codec_id must be non-empty ASCII.")
    prk = hkdf_extract(b"LEXAEAD-HKDF-SALT-V2", master_key)
    k_aead = hkdf_expand(prk, f"{codec_id}|K-AEAD-V2".encode("ascii"), 32)
    k_hdr = hkdf_expand(prk, f"{codec_id}|K-HDR-V2".encode("ascii"), 32)
    return k_aead, k_hdr


# ==============================================================================
# 2. 64-Slot Sliding-Window Replay Protection (RFC 6479 style)
# ==============================================================================

class ReplayWindow:
    """
    Stateless-transport anti-replay sliding window (default width W=64).
    Must ONLY be updated after AEAD tag verification succeeds so forged frames
    cannot advance max_seq or poison window state.
    """

    def __init__(self, width: int = 64) -> None:
        if width < 1:
            raise ValueError("Window width must be >= 1.")
        self.width = width
        self.max_seq: int = -1
        self.bitmap: int = 0
        self._mask: int = (1 << width) - 1

    def check_and_accept(self, seq: int) -> None:
        if seq < 0 or seq > 0xFFFFFFFF:
            raise ValueError("Sequence number out of uint32 range.")
        if self.max_seq < 0:
            self.max_seq = seq
            self.bitmap = 1
            return
        if seq > self.max_seq:
            shift = seq - self.max_seq
            if shift >= self.width:
                self.bitmap = 1
            else:
                self.bitmap = ((self.bitmap << shift) | 1) & self._mask
            self.max_seq = seq
            return
        diff = self.max_seq - seq
        if diff >= self.width:
            raise ValueError("Replay rejected: sequence below window.")
        bit = 1 << diff
        if self.bitmap & bit:
            raise ValueError("Replay rejected: duplicate sequence.")
        self.bitmap |= bit


# ==============================================================================
# 3. Pure-Python AES-128 & NIST SP 800-38G FF1 (External FPE Baseline)
# ==============================================================================

_AES_SBOX = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
]
_AES_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]
_XTIME = [((i << 1) ^ 0x1B) & 0xFF if (i & 0x80) else (i << 1) for i in range(256)]


class AES128:
    """Minimal pure-Python AES-128 block cipher (encryption only, for NIST FF1 PRF)."""

    def __init__(self, key: bytes) -> None:
        if len(key) != 16:
            raise ValueError("AES-128 key must be 16 bytes.")
        rk = list(key)
        for r in range(10):
            t0 = _AES_SBOX[rk[-3]] ^ _AES_RCON[r]
            t1 = _AES_SBOX[rk[-2]]
            t2 = _AES_SBOX[rk[-1]]
            t3 = _AES_SBOX[rk[-4]]
            for j, t in enumerate((t0, t1, t2, t3)):
                rk.append(rk[-16] ^ t)
            for _ in range(12):
                rk.append(rk[-16] ^ rk[-4])
        self._rk = [rk[i : i + 16] for i in range(0, 176, 16)]

    def encrypt_block(self, block: bytes) -> bytes:
        sbox = _AES_SBOX
        xt = _XTIME
        rk = self._rk
        s = [block[i] ^ rk[0][i] for i in range(16)]
        for r in range(1, 10):
            # SubBytes + ShiftRows
            t = [
                sbox[s[0]],  sbox[s[5]],  sbox[s[10]], sbox[s[15]],
                sbox[s[4]],  sbox[s[9]],  sbox[s[14]], sbox[s[3]],
                sbox[s[8]],  sbox[s[13]], sbox[s[2]],  sbox[s[7]],
                sbox[s[12]], sbox[s[1]],  sbox[s[6]],  sbox[s[11]],
            ]
            # MixColumns + AddRoundKey
            kr = rk[r]
            for c in range(0, 16, 4):
                a0, a1, a2, a3 = t[c], t[c + 1], t[c + 2], t[c + 3]
                x = a0 ^ a1 ^ a2 ^ a3
                s[c]     = a0 ^ x ^ xt[a0 ^ a1] ^ kr[c]
                s[c + 1] = a1 ^ x ^ xt[a1 ^ a2] ^ kr[c + 1]
                s[c + 2] = a2 ^ x ^ xt[a2 ^ a3] ^ kr[c + 2]
                s[c + 3] = a3 ^ x ^ xt[a3 ^ a0] ^ kr[c + 3]
        kr = rk[10]
        out = [
            sbox[s[0]]  ^ kr[0],  sbox[s[5]]  ^ kr[1],  sbox[s[10]] ^ kr[2],  sbox[s[15]] ^ kr[3],
            sbox[s[4]]  ^ kr[4],  sbox[s[9]]  ^ kr[5],  sbox[s[14]] ^ kr[6],  sbox[s[3]]  ^ kr[7],
            sbox[s[8]]  ^ kr[8],  sbox[s[13]] ^ kr[9],  sbox[s[2]]  ^ kr[10], sbox[s[7]]  ^ kr[11],
            sbox[s[12]] ^ kr[12], sbox[s[1]]  ^ kr[13], sbox[s[6]]  ^ kr[14], sbox[s[11]] ^ kr[15],
        ]
        return bytes(out)


class NIST_FF1:
    """
    NIST SP 800-38G FF1 Format-Preserving Encryption over arbitrary radix N (AES-128).
    Validated against official NIST SP 800-38G sample vectors (radix 10 and radix 36).
    """

    def __init__(self, key16: bytes, radix: int) -> None:
        if not (2 <= radix <= 65536):
            raise ValueError("FF1 radix must be in [2, 65536].")
        self.aes = AES128(key16)
        self.radix = radix

    def _prf(self, data: bytes) -> bytes:
        assert len(data) % 16 == 0
        y = bytes(16)
        for i in range(0, len(data), 16):
            blk = bytes(y[j] ^ data[i + j] for j in range(16))
            y = self.aes.encrypt_block(blk)
        return y

    @staticmethod
    def _num_radix(digits: list[int], radix: int) -> int:
        x = 0
        for d in digits:
            x = x * radix + d
        return x

    @staticmethod
    def _str_radix(x: int, radix: int, m: int) -> list[int]:
        out = [0] * m
        for i in range(m - 1, -1, -1):
            x, out[i] = divmod(x, radix)
        return out

    def encrypt_digits(self, x: list[int], tweak: bytes = b"") -> list[int]:
        n = len(x)
        if n < 2:
            raise ValueError("FF1 requires n >= 2.")
        radix = self.radix
        u = n // 2
        v = n - u
        a = x[:u]
        b = x[u:]
        b_bytes = (math.ceil(v * math.log2(radix)) + 7) // 8
        d = 4 * ((b_bytes + 3) // 4) + 4
        t = len(tweak)
        p = bytes([
            1, 2, 1,
            (radix >> 16) & 0xFF, (radix >> 8) & 0xFF, radix & 0xFF,
            10, u & 0xFF,
        ]) + n.to_bytes(4, "big") + t.to_bytes(4, "big")
        pad_q = (-t - b_bytes - 1) % 16
        q_prefix = tweak + bytes(pad_q)
        mod_u = radix ** u
        mod_v = radix ** v

        for i in range(10):
            q = q_prefix + bytes([i]) + self._num_radix(b, radix).to_bytes(b_bytes, "big")
            r = self._prf(p + q)
            s_blocks = [r]
            blocks_needed = (d + 15) // 16
            for j in range(1, blocks_needed):
                j_bytes = j.to_bytes(16, "big")
                s_blocks.append(self.aes.encrypt_block(bytes(r[k] ^ j_bytes[k] for k in range(16))))
            y = int.from_bytes(b"".join(s_blocks)[:d], "big")
            m = u if (i % 2 == 0) else v
            mod_m = mod_u if (i % 2 == 0) else mod_v
            c = (self._num_radix(a, radix) + y) % mod_m
            a, b = b, self._str_radix(c, radix, m)
        return a + b

    def decrypt_digits(self, x: list[int], tweak: bytes = b"") -> list[int]:
        n = len(x)
        if n < 2:
            raise ValueError("FF1 requires n >= 2.")
        radix = self.radix
        u = n // 2
        v = n - u
        a = x[:u]
        b = x[u:]
        b_bytes = (math.ceil(v * math.log2(radix)) + 7) // 8
        d = 4 * ((b_bytes + 3) // 4) + 4
        t = len(tweak)
        p = bytes([
            1, 2, 1,
            (radix >> 16) & 0xFF, (radix >> 8) & 0xFF, radix & 0xFF,
            10, u & 0xFF,
        ]) + n.to_bytes(4, "big") + t.to_bytes(4, "big")
        pad_q = (-t - b_bytes - 1) % 16
        q_prefix = tweak + bytes(pad_q)
        mod_u = radix ** u
        mod_v = radix ** v

        for i in range(9, -1, -1):
            q = q_prefix + bytes([i]) + self._num_radix(a, radix).to_bytes(b_bytes, "big")
            r = self._prf(p + q)
            s_blocks = [r]
            blocks_needed = (d + 15) // 16
            for j in range(1, blocks_needed):
                j_bytes = j.to_bytes(16, "big")
                s_blocks.append(self.aes.encrypt_block(bytes(r[k] ^ j_bytes[k] for k in range(16))))
            y = int.from_bytes(b"".join(s_blocks)[:d], "big")
            m = u if (i % 2 == 0) else v
            mod_m = mod_u if (i % 2 == 0) else mod_v
            c = (self._num_radix(b, radix) - y) % mod_m
            b, a = a, self._str_radix(c, radix, m)
        return a + b


def run_self_tests() -> None:
    # 0. Official RFC 5869 Appendix A.1 HKDF-SHA256 test vector
    ikm_a1 = bytes.fromhex("0b" * 22)
    salt_a1 = bytes.fromhex("000102030405060708090a0b0c")
    info_a1 = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
    exp_prk_a1 = bytes.fromhex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
    exp_okm_a1 = bytes.fromhex(
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    )
    assert hkdf_extract(salt_a1, ikm_a1) == exp_prk_a1
    assert hkdf_sha256(ikm_a1, 42, salt=salt_a1, info=info_a1) == exp_okm_a1
    ka1, kh1 = derive_codec_subkeys(bytes(32), "DMHUFF")
    ka2, kh2 = derive_codec_subkeys(bytes(32), "DMARITH")
    assert len({ka1, kh1, ka2, kh2}) == 4

    # 1. NIST FIPS 197 AES-128 KAT
    aes_k = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    aes_pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    aes_ct = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
    assert AES128(aes_k).encrypt_block(aes_pt) == aes_ct

    # 2. Official NIST SP 800-38G FF1 Sample 1 & Sample 2 (AES-128, radix=10)
    ff1_k = bytes.fromhex("2B7E151628AED2A6ABF7158809CF4F3C")
    ff1_10 = NIST_FF1(ff1_k, radix=10)
    pt1 = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]
    ct1 = ff1_10.encrypt_digits(pt1, tweak=b"")
    assert ct1 == [2, 4, 3, 3, 4, 7, 7, 4, 8, 4], f"FF1 Sample 1 mismatch: {ct1}"
    assert ff1_10.decrypt_digits(ct1, tweak=b"") == pt1

    tweak2 = bytes.fromhex("39383736353433323130")
    ct2 = ff1_10.encrypt_digits(pt1, tweak=tweak2)
    assert ct2 == [6, 1, 2, 4, 2, 0, 0, 7, 7, 3], f"FF1 Sample 2 mismatch: {ct2}"
    assert ff1_10.decrypt_digits(ct2, tweak=tweak2) == pt1

    # Official NIST SP 800-38G FF1 Sample 3 (AES-128, radix=36, 19 digits)
    ff1_36 = NIST_FF1(ff1_k, radix=36)
    alpha36 = "0123456789abcdefghijklmnopqrstuvwxyz"
    pt3 = [alpha36.index(c) for c in "0123456789abcdefghi"]
    tweak3 = bytes.fromhex("3737373770717273373737")
    ct3 = ff1_36.encrypt_digits(pt3, tweak=tweak3)
    ct3_str = "".join(alpha36[d] for d in ct3)
    assert ct3_str == "a9tv40mll9kdu509eum", f"FF1 Sample 3 mismatch: {ct3_str}"
    assert ff1_36.decrypt_digits(ct3, tweak=tweak3) == pt3

    # 3. ReplayWindow tests
    rw = ReplayWindow(width=64)
    for s in (0, 1, 2, 5, 3, 4, 65, 20):
        rw.check_and_accept(s)
    for bad in (5, 20, 65, 1, 0):
        try:
            rw.check_and_accept(bad)
            raise AssertionError(f"Replay {bad} was not rejected")
        except ValueError:
            pass
    print("crypto_core.py self-tests PASSED (FIPS 197 AES-128, NIST FF1 Samples 1-3, ReplayWindow).")


if __name__ == "__main__":
    run_self_tests()
