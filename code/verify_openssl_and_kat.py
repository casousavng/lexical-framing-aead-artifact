#!/usr/bin/env python3
"""
Cryptographic Verification Suite for SECRYPT 2027 Artifact:
  1. RFC 5869 HKDF-SHA256 App. A.1 + cross-codec subkey separation (10 distinct keys across 5 codecs)
  2. Five RFC 8439 test vectors (Sec. 2.3.2, 2.5.2, 2.6.2, 2.8.2, App. A.5)
  3. 1,000 randomized differential trials vs. OpenSSL 3.6.5 (libcrypto via ctypes)
     + uint32 counter boundary + 200/200 1-bit tag tamper rejections
  4. NIST FIPS 197 AES-128 & NIST SP 800-38G FF1 official test vectors (Samples 1-3)
  5. Truly standalone OpenSSL KAT verifier (zero crypto OR framing code shared with crypto_core/lexical_codecs)
  6. 1,350 nine-class tamper, canonicality, wire-mutation (14 types), replay, and pre-MAC oracle checks
  7. Exact MSB-support audit (N=20 vs N=256 vs BIP-39) & Kerckhoffs renewal-boundary distinguisher audit
"""

from __future__ import annotations

import bisect
import collections
import ctypes
import ctypes.util
import hashlib
import heapq
import hmac
import json
import math
import os
import random
import struct
from pathlib import Path

from crypto_core import (
    AES128,
    AuthenticationError,
    NIST_FF1,
    ReplayWindow,
    aead_chacha20_poly1305_open,
    aead_chacha20_poly1305_seal,
    chacha20_block,
    derive_codec_subkeys,
    hkdf_extract,
    hkdf_sha256,
    poly1305_key_gen,
    poly1305_mac,
)
from lexical_codecs import (
    Bip39LexicalAEAD,
    DistMatchedArithmeticAEAD,
    DistMatchedHuffmanAEAD,
    ModularLexicalAEAD,
    StandardBase256AEAD,
    load_lexicon_bundle,
)

RESULTS_DIR = Path(__file__).resolve().parent.parent / "results"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)


def load_openssl() -> tuple[ctypes.CDLL, str]:
    candidates = [
        "/opt/homebrew/opt/openssl@3/lib/libcrypto.dylib",
        "/usr/local/opt/openssl@3/lib/libcrypto.dylib",
        ctypes.util.find_library("crypto"),
        "/usr/lib/libcrypto.dylib",
    ]
    lib = None
    for path in candidates:
        if path and os.path.exists(path):
            try:
                lib = ctypes.CDLL(path)
                break
            except OSError:
                continue
    if lib is None:
        raise RuntimeError("Could not locate OpenSSL libcrypto.")
    lib.OpenSSL_version.argtypes = [ctypes.c_int]
    lib.OpenSSL_version.restype = ctypes.c_char_p
    version = lib.OpenSSL_version(0).decode("ascii", errors="replace")

    lib.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
    lib.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
    lib.EVP_chacha20_poly1305.restype = ctypes.c_void_p
    lib.EVP_chacha20.restype = ctypes.c_void_p
    lib.EVP_EncryptInit_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
    lib.EVP_EncryptUpdate.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int]
    lib.EVP_EncryptFinal_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)]
    lib.EVP_CIPHER_CTX_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
    return lib, version


def openssl_aead_seal(lib: ctypes.CDLL, key: bytes, nonce: bytes, pt: bytes, aad: bytes) -> tuple[bytes, bytes]:
    ctx = lib.EVP_CIPHER_CTX_new()
    try:
        assert lib.EVP_EncryptInit_ex(ctx, lib.EVP_chacha20_poly1305(), None, key, nonce) == 1
        out_len = ctypes.c_int(0)
        if aad:
            aad_len = ctypes.c_int(0)
            assert lib.EVP_EncryptUpdate(ctx, None, ctypes.byref(aad_len), aad, len(aad)) == 1
        ct_buf = ctypes.create_string_buffer(len(pt) + 16)
        ct_len = 0
        if pt:
            assert lib.EVP_EncryptUpdate(ctx, ct_buf, ctypes.byref(out_len), pt, len(pt)) == 1
            ct_len = out_len.value
        fin_len = ctypes.c_int(0)
        assert lib.EVP_EncryptFinal_ex(ctx, ctypes.byref(ct_buf, ct_len), ctypes.byref(fin_len)) == 1
        tag_buf = ctypes.create_string_buffer(16)
        assert lib.EVP_CIPHER_CTX_ctrl(ctx, 0x10, 16, tag_buf) == 1
        return ct_buf.raw[: ct_len + fin_len.value], tag_buf.raw[:16]
    finally:
        lib.EVP_CIPHER_CTX_free(ctx)


def openssl_chacha20_stream(lib: ctypes.CDLL, key: bytes, counter: int, nonce: bytes, nbytes: int) -> bytes:
    iv = struct.pack("<I", counter) + nonce
    ctx = lib.EVP_CIPHER_CTX_new()
    try:
        assert lib.EVP_EncryptInit_ex(ctx, lib.EVP_chacha20(), None, key, iv) == 1
        zeros = bytes(nbytes)
        out_buf = ctypes.create_string_buffer(nbytes + 16)
        out_len = ctypes.c_int(0)
        assert lib.EVP_EncryptUpdate(ctx, out_buf, ctypes.byref(out_len), zeros, nbytes) == 1
        return out_buf.raw[: out_len.value]
    finally:
        lib.EVP_CIPHER_CTX_free(ctx)


def verify_hkdf_and_separation() -> dict:
    # RFC 5869 Appendix A.1
    ikm = bytes.fromhex("0b" * 22)
    salt = bytes.fromhex("000102030405060708090a0b0c")
    info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
    exp_prk = bytes.fromhex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
    exp_okm = bytes.fromhex(
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    )
    assert hkdf_extract(salt, ikm) == exp_prk
    assert hkdf_sha256(ikm, 42, salt=salt, info=info) == exp_okm

    # Verify all 5 codecs yield 10 pairwise-distinct subkeys under the same master key
    mk = bytes(range(32))
    derived = []
    for cid in ("STD256", "PACK256", "BIP39", "DMHUFF", "DMARITH"):
        ka, kh = derive_codec_subkeys(mk, cid)
        derived.extend([ka, kh])
    assert len(set(derived)) == 10
    return {"rfc5869_app_a1_passed": True, "distinct_codec_subkeys": 10}


def verify_rfc8439_vectors() -> dict:
    # 2.3.2 ChaCha20 block
    k232 = bytes(range(32))
    n232 = bytes.fromhex("000000090000004a00000000")
    exp232 = bytes.fromhex(
        "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
        "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"
    )
    assert chacha20_block(k232, 1, n232) == exp232

    # 2.5.2 Poly1305
    otk252 = bytes.fromhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
    msg252 = b"Cryptographic Forum Research Group"
    exp252 = bytes.fromhex("a8061dc1305136c6c22b8baf0c0127a9")
    assert poly1305_mac(msg252, otk252) == exp252

    # 2.6.2 Poly1305 OTK derivation
    k262 = bytes.fromhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    n262 = bytes.fromhex("000000000001020304050607")
    exp262 = bytes.fromhex("8ad5a08b905f81cc815040274ab29471a833b637e3fd0da508dbb8e2fdd1a646")
    assert poly1305_key_gen(k262, n262) == exp262

    # 2.8.2 AEAD Encryption
    k282 = bytes.fromhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    n282 = bytes.fromhex("070000004041424344454647")
    aad282 = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    pt282 = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
    exp_ct282 = bytes.fromhex(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
        "3ff4def08e4b7a9de576d26586cec64b6116"
    )
    exp_tag282 = bytes.fromhex("1ae10b594f09e26a7e902ecbd0600691")
    ct282, tag282 = aead_chacha20_poly1305_seal(k282, n282, pt282, aad282)
    assert ct282 == exp_ct282 and tag282 == exp_tag282
    assert aead_chacha20_poly1305_open(k282, n282, ct282, tag282, aad282) == pt282

    # Appendix A.5 AEAD Decryption (265 bytes)
    ka5 = bytes.fromhex("1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0")
    na5 = bytes.fromhex("000000000102030405060708")
    aada5 = bytes.fromhex("f33388860000000000004e91")
    cta5 = bytes.fromhex(
        "64a0861575861af460f062c79be643bd5e805cfd345cf389f108670ac76c8cb2"
        "4c6cfc18755d43eea09ee94e382d26b0bdb7b73c321b0100d4f03b7f355894cf"
        "332f830e710b97ce98c8a84abd0b948114ad176e008d33bd60f982b1ff37c855"
        "9797a06ef4f0ef61c186324e2b3506383606907b6a7c02b0f9f6157b53c867e4"
        "b9166c767b804d46a59b5216cde7a4e99040c5a40433225ee282a1b0a06c523e"
        "af4534d7f83fa1155b0047718cbc546a0d072b04b3564eea1b422273f548271a"
        "0bb2316053fa76991955ebd63159434ecebb4e466dae5a1073a6727627097a10"
        "49e617d91d361094fa68f0ff77987130305beaba2eda04df997b714d6c6f2c29"
        "a6ad5cb4022b02709b"
    )
    taga5 = bytes.fromhex("eead9d67890cbb22392336fea1851f38")
    pta5 = aead_chacha20_poly1305_open(ka5, na5, cta5, taga5, aada5)
    assert len(pta5) == 265 and pta5.startswith(b"Internet-Drafts are draft documents")
    return {"vectors_passed": 5, "vectors": ["2.3.2", "2.5.2", "2.6.2", "2.8.2", "A.5"]}


def verify_differential_openssl(lib: ctypes.CDLL) -> dict:
    rng = random.Random(202701)
    for i in range(1000):
        k = rng.randbytes(32)
        n = rng.randbytes(12)
        pt_len = 0 if i < 20 else rng.randint(1, 2048)
        aad_len = 0 if i % 5 == 0 else rng.randint(1, 256)
        pt = rng.randbytes(pt_len)
        aad = rng.randbytes(aad_len)
        ct_py, tag_py = aead_chacha20_poly1305_seal(k, n, pt, aad)
        ct_ssl, tag_ssl = openssl_aead_seal(lib, k, n, pt, aad)
        assert ct_py == ct_ssl and tag_py == tag_ssl, f"Mismatch at trial {i}"
        assert aead_chacha20_poly1305_open(k, n, ct_py, tag_py, aad) == pt

    k0, n0 = bytes(range(32)), bytes(range(12))
    blk_max = chacha20_block(k0, 0xFFFFFFFF, n0)
    assert blk_max == openssl_chacha20_stream(lib, k0, 0xFFFFFFFF, n0, 64)
    try:
        chacha20_block(k0, 0x100000000, n0)
        raise AssertionError("Counter overflow not rejected.")
    except OverflowError:
        pass

    rejected = 0
    for i in range(200):
        k = rng.randbytes(32)
        n = rng.randbytes(12)
        pt = rng.randbytes(rng.randint(1, 128))
        ct, tag = aead_chacha20_poly1305_seal(k, n, pt, b"diff")
        bad_tag = bytearray(tag)
        bad_tag[i % 16] ^= 1 << (i % 8)
        try:
            aead_chacha20_poly1305_open(k, n, ct, bytes(bad_tag), b"diff")
        except AuthenticationError:
            rejected += 1
    assert rejected == 200
    return {
        "differential_trials": 1000,
        "differential_matches": 1000,
        "counter_uint32_max_match": True,
        "counter_overflow_rejected": True,
        "one_bit_tag_flips_rejected": rejected,
    }


def verify_nist_ff1() -> dict:
    assert AES128(bytes.fromhex("000102030405060708090a0b0c0d0e0f")).encrypt_block(
        bytes.fromhex("00112233445566778899aabbccddeeff")
    ) == bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
    k = bytes.fromhex("2B7E151628AED2A6ABF7158809CF4F3C")
    f10 = NIST_FF1(k, 10)
    pt = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]
    assert f10.encrypt_digits(pt, b"") == [2, 4, 3, 3, 4, 7, 7, 4, 8, 4]
    assert f10.encrypt_digits(pt, bytes.fromhex("39383736353433323130")) == [6, 1, 2, 4, 2, 0, 0, 7, 7, 3]
    alpha36 = "0123456789abcdefghijklmnopqrstuvwxyz"
    f36 = NIST_FF1(k, 36)
    pt3 = [alpha36.index(c) for c in "0123456789abcdefghi"]
    ct3 = f36.encrypt_digits(pt3, bytes.fromhex("3737373770717273373737"))
    assert "".join(alpha36[d] for d in ct3) == "a9tv40mll9kdu509eum"
    return {"aes128_fips197": True, "ff1_nist_samples_passed": 3}


def verify_independent_openssl_kats(lib: ctypes.CDLL, bundle: dict) -> dict:
    """
    Truly independent verifier reproducing all four KATs from scratch using ONLY:
      - OpenSSL EVP_chacha20 / EVP_chacha20_poly1305 (ctypes)
      - Inline stdlib HMAC-SHA256 HKDF-SHA256
      - Standalone inline canonical Huffman & 32-bit integer arithmetic reference decoders
    ZERO crypto or codec functions shared with crypto_core.py or lexical_codecs.py!
    """
    v_op = bundle["v_op"]
    v_bal = bundle["v_balanced"]
    v_bip = bundle["v_bip39"]
    dm_w = bundle["v_distmatch_words"]
    dm_c = bundle["v_distmatch_counts"]

    master_key = bytes(range(32))
    nonce = bytes.fromhex("a73b91c4e2085f6d19b34c82")
    pt_words = ["cmdalert", "valopen", "senspres"]
    aad = b"secrypt27-kat"
    seq = 7
    plain_bytes = struct.pack(">I", seq) + bytes([v_op.index(w) for w in pt_words])

    def ref_hkdf_subkeys(mk: bytes, cid: str) -> tuple[bytes, bytes]:
        prk = hmac.new(b"LEXAEAD-HKDF-SALT-V2", mk, hashlib.sha256).digest()
        ka = hmac.new(prk, f"{cid}|K-AEAD-V2".encode("ascii") + b"\x01", hashlib.sha256).digest()
        kh = hmac.new(prk, f"{cid}|K-HDR-V2".encode("ascii") + b"\x01", hashlib.sha256).digest()
        return ka, kh

    def ref_fixed_count(cost_mass: dict[float, float], nbits: int, slack: int, sec: int = 40) -> int:
        # Wire spec: R(n) = min r with min_{theta in {k/160 : 1<=k<=240}} (theta*(n+s) + r*ln E[e^{-theta*cost}]) / ln 2 <= -sec
        lmgf = []
        for k in range(1, 241):
            th = k / 160.0
            lmgf.append((th, math.log(sum(p * math.exp(-th * c) for c, p in cost_mass.items()))))
        r = 1
        while min(th * (nbits + slack) + r * lm for th, lm in lmgf) / math.log(2.0) > -sec:
            r += 1
        return r

    # 1. Standard Base-256 KAT (independent OpenSSL + inline HKDF)
    std = StandardBase256AEAD(master_key, v_op, v_bal, bucket_size=0, use_seq=True)
    wire_std = std.seal(pt_words, aad=aad, nonce=nonce, seq=seq)
    ka_s, _ = ref_hkdf_subkeys(master_key, "STD256")
    ct_s, tag_s = openssl_aead_seal(lib, ka_s, nonce, plain_bytes, b"STD256|B=0|S=1|" + aad)
    wire_std_ref = " ".join(v_bal[b] for b in (nonce + ct_s + tag_s))
    assert wire_std == wire_std_ref

    # 2. BIP-39 (N=2048) KAT (independent OpenSSL + inline HKDF + inline 11-bit packer)
    bip = Bip39LexicalAEAD(master_key, v_op, v_bip, bucket_size=0, use_seq=True)
    pre_idx = [10, 100, 250, 512, 777, 1024, 1500, 1800, 2047]
    wire_bip = bip.seal(pt_words, aad=aad, pre_indices=pre_idx, seq=seq)
    ka_b, kh_b = ref_hkdf_subkeys(master_key, "BIP39")
    val_pre = 0
    for idx in pre_idx:
        val_pre = (val_pre << 11) | idx
    nonce_bip = hashlib.sha256(b"BIP39-NONCE-V1|" + val_pre.to_bytes(13, "big")).digest()[:12]
    hdr_b = openssl_chacha20_stream(lib, kh_b, 0, nonce_bip, 64)
    len_b = bytes([((len(plain_bytes) >> 8) & 0xFF) ^ hdr_b[0], (len(plain_bytes) & 0xFF) ^ hdr_b[1]])
    ct_b, tag_b = openssl_aead_seal(lib, ka_b, nonce_bip, plain_bytes, b"BIP39|B=0|S=1|" + len_b + aad)
    payload_b = len_b + ct_b + tag_b
    rem = (-len(payload_b) * 8) % 11
    val_b = (int.from_bytes(payload_b, "big") << rem) | (((hdr_b[2] << 8) | hdr_b[3]) & ((1 << rem) - 1))
    n_bw = (len(payload_b) * 8 + rem) // 11
    bw = [v_bip[(val_b >> (11 * (n_bw - 1 - i))) & 0x7FF] for i in range(n_bw)]
    assert wire_bip == " ".join([v_bip[i] for i in pre_idx] + bw)

    # 3. DM-Huffman KAT (independent OpenSSL + inline HKDF + standalone canonical Huffman decoder)
    huff = DistMatchedHuffmanAEAD(master_key, v_op, dm_w, dm_c, bucket_size=0, use_seq=True)
    wire_huff = huff.seal(pt_words, aad=aad, nonce=nonce, seq=seq)
    ka_h, kh_h = ref_hkdf_subkeys(master_key, "DMHUFF")
    hdr_h = openssl_chacha20_stream(lib, kh_h, 0, nonce, 64)
    len_h = bytes([((len(plain_bytes) >> 8) & 0xFF) ^ hdr_h[0], (len(plain_bytes) & 0xFF) ^ hdr_h[1]])
    ct_h, tag_h = openssl_aead_seal(lib, ka_h, nonce, plain_bytes, b"DMHUFF|B=0|S=1|W=FIX40|" + len_h + aad)
    blob_h = nonce + len_h + ct_h + tag_h
    # Standalone canonical Huffman code table (prefix lookup by (code, bit_len))
    hp: list[tuple[int, int, object]] = [(c, i, i) for i, c in enumerate(dm_c)]
    heapq.heapify(hp)
    uid = len(dm_c)
    while len(hp) > 1:
        c1, _, n1 = heapq.heappop(hp)
        c2, _, n2 = heapq.heappop(hp)
        heapq.heappush(hp, (c1 + c2, uid, (n1, n2)))
        uid += 1
    depths = [0] * len(dm_w)
    stack = [(hp[0][2], 0)]
    while stack:
        nd, dep = stack.pop()
        if isinstance(nd, int):
            depths[nd] = max(1, dep)
        else:
            stack.append((nd[0], dep + 1))  # type: ignore[index]
            stack.append((nd[1], dep + 1))  # type: ignore[index]
    order = sorted(range(len(dm_w)), key=lambda i: (depths[i], i))
    ref_lookup: dict[tuple[int, int], str] = {}
    code_v = 0
    prev_dep = depths[order[0]]
    for sym in order:
        d = depths[sym]
        code_v <<= (d - prev_dep)
        prev_dep = d
        ref_lookup[(code_v, d)] = dm_w[sym]
        code_v += 1
    depth_mass: dict[float, float] = {}
    for d in depths:
        depth_mass[float(d)] = depth_mass.get(float(d), 0.0) + 2.0 ** (-d)
    r_h = ref_fixed_count(depth_mass, len(blob_h) * 8, 0)
    bit_stream = "".join(f"{b:08b}" for b in (blob_h + openssl_chacha20_stream(lib, kh_h, 1, nonce, 20 * r_h // 8 + 64)))
    ref_huff_toks: list[str] = []
    cur_code = 0
    cur_len = 0
    pos_b = 0
    while len(ref_huff_toks) < r_h:
        cur_code = (cur_code << 1) | int(bit_stream[pos_b])
        cur_len += 1
        pos_b += 1
        w_match = ref_lookup.get((cur_code, cur_len))
        if w_match is not None:
            ref_huff_toks.append(w_match)
            cur_code = 0
            cur_len = 0
    assert pos_b >= len(blob_h) * 8
    assert wire_huff == " ".join(ref_huff_toks)

    # 4. DM-Arithmetic KAT (independent OpenSSL + inline HKDF + standalone 32-bit WNC decoder)
    arith = DistMatchedArithmeticAEAD(master_key, v_op, dm_w, dm_c, bucket_size=0, use_seq=True)
    wire_arith = arith.seal(pt_words, aad=aad, nonce=nonce, seq=seq)
    ka_a, kh_a = ref_hkdf_subkeys(master_key, "DMARITH")
    hdr_a = openssl_chacha20_stream(lib, kh_a, 0, nonce, 64)
    len_a = bytes([((len(plain_bytes) >> 8) & 0xFF) ^ hdr_a[0], (len(plain_bytes) & 0xFF) ^ hdr_a[1]])
    ct_a, tag_a = openssl_aead_seal(lib, ka_a, nonce, plain_bytes, b"DMARITH|B=0|S=1|W=FIX40|" + len_a + aad)
    blob_a = nonce + len_a + ct_a + tag_a
    # Standalone scaled CDF (sum 2^20) + 32-bit WNC inverse decoder
    tot_f = 1 << 20
    raw_tot = sum(dm_c)
    sc = [max(1, int(c * tot_f / raw_tot)) for c in dm_c]
    df = tot_f - sum(sc)
    if df > 0:
        fr = sorted(range(len(dm_c)), key=lambda i: (dm_c[i] * tot_f / raw_tot - sc[i]), reverse=True)
        for i in range(df):
            sc[fr[i % len(dm_c)]] += 1
    elif df < 0:
        ord_s = sorted(range(len(dm_c)), key=lambda i: sc[i], reverse=True)
        rem_d = -df
        k_i = 0
        while rem_d > 0:
            s_i = ord_s[k_i % len(dm_c)]
            if sc[s_i] > 1:
                sc[s_i] -= 1
                rem_d -= 1
            k_i += 1
    cdf = [0]
    for f in sc:
        cdf.append(cdf[-1] + f)
    info_mass: dict[float, float] = {}
    for f in sc:
        c_bits = -math.log2(f / tot_f)
        info_mass[c_bits] = info_mass.get(c_bits, 0.0) + f / tot_f
    r_a = ref_fixed_count(info_mass, len(blob_a) * 8, 40)
    tail_a = openssl_chacha20_stream(lib, kh_a, 1, nonce, 3 * r_a + 64)
    st_bytes = blob_a + tail_a
    st_bits = [((st_bytes[i >> 3] >> (7 - (i & 7))) & 1) for i in range(len(st_bytes) * 8)]
    lo, hi = 0, (1 << 32) - 1
    half, qtr, tq = 1 << 31, 1 << 30, 3 << 30
    cv = 0
    for i in range(32):
        cv = (cv << 1) | st_bits[i]
    bp = 32
    em = 0
    pd = 0
    ref_arith_toks: list[str] = []
    while len(ref_arith_toks) < r_a:
        rg = hi - lo + 1
        sv = ((cv - lo + 1) * tot_f - 1) // rg
        sy = bisect.bisect_right(cdf, sv) - 1
        ref_arith_toks.append(dm_w[sy])
        hi = lo + (rg * cdf[sy + 1]) // tot_f - 1
        lo = lo + (rg * cdf[sy]) // tot_f
        while True:
            if hi < half:
                em += 1 + pd
                pd = 0
                lo <<= 1
                hi = (hi << 1) | 1
                cv = (cv << 1) | (st_bits[bp] if bp < len(st_bits) else 0)
                bp += 1
            elif lo >= half:
                em += 1 + pd
                pd = 0
                lo = (lo - half) << 1
                hi = ((hi - half) << 1) | 1
                cv = ((cv - half) << 1) | (st_bits[bp] if bp < len(st_bits) else 0)
                bp += 1
            elif lo >= qtr and hi < tq:
                pd += 1
                lo = (lo - qtr) << 1
                hi = ((hi - qtr) << 1) | 1
                cv = ((cv - qtr) << 1) | (st_bits[bp] if bp < len(st_bits) else 0)
                bp += 1
            else:
                break
    assert wire_arith == " ".join(ref_arith_toks)

    return {
        "key_hex": master_key.hex(),
        "nonce_hex": nonce.hex(),
        "bip39_pre_indices": pre_idx,
        "bip39_derived_nonce_hex": nonce_bip.hex(),
        "plaintext": pt_words,
        "seq": seq,
        "aad": aad.decode("ascii"),
        "std_base256_kat": wire_std,
        "bip39_kat": wire_bip,
        "dm_huffman_kat": wire_huff,
        "dm_arithmetic_kat": wire_arith,
        "zero_shared_code_standalone_verified": True,
    }


def verify_tamper_replay_and_oracles(bundle: dict) -> dict:
    rng = random.Random(202702)
    v_op = bundle["v_op"]
    v_bal = bundle["v_balanced"]
    v_bip = bundle["v_bip39"]
    dm_w = bundle["v_distmatch_words"]
    dm_c = bundle["v_distmatch_counts"]
    key = rng.randbytes(32)

    std = StandardBase256AEAD(key, v_op, v_bal, bucket_size=0, use_seq=True)
    bip = Bip39LexicalAEAD(key, v_op, v_bip, bucket_size=0, use_seq=True)
    huff = DistMatchedHuffmanAEAD(key, v_op, dm_w, dm_c, bucket_size=0, use_seq=True)
    arith = DistMatchedArithmeticAEAD(key, v_op, dm_w, dm_c, bucket_size=0, use_seq=True)
    mod20 = ModularLexicalAEAD(key, v_op, v_op)

    sample = [v_op[i % 20] for i in range(12)]
    results = {}

    def expect_uniform_reject(fn) -> bool:
        try:
            fn()
            return False
        except AuthenticationError as exc:
            return type(exc) is AuthenticationError and str(exc) == "Authentication failed."

    # Class 1: 150 ciphertext / body mutations
    c1 = 0
    for i in range(50):
        w = std.seal(sample, seq=i).split(" ")
        pos = 12 + (i % (len(w) - 28))
        w[pos] = v_bal[(v_bal.index(w[pos]) + 1) % 256]
        c1 += expect_uniform_reject(lambda w=w: std.open(" ".join(w)))
    for i in range(50):
        w = bip.seal(sample, seq=i).split(" ")
        pos = 9 + (i % (len(w) - 10))
        w[pos] = v_bip[(v_bip.index(w[pos]) + 1) % 2048]
        c1 += expect_uniform_reject(lambda w=w: bip.open(" ".join(w)))
    for i in range(50):
        w = arith.seal(sample, seq=i).split(" ")
        pos = len(w) // 2
        w[pos] = dm_w[(dm_w.index(w[pos]) + 1) % len(dm_w)]
        c1 += expect_uniform_reject(lambda w=w: arith.open(" ".join(w)))
    results["class1_body_mutations"] = f"{c1}/150"

    # Class 2: 150 preamble/nonce mutations
    c2 = 0
    for i in range(50):
        w = std.seal(sample, seq=i).split(" ")
        w[i % 12] = v_bal[(v_bal.index(w[i % 12]) + 1) % 256]
        c2 += expect_uniform_reject(lambda w=w: std.open(" ".join(w)))
    for i in range(50):
        w = bip.seal(sample, seq=i).split(" ")
        w[i % 9] = v_bip[(v_bip.index(w[i % 9]) + 1) % 2048]
        c2 += expect_uniform_reject(lambda w=w: bip.open(" ".join(w)))
    for i in range(50):
        w = arith.seal(sample, seq=i).split(" ")
        w[i % 4] = dm_w[(dm_w.index(w[i % 4]) + 1) % len(dm_w)]
        c2 += expect_uniform_reject(lambda w=w: arith.open(" ".join(w)))
    results["class2_preamble_mutations"] = f"{c2}/150"

    # Class 3: 150 tag/suffix mutations
    c3 = 0
    for i in range(50):
        w = std.seal(sample, seq=i).split(" ")
        w[-1 - (i % 16)] = v_bal[(v_bal.index(w[-1 - (i % 16)]) + 1) % 256]
        c3 += expect_uniform_reject(lambda w=w: std.open(" ".join(w)))
    for i in range(50):
        w = bip.seal(sample, seq=i).split(" ")
        w[-1] = v_bip[(v_bip.index(w[-1]) + 1) % 2048]
        c3 += expect_uniform_reject(lambda w=w: bip.open(" ".join(w)))
    for i in range(50):
        w = arith.seal(sample, seq=i).split(" ")
        w[-1] = dm_w[(dm_w.index(w[-1]) + 1) % len(dm_w)]
        c3 += expect_uniform_reject(lambda w=w: arith.open(" ".join(w)))
    results["class3_tag_suffix_mutations"] = f"{c3}/150"

    # Class 4: 150 AAD mutations
    c4 = 0
    for i in range(50):
        w = std.seal(sample, aad=b"ctxA", seq=i)
        c4 += expect_uniform_reject(lambda w=w: std.open(w, aad=b"ctxB"))
        w = bip.seal(sample, aad=b"ctxA", seq=i)
        c4 += expect_uniform_reject(lambda w=w: bip.open(w, aad=b"ctxB"))
        w = arith.seal(sample, aad=b"ctxA", seq=i)
        c4 += expect_uniform_reject(lambda w=w: arith.open(w, aad=b"ctxB"))
    results["class4_aad_mutations"] = f"{c4}/150"

    # Class 5: 150 trailing-word / OOV malleability attacks
    c5 = 0
    for i in range(50):
        w = huff.seal(sample, seq=i)
        c5 += expect_uniform_reject(lambda w=w: huff.open(w + " the"))
    for i in range(50):
        w = arith.seal(sample, seq=i)
        c5 += expect_uniform_reject(lambda w=w: arith.open(w + " the"))
    for i in range(50):
        w = std.seal(sample, seq=i).split(" ")
        w[5] = "notinvocabxyz"
        c5 += expect_uniform_reject(lambda w=w: std.open(" ".join(w)))
    results["class5_trailing_oov_malleability"] = f"{c5}/150"

    # Class 6: 150 non-canonical N=20 integer overflows (75 nonce +2^96, 75 tag +2^128)
    c6 = 0
    for i in range(75):
        n_raw = rng.randbytes(12)
        w = mod20.seal(sample, nonce=n_raw).split(" ")
        v = int.from_bytes(n_raw, "little") + (1 << 96)
        pre_ov = []
        for _ in range(23):
            v, d = divmod(v, 20)
            pre_ov.append(v_op[d])
        c6 += expect_uniform_reject(lambda p=pre_ov, rest=w[23:]: mod20.open(" ".join(p + rest)))
    for i in range(75):
        w = mod20.seal(sample).split(" ")
        t_int = 0
        for tok in reversed(w[-30:]):
            t_int = t_int * 20 + v_op.index(tok)
        v = t_int + (1 << 128)
        tag_ov = []
        for _ in range(30):
            v, d = divmod(v, 20)
            tag_ov.append(v_op[d])
        c6 += expect_uniform_reject(lambda head=w[:-30], t=tag_ov: mod20.open(" ".join(head + t)))
    results["class6_n20_overflow_malleability"] = f"{c6}/150"

    # Class 7: 150 strict wire-format mutations (14 mutation types rotated)
    mutators = [
        lambda s: s.upper(),
        lambda s: s[0].upper() + s[1:],
        lambda s: " " + s,
        lambda s: s + " ",
        lambda s: s.replace(" ", "  ", 1),
        lambda s: s.replace(" ", "\t", 1),
        lambda s: s.replace(" ", "\n", 1),
        lambda s: s.replace(" ", "\r", 1),
        lambda s: s.replace(" ", "\x00", 1),
        lambda s: s.replace(" ", "\u00a0", 1),
        lambda s: s.replace("a", "\u0430", 1) if "a" in s else "\u0430" + s,
        lambda s: s + "\u00e9",
        lambda s: s + "e\u0301",
        lambda s: s.replace(" ", "\u200b ", 1),
    ]
    c7 = 0
    for i in range(150):
        w = arith.seal(sample, seq=i)
        mut = mutators[i % len(mutators)](w)
        c7 += expect_uniform_reject(lambda m=mut: arith.open(m))
    results["class7_wire_mutations_14types"] = f"{c7}/150"

    # Class 8: 150 anti-replay & window-poisoning trials (W=64)
    c8 = 0
    rw = ReplayWindow(64)
    captured = []
    for s in range(100):
        w = arith.seal(sample, seq=s)
        dec, got_s = arith.open(w, replay_window=rw)
        assert dec == sample and got_s == s
        captured.append((s, w))
    for s, w in captured[50:100]:
        c8 += expect_uniform_reject(lambda w=w: arith.open(w, replay_window=rw))
    for i in range(50):
        _, w = captured[i % 35]
        c8 += expect_uniform_reject(lambda w=w: arith.open(w, replay_window=rw))
    prev_max = rw.max_seq
    for i in range(50):
        w = arith.seal(sample, seq=10000 + i).split(" ")
        w[-1] = dm_w[(dm_w.index(w[-1]) + 1) % len(dm_w)]
        c8 += expect_uniform_reject(lambda w=w: arith.open(" ".join(w), replay_window=rw))
    assert rw.max_seq == prev_max, "Forged packet poisoned ReplayWindow!"
    results["class8_replay_and_poisoning"] = f"{c8}/150"

    # Class 9: 150 Pre-MAC oracle regression trials (BIP-39 tail vs tag flips, DM-Huff/Arith header/truncation)
    c9 = 0
    sample60 = [v_op[i % 20] for i in range(60)]
    for i in range(50):
        # BIP-39 m=60+4seq -> rem=4 tail bits: flip bit 0 (tail) vs bit 5 (tag) -> MUST raise identical AuthenticationError
        bt = bip.seal(sample60, seq=i).split(" ")
        lid = v_bip.index(bt[-1])
        tail_flip = bt[:-1] + [v_bip[lid ^ 1]]
        tag_flip = bt[:-1] + [v_bip[lid ^ 32]]
        c9 += int(
            expect_uniform_reject(lambda t=tail_flip: bip.open(" ".join(t)))
            and expect_uniform_reject(lambda t=tag_flip: bip.open(" ".join(t)))
        )
    for i in range(50):
        # DM-Arithmetic truncation around masked length boundary -> MUST raise uniform AuthenticationError
        at = arith.seal(sample60, seq=i).split(" ")
        cut = max(25, len(at) - 1 - (i % 15))
        c9 += expect_uniform_reject(lambda t=at[:cut]: arith.open(" ".join(t)))
    for i in range(50):
        # DM-Huffman length-header word mutation & truncation -> MUST raise uniform AuthenticationError
        ht = huff.seal(sample60, seq=i).split(" ")
        cut = max(25, len(ht) - 1 - (i % 15))
        c9 += expect_uniform_reject(lambda t=ht[:cut]: huff.open(" ".join(t)))
    results["class9_pre_mac_oracle_uniformity"] = f"{c9}/150"

    total = c1 + c2 + c3 + c4 + c5 + c6 + c7 + c8 + c9
    assert total == 1350
    results["total_rejected"] = f"{total}/1350"
    results["uniform_error_verified"] = True
    results["replay_window_unpoisoned"] = True
    return results


def verify_msb_and_renewal_pitfalls(bundle: dict) -> dict:
    """
    1. Measures empirical MSB token support over 2,000 packets for N=20, N=256, and BIP-39 (N=2048).
    2. Quantifies the Kerckhoffs renewal-boundary & overshoot distinguisher on DM-Huffman (unpadded & B=64).
    """
    v_op = bundle["v_op"]
    v_bal = bundle["v_balanced"]
    v_bip = bundle["v_bip39"]
    dm_w = bundle["v_distmatch_words"]
    dm_c = bundle["v_distmatch_counts"]
    key = bytes(range(32))
    sample6 = v_op[:6]

    mod20 = ModularLexicalAEAD(key, v_op, v_op)
    std256 = StandardBase256AEAD(key, v_op, v_bal)
    bip = Bip39LexicalAEAD(key, v_op, v_bip)

    n20_nonce_msb = collections.Counter()
    n20_tag_msb = collections.Counter()
    n256_nonce_msb = set()
    n256_tag_msb = set()
    bip_pre_last = set()
    bip_body_last = set()

    rng = random.Random(202703)
    for _ in range(2000):
        n_raw = rng.randbytes(12)
        t20 = mod20.seal(sample6, nonce=n_raw).split(" ")
        n20_nonce_msb[v_op.index(t20[22])] += 1
        n20_tag_msb[v_op.index(t20[-1])] += 1

        t256 = std256.seal(sample6, nonce=n_raw).split(" ")
        n256_nonce_msb.add(t256[11])
        n256_tag_msb.add(t256[-1])

        tbip = bip.seal(sample6).split(" ")
        bip_pre_last.add(tbip[8])
        bip_body_last.add(tbip[-1])

    expected_bip_distinct = 2048.0 * (1.0 - (2047.0 / 2048.0) ** 2000)

    # Kerckhoffs Renewal-Boundary Distinguishers on DM-Huffman, legacy renewal stopping vs. fixed word count
    # (1,000 frames per setting vs. 1,000 true i.i.d. Q_huff draws of identical word count)
    def renewal_audit(stopping: str) -> dict:
        huff_u = DistMatchedHuffmanAEAD(key, v_op, dm_w, dm_c, bucket_size=0, use_seq=True, stopping=stopping)
        huff_b = DistMatchedHuffmanAEAD(key, v_op, dm_w, dm_c, bucket_size=64, use_seq=True, stopping=stopping)
        cum_q: list[float] = []
        acc = 0.0
        for w in dm_w:
            acc += 2.0 ** (-huff_u.word_to_code[w][1])
            cum_q.append(acc)

        def sample_q(k: int) -> list[str]:
            return [dm_w[min(bisect.bisect_left(cum_q, rng.random()), len(dm_w) - 1)] for _ in range(k)]

        u_enc_hit = u_iid_hit = b_enc_hit = b_iid_hit = 0
        u_enc_last: list[int] = []
        u_iid_last: list[int] = []
        n_words: list[int] = []
        for i in range(1000):
            msg60 = [v_op[rng.randrange(20)] for _ in range(60)]
            tu = huff_u.seal(msg60, nonce=rng.randbytes(12), seq=i).split(" ")
            qu = sample_q(len(tu))
            du = [huff_u.word_to_code[w][1] for w in tu]
            dqu = [huff_u.word_to_code[w][1] for w in qu]
            u_enc_hit += int((sum(du) // 8) > ((sum(du) - du[-1]) // 8))
            u_iid_hit += int((sum(dqu) // 8) > ((sum(dqu) - dqu[-1]) // 8))
            u_enc_last.append(du[-1])
            u_iid_last.append(dqu[-1])
            n_words.append(len(tu))

            # B=64 -> 14 hdr + 4 seq + 64 bucket + 16 tag = 98 bytes = 784 bits exact fixed target
            tb = huff_b.seal(msg60, nonce=rng.randbytes(12), seq=i).split(" ")
            qb = sample_q(len(tb))
            db = [huff_b.word_to_code[w][1] for w in tb]
            dqb = [huff_b.word_to_code[w][1] for w in qb]
            b_enc_hit += int((sum(db) - db[-1]) < 784 <= sum(db))
            b_iid_hit += int((sum(dqb) - dqb[-1]) < 784 <= sum(dqb))

        def adv_ci(a: int, b: int) -> tuple[float, float]:
            pa, pb = a / 1000.0, b / 1000.0
            return round(pa - pb, 3), round(1.96 * math.sqrt(pa * (1 - pa) / 1000.0 + pb * (1 - pb) / 1000.0), 3)

        u_adv, u_ci = adv_ci(u_enc_hit, u_iid_hit)
        b_adv, b_ci = adv_ci(b_enc_hit, b_iid_hit)
        return {
            "trials": 1000,
            "mean_words_m60": round(sum(n_words) / len(n_words), 1),
            "unpadded_byte_straddle_enc": u_enc_hit,
            "unpadded_byte_straddle_iid": u_iid_hit,
            "unpadded_single_pkt_adv": u_adv,
            "unpadded_adv_ci95": u_ci,
            "last_word_mean_bits_enc": round(sum(u_enc_last) / 1000.0, 2),
            "last_word_mean_bits_iid": round(sum(u_iid_last) / 1000.0, 2),
            "b64_784bit_straddle_enc": b_enc_hit,
            "b64_784bit_straddle_iid": b_iid_hit,
            "b64_single_pkt_adv": b_adv,
            "b64_adv_ci95": b_ci,
        }

    return {
        "n20_nonce_msb_counts": dict(sorted(n20_nonce_msb.items())),
        "n20_nonce_msb_support": f"{len(n20_nonce_msb)}/20",
        "n20_tag_msb_counts": dict(sorted(n20_tag_msb.items())),
        "n20_tag_msb_support": f"{len(n20_tag_msb)}/20",
        "n256_nonce_msb_support": f"{len(n256_nonce_msb)}/256",
        "n256_tag_msb_support": f"{len(n256_tag_msb)}/256",
        "bip39_pre_last_distinct_in_2000": len(bip_pre_last),
        "bip39_body_last_distinct_in_2000": len(bip_body_last),
        "bip39_expected_uniform_distinct_in_2000": round(expected_bip_distinct, 1),
        "kerckhoffs_renewal_audit": renewal_audit("renewal"),
        "kerckhoffs_fixed_count_audit": renewal_audit("fixed"),
    }


def main() -> None:
    bundle = load_lexicon_bundle()
    lib, ssl_ver = load_openssl()
    print(f"Loaded OpenSSL: {ssl_ver}")

    hkdf_res = verify_hkdf_and_separation()
    print(f"[1/6] RFC 5869 HKDF-SHA256 App. A.1: PASSED ({hkdf_res['distinct_codec_subkeys']} distinct subkeys)")

    rfc = verify_rfc8439_vectors()
    print(f"[2/6] RFC 8439 vectors: {rfc['vectors_passed']}/5 PASSED")

    diff = verify_differential_openssl(lib)
    print(f"[3/6] OpenSSL differential: {diff['differential_matches']}/1000 PASSED, 1-bit flips: {diff['one_bit_tag_flips_rejected']}/200")

    ff1 = verify_nist_ff1()
    print(f"[4/6] NIST FIPS 197 + FF1 Samples: {ff1['ff1_nist_samples_passed']}/3 PASSED")

    kats = verify_independent_openssl_kats(lib, bundle)
    print(f"[5/6] Zero-shared-code standalone OpenSSL KATs (Std256, BIP-39, DM-Huff, DM-Arith): ALL MATCHED")

    tamper = verify_tamper_replay_and_oracles(bundle)
    print(
        f"[6/6] 9-Class Tamper/Replay/Pre-MAC Oracle Suite: {tamper['total_rejected']} REJECTED "
        f"(uniform_error={tamper['uniform_error_verified']}, window_unpoisoned={tamper['replay_window_unpoisoned']})"
    )

    msb = verify_msb_and_renewal_pitfalls(bundle)
    print(
        f"      MSB (2k): N=20 {msb['n20_nonce_msb_support']}/{msb['n20_tag_msb_support']}; "
        f"N=256 {msb['n256_nonce_msb_support']}/{msb['n256_tag_msb_support']}; "
        f"BIP-39 {msb['bip39_pre_last_distinct_in_2000']}/{msb['bip39_body_last_distinct_in_2000']} "
        f"(exp. {msb['bip39_expected_uniform_distinct_in_2000']})"
    )
    for label, key_name in (("Renewal (legacy)", "kerckhoffs_renewal_audit"), ("Fixed count", "kerckhoffs_fixed_count_audit")):
        kr = msb[key_name]
        print(
            f"      Kerckhoffs {label} (DM-Huff, {kr['mean_words_m60']} words): "
            f"unpadded adv={kr['unpadded_single_pkt_adv']:.3f}+-{kr['unpadded_adv_ci95']:.3f} "
            f"(last-word {kr['last_word_mean_bits_enc']} vs {kr['last_word_mean_bits_iid']} b); "
            f"B=64 adv={kr['b64_single_pkt_adv']:.3f}+-{kr['b64_adv_ci95']:.3f}"
        )

    out = {
        "openssl_version": ssl_ver,
        "hkdf_rfc5869": hkdf_res,
        "rfc8439_vectors": rfc,
        "openssl_differential": diff,
        "nist_ff1_vectors": ff1,
        "independent_kats": kats,
        "tamper_and_replay": tamper,
        "msb_and_renewal": msb,
    }
    (RESULTS_DIR / "verification_results.json").write_text(json.dumps(out, indent=2), encoding="ascii")
    print("Saved secrypt2027/results/verification_results.json")


if __name__ == "__main__":
    main()
