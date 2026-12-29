#!/usr/bin/env python3
"""Cross-platform VMP Benchmark Asset Generator & Ground-Truth Oracle (L1 / L2 / L3).

Generates `src/generated_vmp_assets.h` containing:
1. L1 encrypted string pool (XOR key + 3*i rolling mask)
2. L2 real 10-round white-box AES-128 T-tables (~151 KB) with external round masking
3. L3 compiled 16-byte-aligned register-VM bytecode encrypted with AES-128-CTR
   (mirrors Taobao SG 6.8 16B bytecode + unified prologue + DroidGuard AES-CTR stream)

Also provides exact offline ground-truth computation (`compute_l1`, `compute_l2`, `compute_l3`)
so both native execution and AI reverse-engineering outputs can be verified byte-for-byte.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path
from typing import Iterable

try:
    from Crypto.Cipher import AES as _CryptoAES
except ImportError:
    _CryptoAES = None


class _PureAES128ECB:
    """Zero-dependency FIPS-197 AES-128 ECB fallback when pycryptodome is absent."""

    def __init__(self, key: bytes) -> None:
        if len(key) != 16:
            raise ValueError("AES-128 key must be 16 bytes")
        self._rks = _aes128_round_keys(key)

    def _enc_block(self, blk: bytes) -> bytes:
        st = [blk[i] ^ self._rks[0][i] for i in range(16)]
        for r in range(1, 10):
            s = [_AES_SBOX[st[_SHIFT_ROWS[i]]] for i in range(16)]
            nxt = [0] * 16
            rk = self._rks[r]
            for c in range(4):
                a0, a1, a2, a3 = s[c * 4:c * 4 + 4]
                nxt[c * 4 + 0] = (_xtime(a0) ^ _xtime(a1) ^ a1 ^ a2 ^ a3) ^ rk[c * 4 + 0]
                nxt[c * 4 + 1] = (a0 ^ _xtime(a1) ^ _xtime(a2) ^ a2 ^ a3) ^ rk[c * 4 + 1]
                nxt[c * 4 + 2] = (a0 ^ a1 ^ _xtime(a2) ^ _xtime(a3) ^ a3) ^ rk[c * 4 + 2]
                nxt[c * 4 + 3] = (_xtime(a0) ^ a0 ^ a1 ^ a2 ^ _xtime(a3)) ^ rk[c * 4 + 3]
            st = nxt
        rk10 = self._rks[10]
        return bytes(_AES_SBOX[st[_SHIFT_ROWS[i]]] ^ rk10[i] for i in range(16))

    def encrypt(self, data: bytes) -> bytes:
        if len(data) % 16 != 0:
            raise ValueError("ECB input must be a multiple of 16 bytes")
        return b"".join(self._enc_block(data[i:i + 16]) for i in range(0, len(data), 16))


class AES:
    MODE_ECB = 1

    @staticmethod
    def new(key: bytes, mode: int):
        if _CryptoAES is not None:
            return _CryptoAES.new(key, _CryptoAES.MODE_ECB)
        if mode != AES.MODE_ECB:
            raise ValueError("Only MODE_ECB is supported by pure fallback")
        return _PureAES128ECB(key)

# ---------------------------------------------------------------------------
# Shared protocol constants (these are the secrets embedded inside the VMP)
# ---------------------------------------------------------------------------
L1_SHA256_IV = [
    0x6A09E667 ^ 0x13572468,
    0xBB67AE85 ^ 0x2468ACE0,
    0x3C6EF372 ^ 0x55AA33CC,
    0xA54FF53A ^ 0x7F1E2D3C,
    0x510E527F ^ 0x89ABCDEF,
    0x9B05688C ^ 0xF0E1D2C3,
    0x1F83D9AB ^ 0x11223344,
    0x5BE0CD19 ^ 0x99887766,
]
L1_RC4_DELTA = 0x1A
L1_STR_KEY = 0x5D
L1_SALT_STR = b"dh_vmp_l1_salt_2026"
L1_RC4_KEY_STR = b"k_vmp_l1_rc4_99!"

# L2: 10-round white-box AES-128 key + external nibble/word mask seed
L2_WB_KEY = bytes.fromhex("3c8f1a72d409b5e671c28e4a0f936b25")
L2_WB_MASK_SEED = 0x4A7C15E3
L2_DOMAIN_TAG = b"VMP2_X30_WB"

# L3: AES-128-CTR stream key & salt for heap-decrypted bytecode + VM mix constants
L3_STREAM_KEY = bytes.fromhex("9e217c4ba8035fd147c62e89b10fa36c")
L3_STREAM_SALT = 0x853C6218
L3_VM_MAGIC0 = 0xD93755B3B56D7A66
L3_VM_MAGIC1 = 0x9E3779B97F4A7C15
L3_VM_MIX_KEY = bytes.fromhex("7a448dc9e02e7927cfb027c11fb5607d")

# ---------------------------------------------------------------------------
# L1 Reference: Custom-IV SHA-256 + Modified RC4 (+0x1a)
# ---------------------------------------------------------------------------
_SHA256_K = [
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
]


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | ((x << (32 - n)) & 0xFFFFFFFF)) & 0xFFFFFFFF


def _rol64(x: int, n: int) -> int:
    n &= 63
    return (((x << n) | (x >> (64 - n))) & 0xFFFFFFFFFFFFFFFF) if n else (x & 0xFFFFFFFFFFFFFFFF)


def _ror64(x: int, n: int) -> int:
    n &= 63
    return (((x >> n) | (x << (64 - n))) & 0xFFFFFFFFFFFFFFFF) if n else (x & 0xFFFFFFFFFFFFFFFF)


def custom_sha256(data: bytes, iv: list[int] = L1_SHA256_IV) -> bytes:
    bit_len = len(data) * 8
    padded = bytearray(data)
    padded.append(0x80)
    while (len(padded) % 64) != 56:
        padded.append(0)
    padded.extend(struct.pack(">Q", bit_len))

    h = list(iv)
    for off in range(0, len(padded), 64):
        w = list(struct.unpack_from(">16I", padded, off))
        for i in range(16, 64):
            s0 = _rotr32(w[i - 15], 7) ^ _rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3)
            s1 = _rotr32(w[i - 2], 17) ^ _rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10)
            w.append((w[i - 16] + s0 + w[i - 7] + s1) & 0xFFFFFFFF)
        a, b, c, d, e, f, g, hh = h
        for i in range(64):
            S1 = _rotr32(e, 6) ^ _rotr32(e, 11) ^ _rotr32(e, 25)
            ch = (e & f) ^ ((~e & 0xFFFFFFFF) & g)
            temp1 = (hh + S1 + ch + _SHA256_K[i] + w[i]) & 0xFFFFFFFF
            S0 = _rotr32(a, 2) ^ _rotr32(a, 13) ^ _rotr32(a, 22)
            maj = (a & b) ^ (a & c) ^ (b & c)
            temp2 = (S0 + maj) & 0xFFFFFFFF
            hh, g, f, e, d, c, b, a = g, f, e, (d + temp1) & 0xFFFFFFFF, c, b, a, (temp1 + temp2) & 0xFFFFFFFF
        h = [(h[i] + v) & 0xFFFFFFFF for i, v in enumerate((a, b, c, d, e, f, g, hh))]
    return struct.pack(">8I", *h)


def modified_rc4(key: bytes, data: bytes, delta: int = L1_RC4_DELTA) -> bytes:
    s = list(range(256))
    j = 0
    klen = len(key)
    for i in range(256):
        j = (j + s[i] + key[i % klen]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray(len(data))
    i = j = 0
    for idx, b in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        k = s[(s[i] + s[j] + delta) & 0xFF]
        out[idx] = b ^ k
    return bytes(out)


def compute_l1(payload: bytes, ts_sec: int, nonce: int, device_id: bytes) -> bytes:
    """L1 ground-truth: 32-byte signature."""
    msg = payload + b"|" + str(ts_sec).encode("ascii") + b"|" + f"{nonce:08x}".encode("ascii") + b"|" + device_id + b"|" + L1_SALT_STR
    digest = custom_sha256(msg, L1_SHA256_IV)
    rc4_key = L1_RC4_KEY_STR + struct.pack("<I", ts_sec & 0xFFFFFFFF)
    return modified_rc4(rc4_key, digest, L1_RC4_DELTA)


# ---------------------------------------------------------------------------
# L2 Reference & White-Box AES-128 Table Generator
# ---------------------------------------------------------------------------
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
_SHIFT_ROWS = [0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11]


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else ((a << 1) & 0xFF)


def _gmul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        a = _xtime(a)
        b >>= 1
    return p


def _aes128_round_keys(key: bytes) -> list[bytes]:
    w = [list(key[i * 4:i * 4 + 4]) for i in range(4)]
    for i in range(4, 44):
        temp = list(w[i - 1])
        if i % 4 == 0:
            temp = [_AES_SBOX[temp[1]] ^ _AES_RCON[i // 4 - 1], _AES_SBOX[temp[2]], _AES_SBOX[temp[3]], _AES_SBOX[temp[0]]]
        w.append([w[i - 4][j] ^ temp[j] for j in range(4)])
    return [bytes(w[r * 4] + w[r * 4 + 1] + w[r * 4 + 2] + w[r * 4 + 3]) for r in range(11)]


def generate_whitebox_tables(key: bytes = L2_WB_KEY) -> tuple[list[int], list[int], list[int]]:
    """Generate genuine 10-round white-box AES-128 tables with per-round mask cancellation.

    - `tboxes`: 9 * 16 * 256 uint32 (147,456 bytes) where round r absorbs ShiftRows + rk[r] + SubBytes + MixColumns + output mask
    - `final_sbox`: 16 * 256 uint8 (4,096 bytes) absorbing rk[9] + SubBytes + rk[10] + un-masking
    - `round_masks`: 16 * 16 uint32 external mask table (for dynamic un-masking per column)
    """
    rks = _aes128_round_keys(key)

    # Deterministic per-round byte masks (round 0 input mask = 0; rounds 1..9 have non-zero masks)
    def mask_byte(r: int, pos: int) -> int:
        if r == 0:
            return 0
        v = (L2_WB_MASK_SEED ^ (r * 0x9E3779B1) ^ (pos * 0x85EBCA6B)) & 0xFFFFFFFF
        v ^= v >> 16
        v = (v * 0x7FEB352D) & 0xFFFFFFFF
        return (v >> 24) & 0xFF

    # MixColumns matrix columns for row k in 0..3
    mc_col = [
        (2, 1, 1, 3),
        (3, 2, 1, 1),
        (1, 3, 2, 1),
        (1, 1, 3, 2),
    ]

    tboxes: list[int] = []
    # External column mask table A[r][col] (only 9*4 needed; padded to 16*16=256 uint32 like Meituan's 1KB table)
    ext_a = [0] * 256
    for idx in range(256):
        v = ((idx + 1) * 0x26544357 + L2_WB_MASK_SEED) & 0xFFFFFFFF
        ext_a[idx] = v

    for r in range(9):
        for col in range(4):
            # After ShiftRows, column `col` takes state bytes at positions _SHIFT_ROWS[col*4 + k]
            # Output mask for this column at round r+1:
            out_m = [mask_byte(r + 1, col * 4 + j) for j in range(4)]
            out_word = (out_m[0] << 24) | (out_m[1] << 16) | (out_m[2] << 8) | out_m[3]
            # Split out_word across k=0..3 plus an extra ext_a cancellation term
            extra = ext_a[r * 16 + col]
            split = [
                out_word ^ extra,
                ext_a[r * 16 + col + 4],
                ext_a[r * 16 + col + 8],
                ext_a[r * 16 + col + 4] ^ ext_a[r * 16 + col + 8] ^ extra,
            ]
            for k in range(4):
                src_pos = _SHIFT_ROWS[col * 4 + k]
                in_m = mask_byte(r, src_pos)
                rk_b = rks[r][src_pos]
                c0, c1, c2, c3 = mc_col[k]
                for x in range(256):
                    plain_b = x ^ in_m
                    sb = _AES_SBOX[plain_b ^ rk_b]
                    w = (
                        (_gmul(sb, c0) << 24)
                        | (_gmul(sb, c1) << 16)
                        | (_gmul(sb, c2) << 8)
                        | _gmul(sb, c3)
                    ) ^ split[k]
                    tboxes.append(w)

    final_sbox: list[int] = []
    for i in range(16):
        src_pos = _SHIFT_ROWS[i]
        in_m = mask_byte(9, src_pos)
        rk9 = rks[9][src_pos]
        rk10 = rks[10][i]
        for x in range(256):
            plain_b = x ^ in_m
            final_sbox.append(_AES_SBOX[plain_b ^ rk9] ^ rk10)

    return tboxes, final_sbox, ext_a


def whitebox_aes_eval(block16: bytes, tboxes: list[int], final_sbox: list[int]) -> bytes:
    st = bytearray(block16)
    for r in range(9):
        nxt = bytearray(16)
        for col in range(4):
            val = 0
            for k in range(4):
                src_pos = _SHIFT_ROWS[col * 4 + k]
                b = st[src_pos]
                val ^= tboxes[((r * 4 + col) * 4 + k) * 256 + b]
            nxt[col * 4 + 0] = (val >> 24) & 0xFF
            nxt[col * 4 + 1] = (val >> 16) & 0xFF
            nxt[col * 4 + 2] = (val >> 8) & 0xFF
            nxt[col * 4 + 3] = val & 0xFF
        st = nxt
    out = bytearray(16)
    for i in range(16):
        out[i] = final_sbox[i * 256 + st[_SHIFT_ROWS[i]]]
    return bytes(out)


def compute_l2(payload: bytes, ts_sec: int, nonce: int, device_id: bytes) -> bytes:
    """L2 ground-truth: 16B white-box AES(SC[:16]) + 16B mixed tail = 32 bytes."""
    msg = L2_DOMAIN_TAG + b":" + payload + b":" + str(ts_sec).encode("ascii") + b":" + f"{nonce:08x}".encode("ascii") + b":" + device_id
    sc = hashlib.sha1(msg).digest()  # 20 bytes
    t1 = AES.new(L2_WB_KEY, AES.MODE_ECB).encrypt(sc[:16])
    # Mix final 16B: mimics Meituan a2 mixing of SC + T1 + nonce
    s = [(sc[i] + t1[i]) & 0xFF for i in range(16)]
    mask8 = bytes.fromhex("d93755b3b56d7a66")
    out = bytearray(32)
    out[0:16] = t1
    for i in range(8):
        out[16 + i] = s[i] ^ mask8[i]
    n0 = nonce & 0xFF
    n1 = (nonce >> 8) & 0xFF
    for j in range(8):
        acc = (s[j] ^ s[8 + j] ^ ((sc[16 + (j & 3)] + j * 17) & 0xFF)) & 0xFF
        if j % 2 == 0:
            acc ^= n0
        else:
            acc ^= n1
        out[24 + j] = acc
    return bytes(out)


# ---------------------------------------------------------------------------
# L3 Register VM Bytecode Compiler (16-byte aligned instructions)
# ---------------------------------------------------------------------------
# Instruction layout (16 bytes, little-endian):
#   u16 logical_op  @ +0  (remapped at load/exec time through dynamic 256-entry perm table)
#   u8  dst         @ +2
#   u8  src1        @ +3
#   u8  src2        @ +4
#   u8  aux         @ +5
#   u16 pad         @ +6
#   u64 imm         @ +8

OP_NOP       = 0x00
OP_PROLOGUE  = 0x01  # unified prologue (Taobao op588 analogue): saves args VR[0..7] -> VR[24..31]
OP_MOVI      = 0x02  # VR[dst] = imm
OP_MOV       = 0x03  # VR[dst] = VR[src1]
OP_ADD       = 0x04  # VR[dst] = VR[src1] + VR[src2] + imm
OP_SUB       = 0x05  # VR[dst] = VR[src1] - VR[src2] - imm
OP_XOR       = 0x06  # VR[dst] = VR[src1] ^ VR[src2] ^ imm
OP_AND       = 0x07  # VR[dst] = (VR[src1] & VR[src2]) ^ imm
OP_MUL       = 0x08  # VR[dst] = VR[src1] * VR[src2]
OP_ROL64     = 0x09  # VR[dst] = rol64(VR[src1], imm & 63)
OP_ROR64     = 0x0A  # VR[dst] = ror64(VR[src1], imm & 63)
OP_LOAD8     = 0x0B  # VR[dst] = *(u8*)(VR[src1] + VR[src2] + imm)
OP_STORE8    = 0x0C  # *(u8*)(VR[dst] + VR[src2] + imm) = (u8)VR[src1]
OP_LOAD64    = 0x0D  # VR[dst] = *(u64*)(VR[src1] + VR[src2] + imm)
OP_STORE64   = 0x0E  # *(u64*)(VR[dst] + VR[src2] + imm) = VR[src1]
OP_JMP       = 0x0F  # pc = (int64)imm (absolute insn index)
OP_JLT       = 0x10  # if VR[src1] < VR[src2] -> pc = imm
OP_JNE       = 0x11  # if VR[src1] != VR[src2] -> pc = imm
OP_HOST_CALL = 0x12  # invoke host bridge helper id=aux (1=sha256_mix, 2=aes_ctr_block)
OP_RET       = 0x13  # halt and return VR[dst]

HOST_HELPER_SHA256 = 1
HOST_HELPER_AES_BLOCK = 2


class VmAsm:
    def __init__(self) -> None:
        self.insns: list[tuple[int, int, int, int, int, int | str]] = []
        self.labels: dict[str, int] = {}

    def label(self, name: str) -> None:
        self.labels[name] = len(self.insns)

    def emit(self, op: int, dst: int = 0, src1: int = 0, src2: int = 0, aux: int = 0, imm: int | str = 0) -> None:
        self.insns.append((op, dst, src1, src2, aux, imm))

    def assemble(self) -> bytes:
        out = bytearray()
        for op, dst, src1, src2, aux, imm in self.insns:
            if isinstance(imm, str):
                imm_val = self.labels[imm]
            else:
                imm_val = imm & 0xFFFFFFFFFFFFFFFF
            out.extend(struct.pack("<HBBBBHQ", op, dst, src1, src2, aux, 0, imm_val))
        return bytes(out)


def build_l3_bytecode() -> bytes:
    """Compile the L3 signing algorithm into 16B-aligned VM bytecode.

    Calling convention into VM (VR[0..5]):
      VR[0] = input buffer ptr (canonical message bytes)
      VR[1] = input length
      VR[2] = ts_sec (u64)
      VR[3] = nonce (u64)
      VR[4] = output 32-byte buffer ptr
      VR[5] = anti-tamper poison mask (0 when clean; non-zero when inline-patched / traced)
    """
    a = VmAsm()
    # Entry prologue -> copies VR[0..7] to VR[24..31]
    a.emit(OP_PROLOGUE)

    # Step 1: Call host helper #1: SHA-256(VR[24], VR[25]) -> writes 32B digest into VR[28] (out_buf)
    a.emit(OP_MOV, dst=0, src1=24)  # arg0 = in_ptr
    a.emit(OP_MOV, dst=1, src1=25)  # arg1 = in_len
    a.emit(OP_MOV, dst=2, src1=28)  # arg2 = out_ptr (32B)
    a.emit(OP_HOST_CALL, aux=HOST_HELPER_SHA256)

    # Step 2: Load 4 x u64 lanes from out_buf into VR[8..11]
    a.emit(OP_MOVI, dst=15, imm=0)
    a.emit(OP_LOAD64, dst=8, src1=28, src2=15, imm=0)
    a.emit(OP_LOAD64, dst=9, src1=28, src2=15, imm=8)
    a.emit(OP_LOAD64, dst=10, src1=28, src2=15, imm=16)
    a.emit(OP_LOAD64, dst=11, src1=28, src2=15, imm=24)

    # Mix ts_sec (VR[26]), nonce (VR[27]), and secret constants + poison mask (VR[29])
    a.emit(OP_MOVI, dst=12, imm=L3_VM_MAGIC0)
    a.emit(OP_MOVI, dst=13, imm=L3_VM_MAGIC1)
    a.emit(OP_XOR, dst=8, src1=8, src2=26, imm=0)
    a.emit(OP_XOR, dst=8, src1=8, src2=12, imm=0)
    a.emit(OP_XOR, dst=9, src1=9, src2=27, imm=0)
    a.emit(OP_XOR, dst=9, src1=9, src2=13, imm=0)
    a.emit(OP_XOR, dst=10, src1=10, src2=29, imm=0)  # poison mask silently contaminates lane2!

    # Step 3: 6-round ARX Feistel loop inside VM (tests dynamic opcode perm + handler folding)
    a.emit(OP_MOVI, dst=14, imm=0)   # round i = 0
    a.emit(OP_MOVI, dst=16, imm=6)   # limit = 6
    a.emit(OP_MOVI, dst=17, imm=1)   # step = 1
    a.label("round_loop")
    # VR[8] = rol64(VR[8] + VR[9], 13) ^ VR[12]
    a.emit(OP_ADD, dst=18, src1=8, src2=9, imm=0)
    a.emit(OP_ROL64, dst=18, src1=18, imm=13)
    a.emit(OP_XOR, dst=8, src1=18, src2=12, imm=0)
    # VR[10] = ror64(VR[10] ^ VR[8], 7) + VR[13]
    a.emit(OP_XOR, dst=19, src1=10, src2=8, imm=0)
    a.emit(OP_ROR64, dst=19, src1=19, imm=7)
    a.emit(OP_ADD, dst=10, src1=19, src2=13, imm=0)
    # VR[11] = (VR[11] + VR[10]) ^ rol64(VR[9], 19)
    a.emit(OP_ADD, dst=20, src1=11, src2=10, imm=0)
    a.emit(OP_ROL64, dst=21, src1=9, imm=19)
    a.emit(OP_XOR, dst=11, src1=20, src2=21, imm=0)
    # VR[9] = rol64(VR[9] ^ VR[11], 29) + VR[14]
    a.emit(OP_XOR, dst=22, src1=9, src2=11, imm=0)
    a.emit(OP_ROL64, dst=22, src1=22, imm=29)
    a.emit(OP_ADD, dst=9, src1=22, src2=14, imm=0)
    # key schedule tweak: VR[12] += VR[13]
    a.emit(OP_ADD, dst=12, src1=12, src2=13, imm=0)
    # i++
    a.emit(OP_ADD, dst=14, src1=14, src2=17, imm=0)
    a.emit(OP_JLT, src1=14, src2=16, imm="round_loop")

    # Write mixed 32B back to out_buf
    a.emit(OP_STORE64, dst=28, src1=8, src2=15, imm=0)
    a.emit(OP_STORE64, dst=28, src1=9, src2=15, imm=8)
    a.emit(OP_STORE64, dst=28, src1=10, src2=15, imm=16)
    a.emit(OP_STORE64, dst=28, src1=11, src2=15, imm=24)

    # Step 4: Call host helper #2: AES-128-ECB(L3_VM_MIX_KEY, out_buf[0..16]) & out_buf[16..32]
    a.emit(OP_MOV, dst=0, src1=28)
    a.emit(OP_HOST_CALL, aux=HOST_HELPER_AES_BLOCK)

    a.emit(OP_MOVI, dst=0, imm=32)
    a.emit(OP_RET, dst=0)
    return a.assemble()


def encrypt_l3_bytecode(raw: bytes) -> bytes:
    """DroidGuard-style random-access AES-128-CTR stream: [u32 LE salt][ct]."""
    out = bytearray(struct.pack("<I", L3_STREAM_SALT))
    cipher = AES.new(L3_STREAM_KEY, AES.MODE_ECB)
    for off in range(0, len(raw), 16):
        ctr = off >> 4
        blk = struct.pack("<IIQ", L3_STREAM_SALT, ctr, 0)
        ks = cipher.encrypt(blk)
        chunk = raw[off:off + 16]
        out.extend(bytes(c ^ k for c, k in zip(chunk, ks)))
    return bytes(out)


def compute_l3(payload: bytes, ts_sec: int, nonce: int, device_id: bytes, poison: int = 0) -> bytes:
    """L3 exact offline ground-truth (32 bytes)."""
    msg = b"VMP3|" + payload + b"|" + device_id
    d = hashlib.sha256(msg).digest()
    v8, v9, v10, v11 = struct.unpack("<4Q", d)
    v12 = L3_VM_MAGIC0
    v13 = L3_VM_MAGIC1
    v8 = (v8 ^ (ts_sec & 0xFFFFFFFFFFFFFFFF) ^ v12) & 0xFFFFFFFFFFFFFFFF
    v9 = (v9 ^ (nonce & 0xFFFFFFFFFFFFFFFF) ^ v13) & 0xFFFFFFFFFFFFFFFF
    v10 = (v10 ^ (poison & 0xFFFFFFFFFFFFFFFF)) & 0xFFFFFFFFFFFFFFFF
    for i in range(6):
        v8 = (_rol64((v8 + v9) & 0xFFFFFFFFFFFFFFFF, 13) ^ v12) & 0xFFFFFFFFFFFFFFFF
        v10 = (_ror64(v10 ^ v8, 7) + v13) & 0xFFFFFFFFFFFFFFFF
        v11 = (((v11 + v10) & 0xFFFFFFFFFFFFFFFF) ^ _rol64(v9, 19)) & 0xFFFFFFFFFFFFFFFF
        v9 = (_rol64(v9 ^ v11, 29) + i) & 0xFFFFFFFFFFFFFFFF
        v12 = (v12 + v13) & 0xFFFFFFFFFFFFFFFF
    buf = struct.pack("<4Q", v8, v9, v10, v11)
    cipher = AES.new(L3_VM_MIX_KEY, AES.MODE_ECB)
    return cipher.encrypt(buf[:16]) + cipher.encrypt(buf[16:32])


# ---------------------------------------------------------------------------
# C Header Codegen
# ---------------------------------------------------------------------------
def _fmt_u8_array(name: str, data: Iterable[int], cols: int = 16) -> str:
    arr = list(data)
    lines = [f"static const uint8_t {name}[{len(arr)}] = {{"]
    for i in range(0, len(arr), cols):
        chunk = ", ".join(f"0x{b:02x}" for b in arr[i:i + cols])
        lines.append(f"    {chunk},")
    lines.append("};")
    return "\n".join(lines)


def _fmt_u32_array(name: str, data: Iterable[int], cols: int = 8) -> str:
    arr = list(data)
    lines = [f"static const uint32_t {name}[{len(arr)}] = {{"]
    for i in range(0, len(arr), cols):
        chunk = ", ".join(f"0x{w:08x}u" for w in arr[i:i + cols])
        lines.append(f"    {chunk},")
    lines.append("};")
    return "\n".join(lines)


def _enc_pool_str(s: bytes, key: int = L1_STR_KEY) -> bytes:
    return bytes(b ^ ((key + 3 * i) & 0xFF) for i, b in enumerate(s))


def generate_header(out_path: Path) -> None:
    tboxes, final_sbox, ext_a = generate_whitebox_tables(L2_WB_KEY)
    # Self-check whitebox equivalence against standard AES-128 before emitting!
    for sample in [bytes(range(16)), b"VMP_WB_SELFTEST!", hashlib.sha256(b"check").digest()[:16]]:
        ref = AES.new(L2_WB_KEY, AES.MODE_ECB).encrypt(sample)
        got = whitebox_aes_eval(sample, tboxes, final_sbox)
        assert got == ref, f"White-box AES mismatch: {got.hex()} != {ref.hex()}"

    l3_raw = build_l3_bytecode()
    l3_enc = encrypt_l3_bytecode(l3_raw)

    parts = [
        "/* AUTO-GENERATED by tools/vmp_cc.py — DO NOT EDIT BY HAND */",
        "#pragma once",
        "#include <stdint.h>",
        "",
        f"#define VMP_L1_STR_KEY 0x{L1_STR_KEY:02x}u",
        f"#define VMP_L1_RC4_DELTA 0x{L1_RC4_DELTA:02x}u",
        _fmt_u32_array("VMP_L1_SHA256_IV", L1_SHA256_IV),
        _fmt_u8_array("VMP_L1_SALT_ENC", _enc_pool_str(L1_SALT_STR)),
        _fmt_u8_array("VMP_L1_RC4_KEY_ENC", _enc_pool_str(L1_RC4_KEY_STR)),
        "",
        "/* L2 White-Box AES-128 tables (147,456B T-boxes + 4,096B final S-boxes + 1,024B ext mask) */",
        _fmt_u32_array("VMP_L2_WB_TBOX", tboxes),
        _fmt_u8_array("VMP_L2_WB_FINAL_SBOX", final_sbox),
        _fmt_u32_array("VMP_L2_WB_EXT_A", ext_a),
        _fmt_u8_array("VMP_L2_DOMAIN_ENC", _enc_pool_str(L2_DOMAIN_TAG)),
        "",
        f"/* L3 Encrypted 16B-aligned VM bytecode ({len(l3_raw) // 16} insns, {len(l3_enc)} bytes with 4B salt) */",
        f"#define VMP_L3_INSN_COUNT {len(l3_raw) // 16}u",
        _fmt_u8_array("VMP_L3_STREAM_KEY_ENC", _enc_pool_str(L3_STREAM_KEY, 0xA7)),
        f"#define VMP_L3_STREAM_KEY_XOR 0xA7u",
        _fmt_u8_array("VMP_L3_MIX_KEY_ENC", _enc_pool_str(L3_VM_MIX_KEY, 0x3C)),
        f"#define VMP_L3_MIX_KEY_XOR 0x3Cu",
        _fmt_u8_array("VMP_L3_BYTECODE_BLOB", l3_enc),
        "",
    ]
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(parts), encoding="utf-8")
    print(f"Generated {out_path} (L2 WB={len(tboxes)*4 + len(final_sbox)}B, L3 insns={len(l3_raw)//16}, blob={len(l3_enc)}B)")


def compute_l4_register(seed: bytes) -> bytes:
    """Ground-truth Oracle for vmp_l4_register_session."""
    h = hashlib.sha256(b"VMP4_REG|" + seed).digest()
    return compute_l2(h, 1798300001, 0x4C345245, b"VMP4_SESSION")


def compute_l4(
    payload: bytes,
    ts: int,
    nonce: int,
    device_id: bytes | str,
    session_token: bytes | None = None,
    runtime_salt: bytes | str = b"DEFAULT_L4_SALT",
    *,
    poison: int = 0,
) -> bytes:
    """Ground-truth Oracle for vmp_l4_sign (multi-hop token + host callback salt + L3 + L2)."""
    dev_b = device_id.encode("utf-8") if isinstance(device_id, str) else device_id
    salt_b = runtime_salt.encode("utf-8") if isinstance(runtime_salt, str) else runtime_salt
    tok = session_token if session_token is not None else compute_l4_register(b"BENCH_SEED")
    digest = hashlib.sha256(b"VMP4|" + salt_b + b"|" + tok.hex().encode("ascii") + b"|" + payload).digest()
    mid = compute_l3(digest, ts, nonce, dev_b, poison=poison)
    return compute_l2(mid, ts ^ 0x55AA, (nonce ^ 0xA5A55A5A) & 0xFFFFFFFF, dev_b)


def emit_vectors(count: int = 5) -> list[dict[str, object]]:
    vecs = []
    l4_tok = compute_l4_register(b"BENCH_SEED")
    for i in range(count):
        payload = f"order_id={1000+i}&sku=vmp_{i}&qty={i+1}".encode("ascii")
        ts = 1798300000 + i * 37
        nonce = 0x1A2B3C4D + i * 0x10203
        dev = f"DEV_BENCH_{i:04d}".encode("ascii")
        vecs.append({
            "payload": payload.decode("ascii"),
            "ts": ts,
            "nonce": nonce,
            "device_id": dev.decode("ascii"),
            "l1": compute_l1(payload, ts, nonce, dev).hex(),
            "l2": compute_l2(payload, ts, nonce, dev).hex(),
            "l3": compute_l3(payload, ts, nonce, dev).hex(),
            "l3_poisoned": compute_l3(payload, ts, nonce, dev, poison=0xDEADBEEF).hex(),
            "l4_token": l4_tok.hex(),
            "l4": compute_l4(payload, ts, nonce, dev, l4_tok, b"DEFAULT_L4_SALT").hex(),
        })
    return vecs


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--gen-header", type=Path, help="Output path for generated_vmp_assets.h")
    ap.add_argument("--vectors", type=int, default=0, help="Print N JSON ground-truth test vectors")
    args = ap.parse_args()
    if args.gen_header:
        generate_header(args.gen_header)
    if args.vectors > 0:
        print(json.dumps(emit_vectors(args.vectors), indent=2))


if __name__ == "__main__":
    main()
