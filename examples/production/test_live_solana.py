#!/usr/bin/env python3
"""Live Solana (Agave 4.4.2) + Standalone LLVM IR (.ll) Parity & Adversarial Test Suite.

Tests BOTH:
  1. emit_llvm_ir_from_mir (.ll -> llvm-as, llc -march=sbf + ld.lld .so, native clang -O2 host harness)
  2. emit_sbf_rust_crate (.rs -> cargo-build-sbf .so)
And deploys & executes BOTH .ll .so and .rs .so on a live `solana-test-validator`!
"""

import base64
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request

from nacl.signing import SigningKey

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
PROD_DIR = os.path.dirname(__file__)

HOME = os.path.expanduser("~")
SOLANA_BIN = os.path.join(HOME, ".local", "share", "solana", "install", "active_release", "bin")
LLVM20_BIN = "/opt/homebrew/opt/llvm@20/bin"
SBF_LLVM_BIN = os.path.join(HOME, ".cache", "solana", "v1.57", "platform-tools", "llvm", "bin")

SOLANA_CLI = os.path.join(SOLANA_BIN, "solana")
SOLANA_KEYGEN = os.path.join(SOLANA_BIN, "solana-keygen")
SOLANA_VALIDATOR = os.path.join(SOLANA_BIN, "solana-test-validator")
CARGO_BUILD_SBF = os.path.join(SOLANA_BIN, "cargo-build-sbf")
LLVM_AS = os.path.join(LLVM20_BIN, "llvm-as")
LLVM_NM = os.path.join(LLVM20_BIN, "llvm-nm")
CLANG = os.path.join(LLVM20_BIN, "clang")
SBF_LLC = os.path.join(SBF_LLVM_BIN, "llc")
SBF_LLD = os.path.join(SBF_LLVM_BIN, "ld.lld")

RPC_PORT = 18899
FAUCET_PORT = 19900
RPC_URL = f"http://127.0.0.1:{RPC_PORT}"

ALLOWED_SYSCALLS = {"abort", "sol_log_", "sol_set_return_data", "sol_get_clock_sysvar"}

B58_ALPHABET = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
B58_MAP = {c: i for i, c in enumerate(B58_ALPHABET)}


def b58encode(b: bytes) -> str:
    n = int.from_bytes(b, "big")
    out = bytearray()
    while n > 0:
        n, r = divmod(n, 58)
        out.append(B58_ALPHABET[r])
    for byte in b:
        if byte == 0:
            out.append(B58_ALPHABET[0])
        else:
            break
    return bytes(reversed(out)).decode()


def b58decode(s: str) -> bytes:
    n = 0
    for ch in s.encode():
        n = n * 58 + B58_MAP[ch]
    b = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = 0
    for ch in s:
        if ch == "1":
            pad += 1
        else:
            break
    return b"\x00" * pad + b


def compact_u16(n: int) -> bytes:
    out = bytearray()
    while True:
        elem = n & 0x7F
        n >>= 7
        if n == 0:
            out.append(elem)
            return bytes(out)
        out.append(elem | 0x80)


def u128_le(v: int | bytes) -> bytes:
    if isinstance(v, (bytes, bytearray)):
        assert len(v) == 32, f"expected 32-byte pubkey, got {len(v)}"
        return bytes(v)
    return v.to_bytes(16, "little", signed=False)


def hash_pubkey_128(pk: bytes) -> int:
    MASK64 = (1 << 64) - 1
    lo = (-3750763034362895579) & MASK64
    hi = (-8925532866252464924) & MASK64
    for b in pk:
        lo = ((lo ^ b) * 1099511628211) & MASK64
        b_add = (b + (-7046029254386353131)) & MASK64
        hi_xor = hi ^ b_add
        hi_rot = ((hi_xor << 13) | (hi_xor >> 51)) & MASK64
        hi = (hi_rot * ((-4658895280553007687) & MASK64)) & MASK64
    lo_rr = ((lo >> 17) | (lo << 47)) & MASK64
    hi = ((hi ^ lo_rr) * ((-7723592293110705685) & MASK64)) & MASK64
    return ((hi << 64) | lo) | 1


def encode_ix(disc: int, *args: int | bytes) -> bytes:
    buf = bytearray([disc])
    for a in args:
        buf.extend(u128_le(a))
    return bytes(buf)


def rpc(method, params=None):
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []}).encode()
    req = urllib.request.Request(RPC_URL, data=payload, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        data = json.loads(resp.read().decode())
    if "error" in data:
        raise RuntimeError(data["error"])
    return data["result"]


def load_keypair_sk(path: str) -> SigningKey:
    raw = bytes(json.load(open(path)))
    return SigningKey(raw[:32])


def pubkey_bytes(sk: SigningKey) -> bytes:
    return bytes(sk.verify_key)


def get_blockhash() -> bytes:
    res = rpc("getLatestBlockhash", [{"commitment": "confirmed"}])
    return b58decode(res["value"]["blockhash"])


def build_and_send_tx(signers, instructions, fee_payer=None):
    """Build & send a legacy Solana transaction with pure Python + NaCl."""
    if fee_payer is None:
        fee_payer = signers[0]
    signer_pks = {}
    for sk in [fee_payer] + signers:
        pk = pubkey_bytes(sk)
        if pk not in signer_pks:
            signer_pks[pk] = sk

    acct_flags = {}  # pk -> [is_signer, is_writable]
    for pk in signer_pks:
        acct_flags[pk] = [True, pk == pubkey_bytes(fee_payer)]
    for prog_pk, metas, _data in instructions:
        if prog_pk not in acct_flags:
            acct_flags[prog_pk] = [False, False]
        for pk, is_s, is_w in metas:
            if pk not in acct_flags:
                acct_flags[pk] = [is_s, is_w]
            else:
                acct_flags[pk][0] = acct_flags[pk][0] or is_s
                acct_flags[pk][1] = acct_flags[pk][1] or is_w

    fp_pk = pubkey_bytes(fee_payer)
    s_w = [fp_pk] + [pk for pk, (s, w) in acct_flags.items() if pk != fp_pk and s and w]
    s_r = [pk for pk, (s, w) in acct_flags.items() if pk != fp_pk and s and not w]
    n_w = [pk for pk, (s, w) in acct_flags.items() if not s and w]
    n_r = [pk for pk, (s, w) in acct_flags.items() if not s and not w]
    accounts = s_w + s_r + n_w + n_r
    idx_of = {pk: i for i, pk in enumerate(accounts)}

    num_req_sigs = len(s_w) + len(s_r)
    num_ro_signed = len(s_r)
    num_ro_unsigned = len(n_r)

    msg = bytearray([num_req_sigs, num_ro_signed, num_ro_unsigned])
    msg.extend(compact_u16(len(accounts)))
    for pk in accounts:
        msg.extend(pk)
    msg.extend(get_blockhash())
    msg.extend(compact_u16(len(instructions)))
    for prog_pk, metas, data in instructions:
        msg.append(idx_of[prog_pk])
        msg.extend(compact_u16(len(metas)))
        for pk, _s, _w in metas:
            msg.append(idx_of[pk])
        msg.extend(compact_u16(len(data)))
        msg.extend(data)

    sigs = [signer_pks[pk].sign(bytes(msg)).signature for pk in accounts[:num_req_sigs]]
    tx = bytearray(compact_u16(len(sigs)))
    for s in sigs:
        tx.extend(s)
    tx.extend(msg)

    tx_b64 = base64.b64encode(bytes(tx)).decode()
    sim = rpc("simulateTransaction", [tx_b64, {"encoding": "base64", "sigVerify": False, "commitment": "confirmed"}])
    sim_err = sim["value"]["err"]
    ret_data = sim["value"].get("returnData")
    ret_bytes = base64.b64decode(ret_data["data"][0]) if ret_data and ret_data.get("data") else b""

    if sim_err is not None:
        return False, parse_custom_err(sim_err), ret_bytes, sim["value"].get("logs", [])

    tx_sig = rpc("sendTransaction", [tx_b64, {"encoding": "base64", "skipPreflight": True}])
    for _ in range(60):
        st = rpc("getSignatureStatuses", [[tx_sig], {"searchTransactionHistory": True}])["value"][0]
        if st is not None and st.get("confirmationStatus") in ("confirmed", "finalized"):
            err = st.get("err")
            if err is not None:
                return False, parse_custom_err(err), ret_bytes, []
            return True, 0, ret_bytes, []
        time.sleep(0.1)
    raise RuntimeError(f"tx {tx_sig} did not confirm")


def parse_custom_err(err):
    if isinstance(err, dict) and "InstructionError" in err:
        ie = err["InstructionError"][1]
        if isinstance(ie, dict) and "Custom" in ie:
            return ie["Custom"]
        return str(ie)
    return str(err)


def create_program_account(payer_sk, new_sk, owner_pk, size):
    lamports = rpc("getMinimumBalanceForRentExemption", [size])
    sys_prog = b"\x00" * 32
    data = struct.pack("<IQ", 0, lamports) + struct.pack("<Q", size) + owner_pk
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, new_sk],
        [(sys_prog, [(pubkey_bytes(payer_sk), True, True), (pubkey_bytes(new_sk), True, True)], data)],
        fee_payer=payer_sk,
    )
    assert ok, f"CreateAccount failed: {code} {logs}"


SBFV3_LD = """PHDRS {
  rodata PT_LOAD FLAGS(4);
  text   PT_LOAD FLAGS(1);
}
SECTIONS {
  . = 0x000000000;
  .rodata : { *(.rodata*) } :rodata
  . = 0x100000000;
  .text   : { *(.text*) } :text
  /DISCARD/ : { *(.dynamic) *(.comment) *(.eh_frame*) *(.note*) }
}
"""


def compile_ll_to_sbf_so(ll_path, out_dir, stem):
    bc_path = os.path.join(out_dir, f"{stem}.bc")
    obj_path = os.path.join(out_dir, f"{stem}.o")
    so_path = os.path.join(out_dir, f"{stem}.so")
    ld_path = os.path.join(out_dir, "sbfv3.ld")
    with open(ld_path, "w") as f:
        f.write(SBFV3_LD)
    subprocess.check_call([LLVM_AS, ll_path, "-o", bc_path])
    subprocess.check_call([SBF_LLC, "-march=sbf", "-mcpu=v3", "-O2", "-filetype=obj", ll_path, "-o", obj_path])
    subprocess.check_call([SBF_LLD, "-z", "notext", "-shared", "-Bsymbolic", "-T", ld_path, "-e", "entrypoint", obj_path, "-o", so_path])
    nm_out = subprocess.check_output([LLVM_NM, "-u", so_path], text=True)
    undef = {ln.split()[-1] for ln in nm_out.splitlines() if ln.strip()}
    bad = undef - ALLOWED_SYSCALLS
    assert not bad, f"{stem}.so has unresolved non-syscall symbols: {bad}"
    return so_path


def compile_rs_to_sbf_so(rs_path, out_dir, stem):
    crate_dir = os.path.join(out_dir, f"{stem}_crate")
    src_dir = os.path.join(crate_dir, "src")
    os.makedirs(src_dir, exist_ok=True)
    shutil.copy2(rs_path, os.path.join(src_dir, "lib.rs"))
    with open(os.path.join(crate_dir, "Cargo.toml"), "w") as f:
        f.write(
            f'[package]\nname = "{stem}_sbf"\nversion = "0.1.0"\nedition = "2021"\n\n'
            f'[lib]\ncrate-type = ["cdylib"]\n\n'
            f'[profile.release]\nopt-level = 2\npanic = "abort"\n'
        )
    subprocess.check_call(
        [CARGO_BUILD_SBF, "--manifest-path", os.path.join(crate_dir, "Cargo.toml"), "--offline"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    so_path = os.path.join(crate_dir, "target", "deploy", f"{stem}_sbf.so")
    assert os.path.exists(so_path), f"missing {so_path}"
    return so_path


HOST_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

extern uint64_t entrypoint(const uint8_t *input);

static sigjmp_buf g_abort_jmp;
static int64_t g_clock_ts = 1000;
static uint8_t g_ret_data[1024];
static uint64_t g_ret_len = 0;

void sol_log_(const char *msg, uint64_t len) { (void)msg; (void)len; }
void sol_set_return_data(const uint8_t *data, uint64_t len) {
    if (len > sizeof(g_ret_data)) len = sizeof(g_ret_data);
    if (len > 0) memcpy(g_ret_data, data, len);
    g_ret_len = len;
}
uint64_t sol_get_clock_sysvar(void *out) {
    memset(out, 0, 40);
    memcpy((uint8_t*)out + 32, &g_clock_ts, 8);
    return 0;
}
void abort(void) { siglongjmp(g_abort_jmp, 1); }

static uint8_t *build_input(
    uint8_t *acct_data, uint64_t acct_len,
    uint8_t is_signer, uint8_t is_writable,
    const uint8_t *acct_pk, const uint8_t *owner_pk,
    const uint8_t *ix_data, uint64_t ix_len,
    const uint8_t *prog_pk,
    uint64_t *out_total
) {
    // 2 accounts: acct 0 (state, writable/readonly), acct 1 (signer, 0-byte data).
    // Solana SBF layout includes 10240-byte MAX_PERMITTED_DATA_INCREASE after each acct_data, aligned to 8 bytes.
    uint64_t padded0 = (acct_len + 10240ULL + 7ULL) & ~7ULL;
    uint64_t padded1 = (10240ULL + 7ULL) & ~7ULL;
    uint64_t total = 8 + (8 + 32 + 32 + 8 + 8 + padded0 + 8) + (8 + 32 + 32 + 8 + 8 + padded1 + 8) + 8 + ix_len + 32;
    uint8_t *buf = calloc(1, total + 16);
    uint64_t off = 0;
    uint64_t two = 2;
    memcpy(buf + off, &two, 8); off += 8;
    // Account 0: state
    buf[off + 0] = 0xFF;
    buf[off + 1] = 0;
    buf[off + 2] = is_writable;
    buf[off + 3] = 0;
    off += 8;
    memcpy(buf + off, acct_pk, 32); off += 32;
    memcpy(buf + off, owner_pk, 32); off += 32;
    off += 8;
    memcpy(buf + off, &acct_len, 8); off += 8;
    if (acct_len > 0) memcpy(buf + off, acct_data, acct_len);
    off += padded0;
    off += 8;
    // Account 1: signer
    buf[off + 0] = 0xFF;
    buf[off + 1] = is_signer;
    buf[off + 2] = 0;
    buf[off + 3] = 0;
    off += 8;
    memcpy(buf + off, acct_pk, 32); off += 32;
    memset(buf + off, 0, 32); off += 32;
    off += 8;
    off += 8; // data_len = 0
    off += padded1;
    off += 8;
    // ix_data + program_id
    memcpy(buf + off, &ix_len, 8); off += 8;
    if (ix_len > 0) memcpy(buf + off, ix_data, ix_len);
    off += ix_len;
    memcpy(buf + off, prog_pk, 32); off += 32;
    *out_total = off;
    return buf;
}

static uint64_t call_ep(
    uint8_t *acct_data, uint64_t acct_len,
    uint8_t is_signer, uint8_t is_writable,
    const uint8_t *acct_pk, const uint8_t *owner_pk,
    const uint8_t *ix_data, uint64_t ix_len,
    const uint8_t *prog_pk,
    int *aborted
) {
    uint64_t total = 0;
    uint8_t *in = build_input(acct_data, acct_len, is_signer, is_writable, acct_pk, owner_pk, ix_data, ix_len, prog_pk, &total);
    g_ret_len = 0;
    *aborted = 0;
    uint64_t rc = 0;
    if (sigsetjmp(g_abort_jmp, 1) == 0) {
        rc = entrypoint(in);
    } else {
        *aborted = 1;
        rc = 999;
    }
    if (!*aborted && acct_len > 0) {
        uint64_t data_off = 8 + 8 + 32 + 32 + 8 + 8;
        memcpy(acct_data, in + data_off, acct_len);
    }
    free(in);
    return rc;
}

static void put_u128(uint8_t *p, unsigned __int128 v) {
    memcpy(p, &v, 16);
}

static unsigned __int128 hash_pk(const uint8_t *pk) {
    uint64_t lo = (uint64_t)(-3750763034362895579LL);
    uint64_t hi = (uint64_t)(-8925532866252464924LL);
    for (int i = 0; i < 32; i++) {
        uint64_t b = (uint64_t)pk[i];
        lo = (lo ^ b) * 1099511628211ULL;
        uint64_t b_add = b + (uint64_t)(-7046029254386353131LL);
        uint64_t hi_xor = hi ^ b_add;
        uint64_t hi_rot = (hi_xor << 13) | (hi_xor >> 51);
        hi = hi_rot * (uint64_t)(-4658895280553007687LL);
    }
    uint64_t lo_rr = (lo >> 17) | (lo << 47);
    hi = (hi ^ lo_rr) * (uint64_t)(-7723592293110705685LL);
    return (((unsigned __int128)hi << 64) | (unsigned __int128)lo) | 1;
}

int main(void) {
    uint8_t prog[32] = {7};
    uint8_t wrong_owner[32] = {9};
    uint8_t admin[32] = {1};
    uint8_t attacker[32] = {2};
    uint8_t state[4096];
    uint8_t tiny[32];
    uint8_t ix[256];
    int ab = 0;
    uint64_t rc;

    // 1. Null input -> 1
    rc = entrypoint(NULL);
    if (rc != 1) { fprintf(stderr, "null expected 1 got %llu\n", (unsigned long long)rc); return 1; }

    // 2. Empty ix_data -> 3
    memset(state, 0, sizeof(state));
    rc = call_ep(state, sizeof(state), 1, 1, admin, prog, ix, 0, prog, &ab);
    if (rc != 3 || ab) { fprintf(stderr, "empty ix expected 3 got %llu ab=%d\n", (unsigned long long)rc, ab); return 1; }

    // 3. Invalid disc -> 15
    ix[0] = 99;
    rc = call_ep(state, sizeof(state), 1, 1, admin, prog, ix, 1, prog, &ab);
    if (rc != 15 || ab) { fprintf(stderr, "bad disc expected 15 got %llu ab=%d\n", (unsigned long long)rc, ab); return 1; }

    // 4. Wrong account owner -> 8
    ix[0] = 0;
    rc = call_ep(state, sizeof(state), 1, 1, admin, wrong_owner, ix, 1, prog, &ab);
    if (rc != 8 || ab) { fprintf(stderr, "wrong owner expected 8 got %llu ab=%d\n", (unsigned long long)rc, ab); return 1; }

    // 5. Read-only account for init (disc 10 in ProdToken) -> 7
    ix[0] = 10;
    rc = call_ep(state, sizeof(state), 1, 0, admin, prog, ix, 1, prog, &ab);
    if (rc != 7 || ab) { fprintf(stderr, "readonly expected 7 got %llu ab=%d\n", (unsigned long long)rc, ab); return 1; }

    // 6. Action before init -> 18 (mint disc 0: 1 + 16 + 16 + 32 + 16 = 81)
    ix[0] = 0;
    put_u128(ix + 1, 1);
    put_u128(ix + 17, 2);
    memcpy(ix + 33, attacker, 32);
    put_u128(ix + 65, 100);
    rc = call_ep(state, sizeof(state), 1, 1, admin, prog, ix, 81, prog, &ab);
    if (rc != 18 || ab) { fprintf(stderr, "uninit expected 18 got %llu ab=%d\n", (unsigned long long)rc, ab); return 1; }

    // 7. Init with truncated ix_data -> 9
    ix[0] = 10;
    rc = call_ep(state, sizeof(state), 1, 1, admin, prog, ix, 17, prog, &ab);
    if (rc != 9 || ab) { fprintf(stderr, "trunc init expected 9 got %llu ab=%d\n", (unsigned long long)rc, ab); return 1; }

    // 8. Init with zero Address -> 17 (init disc 10: 1 + 16 + 32 + 16 = 65)
    ix[0] = 10;
    put_u128(ix + 1, 1);
    memset(ix + 17, 0, 32);
    put_u128(ix + 49, 1000);
    rc = call_ep(state, sizeof(state), 1, 1, admin, prog, ix, 65, prog, &ab);
    if (rc != 17 || ab) { fprintf(stderr, "zero addr init expected 17 got %llu ab=%d\n", (unsigned long long)rc, ab); return 1; }

    // 9. Init with missing signer -> 13
    ix[0] = 10;
    put_u128(ix + 1, 1);
    memcpy(ix + 17, admin, 32);
    put_u128(ix + 49, 1000);
    rc = call_ep(state, sizeof(state), 0, 1, admin, prog, ix, 65, prog, &ab);
    if (rc != 13 || ab) { fprintf(stderr, "nosig init expected 13 got %llu ab=%d\n", (unsigned long long)rc, ab); return 1; }

    // 10. Valid init -> 0
    rc = call_ep(state, sizeof(state), 1, 1, admin, prog, ix, 65, prog, &ab);
    if (rc != 0 || ab) { fprintf(stderr, "valid init expected 0 got %llu ab=%d\n", (unsigned long long)rc, ab); return 1; }

    // 11. Double init -> 5
    rc = call_ep(state, sizeof(state), 1, 1, admin, prog, ix, 65, prog, &ab);
    if (rc != 5 || ab) { fprintf(stderr, "double init expected 5 got %llu ab=%d\n", (unsigned long long)rc, ab); return 1; }

    // 12. Unauthorized mint -> 13
    ix[0] = 0;
    put_u128(ix + 1, 1);
    put_u128(ix + 17, 2);
    memcpy(ix + 33, attacker, 32);
    put_u128(ix + 65, 100);
    rc = call_ep(state, sizeof(state), 1, 1, attacker, prog, ix, 81, prog, &ab);
    if (rc != 13 || ab) { fprintf(stderr, "unauth mint expected 13 got %llu ab=%d\n", (unsigned long long)rc, ab); return 1; }

    // 13. Valid mint 400 -> 0
    put_u128(ix + 65, 400);
    rc = call_ep(state, sizeof(state), 1, 1, admin, prog, ix, 81, prog, &ab);
    if (rc != 0 || ab) { fprintf(stderr, "valid mint expected 0 got %llu ab=%d\n", (unsigned long long)rc, ab); return 1; }

    // 14. Over-cap mint 601 -> 10 (requires fail)
    put_u128(ix + 65, 601);
    rc = call_ep(state, sizeof(state), 1, 1, admin, prog, ix, 81, prog, &ab);
    if (rc != 10 || ab) { fprintf(stderr, "overcap mint expected 10 got %llu ab=%d\n", (unsigned long long)rc, ab); return 1; }

    // 15. Tiny 32B KV account exhaustion -> 4 or abort
    memset(tiny, 0, sizeof(tiny));
    ix[0] = 10;
    put_u128(ix + 1, 1);
    memcpy(ix + 17, admin, 32);
    put_u128(ix + 49, 1000);
    rc = call_ep(tiny, sizeof(tiny), 1, 1, admin, prog, ix, 65, prog, &ab);
    if (!(rc == 4 || ab)) { fprintf(stderr, "tiny kv expected 4 or abort got %llu ab=%d\n", (unsigned long long)rc, ab); return 1; }

    printf("HOST_HARNESS_PASS: 15/15 adversarial & functional checks passed on ProdToken .ll\n");
    return 0;
}
"""


def run_host_harness(ll_path, work_dir):
    c_path = os.path.join(work_dir, "host_harness.c")
    ll_obj = os.path.join(work_dir, "host_contract.o")
    bin_path = os.path.join(work_dir, "host_harness")
    with open(c_path, "w") as f:
        f.write(HOST_C)
    subprocess.check_call([CLANG, "-x", "ir", "-Wno-override-module", "-O2", "-c", ll_path, "-o", ll_obj])
    subprocess.check_call([CLANG, "-O2", c_path, ll_obj, "-o", bin_path])
    out = subprocess.check_output([bin_path], text=True)
    print(f"[PASS] {out.strip()}")


def deploy_so(so_path, keypair_path, program_id_kp=None):
    cmd = [SOLANA_CLI, "program", "deploy", so_path, "--url", RPC_URL, "--keypair", keypair_path, "--output", "json"]
    if program_id_kp is not None:
        cmd.extend(["--program-id", program_id_kp])
    res = subprocess.check_output(cmd, text=True)
    return b58decode(json.loads(res)["programId"])


def test_prod_token_live(label, prog_pk, discs, payer_sk, admin_sk, user_sk, user2_sk):
    state_sk = SigningKey.generate()
    create_program_account(payer_sk, state_sk, prog_pk, 4096)
    state_pk = pubkey_bytes(state_sk)
    admin_pk = pubkey_bytes(admin_sk)
    user_pk = pubkey_bytes(user_sk)
    user2_pk = pubkey_bytes(user2_sk)
    admin_h = admin_pk
    user_h = user_pk
    user2_h = user2_pk

    # Action before init -> Custom(18)
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(0, 1, 2, user_h, 100))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 18, f"{label}: uninit expected 18 got {ok}/{code}"

    # Init zero Address -> Custom(17)
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(10, 1, b"\x00" * 32, 1000))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 17, f"{label}: zero addr expected 17 got {ok}/{code}"

    # Valid init -> 0
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(10, 1, admin_h, 1000))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: init failed: {code} {logs}"

    # Double init -> Custom(5)
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(10, 1, admin_h, 1000))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 5, f"{label}: double init expected 5 got {ok}/{code}"

    # Read-only state on mint -> Custom(7)
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, False), (admin_pk, True, False)], encode_ix(0, 1, 2, user_h, 100))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 7, f"{label}: readonly expected 7 got {ok}/{code}"

    # Wrong signer on mint -> Custom(13)
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, user_sk],
        [(prog_pk, [(state_pk, False, True), (user_pk, True, False)], encode_ix(0, 1, 2, user_h, 100))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 13, f"{label}: wrong signer expected 13 got {ok}/{code}"

    # Valid mint 400 -> 0
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(0, 1, 2, user_h, 400))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: mint failed: {code} {logs}"

    # Over-cap mint 601 -> Custom(10) (400 + 601 > 1000)
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(0, 1, 2, user_h, 601))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 10, f"{label}: overcap expected 10 got {ok}/{code}"

    # Mirror Anvil test_prod_token: get_supply, balance_of, approve, allowance_of, transfer_from, burn, pause, transfer, unpause
    m1 = [(state_pk, False, False), (admin_pk, True, False)]
    assert view_u128(payer_sk, admin_sk, prog_pk, m1, encode_ix(discs["get_supply"], 1)) == 400
    assert view_u128(payer_sk, admin_sk, prog_pk, m1, encode_ix(discs["balance_of"], 2, user_h)) == 400
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, user_sk],
        [(prog_pk, pad_metas(state_pk, user_sk, 2), encode_ix(discs["approve"], 1, 2, user2_h, 150))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: approve failed: {code} {logs}"
    assert view_u128(payer_sk, admin_sk, prog_pk, m1, encode_ix(discs["allowance_of"], 2, user_h, user2_h)) == 150
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, user2_sk],
        [(prog_pk, pad_metas(state_pk, user2_sk, 2), encode_ix(discs["transfer_from"], 1, 2, user_h, user2_h, 151))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 10, f"{label}: over-allowance transfer_from expected 10 got {ok}/{code}"
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, user2_sk],
        [(prog_pk, pad_metas(state_pk, user2_sk, 2), encode_ix(discs["transfer_from"], 1, 2, user_h, user2_h, 150))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: transfer_from failed: {code} {logs}"
    assert view_u128(payer_sk, admin_sk, prog_pk, m1, encode_ix(discs["balance_of"], 2, user_h)) == 250
    assert view_u128(payer_sk, admin_sk, prog_pk, m1, encode_ix(discs["balance_of"], 2, user2_h)) == 150
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, user2_sk],
        [(prog_pk, pad_metas(state_pk, user2_sk, 2), encode_ix(discs["burn"], 1, 2, 50))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: burn failed: {code} {logs}"
    assert view_u128(payer_sk, admin_sk, prog_pk, m1, encode_ix(discs["get_supply"], 1)) == 350
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["pause"], 1))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: pause failed: {code} {logs}"
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, user_sk],
        [(prog_pk, pad_metas(state_pk, user_sk, 2), encode_ix(discs["transfer"], 1, 2, user2_h, 10))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 10, f"{label}: paused transfer expected 10 got {ok}/{code}"
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["unpause"], 1))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: unpause failed: {code} {logs}"

    # Truncated ix_data -> Custom(9)
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(0, 1))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 9, f"{label}: truncated expected 9 got {ok}/{code}"

    # Invalid disc -> Custom(15)
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], bytes([99]))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 15, f"{label}: bad disc expected 15 got {ok}/{code}"

    # Empty ix_data -> Custom(3)
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], b"")],
        fee_payer=payer_sk,
    )
    assert not ok and code == 3, f"{label}: empty ix expected 3 got {ok}/{code}"

    print(f"[PASS] Live solana-test-validator {label}: 20/20 Anvil-parity & adversarial checks passed")


def load_idl_discs(idl_path: str) -> dict:
    with open(idl_path) as f:
        idl = json.load(f)
    return {ix["name"]: ix["discriminant"] for ix in idl["instructions"]}


def pad_metas(state_pk, primary_sk, count, writable=True):
    """Build `count` account metas: acct 0 is state, acct 1 is primary signer, remaining are fresh dummy non-signers."""
    metas = [(state_pk, False, writable)]
    if count >= 2:
        metas.append((pubkey_bytes(primary_sk), True, False))
    while len(metas) < count:
        metas.append((pubkey_bytes(SigningKey.generate()), False, False))
    return metas


def get_cluster_unix_ts() -> int:
    slot = rpc("getSlot", [{"commitment": "confirmed"}])
    ts = rpc("getBlockTime", [slot])
    return int(ts) if ts is not None else int(time.time())


def view_u128(payer_sk, signer_sk, prog_pk, metas, data) -> int:
    ok, code, ret, logs = build_and_send_tx(
        [payer_sk, signer_sk],
        [(prog_pk, metas, data)],
        fee_payer=payer_sk,
    )
    assert ok, f"view call failed: {code} {logs}"
    assert len(ret) == 16, f"expected 16-byte return data, got {len(ret)}"
    return int.from_bytes(ret, "little")


def test_prod_vault_live(label, prog_pk, discs, payer_sk, admin_sk, user_sk):
    state_sk = SigningKey.generate()
    create_program_account(payer_sk, state_sk, prog_pk, 16384)
    state_pk = pubkey_bytes(state_sk)
    admin_pk = pubkey_bytes(admin_sk)
    user_pk = pubkey_bytes(user_sk)
    admin_h = admin_pk

    # Bad init (fee_bps > 1000) -> Custom(10)
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["init"], 1, admin_h, 10000, 1001))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 10, f"{label}: bad init expected 10 got {ok}/{code}"

    # Good init -> 0
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["init"], 1, admin_h, 10000, 200))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: init failed: {code} {logs}"

    # Double init -> Custom(5)
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["init"], 1, admin_h, 10000, 200))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 5, f"{label}: double init expected 5 got {ok}/{code}"

    # Tiered helper fee views: < 1000 uses 200 bps (2%); >= 1000 uses 100 bps (1%)
    m1 = [(state_pk, False, False), (admin_pk, True, False)]
    assert view_u128(payer_sk, admin_sk, prog_pk, m1, encode_ix(discs["preview_fee"], 1, 500)) == 10
    assert view_u128(payer_sk, admin_sk, prog_pk, m1, encode_ix(discs["preview_fee"], 1, 2000)) == 20

    # set_fee_bps: > 1000 -> 10, unauthorized -> 13, valid -> 0
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["set_fee_bps"], 1, 1001))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 10, f"{label}: bad fee_bps expected 10 got {ok}/{code}"
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, user_sk],
        [(prog_pk, [(state_pk, False, True), (user_pk, True, False)], encode_ix(discs["set_fee_bps"], 1, 400))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 13, f"{label}: unauth set_fee_bps expected 13 got {ok}/{code}"
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["set_fee_bps"], 1, 400))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: set_fee_bps failed: {code} {logs}"
    assert view_u128(payer_sk, admin_sk, prog_pk, m1, encode_ix(discs["preview_fee"], 1, 500)) == 20
    assert view_u128(payer_sk, admin_sk, prog_pk, m1, encode_ix(discs["preview_fee"], 1, 1000)) == 20

    # pause: unauth -> 13, admin -> 0
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, user_sk],
        [(prog_pk, [(state_pk, False, True), (user_pk, True, False)], encode_ix(discs["pause"], 1))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 13, f"{label}: unauth pause expected 13 got {ok}/{code}"
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["pause"], 1))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: pause failed: {code} {logs}"

    # deposit min_accounts check: 2 accounts < 4 -> Custom(1)
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, pad_metas(state_pk, admin_sk, 2), encode_ix(discs["deposit"], 1, 2, 3, 4, 100))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 1, f"{label}: deposit min_accounts expected 1 got {ok}/{code}"

    # deposit with 4 accounts while paused -> Custom(13) (auth `by user_vault.owner` runs before `requires not cfg.paused`)
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, user_sk],
        [(prog_pk, pad_metas(state_pk, user_sk, 4), encode_ix(discs["deposit"], 1, 2, 3, 4, 100))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 13, f"{label}: deposit paused/unfunded expected 13 got {ok}/{code}"

    # unpause -> 0
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["unpause"], 1))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: unpause failed: {code} {logs}"

    # Funded TokenBalance flow: unauth mint -> 13, admin mint 2000 -> deposit 1000 (fee=20, net=980) -> withdraw 480
    user_h = user_pk
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, user_sk],
        [(prog_pk, pad_metas(state_pk, user_sk, 2), encode_ix(discs["mint_tokens"], 1, 3, user_h, 2000))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 13, f"{label}: unauth mint_tokens expected 13 got {ok}/{code}"
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, pad_metas(state_pk, admin_sk, 2), encode_ix(discs["mint_tokens"], 1, 3, user_h, 2000))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: mint_tokens failed: {code} {logs}"
    assert view_u128(payer_sk, admin_sk, prog_pk, m1, encode_ix(discs["vault_balance"], 3)) == 2000
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, user_sk],
        [(prog_pk, pad_metas(state_pk, user_sk, 4), encode_ix(discs["deposit"], 1, 2, 3, 4, 1000))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: deposit failed: {code} {logs}"
    assert view_u128(payer_sk, admin_sk, prog_pk, m1, encode_ix(discs["shares_of"], 2, user_h)) == 980
    assert view_u128(payer_sk, admin_sk, prog_pk, m1, encode_ix(discs["vault_balance"], 3)) == 1000
    assert view_u128(payer_sk, admin_sk, prog_pk, m1, encode_ix(discs["vault_balance"], 4)) == 1000
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, user_sk],
        [(prog_pk, pad_metas(state_pk, user_sk, 4), encode_ix(discs["withdraw"], 1, 2, 3, 4, 981))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 10, f"{label}: over-share withdraw expected 10 got {ok}/{code}"
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, user_sk],
        [(prog_pk, pad_metas(state_pk, user_sk, 4), encode_ix(discs["withdraw"], 1, 2, 3, 4, 480))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: withdraw failed: {code} {logs}"
    assert view_u128(payer_sk, admin_sk, prog_pk, m1, encode_ix(discs["shares_of"], 2, user_h)) == 500
    assert view_u128(payer_sk, admin_sk, prog_pk, m1, encode_ix(discs["vault_balance"], 3)) == 1480
    assert view_u128(payer_sk, admin_sk, prog_pk, m1, encode_ix(discs["vault_balance"], 4)) == 520

    print(f"[PASS] Live solana-test-validator {label}: 18/18 multi-action, funded transfer & min_accounts checks passed")


def test_prod_escrow_live(label, prog_pk, discs, payer_sk, admin_sk, user_sk, arbiter_sk):
    state_sk = SigningKey.generate()
    create_program_account(payer_sk, state_sk, prog_pk, 16384)
    state_pk = pubkey_bytes(state_sk)
    admin_pk = pubkey_bytes(admin_sk)
    user_pk = pubkey_bytes(user_sk)
    arbiter_pk = pubkey_bytes(arbiter_sk)
    admin_h = admin_pk
    user_h = user_pk
    arbiter_h = arbiter_pk
    now = get_cluster_unix_ts()
    deadline = now + 3600

    # Bad init (deadline=0) -> Custom(10)
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["init"], 1, admin_h, user_h, arbiter_h, 1000, 0))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 10, f"{label}: bad init expected 10 got {ok}/{code}"

    # Zero buyer address -> Custom(17)
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["init"], 1, b"\x00" * 32, user_h, arbiter_h, 1000, deadline))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 17, f"{label}: zero addr init expected 17 got {ok}/{code}"

    # Valid init -> 0
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["init"], 1, admin_h, user_h, arbiter_h, 1000, deadline))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: init failed: {code} {logs}"

    # Double init -> Custom(5)
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["init"], 1, admin_h, user_h, arbiter_h, 1000, deadline))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 5, f"{label}: double init expected 5 got {ok}/{code}"

    # get_deal_released -> 0
    assert view_u128(payer_sk, admin_sk, prog_pk, [(state_pk, False, False), (admin_pk, True, False)], encode_ix(discs["get_deal_released"], 1)) == 0

    # release_milestone min_accounts: 2 < 3 -> Custom(1)
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, pad_metas(state_pk, admin_sk, 2), encode_ix(discs["release_milestone"], 1, 2, 3, 100))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 1, f"{label}: release_milestone min_accounts expected 1 got {ok}/{code}"

    # Unfunded release_milestone (3 accts) -> Custom(10)
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, pad_metas(state_pk, admin_sk, 3), encode_ix(discs["release_milestone"], 1, 2, 3, 100))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 10, f"{label}: unfunded release expected 10 got {ok}/{code}"

    # Unfunded raise_dispute -> Custom(10)
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["raise_dispute"], 1))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 10, f"{label}: unfunded dispute expected 10 got {ok}/{code}"

    # Unfunded fund (buyer_vault.amount == 0 < 1000) -> Custom(10)
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, pad_metas(state_pk, admin_sk, 3), encode_ix(discs["fund"], 1, 2, 3))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 10, f"{label}: unfunded fund expected 10 got {ok}/{code}"

    # resolve_refund unauthorized (buyer instead of arbiter) -> Custom(13); arbiter on unfunded -> Custom(10)
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, pad_metas(state_pk, admin_sk, 3), encode_ix(discs["resolve_refund"], 1, 2, 3))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 13, f"{label}: unauth resolve_refund expected 13 got {ok}/{code}"
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, arbiter_sk],
        [(prog_pk, pad_metas(state_pk, arbiter_sk, 3), encode_ix(discs["resolve_refund"], 1, 2, 3))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 10, f"{label}: unfunded resolve_refund expected 10 got {ok}/{code}"

    # Funded escrow flow: unauth mint -> 13, arbiter mint 1000 -> buyer fund -> release 400 -> dispute -> resolve_refund 600
    m1 = [(state_pk, False, False), (admin_pk, True, False)]
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, pad_metas(state_pk, admin_sk, 2), encode_ix(discs["mint_tokens"], 1, 2, admin_h, 1000))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 13, f"{label}: unauth mint_tokens expected 13 got {ok}/{code}"
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, arbiter_sk],
        [(prog_pk, pad_metas(state_pk, arbiter_sk, 2), encode_ix(discs["mint_tokens"], 1, 2, admin_h, 1000))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: mint_tokens failed: {code} {logs}"
    assert view_u128(payer_sk, admin_sk, prog_pk, m1, encode_ix(discs["vault_balance"], 2)) == 1000
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, pad_metas(state_pk, admin_sk, 3), encode_ix(discs["fund"], 1, 2, 3))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: fund failed: {code} {logs}"
    assert view_u128(payer_sk, admin_sk, prog_pk, m1, encode_ix(discs["vault_balance"], 2)) == 0
    assert view_u128(payer_sk, admin_sk, prog_pk, m1, encode_ix(discs["vault_balance"], 3)) == 1000
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, pad_metas(state_pk, admin_sk, 3), encode_ix(discs["release_milestone"], 1, 3, 4, 400))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: release_milestone failed: {code} {logs}"
    assert view_u128(payer_sk, admin_sk, prog_pk, m1, encode_ix(discs["get_deal_released"], 1)) == 400
    assert view_u128(payer_sk, admin_sk, prog_pk, m1, encode_ix(discs["vault_balance"], 3)) == 600
    assert view_u128(payer_sk, admin_sk, prog_pk, m1, encode_ix(discs["vault_balance"], 4)) == 400
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["raise_dispute"], 1))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: raise_dispute failed: {code} {logs}"
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, pad_metas(state_pk, admin_sk, 3), encode_ix(discs["release_milestone"], 1, 3, 4, 100))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 10, f"{label}: disputed release expected 10 got {ok}/{code}"
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, arbiter_sk],
        [(prog_pk, pad_metas(state_pk, arbiter_sk, 3), encode_ix(discs["resolve_refund"], 1, 3, 2))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: resolve_refund failed: {code} {logs}"
    assert view_u128(payer_sk, admin_sk, prog_pk, m1, encode_ix(discs["vault_balance"], 3)) == 0
    assert view_u128(payer_sk, admin_sk, prog_pk, m1, encode_ix(discs["vault_balance"], 2)) == 600

    print(f"[PASS] Live solana-test-validator {label}: 18/18 multi-action, funded transfer & min_accounts checks passed")


def test_prod_multisig_live(label, prog_pk, discs, payer_sk, admin_sk, user_sk, user2_sk):
    state_sk = SigningKey.generate()
    create_program_account(payer_sk, state_sk, prog_pk, 16384)
    state_pk = pubkey_bytes(state_sk)
    admin_pk = pubkey_bytes(admin_sk)
    user_pk = pubkey_bytes(user_sk)
    user2_pk = pubkey_bytes(user2_sk)
    admin_h = admin_pk
    user_h = user_pk
    user2_h = user2_pk

    # Bad init (threshold > owner_count) -> Custom(10)
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["init"], 1, admin_h, 1, 2, 2))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 10, f"{label}: bad init expected 10 got {ok}/{code}"

    # Good init (owner_count=1, threshold=1, delay=2) -> 0
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["init"], 1, admin_h, 1, 1, 2))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: init failed: {code} {logs}"

    # Double init -> Custom(5)
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["init"], 1, admin_h, 1, 1, 2))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 5, f"{label}: double init expected 5 got {ok}/{code}"

    # Add 2 owners & raise threshold to 2
    for owner_h in (user_h, user2_h):
        ok, code, _, logs = build_and_send_tx(
            [payer_sk, admin_sk],
            [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["add_owner"], 1, owner_h))],
            fee_payer=payer_sk,
        )
        assert ok, f"{label}: add_owner failed: {code} {logs}"

    ok, code, _, logs = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["set_threshold"], 1, 2))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: set_threshold(2) failed: {code} {logs}"

    ok, code, _, _ = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["set_threshold"], 1, 4))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 10, f"{label}: set_threshold(4) expected 10 got {ok}/{code}"

    # submit_tx min_accounts: 1 account < 2 -> Custom(1)
    ok, code, _, _ = build_and_send_tx(
        [payer_sk],
        [(prog_pk, [(state_pk, False, True)], encode_ix(discs["submit_tx"], 1, 2, 1))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 1, f"{label}: submit_tx min_accounts expected 1 got {ok}/{code}"

    # submit_tx(1, 2, 1) -> 0
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["submit_tx"], 1, 2, 1))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: submit_tx failed: {code} {logs}"

    # approve_tx by admin -> 0; double approve -> 10
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["approve_tx"], 1, 2))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: approve_tx failed: {code} {logs}"
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["approve_tx"], 1, 2))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 10, f"{label}: double approve expected 10 got {ok}/{code}"
    assert view_u128(payer_sk, admin_sk, prog_pk, [(state_pk, False, False), (admin_pk, True, False)], encode_ix(discs["get_approvals"], 2)) == 1

    # revoke_tx -> 0, get_approvals -> 0, approve_tx -> 0
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["revoke_tx"], 1, 2))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: revoke_tx failed: {code} {logs}"
    assert view_u128(payer_sk, admin_sk, prog_pk, [(state_pk, False, False), (admin_pk, True, False)], encode_ix(discs["get_approvals"], 2)) == 0
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["approve_tx"], 1, 2))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: re-approve failed: {code} {logs}"

    # Cannot queue with 1/2 approvals -> Custom(10)
    now = get_cluster_unix_ts()
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["queue_tx"], 1, 2, now + 10))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 10, f"{label}: queue 1/2 expected 10 got {ok}/{code}"

    # Second owner approves -> 2/2
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, user_sk],
        [(prog_pk, [(state_pk, False, True), (user_pk, True, False)], encode_ix(discs["approve_tx"], 1, 2))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: second approve failed: {code} {logs}"
    assert view_u128(payer_sk, admin_sk, prog_pk, [(state_pk, False, False), (admin_pk, True, False)], encode_ix(discs["get_approvals"], 2)) == 2

    # queue_tx with eta < now + delay -> Custom(10)
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["queue_tx"], 1, 2, max(0, now - 10)))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 10, f"{label}: short ETA queue expected 10 got {ok}/{code}"

    # queue_tx with live Clock sysvar eta = now + 5 -> 0
    eta = get_cluster_unix_ts() + 5
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["queue_tx"], 1, 2, eta))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: queue_tx failed: {code} {logs}"

    # execute_tx before ETA -> Custom(10)
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, user2_sk],
        [(prog_pk, [(state_pk, False, True), (user2_pk, True, False)], encode_ix(discs["execute_tx"], 1, 2))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 10, f"{label}: pre-ETA execute expected 10 got {ok}/{code}"

    # Wait for live validator Clock sysvar to pass eta
    for _ in range(30):
        if get_cluster_unix_ts() >= eta:
            break
        time.sleep(0.5)
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, user2_sk],
        [(prog_pk, [(state_pk, False, True), (user2_pk, True, False)], encode_ix(discs["execute_tx"], 1, 2))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: post-ETA execute failed: {code} {logs}"

    # Double execute -> Custom(10)
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["execute_tx"], 1, 2))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 10, f"{label}: double execute expected 10 got {ok}/{code}"

    print(f"[PASS] Live solana-test-validator {label}: 16/16 multi-action, Clock ETA & min_accounts checks passed")


def test_prod_amm_live(label, prog_pk, discs, payer_sk, admin_sk, user_sk):
    state_sk = SigningKey.generate()
    create_program_account(payer_sk, state_sk, prog_pk, 16384)
    state_pk = pubkey_bytes(state_sk)
    admin_pk = pubkey_bytes(admin_sk)
    user_pk = pubkey_bytes(user_sk)
    admin_h = admin_pk

    # Bad init (fee_bps > 500) -> Custom(10)
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["init"], 1, admin_h, 501))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 10, f"{label}: bad init expected 10 got {ok}/{code}"

    # Good init -> 0
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["init"], 1, admin_h, 30))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: init failed: {code} {logs}"

    # Double init -> Custom(5)
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["init"], 1, admin_h, 30))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 5, f"{label}: double init expected 5 got {ok}/{code}"

    # Multi-block if/else view CFG on empty pool
    m1 = [(state_pk, False, False), (admin_pk, True, False)]
    assert view_u128(payer_sk, admin_sk, prog_pk, m1, encode_ix(discs["quote_a_for_b"], 1, 100)) == 0
    assert view_u128(payer_sk, admin_sk, prog_pk, m1, encode_ix(discs["lp_of"], 1, admin_h)) == 0

    # pause unauthorized -> 13; admin pause & unpause -> 0
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, user_sk],
        [(prog_pk, [(state_pk, False, True), (user_pk, True, False)], encode_ix(discs["pause"], 1))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 13, f"{label}: unauth pause expected 13 got {ok}/{code}"
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["pause"], 1))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: pause failed: {code} {logs}"
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["unpause"], 1))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: unpause failed: {code} {logs}"

    # swap_a_for_b min_accounts: 2 < 5 -> Custom(1)
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, pad_metas(state_pk, admin_sk, 2), encode_ix(discs["swap_a_for_b"], 1, 2, 3, 4, 5, 10, 1))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 1, f"{label}: swap min_accounts expected 1 got {ok}/{code}"

    # swap_a_for_b on empty pool with 5 accounts -> Custom(10)
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, pad_metas(state_pk, admin_sk, 5), encode_ix(discs["swap_a_for_b"], 1, 2, 3, 4, 5, 10, 1))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 10, f"{label}: empty pool swap expected 10 got {ok}/{code}"

    # add_liquidity on unfunded user_a with 5 accounts -> Custom(10)
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, pad_metas(state_pk, admin_sk, 5), encode_ix(discs["add_liquidity"], 1, 2, 3, 4, 5, 100, 100))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 10, f"{label}: unfunded add_liquidity expected 10 got {ok}/{code}"

    # Funded AMM flow: unauth mint -> 13, admin mint A/B -> add_liquidity -> quote -> swap_a_for_b -> swap_b_for_a -> remove_liquidity
    user_h = user_pk
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, user_sk],
        [(prog_pk, pad_metas(state_pk, user_sk, 2), encode_ix(discs["mint_tokens"], 1, 2, user_h, 2000))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 13, f"{label}: unauth mint_tokens expected 13 got {ok}/{code}"
    for vid in (2, 3):
        ok, code, _, logs = build_and_send_tx(
            [payer_sk, admin_sk],
            [(prog_pk, pad_metas(state_pk, admin_sk, 2), encode_ix(discs["mint_tokens"], 1, vid, user_h, 2000))],
            fee_payer=payer_sk,
        )
        assert ok, f"{label}: mint_tokens({vid}) failed: {code} {logs}"
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, user_sk],
        [(prog_pk, pad_metas(state_pk, user_sk, 5), encode_ix(discs["add_liquidity"], 1, 2, 3, 4, 5, 1000, 1000))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: add_liquidity failed: {code} {logs}"
    assert view_u128(payer_sk, admin_sk, prog_pk, m1, encode_ix(discs["lp_of"], 1, user_h)) == 2000
    assert view_u128(payer_sk, admin_sk, prog_pk, m1, encode_ix(discs["vault_balance"], 4)) == 1000
    assert view_u128(payer_sk, admin_sk, prog_pk, m1, encode_ix(discs["vault_balance"], 5)) == 1000
    q = view_u128(payer_sk, admin_sk, prog_pk, m1, encode_ix(discs["quote_a_for_b"], 1, 100))
    assert q > 0, f"{label}: expected positive quote, got {q}"
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, user_sk],
        [(prog_pk, pad_metas(state_pk, user_sk, 5), encode_ix(discs["swap_a_for_b"], 1, 2, 3, 4, 5, 100, q + 1))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 12, f"{label}: slippage swap expected 12 got {ok}/{code}"
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, user_sk],
        [(prog_pk, pad_metas(state_pk, user_sk, 5), encode_ix(discs["swap_a_for_b"], 1, 2, 3, 4, 5, 100, q))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: swap_a_for_b failed: {code} {logs}"
    assert view_u128(payer_sk, admin_sk, prog_pk, m1, encode_ix(discs["vault_balance"], 4)) == 1100
    assert view_u128(payer_sk, admin_sk, prog_pk, m1, encode_ix(discs["vault_balance"], 5)) == 1000 - q
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, user_sk],
        [(prog_pk, pad_metas(state_pk, user_sk, 5), encode_ix(discs["swap_b_for_a"], 1, 2, 3, 4, 5, 50, 1))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: swap_b_for_a failed: {code} {logs}"
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, user_sk],
        [(prog_pk, pad_metas(state_pk, user_sk, 5), encode_ix(discs["remove_liquidity"], 1, 2, 3, 4, 5, 1000))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: remove_liquidity failed: {code} {logs}"
    assert view_u128(payer_sk, admin_sk, prog_pk, m1, encode_ix(discs["lp_of"], 1, user_h)) == 1000

    print(f"[PASS] Live solana-test-validator {label}: 18/18 multi-action, funded transfer & min_accounts checks passed")


def test_all_features_live(label, prog_pk, discs, payer_sk, admin_sk, user_sk, pda_state_pk):
    bogus_sk = SigningKey.generate()
    create_program_account(payer_sk, bogus_sk, prog_pk, 16384)
    bogus_pk = pubkey_bytes(bogus_sk)
    state_pk = pda_state_pk
    admin_pk = pubkey_bytes(admin_sk)
    user_pk = pubkey_bytes(user_sk)
    admin_h = admin_pk
    user_h = user_pk

    # Bogus non-PDA account MUST be rejected with Custom(19) (Config seed ["config", admin])
    ok_bad, code_bad, _, _ = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(bogus_pk, False, True), (admin_pk, True, False)], encode_ix(discs["init"], 1, admin_h, user_h, 1000))],
        fee_payer=payer_sk,
    )
    assert not ok_bad and code_bad == 19, f"{label}: expected Custom(19) on bogus Config PDA, got ok={ok_bad} code={code_bad}"

    # Init(config=1, admin, keeper=user, limit=1000) -> 0
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["init"], 1, admin_h, user_h, 1000))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: init failed: {code} {logs}"

    # 1. Funded multi-instance TokenBalance resource lifecycle: set owner -> mint -> transfer -> burn -> view
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["test_set_resource_owner"], 10, admin_h))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: test_set_resource_owner failed: {code} {logs}"

    # deposit_tokens(cfg=1, vault=10, amount=500) -> mint 500
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, pad_metas(state_pk, admin_sk, 2), encode_ix(discs["deposit_tokens"], 1, 10, 500))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: deposit_tokens failed: {code} {logs}"
    assert view_u128(payer_sk, admin_sk, prog_pk, [(state_pk, False, False), (admin_pk, True, False)], encode_ix(discs["get_total"], 1)) == 500

    # transfer_tokens min_accounts check: 2 < 3 -> Custom(1)
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, pad_metas(state_pk, admin_sk, 2), encode_ix(discs["transfer_tokens"], 1, 10, 20, 200))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 1, f"{label}: transfer_tokens min_accounts expected 1 got {ok}/{code}"

    # transfer_tokens(cfg=1, src=10, dst=20, amount=200) -> 0
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, pad_metas(state_pk, admin_sk, 3), encode_ix(discs["transfer_tokens"], 1, 10, 20, 200))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: transfer_tokens failed: {code} {logs}"

    # transfer_tokens over balance (301 > 300 remaining in src=10) -> Custom(10)
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, pad_metas(state_pk, admin_sk, 3), encode_ix(discs["transfer_tokens"], 1, 10, 20, 301))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 10, f"{label}: over-balance transfer expected 10 got {ok}/{code}"

    # burn_tokens(cfg=1, vault=10, amount=100) -> 0, get_total == 400
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, pad_metas(state_pk, admin_sk, 2), encode_ix(discs["burn_tokens"], 1, 10, 100))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: burn_tokens failed: {code} {logs}"
    assert view_u128(payer_sk, admin_sk, prog_pk, [(state_pk, False, False), (admin_pk, True, False)], encode_ix(discs["get_total"], 1)) == 400

    # 2. Automated keeper Clock sysvar Custom(16) interval guard
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["test_set_sub"], 5, user_h, 30, 1))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: test_set_sub failed: {code} {logs}"

    ok, code, _, logs = build_and_send_tx(
        [payer_sk, user_sk],
        [(prog_pk, [(state_pk, False, True), (user_pk, True, False)], encode_ix(discs["test_automated"], 5))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: first test_automated failed: {code} {logs}"

    ok, code, _, _ = build_and_send_tx(
        [payer_sk, user_sk],
        [(prog_pk, [(state_pk, False, True), (user_pk, True, False)], encode_ix(discs["test_automated"], 5))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 16, f"{label}: repeat test_automated expected 16 got {ok}/{code}"

    # 3. Create / destroy & double-destroy guard (Custom(12))
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["test_lifecycle_and_call"], 77, 1))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: test_lifecycle_and_call failed: {code} {logs}"
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["test_lifecycle_and_call"], 77, 1))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 12, f"{label}: double destroy expected 12 got {ok}/{code}"

    # 4. Dict / Array storage & view returnData
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["test_dicts_and_arrays"], 9, user_h, 2, 777))],
        fee_payer=payer_sk,
    )
    assert ok, f"{label}: test_dicts_and_arrays failed: {code} {logs}"
    assert view_u128(payer_sk, admin_sk, prog_pk, [(state_pk, False, False), (admin_pk, True, False)], encode_ix(discs["get_score"], 9, user_h)) == 777
    assert view_u128(payer_sk, admin_sk, prog_pk, [(state_pk, False, False), (admin_pk, True, False)], encode_ix(discs["get_slot"], 9, 2)) == 777

    # 5. Typed parameter range check (u8 = 256 -> Custom(9))
    ok, code, _, _ = build_and_send_tx(
        [payer_sk, admin_sk],
        [(prog_pk, [(state_pk, False, True), (admin_pk, True, False)], encode_ix(discs["test_small_ints"], 1, 256, 1, 1, 1))],
        fee_payer=payer_sk,
    )
    assert not ok and code == 9, f"{label}: u8 overflow arg expected 9 got {ok}/{code}"

    print(f"[PASS] Live solana-test-validator {label}: 16/16 funded-resource, Clock Custom(16), destroy & dict/array checks passed")


def main():
    work_dir = tempfile.mkdtemp(prefix="zork_prod_sol_")
    ledger_dir = os.path.join(work_dir, "ledger")
    validator = None
    try:
        # 1. Build all 5 production contracts + conformance + dao to Solana (.ll + .rs) and verify SBF linking
        targets = [
            ("all_features", os.path.join(ROOT, "examples", "conformance", "all_features.zork"), "allfeaturesconformance"),
            ("dao", os.path.join(ROOT, "examples", "dao_suite", "dao.zork"), "web3dao"),
            ("prod_token", os.path.join(PROD_DIR, "prod_token.zork"), "prodtoken"),
            ("prod_vault", os.path.join(PROD_DIR, "prod_vault.zork"), "prodvault"),
            ("prod_escrow", os.path.join(PROD_DIR, "prod_escrow.zork"), "prodescrow"),
            ("prod_multisig", os.path.join(PROD_DIR, "prod_multisig.zork"), "prodmultisig"),
            ("prod_amm", os.path.join(PROD_DIR, "prod_amm.zork"), "prodamm"),
        ]
        ll_sos = {}
        rs_sos = {}
        ll_paths = {}
        for name, src, stem in targets:
            out_dir = os.path.join(work_dir, name)
            subprocess.check_call(
                ["cargo", "run", "-q", "-p", "zorkc", "--", "build", src, "--target", "solana", "--emit-sbf", "-o", out_dir],
                cwd=ROOT,
            )
            ll_path = os.path.join(out_dir, f"{stem}.ll")
            rs_path = os.path.join(out_dir, f"{stem}.rs")
            so_path = os.path.join(out_dir, f"{stem}.so")
            ll_paths[name] = ll_path
            # Validate symbol-mode .ll syntax with llvm-as
            bc_path = os.path.join(out_dir, f"{stem}.bc")
            subprocess.check_call([LLVM_AS, ll_path, "-o", bc_path])
            # Verify standalone .ll SBPF v3 .so has literally 0 undefined symbols
            nm_out = subprocess.check_output([LLVM_NM, "-u", so_path], text=True)
            undef = {ln.split()[-1] for ln in nm_out.splitlines() if ln.strip()}
            assert not undef, f"{stem}.so (SBPF v3) has unexpected undefined symbols: {undef}"
            ll_sos[name] = so_path
            print(f"[PASS] SBF v3 .ll -> .so ({name}): 0 undefined symbols")
            rs_sos[name] = compile_rs_to_sbf_so(rs_path, out_dir, stem)
            print(f"[PASS] SBF .rs cargo-build-sbf ({name}): built {os.path.basename(rs_sos[name])}")

        # 2. Native clang -O2 host harness on ProdToken .ll
        run_host_harness(ll_paths["prod_token"], work_dir)

        # 3. Boot live solana-test-validator (Agave 4.4.2) and deploy + test both .ll .so and .rs .so
        payer_kp = os.path.join(work_dir, "payer.json")
        subprocess.check_call(
            [SOLANA_KEYGEN, "new", "--no-bip39-passphrase", "-o", payer_kp, "--force"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        import importlib.util
        _cpi_spec = importlib.util.spec_from_file_location("cpi_helpers", os.path.join(ROOT, "examples", "solana_cpi", "test_live_cpi.py"))
        _cpi = importlib.util.module_from_spec(_cpi_spec)
        _cpi_spec.loader.exec_module(_cpi)

        admin_sk = SigningKey.generate()
        user_sk = SigningKey.generate()
        admin_h = pubkey_bytes(admin_sk)
        af_ll_kp = os.path.join(work_dir, "af_ll_prog.json")
        af_rs_kp = os.path.join(work_dir, "af_rs_prog.json")
        for kp in (af_ll_kp, af_rs_kp):
            subprocess.check_call(
                [SOLANA_KEYGEN, "new", "--no-bip39-passphrase", "--force", "-o", kp],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
        af_ll_pid = pubkey_bytes(load_keypair_sk(af_ll_kp))
        af_rs_pid = pubkey_bytes(load_keypair_sk(af_rs_kp))
        af_ll_pda, _ = _cpi.find_program_address([b"config", admin_h], af_ll_pid)
        af_rs_pda, _ = _cpi.find_program_address([b"config", admin_h], af_rs_pid)
        af_ll_pda_json = os.path.join(work_dir, "af_ll_pda.json")
        af_rs_pda_json = os.path.join(work_dir, "af_rs_pda.json")
        _cpi.write_pda_account_json(af_ll_pda_json, af_ll_pda, af_ll_pid, space=16384)
        _cpi.write_pda_account_json(af_rs_pda_json, af_rs_pda, af_rs_pid, space=16384)

        validator = subprocess.Popen(
            [
                SOLANA_VALIDATOR,
                "--reset",
                "--ledger", ledger_dir,
                "--rpc-port", str(RPC_PORT),
                "--faucet-port", str(FAUCET_PORT),
                "--account", b58encode(af_ll_pda), af_ll_pda_json,
                "--account", b58encode(af_rs_pda), af_rs_pda_json,
                "--quiet",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        for _ in range(100):
            try:
                if rpc("getHealth") == "ok":
                    break
            except Exception:
                time.sleep(0.2)
        else:
            raise RuntimeError("solana-test-validator failed to start")

        payer_sk = load_keypair_sk(payer_kp)
        payer_b58 = b58encode(pubkey_bytes(payer_sk))
        subprocess.check_call([SOLANA_CLI, "airdrop", "100", payer_b58, "--url", RPC_URL], stdout=subprocess.DEVNULL)

        # Deploy ALL 7 standalone .ll SBPF v3 .so programs to Agave 4.4.2 validator
        ll_pids = {}
        for name, _, _ in targets:
            pid_kp = af_ll_kp if name == "all_features" else None
            pid_ll = deploy_so(ll_sos[name], payer_kp, program_id_kp=pid_kp)
            ll_pids[name] = pid_ll
            print(f"[PASS] Deployed {name} (.ll SBPF v3): {b58encode(pid_ll)}")

        # Deploy conformance & dao .rs SBF .so to verify Agave 4.4.2 SBPF v3 loader acceptance
        rs_pids = {}
        for name in ("all_features", "dao"):
            pid_kp = af_rs_kp if name == "all_features" else None
            pid_rs = deploy_so(rs_sos[name], payer_kp, program_id_kp=pid_kp)
            rs_pids[name] = pid_rs
            print(f"[PASS] Deployed {name} (.rs SBPF v3): {b58encode(pid_rs)}")

        stem_of = {t[0]: t[2] for t in targets}

        # Live funded-resource, Clock Custom(16), destroy & dict/array execution on all_features (.ll AND .rs)
        af_discs = load_idl_discs(os.path.join(work_dir, "all_features", f"{stem_of['all_features']}.idl.json"))
        test_all_features_live("all_features (.ll .so)", ll_pids["all_features"], af_discs, payer_sk, admin_sk, user_sk, af_ll_pda)
        test_all_features_live("all_features (.rs .so)", rs_pids["all_features"], af_discs, payer_sk, admin_sk, user_sk, af_rs_pda)

        # Full live functional & adversarial execution on ProdToken (.ll SBPF v3 & .rs SBPF v3)
        tok_discs = load_idl_discs(os.path.join(work_dir, "prod_token", f"{stem_of['prod_token']}.idl.json"))
        user2_sk = SigningKey.generate()
        test_prod_token_live("ProdToken (.ll .so)", ll_pids["prod_token"], tok_discs, payer_sk, admin_sk, user_sk, user2_sk)

        pid_tok_rs = deploy_so(rs_sos["prod_token"], payer_kp)
        test_prod_token_live("ProdToken (.rs .so)", pid_tok_rs, tok_discs, payer_sk, admin_sk, user_sk, user2_sk)

        # Live multi-action, Clock sysvar, view returnData & min_accounts parity checks on remaining 4 production contracts (.ll AND .rs)
        arbiter_sk = SigningKey.generate()
        for name in ("prod_vault", "prod_escrow", "prod_multisig", "prod_amm"):
            discs = load_idl_discs(os.path.join(work_dir, name, f"{stem_of[name]}.idl.json"))
            pid_ll = ll_pids[name]
            pid_rs = deploy_so(rs_sos[name], payer_kp)
            print(f"[PASS] Deployed {name} (.rs SBPF v3): {b58encode(pid_rs)}")
            for variant_label, pid in ((f"{name} (.ll .so)", pid_ll), (f"{name} (.rs .so)", pid_rs)):
                if name == "prod_vault":
                    test_prod_vault_live(variant_label, pid, discs, payer_sk, admin_sk, user_sk)
                elif name == "prod_escrow":
                    test_prod_escrow_live(variant_label, pid, discs, payer_sk, admin_sk, user_sk, arbiter_sk)
                elif name == "prod_multisig":
                    test_prod_multisig_live(variant_label, pid, discs, payer_sk, admin_sk, user_sk, user2_sk)
                elif name == "prod_amm":
                    test_prod_amm_live(variant_label, pid, discs, payer_sk, admin_sk, user_sk)

        print("\nALL SOLANA SBF (.ll SBPF v3 live validator + .rs live validator + native host 15/15) CHECKS PASSED")
    finally:
        if validator is not None:
            validator.terminate()
            try:
                validator.wait(timeout=10)
            except subprocess.TimeoutExpired:
                validator.kill()
        shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
