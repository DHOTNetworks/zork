#!/usr/bin/env python3
"""Live Solana (Agave 4.4.2) end-to-end test suite for all 3 new Zork contract suites.

Tests BOTH `.ll` (SBPF v3 .so) AND `.rs` (cargo-build-sbf .so) for:
  1. SupplyChainLedger   (examples/supply_chain_suite/supply_chain.zork)
  2. ParametricInsurance (examples/insurance_suite/insurance.zork)
  3. CrossChainLending   (examples/lending_suite/lending.zork)

Deploys all 6 programs live onto a local `solana-test-validator` and asserts
every action, view, auth check, negative path, if/else branch, typed int suffix,
nested Dict, resource mint/transfer/burn, and return data value.
"""

import base64
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request

from nacl.signing import SigningKey

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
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
SBF_LLC = os.path.join(SBF_LLVM_BIN, "llc")
SBF_LLD = os.path.join(SBF_LLVM_BIN, "ld.lld")
ZORKC = os.path.join(ROOT, "target", "release", "zorkc")

RPC_PORT = 18911
FAUCET_PORT = 19912
RPC_URL = f"http://127.0.0.1:{RPC_PORT}"

ALLOWED_SYSCALLS = {
    "abort",
    "sol_log_",
    "sol_set_return_data",
    "sol_get_clock_sysvar",
    "sol_invoke_signed_c",
    "sol_try_find_program_address",
}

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


def enc_arg(v):
    if isinstance(v, (bytes, bytearray)):
        assert len(v) == 32, f"expected 32-byte pubkey, got {len(v)}"
        return bytes(v)
    if v < 0:
        v = v & ((1 << 128) - 1)
    return v.to_bytes(16, "little", signed=False)


def encode_ix(disc: int, *args) -> bytes:
    buf = bytearray([disc])
    for a in args:
        buf.extend(enc_arg(a))
    return bytes(buf)


def rpc(method, params=None):
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []}).encode()
    req = urllib.request.Request(RPC_URL, data=payload, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=25) as resp:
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
    if fee_payer is None:
        fee_payer = signers[0]
    signer_pks = {}
    for sk in [fee_payer] + signers:
        pk = pubkey_bytes(sk)
        if pk not in signer_pks:
            signer_pks[pk] = sk

    acct_flags = {}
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
    s_w = [fp_pk] + [pk for pk, (s, w) in acct_flags.items() if s and w and pk != fp_pk]
    s_r = [pk for pk, (s, w) in acct_flags.items() if s and not w]
    n_w = [pk for pk, (s, w) in acct_flags.items() if not s and w]
    n_r = [pk for pk, (s, w) in acct_flags.items() if not s and not w]
    all_accts = s_w + s_r + n_w + n_r
    idx = {pk: i for i, pk in enumerate(all_accts)}

    header = bytes([len(s_w) + len(s_r), len(s_r), len(n_r)])
    msg = bytearray()
    msg.extend(header)
    msg.extend(compact_u16(len(all_accts)))
    for pk in all_accts:
        msg.extend(pk)
    msg.extend(get_blockhash())
    msg.extend(compact_u16(len(instructions)))
    for prog_pk, metas, data in instructions:
        msg.append(idx[prog_pk])
        msg.extend(compact_u16(len(metas)))
        for pk, _, _ in metas:
            msg.append(idx[pk])
        msg.extend(compact_u16(len(data)))
        msg.extend(data)

    sigs = [signer_pks[pk].sign(bytes(msg)).signature for pk in (s_w + s_r)]
    tx = compact_u16(len(sigs)) + b"".join(sigs) + bytes(msg)
    tx_b64 = base64.b64encode(tx).decode()

    sim = rpc(
        "simulateTransaction",
        [tx_b64, {"encoding": "base64", "sigVerify": True, "commitment": "confirmed"}],
    )["value"]
    logs = sim.get("logs") or []
    ret_bytes = None
    if sim.get("returnData") and sim["returnData"].get("data"):
        ret_bytes = base64.b64decode(sim["returnData"]["data"][0])

    if sim.get("err") is not None:
        err = sim["err"]
        code = None
        if isinstance(err, dict) and "InstructionError" in err:
            ie = err["InstructionError"][1]
            if isinstance(ie, dict) and "Custom" in ie:
                code = ie["Custom"]
        return False, code, ret_bytes, logs

    sig = rpc("sendTransaction", [tx_b64, {"encoding": "base64", "skipPreflight": True}])
    for _ in range(60):
        st = rpc("getSignatureStatuses", [[sig], {"searchTransactionHistory": True}])["value"][0]
        if st is not None and st.get("confirmationStatus") in ("confirmed", "finalized"):
            if st.get("err") is None:
                return True, 0, ret_bytes, logs
            return False, -1, ret_bytes, logs
        time.sleep(0.1)
    return False, -2, ret_bytes, logs


def ret_u128(ret_bytes):
    if ret_bytes is None or len(ret_bytes) < 16:
        return None
    return int.from_bytes(ret_bytes[:16], "little", signed=False)


def ret_i64(ret_bytes):
    v = ret_u128(ret_bytes)
    if v is None:
        return None
    if v >= (1 << 127):
        v -= 1 << 128
    return v


def ret_borsh_bytes(ret_bytes):
    if ret_bytes is None or len(ret_bytes) < 4:
        return None
    n = int.from_bytes(ret_bytes[:4], "little", signed=False)
    if len(ret_bytes) < 4 + n:
        return None
    return ret_bytes[4:4 + n]


def ret_borsh_str(ret_bytes):
    b = ret_borsh_bytes(ret_bytes)
    if b is None:
        return None
    return b.decode("utf-8")


def create_program_account(payer_sk, new_sk, owner_pk, size=16384):
    lamports = rpc("getMinimumBalanceForRentExemption", [size])
    sys_prog = b"\x00" * 32
    data = struct.pack("<IQ", 0, lamports) + struct.pack("<Q", size) + owner_pk
    ok, code, _, logs = build_and_send_tx(
        [payer_sk, new_sk],
        [(sys_prog, [(pubkey_bytes(payer_sk), True, True), (pubkey_bytes(new_sk), True, True)], data)],
        fee_payer=payer_sk,
    )
    assert ok, f"CreateAccount failed: {code} {logs}"


def compile_ll_to_so(ll_path, out_dir, stem):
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


def compile_rs_to_so(rs_path, out_dir, stem):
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


def deploy_so(so_path, kp_path, payer_kp_path):
    subprocess.check_call([SOLANA_KEYGEN, "new", "--no-bip39-passphrase", "--force", "-o", kp_path], stdout=subprocess.DEVNULL)
    subprocess.check_call(
        [
            SOLANA_CLI, "program", "deploy",
            "--url", RPC_URL,
            "--keypair", payer_kp_path,
            "--program-id", kp_path,
            "--max-len", str(max(os.path.getsize(so_path) + 4096, 120000)),
            so_path,
        ],
        stdout=subprocess.DEVNULL,
    )
    return pubkey_bytes(load_keypair_sk(kp_path))


def load_discs(idl_path):
    d = json.load(open(idl_path))
    return {ix["name"]: i for i, ix in enumerate(d["instructions"])}


def run_supply_chain(label, prog_pk, discs, payer_sk, mgr_sk, car_sk, rec_sk, out_sk):
    state_sk = SigningKey.generate()
    create_program_account(payer_sk, state_sk, prog_pk, 16384)
    st_pk = pubkey_bytes(state_sk)
    mgr_pk = pubkey_bytes(mgr_sk)
    car_pk = pubkey_bytes(car_sk)
    rec_pk = pubkey_bytes(rec_sk)
    out_pk = pubkey_bytes(out_sk)

    WH, S1, S2, S3, SA, SB = 1, 11, 12, 13, 21, 22
    passed = 0
    failed = []

    def check(name, cond, detail=""):
        nonlocal passed
        if cond:
            passed += 1
        else:
            failed.append(f"{name}: {detail}")

    def call(signer_sk, disc_name, *args, writable=True):
        return build_and_send_tx(
            [payer_sk, signer_sk],
            [(prog_pk, [(st_pk, False, writable), (pubkey_bytes(signer_sk), True, False)], encode_ix(discs[disc_name], *args))],
            fee_payer=payer_sk,
        )

    # Action before init -> Custom(18)
    ok, code, _, _ = call(mgr_sk, "ping_warehouse", WH)
    check("uninit rejected (18)", not ok and code == 18, f"ok={ok} code={code}")

    # Zero manager init rejected -> Custom(17)
    ok, code, _, _ = call(mgr_sk, "init", WH, b"\x00" * 32, 6500)
    check("zero manager init rejected", not ok and code in (10, 17), f"ok={ok} code={code}")

    # Valid init
    ok, code, _, _ = call(mgr_sk, "init", WH, mgr_pk, 6500)
    check("init succeeds", ok, f"code={code}")

    # Double init rejected -> Custom(5)
    ok, code, _, _ = call(mgr_sk, "init", WH, mgr_pk, 6500)
    check("double init rejected (5)", not ok and code == 5, f"ok={ok} code={code}")

    # Views (Borsh u32 LE length + raw UTF-8/bytes on Solana)
    ok, _, ret, _ = call(mgr_sk, "shipment_count", WH, writable=False)
    check("initial shipment_count == 0", ok and ret_u128(ret) == 0, f"ok={ok} ret={ret_u128(ret)}")
    ok, _, ret, _ = call(mgr_sk, "warehouse_label", WH, writable=False)
    check("warehouse_label == ColdHub", ok and ret_borsh_str(ret) == "ColdHub", f"ok={ok} ret={ret_borsh_str(ret)!r}")
    ok, _, ret, _ = call(mgr_sk, "warehouse_tag", WH, writable=False)
    check("warehouse_tag == b'WH-01'", ok and ret_borsh_bytes(ret) == b"WH-01", f"ok={ok} ret={ret_borsh_bytes(ret)!r}")

    # Register shipment 1
    ok, code, ret, logs = call(mgr_sk, "register_shipment", WH, S1, 101, car_pk, rec_pk, 10, 500, 25000)
    check("register_shipment 1 returns 1", ok and ret_u128(ret) == 1, f"ok={ok} code={code} ret={ret_u128(ret)}")
    check("register_shipment logs event", any("ShipmentRegistered" in ln for ln in logs), f"logs={logs}")

    ok, _, ret, _ = call(mgr_sk, "shipment_count", WH, writable=False)
    check("shipment_count == 1", ok and ret_u128(ret) == 1, f"ret={ret_u128(ret)}")
    ok, _, ret, _ = call(mgr_sk, "shipment_status", S1, writable=False)
    check("shipment 1 status == 1", ok and ret_u128(ret) == 1, f"ret={ret_u128(ret)}")
    ok, _, ret, _ = call(mgr_sk, "shipment_value", S1, writable=False)
    check("shipment 1 value == 25000", ok and ret_u128(ret) == 25000, f"ret={ret_u128(ret)}")

    # Negative: zero batch_count
    ok, code, _, _ = call(mgr_sk, "register_shipment", WH, S2, 102, car_pk, rec_pk, 0, 500, 100)
    check("zero batch_count rejected", not ok and code == 10, f"ok={ok} code={code}")

    # Negative auth: outsider cannot log_checkpoint
    ok, code, _, _ = call(out_sk, "log_checkpoint", S1, 101, -5, 4500, 1000)
    check("log_checkpoint rejects non-carrier", not ok and code == 13, f"ok={ok} code={code}")

    # log_checkpoint false branch + negative i64 temp (-5)
    ok, code, ret, _ = call(car_sk, "log_checkpoint", S1, 101, -5, 4500, 1000)
    check("log_checkpoint normal humidity returns 1", ok and ret_u128(ret) == 1, f"ok={ok} code={code} ret={ret_u128(ret)}")
    ok, _, ret, _ = call(car_sk, "shipment_temp", S1, writable=False)
    check("shipment_temp == -5", ok and ret_i64(ret) == -5, f"ret={ret_i64(ret)}")

    # Negative auth: non-receiver cannot confirm_delivery
    ok, code, _, _ = call(car_sk, "confirm_delivery", S1, 101)
    check("confirm_delivery rejects non-receiver", not ok and code == 13, f"ok={ok} code={code}")

    # Confirm delivery
    ok, code, ret, _ = call(rec_sk, "confirm_delivery", S1, 101)
    check("confirm_delivery returns 2", ok and ret_u128(ret) == 2, f"ok={ok} code={code} ret={ret_u128(ret)}")

    # Shipment 2 high-humidity if branch -> status 3
    ok, _, _, _ = call(mgr_sk, "register_shipment", WH, S2, 102, car_pk, rec_pk, 5, 200, 10000)
    check("register_shipment 2 succeeds", ok)
    ok, _, ret, _ = call(car_sk, "log_checkpoint", S2, 102, 18, 9200, 2000)
    check("log_checkpoint high humidity returns 3", ok and ret_u128(ret) == 3, f"ok={ok} ret={ret_u128(ret)}")

    # Shipment 3: direct open_dispute action + auth check + event log
    ok, _, _, _ = call(mgr_sk, "register_shipment", WH, S3, 103, car_pk, rec_pk, 3, 150, 7500)
    check("register_shipment 3 succeeds", ok)
    ok, code, _, _ = call(car_sk, "open_dispute", S3, 103)
    check("open_dispute rejects non-receiver", not ok and code == 13, f"ok={ok} code={code}")
    ok, code, ret, logs = call(rec_sk, "open_dispute", S3, 103)
    check("open_dispute returns 3 with event", ok and ret_u128(ret) == 3 and any("DisputeOpened" in ln for ln in logs), f"ok={ok} code={code} ret={ret_u128(ret)} logs={logs}")

    # CustodySeal resource lifecycle: issue -> transfer -> retire + balance & auth checks
    ok, code, _, _ = call(mgr_sk, "issue_seal", WH, SA, 1000)
    check("issue_seal succeeds", ok, f"code={code}")
    ok, code, _, _ = call(out_sk, "issue_seal", WH, SA, 100)
    check("issue_seal rejects non-manager", not ok and code == 13, f"ok={ok} code={code}")
    ok, code, _, _ = call(out_sk, "transfer_seal", SA, SB, 100)
    check("transfer_seal rejects non-owner", not ok and code == 13, f"ok={ok} code={code}")
    ok, code, _, _ = call(mgr_sk, "transfer_seal", SA, SB, 400)
    check("transfer_seal succeeds", ok, f"code={code}")
    ok, _, ret, _ = call(mgr_sk, "seal_balance", SA, writable=False)
    check("seal A balance == 600", ok and ret_u128(ret) == 600, f"ret={ret_u128(ret)}")
    ok, _, ret, _ = call(mgr_sk, "seal_balance", SB, writable=False)
    check("seal B balance == 400", ok and ret_u128(ret) == 400, f"ret={ret_u128(ret)}")
    ok, code, _, _ = call(out_sk, "retire_seal", WH, SB, 50)
    check("retire_seal rejects non-manager", not ok and code == 13, f"ok={ok} code={code}")
    ok, code, _, _ = call(mgr_sk, "retire_seal", WH, SB, 100)
    check("retire_seal succeeds", ok, f"code={code}")
    ok, _, ret, _ = call(mgr_sk, "seal_balance", SB, writable=False)
    check("seal B balance == 300", ok and ret_u128(ret) == 300, f"ret={ret_u128(ret)}")

    # ping_warehouse by anyone (outsider)
    ok, _, ret, _ = call(out_sk, "ping_warehouse", WH)
    check("ping_warehouse returns 3", ok and ret_u128(ret) == 3, f"ret={ret_u128(ret)}")

    # Pause & auth & block
    ok, code, _, _ = call(out_sk, "set_paused", WH, 1)
    check("set_paused rejects non-manager", not ok and code == 13, f"ok={ok} code={code}")
    ok, _, _, _ = call(mgr_sk, "set_paused", WH, 1)
    check("set_paused(true) succeeds", ok)
    ok, code, _, _ = call(mgr_sk, "register_shipment", WH, S2, 103, car_pk, rec_pk, 1, 10, 10)
    check("register_shipment blocked when paused", not ok and code == 10, f"ok={ok} code={code}")
    ok, _, _, _ = call(mgr_sk, "set_paused", WH, 0)
    check("set_paused(false) succeeds", ok)

    return passed, failed


def run_insurance(label, prog_pk, discs, payer_sk, owner_sk, holder_sk, out_sk):
    state_sk = SigningKey.generate()
    create_program_account(payer_sk, state_sk, prog_pk, 16384)
    st_pk = pubkey_bytes(state_sk)
    holder_pk = pubkey_bytes(holder_sk)

    POOL, VA, VB = 1, 31, 32
    passed = 0
    failed = []

    def check(name, cond, detail=""):
        nonlocal passed
        if cond:
            passed += 1
        else:
            failed.append(f"{name}: {detail}")

    def call(signer_sk, disc_name, *args, writable=True):
        return build_and_send_tx(
            [payer_sk, signer_sk],
            [(prog_pk, [(st_pk, False, writable), (pubkey_bytes(signer_sk), True, False)], encode_ix(discs[disc_name], *args))],
            fee_payer=payer_sk,
        )

    ok, code, _, _ = call(owner_sk, "init", POOL, 60)
    check("init succeeds", ok, f"code={code}")

    # Borsh String/Bytes views on Solana
    ok, _, ret, _ = call(holder_sk, "get_pool_name", POOL, writable=False)
    check("get_pool_name == ZorkShield", ok and ret_borsh_str(ret) == "ZorkShield", f"ok={ok} ret={ret_borsh_str(ret)!r}")
    ok, _, ret, _ = call(holder_sk, "get_oracle_tag", POOL, writable=False)
    check("get_oracle_tag == b'WX-V2'", ok and ret_borsh_bytes(ret) == b"WX-V2", f"ok={ok} ret={ret_borsh_bytes(ret)!r}")

    # buy_policy 1 & 2 by holder
    ok, code, ret, logs = call(holder_sk, "buy_policy", POOL, 1, 1000, 50)
    check("buy_policy 1 returns 1000", ok and ret_u128(ret) == 1000, f"ok={ok} code={code} ret={ret_u128(ret)}")
    check("buy_policy logs event", any("PolicyPurchased" in ln for ln in logs))
    ok, _, ret, _ = call(holder_sk, "buy_policy", POOL, 2, 2000, 100)
    check("buy_policy 2 returns 2000", ok and ret_u128(ret) == 2000)

    # Nested Dict reads
    ok, _, ret, _ = call(holder_sk, "get_coverage", POOL, holder_pk, 1, writable=False)
    check("get_coverage(holder,1) == 1000", ok and ret_u128(ret) == 1000, f"ret={ret_u128(ret)}")
    ok, _, ret, _ = call(holder_sk, "get_coverage", POOL, holder_pk, 2, writable=False)
    check("get_coverage(holder,2) == 2000", ok and ret_u128(ret) == 2000, f"ret={ret_u128(ret)}")
    ok, _, ret, _ = call(holder_sk, "get_total_premiums", POOL, writable=False)
    check("get_total_premiums == 150", ok and ret_u128(ret) == 150, f"ret={ret_u128(ret)}")

    # Negative: non-owner cannot settle_claim
    ok, code, _, _ = call(holder_sk, "settle_claim", POOL, holder_pk, 1, 5)
    check("settle_claim rejects non-owner", not ok and code == 13, f"ok={ok} code={code}")

    # Settle claim 1 partial (severity 5 -> 500)
    ok, code, ret, _ = call(owner_sk, "settle_claim", POOL, holder_pk, 1, 5)
    check("settle_claim 1 partial returns 500", ok and ret_u128(ret) == 500, f"ok={ok} code={code} ret={ret_u128(ret)}")
    ok, _, ret, _ = call(holder_sk, "get_claim_paid", POOL, holder_pk, 1, writable=False)
    check("get_claim_paid(holder,1) == 500", ok and ret_u128(ret) == 500, f"ret={ret_u128(ret)}")

    # Settle claim 2 full (severity 9 -> 2000)
    ok, code, ret, _ = call(owner_sk, "settle_claim", POOL, holder_pk, 2, 9)
    check("settle_claim 2 full returns 2000", ok and ret_u128(ret) == 2000, f"ok={ok} code={code} ret={ret_u128(ret)}")
    ok, _, ret, _ = call(holder_sk, "get_claim_paid", POOL, holder_pk, 2, writable=False)
    check("get_claim_paid(holder,2) == 2000", ok and ret_u128(ret) == 2000, f"ret={ret_u128(ret)}")

    # Automated run_oracle_check by anyone (outsider)
    ok, code, ret, _ = call(out_sk, "run_oracle_check", POOL, 1700000000)
    check("run_oracle_check succeeds", ok and ret_u128(ret) == 3, f"ok={ok} code={code} ret={ret_u128(ret)}")

    # RiskToken resource lifecycle
    ok, code, _, _ = call(owner_sk, "mint_collateral", POOL, VA, 5000)
    check("mint_collateral succeeds", ok, f"code={code}")
    ok, code, _, _ = call(out_sk, "mint_collateral", POOL, VA, 100)
    check("mint_collateral rejects non-owner", not ok and code == 13)
    ok, code, _, _ = call(out_sk, "transfer_collateral", VA, VB, 100)
    check("transfer_collateral rejects non-owner", not ok and code == 13)
    ok, code, _, _ = call(owner_sk, "transfer_collateral", VA, VB, 1500)
    check("transfer_collateral succeeds", ok, f"code={code}")
    ok, _, ret, _ = call(owner_sk, "risk_balance", VA, writable=False)
    check("risk A balance == 3500", ok and ret_u128(ret) == 3500, f"ret={ret_u128(ret)}")
    ok, _, ret, _ = call(owner_sk, "risk_balance", VB, writable=False)
    check("risk B balance == 1500", ok and ret_u128(ret) == 1500, f"ret={ret_u128(ret)}")
    ok, code, _, _ = call(out_sk, "burn_collateral", POOL, VB, 100)
    check("burn_collateral rejects non-owner", not ok and code == 13)
    ok, code, _, _ = call(owner_sk, "burn_collateral", POOL, VB, 500)
    check("burn_collateral succeeds", ok, f"code={code}")
    ok, _, ret, _ = call(owner_sk, "risk_balance", VB, writable=False)
    check("risk B balance == 1000", ok and ret_u128(ret) == 1000, f"ret={ret_u128(ret)}")

    # Pause & auth & block
    ok, code, _, _ = call(out_sk, "set_pool_active", POOL, 0)
    check("set_pool_active rejects non-owner", not ok and code == 13)
    ok, _, _, _ = call(owner_sk, "set_pool_active", POOL, 0)
    check("set_pool_active(false) succeeds", ok)
    ok, code, _, _ = call(holder_sk, "buy_policy", POOL, 3, 500, 10)
    check("buy_policy blocked when inactive", not ok and code == 10)
    ok, _, _, _ = call(owner_sk, "set_pool_active", POOL, 1)
    check("set_pool_active(true) succeeds", ok)

    return passed, failed


def run_lending(label, prog_pk, discs, payer_sk, owner_sk, liq_sk, bor_sk, out_sk):
    state_sk = SigningKey.generate()
    create_program_account(payer_sk, state_sk, prog_pk, 16384)
    st_pk = pubkey_bytes(state_sk)
    liq_pk = pubkey_bytes(liq_sk)
    bor_pk = pubkey_bytes(bor_sk)

    CFG, V1, V2, NA, NB = 1, 41, 42, 51, 52
    passed = 0
    failed = []

    def check(name, cond, detail=""):
        nonlocal passed
        if cond:
            passed += 1
        else:
            failed.append(f"{name}: {detail}")

    def call(signer_sk, disc_name, *args, writable=True):
        return build_and_send_tx(
            [payer_sk, signer_sk],
            [(prog_pk, [(st_pk, False, writable), (pubkey_bytes(signer_sk), True, False)], encode_ix(discs[disc_name], *args))],
            fee_payer=payer_sk,
        )

    # Zero liquidator rejected
    ok, code, _, _ = call(owner_sk, "init", CFG, b"\x00" * 32, 30, 300)
    check("init rejects zero liquidator", not ok and code in (10, 17))

    ok, code, _, _ = call(owner_sk, "init", CFG, liq_pk, 30, 300)
    check("init succeeds", ok, f"code={code}")

    # Borsh String/Bytes views on Solana
    ok, _, ret, _ = call(bor_sk, "get_market_name", CFG, writable=False)
    check("get_market_name == ZorkLend", ok and ret_borsh_str(ret) == "ZorkLend", f"ok={ok} ret={ret_borsh_str(ret)!r}")
    ok, _, ret, _ = call(bor_sk, "get_market_tag", CFG, writable=False)
    check("get_market_tag == b'ZL-USD'", ok and ret_borsh_bytes(ret) == b"ZL-USD", f"ok={ok} ret={ret_borsh_bytes(ret)!r}")

    # Open vault
    ok, code, ret, logs = call(bor_sk, "open_vault", CFG, V1, 1, 2)
    check("open_vault returns 2", ok and ret_u128(ret) == 2, f"ok={ok} code={code} ret={ret_u128(ret)}")
    check("open_vault logs event", any("VaultOpened" in ln for ln in logs))

    # Non-borrower cannot post collateral
    ok, code, _, _ = call(out_sk, "post_collateral", CFG, V1, 1, 1000)
    check("post_collateral rejects non-borrower", not ok and code == 13)

    # Post collateral 1000
    ok, code, ret, _ = call(bor_sk, "post_collateral", CFG, V1, 1, 1000)
    check("post_collateral returns 1000", ok and ret_u128(ret) == 1000, f"ok={ok} code={code} ret={ret_u128(ret)}")
    ok, _, ret, _ = call(bor_sk, "get_collateral", CFG, bor_pk, 1, writable=False)
    check("get_collateral == 1000", ok and ret_u128(ret) == 1000, f"ret={ret_u128(ret)}")

    # Negative: borrow > collateral rejected
    ok, code, _, _ = call(bor_sk, "borrow", CFG, V1, 1, 1500)
    check("borrow rejects amount > collateral", not ok and code == 10, f"ok={ok} code={code}")

    # Borrow 600
    ok, code, ret, _ = call(bor_sk, "borrow", CFG, V1, 1, 600)
    check("borrow returns 600", ok and ret_u128(ret) == 600, f"ok={ok} code={code} ret={ret_u128(ret)}")
    ok, _, ret, _ = call(bor_sk, "get_debt", CFG, bor_pk, 1, writable=False)
    check("get_debt == 600", ok and ret_u128(ret) == 600, f"ret={ret_u128(ret)}")

    # Negative: repay > principal rejected
    ok, code, _, _ = call(bor_sk, "repay", CFG, V1, 1, 900)
    check("repay rejects amount > principal", not ok and code == 10, f"ok={ok} code={code}")

    # Repay 200 -> 400
    ok, code, ret, _ = call(bor_sk, "repay", CFG, V1, 1, 200)
    check("repay returns 400", ok and ret_u128(ret) == 400, f"ok={ok} code={code} ret={ret_u128(ret)}")

    # Non-liquidator cannot liquidate
    ok, code, _, _ = call(out_sk, "liquidate", CFG, V1, 1)
    check("liquidate rejects non-liquidator", not ok and code == 13)

    # Liquidator liquidates vault 1 (collateral > principal) -> seized 400, total_debt 0
    ok, code, ret, _ = call(liq_sk, "liquidate", CFG, V1, 1)
    check("liquidate returns 400", ok and ret_u128(ret) == 400, f"ok={ok} code={code} ret={ret_u128(ret)}")
    ok, _, ret, _ = call(bor_sk, "get_total_debt", CFG, writable=False)
    check("get_total_debt == 0", ok and ret_u128(ret) == 0, f"ret={ret_u128(ret)}")

    # Vault 2: test liquidate else branch (collateral <= principal)
    ok, _, _, _ = call(bor_sk, "open_vault", CFG, V2, 2, 1)
    ok, _, _, _ = call(bor_sk, "post_collateral", CFG, V2, 2, 500)
    ok, _, _, _ = call(bor_sk, "borrow", CFG, V2, 2, 500)
    ok, code, ret, _ = call(liq_sk, "liquidate", CFG, V2, 2)
    check("liquidate collateral<=principal returns 500", ok and ret_u128(ret) == 500, f"ok={ok} code={code} ret={ret_u128(ret)}")
    ok, _, ret, _ = call(bor_sk, "get_total_debt", CFG, writable=False)
    check("get_total_debt == 0 after vault 2 liquidate", ok and ret_u128(ret) == 0, f"ret={ret_u128(ret)}")

    # Automated accrue_interest by anyone
    ok, code, ret, _ = call(out_sk, "accrue_interest", CFG, 1700000100)
    check("accrue_interest returns 1", ok and ret_u128(ret) == 1, f"ok={ok} code={code} ret={ret_u128(ret)}")

    # CollateralNote lifecycle + auth
    ok, code, _, _ = call(owner_sk, "mint_note", CFG, NA, 900)
    check("mint_note succeeds", ok, f"code={code}")
    ok, code, _, _ = call(out_sk, "mint_note", CFG, NA, 10)
    check("mint_note rejects non-owner", not ok and code == 13)
    ok, code, _, _ = call(out_sk, "transfer_note", NA, NB, 50)
    check("transfer_note rejects non-owner", not ok and code == 13)
    ok, code, _, _ = call(owner_sk, "transfer_note", NA, NB, 300)
    check("transfer_note succeeds", ok, f"code={code}")
    ok, _, ret, _ = call(owner_sk, "note_balance", NA, writable=False)
    check("note A balance == 600", ok and ret_u128(ret) == 600, f"ret={ret_u128(ret)}")
    ok, _, ret, _ = call(owner_sk, "note_balance", NB, writable=False)
    check("note B balance == 300", ok and ret_u128(ret) == 300, f"ret={ret_u128(ret)}")
    ok, code, _, _ = call(out_sk, "burn_note", CFG, NB, 50)
    check("burn_note rejects non-owner", not ok and code == 13)
    ok, code, _, _ = call(owner_sk, "burn_note", CFG, NB, 100)
    check("burn_note succeeds", ok, f"code={code}")
    ok, _, ret, _ = call(owner_sk, "note_balance", NB, writable=False)
    check("note B balance == 200", ok and ret_u128(ret) == 200, f"ret={ret_u128(ret)}")

    # Pause & auth & block
    ok, code, _, _ = call(out_sk, "set_active", CFG, 0)
    check("set_active rejects non-owner", not ok and code == 13)
    ok, _, _, _ = call(owner_sk, "set_active", CFG, 0)
    check("set_active(false) succeeds", ok)
    ok, code, _, _ = call(bor_sk, "open_vault", CFG, V1, 2, 1)
    check("open_vault blocked when paused", not ok and code == 10)
    ok, _, _, _ = call(owner_sk, "set_active", CFG, 1)
    check("set_active(true) succeeds", ok)

    return passed, failed


def main():
    work_dir = tempfile.mkdtemp(prefix="zork_suites_sol_")
    ledger_dir = os.path.join(work_dir, "ledger")
    payer_kp = os.path.join(work_dir, "payer.json")
    subprocess.check_call([SOLANA_KEYGEN, "new", "--no-bip39-passphrase", "--force", "-o", payer_kp], stdout=subprocess.DEVNULL)

    val = subprocess.Popen(
        [
            SOLANA_VALIDATOR,
            "--ledger", ledger_dir,
            "--rpc-port", str(RPC_PORT),
            "--faucet-port", str(FAUCET_PORT),
            "--mint", subprocess.check_output([SOLANA_KEYGEN, "pubkey", payer_kp], text=True).strip(),
            "--reset",
            "--quiet",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        for _ in range(80):
            try:
                if rpc("getHealth") == "ok":
                    break
            except Exception:
                time.sleep(0.25)
        else:
            raise RuntimeError("solana-test-validator failed to start")

        payer_sk = load_keypair_sk(payer_kp)
        actor1 = SigningKey.generate()
        actor2 = SigningKey.generate()
        actor3 = SigningKey.generate()
        actor4 = SigningKey.generate()

        suites = [
            ("SupplyChainLedger", "examples/supply_chain_suite/supply_chain.zork", "supplychainledger", run_supply_chain),
            ("ParametricInsurance", "examples/insurance_suite/insurance.zork", "parametricinsurance", run_insurance),
            ("CrossChainLending", "examples/lending_suite/lending.zork", "crosschainlending", run_lending),
        ]

        total_passed = 0
        total_failed = 0

        for name, rel_src, stem, runner in suites:
            src = os.path.join(ROOT, rel_src)
            out_dir = os.path.join(work_dir, stem)
            subprocess.check_call([ZORKC, "build", src, "--target", "solana", "--emit-sbf", "-o", out_dir])
            discs = load_discs(os.path.join(out_dir, f"{stem}.idl.json"))
            ll_so = os.path.join(out_dir, f"{stem}.so")
            nm_out = subprocess.check_output([LLVM_NM, "-u", ll_so], text=True)
            undef = {ln.split()[-1] for ln in nm_out.splitlines() if ln.strip()}
            assert not undef, f"{stem}.so (SBPF v3) has unexpected undefined symbols: {undef}"
            rs_so = compile_rs_to_so(os.path.join(out_dir, f"{stem}.rs"), out_dir, stem)

            for kind, so_path in [(".ll SBPF v3", ll_so), (".rs SBF", rs_so)]:
                kp = os.path.join(work_dir, f"{stem}_{kind.replace(' ', '_').replace('.', '')}.json")
                prog_pk = deploy_so(so_path, kp, payer_kp)
                if name == "ParametricInsurance":
                    p, f = runner(f"{name} ({kind})", prog_pk, discs, payer_sk, actor1, actor2, actor3)
                else:
                    p, f = runner(f"{name} ({kind})", prog_pk, discs, payer_sk, actor1, actor2, actor3, actor4)
                total_passed += p
                total_failed += len(f)
                status = "PASS" if not f else "FAIL"
                print(f"[{status}] {name} ({kind}): {p} passed, {len(f)} failed")
                for err in f:
                    print(f"    - {err}")

        print(f"TOTAL Solana live: {total_passed} passed, {total_failed} failed")
        if total_failed:
            sys.exit(1)
    finally:
        val.terminate()
        try:
            val.wait(timeout=5)
        except Exception:
            val.kill()
        shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
