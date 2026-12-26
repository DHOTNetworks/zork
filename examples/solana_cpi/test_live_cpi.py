#!/usr/bin/env python3
"""
Live Solana (Agave 4.4.2) verification suite for multi-contract CPI & PDA validation:
  - VotingToken (standalone custom Zork token program)
  - CpiDao (standalone Zork DAO with PDA seed ["dao_state"] + real sol_invoke_signed_c CPI)

Tests BOTH:
  1) Standalone LLVM IR (.ll -> SBPF v3 .so)
  2) Zero-dependency no_std Rust SBF crate (.rs -> cargo-build-sbf .so)

Checks:
  - 0 undefined symbols (llvm-nm -u) on both .so artifacts
  - PDA mismatch rejected with Custom(19)
  - Spoofed/wrong-owner callee account rejected with Custom(8)
  - Real CpiDao -> VotingToken CPI mint (distribute_votes) persists state in VotingToken account
  - Real CpiDao -> VotingToken CPI transfer (transfer_via_cpi) updates both balances cross-program
"""

import base64
import hashlib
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

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
HOME = os.path.expanduser("~")
SOLANA_BIN = os.path.join(HOME, ".local", "share", "solana", "install", "active_release", "bin")
SOLANA_CLI = os.path.join(SOLANA_BIN, "solana")
SOLANA_KEYGEN = os.path.join(SOLANA_BIN, "solana-keygen")
SOLANA_VALIDATOR = os.path.join(SOLANA_BIN, "solana-test-validator")
CARGO_BUILD_SBF = os.path.join(SOLANA_BIN, "cargo-build-sbf")
LLVM_NM = "/opt/homebrew/opt/llvm@20/bin/llvm-nm"

RPC_PORT = 18895
FAUCET_PORT = 19905
RPC_URL = f"http://127.0.0.1:{RPC_PORT}"

B58_ALPHABET = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
B58_MAP = {c: i for i, c in enumerate(B58_ALPHABET)}
SYSTEM_PROGRAM_ID = b"\x00" * 32
SPL_TOKEN_PROGRAM_ID = bytes([
    6, 221, 246, 225, 215, 101, 161, 147, 217, 203, 225, 70, 206, 235, 121, 172,
    28, 180, 133, 237, 95, 91, 55, 145, 58, 140, 245, 133, 126, 255, 0, 169,
])
SYSVAR_RENT_ID = bytes([
    6, 167, 213, 23, 25, 44, 92, 81, 33, 140, 201, 76, 61, 74, 241, 127,
    88, 218, 238, 8, 155, 161, 253, 68, 227, 219, 217, 138, 0, 0, 0, 0,
])


def get_account_data(pubkey: bytes) -> bytes:
    res = rpc("getAccountInfo", [b58encode(pubkey), {"encoding": "base64", "commitment": "confirmed"}])
    assert res["value"] is not None, f"Account not found: {b58encode(pubkey)}"
    return base64.b64decode(res["value"]["data"][0])


def create_spl_token_account(payer: SigningKey, acct_sk: SigningKey, mint_pk: bytes, owner_pk: bytes):
    min_rent = rpc("getMinimumBalanceForRentExemption", [165])
    create_ix = struct.pack("<IQQ", 0, min_rent, 165) + SPL_TOKEN_PROGRAM_ID
    init_ix = bytes([1]) # InitializeAccount (legacy v1)
    ok, err, _, logs = send_tx(
        payer,
        [
            (SYSTEM_PROGRAM_ID, [(pubkey_bytes(payer), True, True), (pubkey_bytes(acct_sk), True, True)], create_ix),
            (
                SPL_TOKEN_PROGRAM_ID,
                [
                    (pubkey_bytes(acct_sk), False, True),
                    (mint_pk, False, False),
                    (owner_pk, False, False),
                    (SYSVAR_RENT_ID, False, False),
                ],
                init_ix,
            ),
        ],
        extra_signers=[acct_sk],
    )
    assert ok, f"create_spl_token_account failed: {err}\nlogs={logs}"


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


def compact_u16(n: int) -> bytes:
    out = bytearray()
    while True:
        elem = n & 0x7F
        n >>= 7
        if n == 0:
            out.append(elem)
            return bytes(out)
        out.append(elem | 0x80)


def u128_le(v: int) -> bytes:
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


_ED25519_P = (1 << 255) - 19
_ED25519_D = (-121665 * pow(121666, _ED25519_P - 2, _ED25519_P)) % _ED25519_P


def _ed25519_is_on_curve(point: bytes) -> bool:
    """Exact match to Solana's curve25519_dalek CompressedEdwardsY::decompress().is_some()."""
    if len(point) != 32:
        return False
    y = int.from_bytes(point, "little") & ((1 << 255) - 1)
    if y >= _ED25519_P:
        return False
    y2 = (y * y) % _ED25519_P
    num = (y2 - 1) % _ED25519_P
    den = (_ED25519_D * y2 + 1) % _ED25519_P
    x2 = (num * pow(den, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
    if x2 == 0:
        # Only valid if sign bit is 0
        return (point[31] & 0x80) == 0
    # Euler's criterion: x2 is a quadratic residue mod P iff x2^((P-1)/2) == 1
    return pow(x2, (_ED25519_P - 1) // 2, _ED25519_P) == 1


def find_program_address(seeds: list[bytes], program_id: bytes) -> tuple[bytes, int]:
    for bump in range(255, -1, -1):
        h = hashlib.sha256()
        for s in seeds:
            h.update(s)
        h.update(bytes([bump]))
        h.update(program_id)
        h.update(b"ProgramDerivedAddress")
        digest = h.digest()
        if not _ed25519_is_on_curve(digest):
            return digest, bump
    raise RuntimeError("Could not find PDA")


def pubkey_bytes(sk: SigningKey) -> bytes:
    return bytes(sk.verify_key)


def load_keypair(path: str) -> SigningKey:
    with open(path) as f:
        arr = json.load(f)
    return SigningKey(bytes(arr[:32]))


def rpc(method: str, params=None):
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []}).encode()
    req = urllib.request.Request(RPC_URL, data=payload, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.loads(resp.read().decode())
    if "error" in data:
        raise RuntimeError(f"RPC {method} error: {data['error']}")
    return data["result"]


def wait_ready():
    for _ in range(90):
        try:
            if rpc("getHealth") == "ok":
                return
        except Exception:
            pass
        time.sleep(0.5)
    raise RuntimeError("solana-test-validator did not become ready")


def get_blockhash() -> bytes:
    bh_b58 = rpc("getLatestBlockhash", [{"commitment": "confirmed"}])["value"]["blockhash"]
    n = 0
    for ch in bh_b58.encode():
        n = n * 58 + B58_MAP[ch]
    b = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(bh_b58) - len(bh_b58.lstrip("1"))
    return b"\x00" * pad + b


def send_tx(payer: SigningKey, instructions: list[tuple[bytes, list[tuple[bytes, bool, bool]], bytes]], extra_signers=None):
    extra_signers = extra_signers or []
    signer_map = {pubkey_bytes(payer): payer}
    for s in extra_signers:
        signer_map[pubkey_bytes(s)] = s

    # Collect account metadata across all instructions
    payer_pk = pubkey_bytes(payer)
    acct_flags: dict[bytes, tuple[bool, bool]] = {payer_pk: (True, True)}
    for prog_id, metas, _ in instructions:
        for pk, is_signer, is_writable in metas:
            prev_s, prev_w = acct_flags.get(pk, (False, False))
            acct_flags[pk] = (prev_s or is_signer, prev_w or is_writable)
        if prog_id not in acct_flags:
            acct_flags[prog_id] = (False, False)

    signed_w = [payer_pk] + [k for k, (s, w) in acct_flags.items() if k != payer_pk and s and w]
    signed_ro = [k for k, (s, w) in acct_flags.items() if k != payer_pk and s and not w]
    unsigned_w = [k for k, (s, w) in acct_flags.items() if k != payer_pk and not s and w]
    unsigned_ro = [k for k, (s, w) in acct_flags.items() if k != payer_pk and not s and not w]

    keys = signed_w + signed_ro + unsigned_w + unsigned_ro
    key_idx = {k: i for i, k in enumerate(keys)}
    n_req = len(signed_w) + len(signed_ro)
    n_ro_signed = len(signed_ro)
    n_ro_unsigned = len(unsigned_ro)

    msg = bytearray()
    msg += bytes([n_req, n_ro_signed, n_ro_unsigned])
    msg += compact_u16(len(keys))
    for k in keys:
        msg += k
    msg += get_blockhash()
    msg += compact_u16(len(instructions))
    for prog_id, metas, data in instructions:
        msg += bytes([key_idx[prog_id]])
        msg += compact_u16(len(metas))
        msg += bytes([key_idx[pk] for pk, _, _ in metas])
        msg += compact_u16(len(data))
        msg += data

    sigs = [signer_map[k].sign(bytes(msg)).signature for k in keys[:n_req]]
    tx = bytearray()
    tx += compact_u16(len(sigs))
    for s in sigs:
        tx += s
    tx += msg

    b64 = base64.b64encode(bytes(tx)).decode()
    sim = rpc("simulateTransaction", [b64, {"encoding": "base64", "sigVerify": True, "commitment": "confirmed"}])
    if sim["value"]["err"] is not None:
        return False, sim["value"]["err"], sim["value"].get("returnData"), sim["value"].get("logs", [])

    sig = rpc("sendTransaction", [b64, {"encoding": "base64", "skipPreflight": True}])
    for _ in range(80):
        st = rpc("getSignatureStatuses", [[sig], {"searchTransactionHistory": True}])["value"][0]
        if st is not None:
            if st.get("err") is not None:
                return False, st["err"], None, []
            if st.get("confirmationStatus") in ("confirmed", "finalized"):
                return True, None, sim["value"].get("returnData"), sim["value"].get("logs", [])
        time.sleep(0.2)
    raise RuntimeError(f"Transaction timed out: {sig}")


def create_program_owned_account(payer: SigningKey, acct_sk: SigningKey, owner_prog_id: bytes, space: int):
    min_rent = rpc("getMinimumBalanceForRentExemption", [space])
    ix_data = struct.pack("<IQQ", 0, min_rent, space) + owner_prog_id
    ok, err, _, logs = send_tx(
        payer,
        [(SYSTEM_PROGRAM_ID, [(pubkey_bytes(payer), True, True), (pubkey_bytes(acct_sk), True, True)], ix_data)],
        extra_signers=[acct_sk],
    )
    assert ok, f"create_account failed: {err}\nlogs={logs}"


def decode_ret_u128(ret_data) -> int:
    assert ret_data is not None, "Expected return data"
    raw = base64.b64decode(ret_data["data"][0])
    return int.from_bytes(raw[:16], "little")


def is_custom_err(err, code: int) -> bool:
    if not isinstance(err, dict):
        return False
    ix_err = err.get("InstructionError")
    if isinstance(ix_err, list) and len(ix_err) == 2 and isinstance(ix_err[1], dict):
        return ix_err[1].get("Custom") == code
    return False


def check_no_undef_symbols(so_path: str):
    out = subprocess.check_output([LLVM_NM, "-u", so_path], text=True)
    undefs = [ln.strip() for ln in out.splitlines() if ln.strip()]
    assert not undefs, f"Unexpected undefined symbols in {so_path}: {undefs}"


def build_rust_sbf(rs_path: str, crate_name: str, work_dir: str) -> str:
    crate_dir = os.path.join(work_dir, f"{crate_name}_crate")
    src_dir = os.path.join(crate_dir, "src")
    os.makedirs(src_dir, exist_ok=True)
    shutil.copy2(rs_path, os.path.join(src_dir, "lib.rs"))
    with open(os.path.join(crate_dir, "Cargo.toml"), "w") as f:
        f.write(
            f'[package]\nname = "{crate_name}_sbf"\nversion = "0.1.0"\nedition = "2021"\n\n'
            '[lib]\ncrate-type = ["cdylib"]\n\n'
            '[profile.release]\nopt-level = "s"\noverflow-checks = false\n'
        )
    subprocess.run([CARGO_BUILD_SBF], cwd=crate_dir, check=True, stdout=subprocess.DEVNULL)
    so = os.path.join(crate_dir, "target", "deploy", f"{crate_name}_sbf.so")
    assert os.path.exists(so), f"Missing {so}"
    return so


def deploy_program(so_path: str, keypair_path: str, payer_path: str) -> bytes:
    subprocess.run(
        [
            SOLANA_CLI,
            "--url",
            RPC_URL,
            "--keypair",
            payer_path,
            "program",
            "deploy",
            so_path,
            "--program-id",
            keypair_path,
            "--use-rpc",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    return pubkey_bytes(load_keypair(keypair_path))


def write_pda_account_json(path: str, pubkey: bytes, owner_prog_id: bytes, space: int = 8192):
    obj = {
        "pubkey": b58encode(pubkey),
        "account": {
            "lamports": 100_000_000,
            "data": [base64.b64encode(b"\x00" * space).decode(), "base64"],
            "owner": b58encode(owner_prog_id),
            "executable": False,
            "rentEpoch": 0,
            "space": space,
        },
    }
    with open(path, "w") as f:
        json.dump(obj, f)


def run_suite_for_mode(mode: str, vt_so: str, dao_so: str, spl_so: str, vt_kp: str, dao_kp: str, spl_kp: str, work_dir: str):
    vt_id = pubkey_bytes(load_keypair(vt_kp))
    dao_id = pubkey_bytes(load_keypair(dao_kp))
    spl_id = pubkey_bytes(load_keypair(spl_kp))
    dao_pda, _bump = find_program_address([b"dao_state"], dao_id)
    bridge_pda, _bridge_bump = find_program_address([b"bridge"], spl_id)

    ledger_dir = os.path.join(work_dir, f"ledger_{mode}")
    pda_json = os.path.join(work_dir, f"pda_{mode}.json")
    bridge_pda_json = os.path.join(work_dir, f"bridge_pda_{mode}.json")
    write_pda_account_json(pda_json, dao_pda, dao_id, 8192)
    write_pda_account_json(bridge_pda_json, bridge_pda, spl_id, 8192)

    val_proc = subprocess.Popen(
        [
            SOLANA_VALIDATOR,
            "--reset",
            "--ledger",
            ledger_dir,
            "--rpc-port",
            str(RPC_PORT),
            "--faucet-port",
            str(FAUCET_PORT),
            "--account",
            b58encode(dao_pda),
            pda_json,
            "--account",
            b58encode(bridge_pda),
            bridge_pda_json,
            "--quiet",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        wait_ready()
        payer_path = os.path.join(HOME, ".config", "solana", "id.json")
        payer = load_keypair(payer_path)
        rpc("requestAirdrop", [b58encode(pubkey_bytes(payer)), 10_000_000_000])
        time.sleep(1.0)

        deployed_vt = deploy_program(vt_so, vt_kp, payer_path)
        deployed_dao = deploy_program(dao_so, dao_kp, payer_path)
        deployed_spl = deploy_program(spl_so, spl_kp, payer_path)
        assert deployed_vt == vt_id
        assert deployed_dao == dao_id
        assert deployed_spl == spl_id

        # Create VotingToken state account (owned by VotingToken)
        vt_state = SigningKey.generate()
        create_program_owned_account(payer, vt_state, vt_id, 8192)

        # Create a non-PDA account owned by CpiDao (for PDA mismatch check)
        bad_dao_state = SigningKey.generate()
        create_program_owned_account(payer, bad_dao_state, dao_id, 8192)

        # Create a spoofed account NOT owned by VotingToken (owned by bad/system)
        spoof_state = SigningKey.generate()
        create_program_owned_account(payer, spoof_state, dao_id, 8192)

        passed = 0
        failed = 0

        def check(name: str, cond: bool, detail: str = ""):
            nonlocal passed, failed
            if cond:
                passed += 1
            else:
                failed += 1
                print(f"  [FAIL] {mode}: {name} -- {detail}")

        # 1. Init VotingToken (disc 4, 1 arg: s_id=0)
        ok, err, _, logs = send_tx(
            payer,
            [(vt_id, [(pubkey_bytes(vt_state), False, True), (pubkey_bytes(payer), True, False)], bytes([4]) + u128_le(0))],
        )
        check("VotingToken.init", ok, f"err={err} logs={logs}")

        # 2. CpiDao.init with WRONG (non-PDA) account -> MUST reject Custom(19)
        ok, err, _, logs = send_tx(
            payer,
            [(dao_id, [(pubkey_bytes(bad_dao_state), False, True), (pubkey_bytes(payer), True, False)], bytes([4]) + u128_le(0))],
        )
        check("CpiDao.init rejects non-PDA (Custom(19))", (not ok) and is_custom_err(err, 19), f"ok={ok} err={err} logs={logs}")

        # 3. CpiDao.init with REAL PDA account -> MUST succeed
        ok, err, _, logs = send_tx(
            payer,
            [(dao_id, [(dao_pda, False, True), (pubkey_bytes(payer), True, False)], bytes([4]) + u128_le(0))],
        )
        check("CpiDao.init accepts valid PDA", ok, f"err={err} logs={logs}")

        # 4. Spoofed/wrong-owner callee account check -> MUST reject Custom(8)
        ok, err, _, logs = send_tx(
            payer,
            [(
                dao_id,
                [
                    (dao_pda, False, True),
                    (vt_id, False, False),
                    (pubkey_bytes(spoof_state), False, True),
                    (pubkey_bytes(payer), True, False),
                ],
                bytes([2]) + u128_le(0),
            )],
        )
        check("CpiDao.check_token_owner rejects spoofed owner (Custom(8))", (not ok) and is_custom_err(err, 8), f"ok={ok} err={err} logs={logs}")

        alice = pubkey_bytes(SigningKey.generate())
        bob = pubkey_bytes(SigningKey.generate())

        # 5. Real CPI: CpiDao.distribute_votes -> VotingToken.mint_to(alice, 500)
        ok, err, _, logs = send_tx(
            payer,
            [(
                dao_id,
                [
                    (dao_pda, False, True),
                    (vt_id, False, False),
                    (pubkey_bytes(vt_state), False, True),
                    (pubkey_bytes(payer), True, False),
                ],
                bytes([0]) + u128_le(0) + alice + u128_le(500),
            )],
        )
        check("CpiDao.distribute_votes -> VotingToken.mint_to CPI", ok, f"err={err} logs={logs}")

        # 6. Verify CpiDao.distributed == 500
        ok, err, ret, logs = send_tx(
            payer,
            [(dao_id, [(dao_pda, False, False)], bytes([3]) + u128_le(0))],
        )
        check("CpiDao.distributed == 500", ok and decode_ret_u128(ret) == 500, f"ok={ok} err={err} ret={ret}")

        # 7. Verify VotingToken.supply == 500 (persisted cross-program!)
        ok, err, ret, logs = send_tx(
            payer,
            [(vt_id, [(pubkey_bytes(vt_state), False, False)], bytes([3]) + u128_le(0))],
        )
        check("VotingToken.supply == 500 (cross-program state)", ok and decode_ret_u128(ret) == 500, f"ok={ok} err={err} ret={ret}")

        # 8. Verify VotingToken.balance_of(alice) == 500
        ok, err, ret, logs = send_tx(
            payer,
            [(vt_id, [(pubkey_bytes(vt_state), False, False)], bytes([2]) + u128_le(0) + alice)],
        )
        check("VotingToken.balance_of(alice) == 500", ok and decode_ret_u128(ret) == 500, f"ok={ok} err={err} ret={ret}")

        # 9. Real CPI: CpiDao.transfer_via_cpi -> VotingToken.transfer_votes(alice, bob, 200)
        ok, err, _, logs = send_tx(
            payer,
            [(
                dao_id,
                [
                    (dao_pda, False, True),
                    (vt_id, False, False),
                    (pubkey_bytes(vt_state), False, True),
                    (pubkey_bytes(payer), True, False),
                ],
                bytes([1]) + u128_le(0) + alice + bob + u128_le(200),
            )],
        )
        check("CpiDao.transfer_via_cpi -> VotingToken.transfer_votes CPI", ok, f"err={err} logs={logs}")

        # 10. Verify VotingToken.balance_of(alice) == 300 & bob == 200
        ok_a, err_a, ret_a, _ = send_tx(
            payer,
            [(vt_id, [(pubkey_bytes(vt_state), False, False)], bytes([2]) + u128_le(0) + alice)],
        )
        ok_b, err_b, ret_b, _ = send_tx(
            payer,
            [(vt_id, [(pubkey_bytes(vt_state), False, False)], bytes([2]) + u128_le(0) + bob)],
        )
        check("VotingToken.balance_of(alice) == 300", ok_a and decode_ret_u128(ret_a) == 300, f"ok={ok_a} err={err_a} ret={ret_a}")
        check("VotingToken.balance_of(bob) == 200", ok_b and decode_ret_u128(ret_b) == 200, f"ok={ok_b} err={err_b} ret={ret_b}")

        # 11. Real CPI error: omitting callee accounts MUST reject Custom(1) (no silent return 0!)
        ok, err, _, logs = send_tx(
            payer,
            [(
                dao_id,
                [(dao_pda, False, True), (pubkey_bytes(payer), True, False)],
                bytes([0]) + u128_le(0) + alice + u128_le(10),
            )],
        )
        check("CpiDao.distribute_votes rejects missing callee (Custom(1))", (not ok) and is_custom_err(err, 1), f"ok={ok} err={err} logs={logs}")

        # --- Real System Program & SPL Token CPI via SplBridge ---
        # init (disc 6: 0=create_mint_acct, 1=init_spl_mint, 2=mint_spl, 3=transfer_spl, 4=burn_spl, 5=total_minted, 6=init)
        ok, err, _, logs = send_tx(
            payer,
            [(spl_id, [(bridge_pda, False, True), (pubkey_bytes(payer), True, False)], bytes([6]) + u128_le(0))],
        )
        check("SplBridge.init", ok, f"err={err} logs={logs}")

        # 12. SystemProgram::create_account CPI -> create 82-byte SPL Mint owned by Tokenkeg...
        mint_sk = SigningKey.generate()
        mint_rent = rpc("getMinimumBalanceForRentExemption", [82])
        ok, err, _, logs = send_tx(
            payer,
            [(
                spl_id,
                [
                    (bridge_pda, False, True),
                    (pubkey_bytes(payer), True, True),
                    (pubkey_bytes(mint_sk), True, True),
                    (SPL_TOKEN_PROGRAM_ID, False, False),
                    (SYSTEM_PROGRAM_ID, False, False),
                ],
                bytes([0]) + u128_le(0) + u128_le(mint_rent),
            )],
            extra_signers=[mint_sk],
        )
        check("SystemProgram::create_account CPI (82-byte SPL Mint)", ok, f"err={err} logs={logs}")

        # 13. SplToken::initialize_mint CPI with bridge_pda as mint authority
        ok, err, _, logs = send_tx(
            payer,
            [(
                spl_id,
                [
                    (bridge_pda, False, True),
                    (pubkey_bytes(mint_sk), False, True),
                    (SYSVAR_RENT_ID, False, False),
                    (bridge_pda, False, False),
                    (SPL_TOKEN_PROGRAM_ID, False, False),
                    (pubkey_bytes(payer), True, False),
                ],
                bytes([1]) + u128_le(0) + u128_le(6),
            )],
        )
        check("SplToken::initialize_mint CPI (PDA mint authority)", ok, f"err={err} logs={logs}")

        # Create two real SPL Token accounts owned by payer
        tok_a = SigningKey.generate()
        tok_b = SigningKey.generate()
        create_spl_token_account(payer, tok_a, pubkey_bytes(mint_sk), pubkey_bytes(payer))
        create_spl_token_account(payer, tok_b, pubkey_bytes(mint_sk), pubkey_bytes(payer))

        # 14. SplToken::mint_to CPI signed by bridge_pda (sol_invoke_signed_c with PDA signer seeds!)
        ok, err, _, logs = send_tx(
            payer,
            [(
                spl_id,
                [
                    (bridge_pda, False, True),
                    (pubkey_bytes(mint_sk), False, True),
                    (pubkey_bytes(tok_a), False, True),
                    (bridge_pda, False, False),
                    (SPL_TOKEN_PROGRAM_ID, False, False),
                    (pubkey_bytes(payer), True, False),
                ],
                bytes([2]) + u128_le(0) + u128_le(1000),
            )],
        )
        check("SplToken::mint_to CPI (PDA-signed sol_invoke_signed_c)", ok, f"err={err} logs={logs}")

        # 15. Verify tok_a SPL balance == 1000 directly from Agave account bytes [64..72]
        bal_a = int.from_bytes(get_account_data(pubkey_bytes(tok_a))[64:72], "little")
        check("SPL tok_a balance == 1000", bal_a == 1000, f"got {bal_a}")

        # 16. SplToken::transfer CPI (user-signed) moving 400 from tok_a -> tok_b
        ok, err, _, logs = send_tx(
            payer,
            [(
                spl_id,
                [
                    (bridge_pda, False, True),
                    (pubkey_bytes(tok_a), False, True),
                    (pubkey_bytes(tok_b), False, True),
                    (pubkey_bytes(payer), True, False),
                    (SPL_TOKEN_PROGRAM_ID, False, False),
                ],
                bytes([3]) + u128_le(0) + u128_le(400),
            )],
        )
        check("SplToken::transfer CPI (400 tok_a -> tok_b)", ok, f"err={err} logs={logs}")

        # 17. SplToken::burn CPI (user-signed) burning 150 from tok_b
        ok, err, _, logs = send_tx(
            payer,
            [(
                spl_id,
                [
                    (bridge_pda, False, True),
                    (pubkey_bytes(tok_b), False, True),
                    (pubkey_bytes(mint_sk), False, True),
                    (pubkey_bytes(payer), True, False),
                    (SPL_TOKEN_PROGRAM_ID, False, False),
                ],
                bytes([4]) + u128_le(0) + u128_le(150),
            )],
        )
        check("SplToken::burn CPI (150 from tok_b)", ok, f"err={err} logs={logs}")

        bal_a2 = int.from_bytes(get_account_data(pubkey_bytes(tok_a))[64:72], "little")
        bal_b2 = int.from_bytes(get_account_data(pubkey_bytes(tok_b))[64:72], "little")
        check("SPL tok_a == 600 after transfer", bal_a2 == 600, f"got {bal_a2}")
        check("SPL tok_b == 250 after transfer+burn", bal_b2 == 250, f"got {bal_b2}")

        # 18. Negative test: 17 accounts (> MAX_ACCOUNTS = 16) must reject Custom(1)
        extra_accts = [(pubkey_bytes(SigningKey.generate()), False, False) for _ in range(12)]
        ok_17, err_17, _, logs_17 = send_tx(
            payer,
            [(
                spl_id,
                [
                    (bridge_pda, False, True),
                    (pubkey_bytes(tok_a), False, True),
                    (pubkey_bytes(tok_b), False, True),
                    (pubkey_bytes(payer), True, False),
                    (SPL_TOKEN_PROGRAM_ID, False, False),
                ] + extra_accts,
                bytes([3]) + u128_le(0) + u128_le(1),
            )],
        )
        check(
            "SplBridge rejects 17 accounts (Custom(1))",
            (not ok_17) and is_custom_err(err_17, 1),
            f"ok={ok_17} err={err_17} logs={logs_17}",
        )

        # 19. Negative test: read-only SPL account must reject Custom(7)
        ok_ro, err_ro, _, logs_ro = send_tx(
            payer,
            [(
                spl_id,
                [
                    (bridge_pda, False, True),
                    (pubkey_bytes(tok_a), False, False),  # read-only!
                    (pubkey_bytes(tok_b), False, True),
                    (pubkey_bytes(payer), True, False),
                    (SPL_TOKEN_PROGRAM_ID, False, False),
                ],
                bytes([3]) + u128_le(0) + u128_le(1),
            )],
        )
        check(
            "SplBridge.transfer_spl rejects read-only SPL account (Custom(7))",
            (not ok_ro) and is_custom_err(err_ro, 7),
            f"ok={ok_ro} err={err_ro} logs={logs_ro}",
        )

        # 20. Negative test: wrong-owner SPL account must reject Custom(8)
        bogus_sk = SigningKey.generate()
        ok_wo, err_wo, _, logs_wo = send_tx(
            payer,
            [(
                spl_id,
                [
                    (bridge_pda, False, True),
                    (pubkey_bytes(bogus_sk), False, True),  # SystemProgram-owned, NOT SPL Token!
                    (pubkey_bytes(tok_b), False, True),
                    (pubkey_bytes(payer), True, False),
                    (SPL_TOKEN_PROGRAM_ID, False, False),
                ],
                bytes([3]) + u128_le(0) + u128_le(1),
            )],
        )
        check(
            "SplBridge.transfer_spl rejects wrong-owner SPL account (Custom(8))",
            (not ok_wo) and is_custom_err(err_wo, 8),
            f"ok={ok_wo} err={err_wo} logs={logs_wo}",
        )

        print(f"[CPI {mode}] {passed}/{passed + failed} PASS, {failed} FAIL")
        return failed == 0
    finally:
        val_proc.terminate()
        try:
            val_proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            val_proc.kill()


def main():
    work_dir = tempfile.mkdtemp(prefix="zork_cpi_live_")
    try:
        zorkc = os.path.join(ROOT, "target", "debug", "zorkc")
        if not os.path.exists(zorkc):
            subprocess.run(["cargo", "build", "-p", "zorkc"], cwd=ROOT, check=True)

        vt_out = os.path.join(work_dir, "vt")
        dao_out = os.path.join(work_dir, "dao")
        spl_out = os.path.join(work_dir, "spl")
        subprocess.run(
            [zorkc, "build", os.path.join(ROOT, "examples", "solana_cpi", "voting_token.zork"), "--target", "solana", "--emit-sbf", "-o", vt_out],
            check=True,
        )
        subprocess.run(
            [zorkc, "build", os.path.join(ROOT, "examples", "solana_cpi", "cpi_dao.zork"), "--target", "solana", "--emit-sbf", "-o", dao_out],
            check=True,
        )
        subprocess.run(
            [zorkc, "build", os.path.join(ROOT, "examples", "solana_cpi", "spl_bridge.zork"), "--target", "solana", "--emit-sbf", "-o", spl_out],
            check=True,
        )

        vt_ll_so = os.path.join(vt_out, "votingtoken.so")
        dao_ll_so = os.path.join(dao_out, "cpidao.so")
        spl_ll_so = os.path.join(spl_out, "splbridge.so")
        check_no_undef_symbols(vt_ll_so)
        check_no_undef_symbols(dao_ll_so)
        check_no_undef_symbols(spl_ll_so)
        print("[symbols] votingtoken.so, cpidao.so & splbridge.so (.ll SBPF v3): 0 undefined symbols")

        vt_rs_so = build_rust_sbf(os.path.join(vt_out, "votingtoken.rs"), "votingtoken", work_dir)
        dao_rs_so = build_rust_sbf(os.path.join(dao_out, "cpidao.rs"), "cpidao", work_dir)
        spl_rs_so = build_rust_sbf(os.path.join(spl_out, "splbridge.rs"), "splbridge", work_dir)
        check_no_undef_symbols(vt_rs_so)
        check_no_undef_symbols(dao_rs_so)
        check_no_undef_symbols(spl_rs_so)
        print("[symbols] votingtoken_sbf.so, cpidao_sbf.so & splbridge_sbf.so (.rs SBF): 0 undefined symbols")

        vt_kp = os.path.join(work_dir, "vt_prog.json")
        dao_kp = os.path.join(work_dir, "dao_prog.json")
        spl_kp = os.path.join(work_dir, "spl_prog.json")
        subprocess.run([SOLANA_KEYGEN, "new", "--no-bip39-passphrase", "-f", "-o", vt_kp], check=True, stdout=subprocess.DEVNULL)
        subprocess.run([SOLANA_KEYGEN, "new", "--no-bip39-passphrase", "-f", "-o", dao_kp], check=True, stdout=subprocess.DEVNULL)
        subprocess.run([SOLANA_KEYGEN, "new", "--no-bip39-passphrase", "-f", "-o", spl_kp], check=True, stdout=subprocess.DEVNULL)

        ok_ll = run_suite_for_mode(".ll SBPF v3", vt_ll_so, dao_ll_so, spl_ll_so, vt_kp, dao_kp, spl_kp, work_dir)
        ok_rs = run_suite_for_mode(".rs SBF", vt_rs_so, dao_rs_so, spl_rs_so, vt_kp, dao_kp, spl_kp, work_dir)
        sys.exit(0 if (ok_ll and ok_rs) else 1)
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
