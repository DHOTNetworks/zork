#!/usr/bin/env python3
"""Live Anvil end-to-end test suite for CrossChainLending (all 4 EVM variants)."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SUITE_DIR = os.path.dirname(__file__)
ANVIL_PORT = 18553
RPC_URL = f"http://127.0.0.1:{ANVIL_PORT}"

ACCT0 = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"  # owner
ACCT1 = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"  # liquidator
ACCT2 = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"  # borrower
ACCT3 = "0x90F79bf6EB2c4f870365E785982E1f101E93b906"  # outsider
ZERO_ADDR = "0x0000000000000000000000000000000000000000"

VAULT_1 = "0x" + "00" * 31 + "41"
VAULT_2 = "0x" + "00" * 31 + "42"
NOTE_A = "0x" + "00" * 31 + "51"
NOTE_B = "0x" + "00" * 31 + "52"


def rpc(method, params=None):
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []}).encode()
    req = urllib.request.Request(RPC_URL, data=payload, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        data = json.loads(resp.read().decode())
    if "error" in data:
        raise RuntimeError(data["error"])
    return data["result"]


def cast_abi_encode(sig, *args):
    return subprocess.check_output(["cast", "abi-encode", sig, *map(str, args)], text=True).strip()[2:]


def cast_calldata(sig, *args):
    return subprocess.check_output(["cast", "calldata", sig, *map(str, args)], text=True).strip()


def deploy_bytecode(hex_bc, init_args_hex):
    tx = {"from": ACCT0, "data": "0x" + hex_bc + init_args_hex, "gas": hex(6_000_000)}
    try:
        txh = rpc("eth_sendTransaction", [tx])
        rcpt = None
        for _ in range(40):
            rcpt = rpc("eth_getTransactionReceipt", [txh])
            if rcpt is not None:
                break
            time.sleep(0.05)
        if rcpt and rcpt["status"] == "0x1":
            return rcpt["contractAddress"]
        return None
    except RuntimeError:
        return None


def send_tx(to, data, sender=ACCT0):
    tx = {"from": sender, "to": to, "data": data, "gas": hex(4_000_000)}
    try:
        txh = rpc("eth_sendTransaction", [tx])
        rcpt = None
        for _ in range(40):
            rcpt = rpc("eth_getTransactionReceipt", [txh])
            if rcpt is not None:
                break
            time.sleep(0.05)
        if rcpt and rcpt["status"] == "0x1":
            return True, rcpt.get("logs", [])
        return False, []
    except RuntimeError:
        return False, []


def eth_call_raw(to, data, sender=ACCT0):
    return rpc("eth_call", [{"from": sender, "to": to, "data": data}, "latest"])


def eth_call_u256(to, data, sender=ACCT0):
    return int(eth_call_raw(to, data, sender), 16)


def decode_abi_bytes(hex_data):
    raw = bytes.fromhex(hex_data[2:])
    if len(raw) < 64:
        return b""
    offset = int.from_bytes(raw[0:32], "big")
    length = int.from_bytes(raw[offset:offset + 32], "big")
    return raw[offset + 32:offset + 32 + length]


def decode_check_upkeep(hex_data):
    raw = bytes.fromhex(hex_data[2:])
    needed = int.from_bytes(raw[0:32], "big") != 0
    off = int.from_bytes(raw[32:64], "big")
    ln = int.from_bytes(raw[off:off + 32], "big")
    return needed, raw[off + 32:off + 32 + ln]


def solc_yul_bin(yul_path, evm_version):
    out = subprocess.check_output(
        ["solc", "--strict-assembly", "--optimize", "--evm-version", evm_version, "--bin", yul_path],
        text=True,
        stderr=subprocess.DEVNULL,
    )
    return [ln.strip() for ln in out.splitlines() if ln.strip()][-1]


def build_variants(work_dir):
    src = os.path.join(SUITE_DIR, "lending.zork")
    zorkc = os.path.join(ROOT, "target", "release", "zorkc")
    sh_dir = os.path.join(work_dir, "sh")
    ca_dir = os.path.join(work_dir, "ca")
    subprocess.check_call([zorkc, "build", src, "--target", "evm", "--evm-version", "shanghai", "-o", sh_dir])
    subprocess.check_call([zorkc, "build", src, "--target", "evm", "--evm-version", "cancun", "-o", ca_dir])
    sh_bin = open(os.path.join(sh_dir, "crosschainlending.bin")).read().strip()
    ca_bin = open(os.path.join(ca_dir, "crosschainlending.bin")).read().strip()
    sh_yul = solc_yul_bin(os.path.join(sh_dir, "crosschainlending.yul"), "shanghai")
    ca_yul = solc_yul_bin(os.path.join(ca_dir, "crosschainlending.yul"), "cancun")
    return [
        ("Shanghai native .bin", sh_bin),
        ("Cancun native .bin", ca_bin),
        ("solc Yul Shanghai", sh_yul),
        ("solc Yul Cancun", ca_yul),
    ]


def run_variant_tests(label, bc):
    passed = 0
    failed = []

    def check(name, cond, detail=""):
        nonlocal passed
        if cond:
            passed += 1
        else:
            failed.append(f"{name}: {detail}")

    # Zero liquidator must revert
    bad_init = cast_abi_encode("f(address,uint64,uint16)", ZERO_ADDR, 30, 300)
    check("init rejects zero liquidator", deploy_bytecode(bc, bad_init) is None)

    init_args = cast_abi_encode("f(address,uint64,uint16)", ACCT1, 30, 300)
    addr = deploy_bytecode(bc, init_args)
    check("deploy valid init", addr is not None)
    if addr is None:
        return passed, failed

    # Dynamic String & Bytes views
    mname = decode_abi_bytes(eth_call_raw(addr, cast_calldata("get_market_name()")))
    check("get_market_name == ZorkLend", mname == b"ZorkLend", f"got {mname!r}")
    mtag = decode_abi_bytes(eth_call_raw(addr, cast_calldata("get_market_tag()")))
    check("get_market_tag == ZL-USD", mtag == b"ZL-USD", f"got {mtag!r}")

    # Open vault as ACCT2
    ok_ov, logs_ov = send_tx(addr, cast_calldata("open_vault(bytes32,uint64,uint8)", VAULT_1, 1, 2), sender=ACCT2)
    check("open_vault succeeds", ok_ov and len(logs_ov) >= 1)

    # Negative: non-borrower cannot post_collateral
    ok_pc_bad, _ = send_tx(addr, cast_calldata("post_collateral(bytes32,uint64,uint128)", VAULT_1, 1, 1000), sender=ACCT3)
    check("post_collateral rejects non-borrower", not ok_pc_bad)

    # Borrower posts 1000 collateral
    ok_pc, logs_pc = send_tx(addr, cast_calldata("post_collateral(bytes32,uint64,uint128)", VAULT_1, 1, 1000), sender=ACCT2)
    check("post_collateral succeeds", ok_pc and len(logs_pc) >= 1)
    col = eth_call_u256(addr, cast_calldata("get_collateral(address,uint64)", ACCT2, 1))
    check("get_collateral == 1000", col == 1000, f"got {col}")

    # Negative: borrow > collateral rejected
    ok_br_over, _ = send_tx(addr, cast_calldata("borrow(bytes32,uint64,uint128)", VAULT_1, 1, 1500), sender=ACCT2)
    check("borrow rejects amount > collateral", not ok_br_over)

    # Borrower borrows 600
    ok_br, logs_br = send_tx(addr, cast_calldata("borrow(bytes32,uint64,uint128)", VAULT_1, 1, 600), sender=ACCT2)
    check("borrow 600 succeeds", ok_br and len(logs_br) >= 1)
    debt = eth_call_u256(addr, cast_calldata("get_debt(address,uint64)", ACCT2, 1))
    check("get_debt == 600", debt == 600, f"got {debt}")
    tdebt = eth_call_u256(addr, cast_calldata("get_total_debt()"))
    check("get_total_debt == 600", tdebt == 600, f"got {tdebt}")

    # Negative: repay > principal rejected
    ok_rp_over, _ = send_tx(addr, cast_calldata("repay(bytes32,uint64,uint128)", VAULT_1, 1, 900), sender=ACCT2)
    check("repay rejects amount > principal", not ok_rp_over)

    # Borrower repays 200 -> debt 400
    ok_rp, logs_rp = send_tx(addr, cast_calldata("repay(bytes32,uint64,uint128)", VAULT_1, 1, 200), sender=ACCT2)
    check("repay 200 succeeds", ok_rp and len(logs_rp) >= 1)
    debt = eth_call_u256(addr, cast_calldata("get_debt(address,uint64)", ACCT2, 1))
    check("get_debt == 400", debt == 400, f"got {debt}")

    # Negative: non-liquidator cannot liquidate
    ok_lq_bad, _ = send_tx(addr, cast_calldata("liquidate(bytes32,uint64)", VAULT_1, 1), sender=ACCT3)
    check("liquidate rejects non-liquidator", not ok_lq_bad)

    # Liquidator (ACCT1) liquidates vault 1 (collateral > principal branch) -> total_debt becomes 0
    ok_lq, logs_lq = send_tx(addr, cast_calldata("liquidate(bytes32,uint64)", VAULT_1, 1), sender=ACCT1)
    check("liquidate succeeds", ok_lq and len(logs_lq) >= 1)
    tdebt = eth_call_u256(addr, cast_calldata("get_total_debt()"))
    check("get_total_debt == 0 after liquidate", tdebt == 0, f"got {tdebt}")

    # Vault 2: test liquidate else branch (collateral <= principal)
    ok_ov2, _ = send_tx(addr, cast_calldata("open_vault(bytes32,uint64,uint8)", VAULT_2, 2, 1), sender=ACCT2)
    ok_pc2, _ = send_tx(addr, cast_calldata("post_collateral(bytes32,uint64,uint128)", VAULT_2, 2, 500), sender=ACCT2)
    ok_br2, _ = send_tx(addr, cast_calldata("borrow(bytes32,uint64,uint128)", VAULT_2, 2, 500), sender=ACCT2)
    ok_lq2, _ = send_tx(addr, cast_calldata("liquidate(bytes32,uint64)", VAULT_2, 2), sender=ACCT1)
    tdebt2 = eth_call_u256(addr, cast_calldata("get_total_debt()"))
    check("liquidate collateral<=principal branch ok", ok_ov2 and ok_pc2 and ok_br2 and ok_lq2 and tdebt2 == 0, f"tdebt={tdebt2}")

    # Chainlink checkUpkeep / performUpkeep with checkData
    ts_arg = cast_abi_encode("f(uint64)", 1700000100)
    cu_data = cast_calldata("checkUpkeep(bytes)", "0x" + ts_arg)
    needed, pdata = decode_check_upkeep(eth_call_raw(addr, cu_data))
    check("checkUpkeep needed=True", needed)
    check("checkUpkeep forwards checkData", pdata[4:] == bytes.fromhex(ts_arg))
    ok_pu, pu_logs = send_tx(addr, cast_calldata("performUpkeep(bytes)", "0x" + pdata.hex()), sender=ACCT3)
    check("performUpkeep executes accrue_interest", ok_pu and len(pu_logs) >= 1)

    # CollateralNote resource lifecycle + balances & auth
    ok_m, _ = send_tx(addr, cast_calldata("mint_note(bytes32,uint128)", NOTE_A, 900), sender=ACCT0)
    check("mint_note succeeds", ok_m)
    ok_m_bad, _ = send_tx(addr, cast_calldata("mint_note(bytes32,uint128)", NOTE_A, 10), sender=ACCT3)
    check("mint_note rejects non-owner", not ok_m_bad)
    ok_t_bad, _ = send_tx(addr, cast_calldata("transfer_note(bytes32,bytes32,uint128)", NOTE_A, NOTE_B, 50), sender=ACCT3)
    check("transfer_note rejects non-owner", not ok_t_bad)
    ok_t, _ = send_tx(addr, cast_calldata("transfer_note(bytes32,bytes32,uint128)", NOTE_A, NOTE_B, 300), sender=ACCT0)
    check("transfer_note succeeds", ok_t)
    nb_a = eth_call_u256(addr, cast_calldata("note_balance(bytes32)", NOTE_A))
    nb_b = eth_call_u256(addr, cast_calldata("note_balance(bytes32)", NOTE_B))
    check("note balances after transfer (600, 300)", nb_a == 600 and nb_b == 300, f"got {nb_a}, {nb_b}")
    ok_b_bad, _ = send_tx(addr, cast_calldata("burn_note(bytes32,uint128)", NOTE_B, 50), sender=ACCT3)
    check("burn_note rejects non-owner", not ok_b_bad)
    ok_b, _ = send_tx(addr, cast_calldata("burn_note(bytes32,uint128)", NOTE_B, 100), sender=ACCT0)
    check("burn_note succeeds", ok_b)
    nb_b2 = eth_call_u256(addr, cast_calldata("note_balance(bytes32)", NOTE_B))
    check("note B balance after burn == 200", nb_b2 == 200, f"got {nb_b2}")

    # Pause & unpause + auth + checkUpkeep inactive check
    ok_p_bad, _ = send_tx(addr, cast_calldata("set_active(bool)", "false"), sender=ACCT3)
    check("set_active rejects non-owner", not ok_p_bad)
    ok_p, _ = send_tx(addr, cast_calldata("set_active(bool)", "false"), sender=ACCT0)
    check("set_active(false) succeeds", ok_p)
    needed_off, _ = decode_check_upkeep(eth_call_raw(addr, cu_data))
    check("checkUpkeep needed=False when paused", not needed_off, f"needed={needed_off}")
    ok_ov_p, _ = send_tx(addr, cast_calldata("open_vault(bytes32,uint64,uint8)", VAULT_1, 3, 1), sender=ACCT2)
    check("open_vault blocked when paused", not ok_ov_p)
    ok_up, _ = send_tx(addr, cast_calldata("set_active(bool)", "true"), sender=ACCT0)
    check("set_active(true) succeeds", ok_up)

    return passed, failed


def main():
    work_dir = tempfile.mkdtemp(prefix="zork_lend_anvil_")
    anvil = subprocess.Popen(
        ["anvil", "--port", str(ANVIL_PORT), "--silent"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        for _ in range(40):
            try:
                rpc("eth_blockNumber")
                break
            except Exception:
                time.sleep(0.1)
        variants = build_variants(work_dir)
        total_passed = 0
        total_failed = 0
        for label, bc in variants:
            p, f = run_variant_tests(label, bc)
            total_passed += p
            total_failed += len(f)
            status = "PASS" if not f else "FAIL"
            print(f"[{status}] CrossChainLending ({label}): {p} passed, {len(f)} failed")
            for err in f:
                print(f"    - {err}")
        print(f"TOTAL CrossChainLending Anvil: {total_passed} passed, {total_failed} failed")
        if total_failed:
            sys.exit(1)
    finally:
        anvil.terminate()
        anvil.wait(timeout=5)
        shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
