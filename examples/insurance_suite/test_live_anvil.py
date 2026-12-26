#!/usr/bin/env python3
"""Live Anvil end-to-end test suite for ParametricInsurance (all 4 EVM variants)."""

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
ANVIL_PORT = 18552
RPC_URL = f"http://127.0.0.1:{ANVIL_PORT}"

ACCT0 = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"  # owner
ACCT1 = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"  # policyholder
ACCT2 = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"  # outsider

VAULT_A = "0x" + "00" * 31 + "31"
VAULT_B = "0x" + "00" * 31 + "32"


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
    src = os.path.join(SUITE_DIR, "insurance.zork")
    zorkc = os.path.join(ROOT, "target", "release", "zorkc")
    sh_dir = os.path.join(work_dir, "sh")
    ca_dir = os.path.join(work_dir, "ca")
    subprocess.check_call([zorkc, "build", src, "--target", "evm", "--evm-version", "shanghai", "-o", sh_dir])
    subprocess.check_call([zorkc, "build", src, "--target", "evm", "--evm-version", "cancun", "-o", ca_dir])
    sh_bin = open(os.path.join(sh_dir, "parametricinsurance.bin")).read().strip()
    ca_bin = open(os.path.join(ca_dir, "parametricinsurance.bin")).read().strip()
    sh_yul = solc_yul_bin(os.path.join(sh_dir, "parametricinsurance.yul"), "shanghai")
    ca_yul = solc_yul_bin(os.path.join(ca_dir, "parametricinsurance.yul"), "cancun")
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

    init_args = cast_abi_encode("f(uint64)", 60)
    addr = deploy_bytecode(bc, init_args)
    check("deploy valid init", addr is not None)
    if addr is None:
        return passed, failed

    # Dynamic String & Bytes views
    name = decode_abi_bytes(eth_call_raw(addr, cast_calldata("get_pool_name()")))
    check("get_pool_name == ZorkShield", name == b"ZorkShield", f"got {name!r}")
    tag = decode_abi_bytes(eth_call_raw(addr, cast_calldata("get_oracle_tag()")))
    check("get_oracle_tag == WX-V2", tag == b"WX-V2", f"got {tag!r}")

    # buy_policy policy 1 (partial payout) & policy 2 (full payout)
    ok1, logs1 = send_tx(addr, cast_calldata("buy_policy(uint64,uint128,uint128)", 1, 1000, 50), sender=ACCT1)
    check("buy_policy 1 succeeds", ok1 and len(logs1) >= 1)
    ok2, _ = send_tx(addr, cast_calldata("buy_policy(uint64,uint128,uint128)", 2, 2000, 100), sender=ACCT1)
    check("buy_policy 2 succeeds", ok2)

    # Check nested Dict views
    cov1 = eth_call_u256(addr, cast_calldata("get_coverage(address,uint64)", ACCT1, 1))
    check("get_coverage(ACCT1,1) == 1000", cov1 == 1000, f"got {cov1}")
    cov2 = eth_call_u256(addr, cast_calldata("get_coverage(address,uint64)", ACCT1, 2))
    check("get_coverage(ACCT1,2) == 2000", cov2 == 2000, f"got {cov2}")
    prems = eth_call_u256(addr, cast_calldata("get_total_premiums()"))
    check("get_total_premiums == 150", prems == 150, f"got {prems}")

    # Negative: non-owner cannot settle_claim
    ok_bad_s, _ = send_tx(addr, cast_calldata("settle_claim(address,uint64,uint8)", ACCT1, 1, 5), sender=ACCT1)
    check("settle_claim rejects non-owner", not ok_bad_s)

    # Settle claim 1 with severity 5 (if/else false branch -> half payout = 500)
    ok_s1, logs_s1 = send_tx(addr, cast_calldata("settle_claim(address,uint64,uint8)", ACCT1, 1, 5), sender=ACCT0)
    check("settle_claim 1 partial succeeds", ok_s1 and len(logs_s1) >= 1)
    paid1 = eth_call_u256(addr, cast_calldata("get_claim_paid(address,uint64)", ACCT1, 1))
    check("claim 1 paid == 500 (half)", paid1 == 500, f"got {paid1}")

    # Settle claim 2 with severity 9 (if/else true branch -> full payout = 2000)
    ok_s2, _ = send_tx(addr, cast_calldata("settle_claim(address,uint64,uint8)", ACCT1, 2, 9), sender=ACCT0)
    check("settle_claim 2 full succeeds", ok_s2)
    paid2 = eth_call_u256(addr, cast_calldata("get_claim_paid(address,uint64)", ACCT1, 2))
    check("claim 2 paid == 2000 (full)", paid2 == 2000, f"got {paid2}")

    # Chainlink checkUpkeep(bytes) with checkData & performUpkeep(bytes)
    ts_arg = cast_abi_encode("f(uint64)", 1700000000)
    cu_data = cast_calldata("checkUpkeep(bytes)", "0x" + ts_arg)
    needed, pdata = decode_check_upkeep(eth_call_raw(addr, cu_data))
    check("checkUpkeep returns needed=True", needed, f"needed={needed}")
    check("checkUpkeep forwards checkData", pdata[4:] == bytes.fromhex(ts_arg), f"pdata={pdata.hex()}")

    pu_ok, pu_logs = send_tx(addr, cast_calldata("performUpkeep(bytes)", "0x" + pdata.hex()), sender=ACCT2)
    check("performUpkeep executes run_oracle_check", pu_ok and len(pu_logs) >= 1)

    # RiskToken resource lifecycle: mint -> transfer -> burn + balances & auth
    ok_m, _ = send_tx(addr, cast_calldata("mint_collateral(bytes32,uint128)", VAULT_A, 5000), sender=ACCT0)
    check("mint_collateral succeeds", ok_m)
    ok_m_bad, _ = send_tx(addr, cast_calldata("mint_collateral(bytes32,uint128)", VAULT_A, 100), sender=ACCT2)
    check("mint_collateral rejects non-owner", not ok_m_bad)
    ok_t_bad, _ = send_tx(addr, cast_calldata("transfer_collateral(bytes32,bytes32,uint128)", VAULT_A, VAULT_B, 100), sender=ACCT2)
    check("transfer_collateral rejects non-owner", not ok_t_bad)
    ok_t, _ = send_tx(addr, cast_calldata("transfer_collateral(bytes32,bytes32,uint128)", VAULT_A, VAULT_B, 1500), sender=ACCT0)
    check("transfer_collateral succeeds", ok_t)
    rb_a = eth_call_u256(addr, cast_calldata("risk_balance(bytes32)", VAULT_A))
    rb_b = eth_call_u256(addr, cast_calldata("risk_balance(bytes32)", VAULT_B))
    check("risk balances after transfer (3500, 1500)", rb_a == 3500 and rb_b == 1500, f"got {rb_a}, {rb_b}")
    ok_b_bad, _ = send_tx(addr, cast_calldata("burn_collateral(bytes32,uint128)", VAULT_B, 100), sender=ACCT2)
    check("burn_collateral rejects non-owner", not ok_b_bad)
    ok_b, _ = send_tx(addr, cast_calldata("burn_collateral(bytes32,uint128)", VAULT_B, 500), sender=ACCT0)
    check("burn_collateral succeeds", ok_b)
    rb_b2 = eth_call_u256(addr, cast_calldata("risk_balance(bytes32)", VAULT_B))
    check("risk B balance after burn == 1000", rb_b2 == 1000, f"got {rb_b2}")

    # Pause pool -> auth check, buy_policy blocked, checkUpkeep returns needed=False
    ok_p_bad, _ = send_tx(addr, cast_calldata("set_pool_active(bool)", "false"), sender=ACCT2)
    check("set_pool_active rejects non-owner", not ok_p_bad)
    ok_p, _ = send_tx(addr, cast_calldata("set_pool_active(bool)", "false"), sender=ACCT0)
    check("set_pool_active(false) succeeds", ok_p)
    needed_off, _ = decode_check_upkeep(eth_call_raw(addr, cu_data))
    check("checkUpkeep returns needed=False when inactive", not needed_off, f"needed={needed_off}")
    ok_buy_p, _ = send_tx(addr, cast_calldata("buy_policy(uint64,uint128,uint128)", 3, 500, 10), sender=ACCT1)
    check("buy_policy blocked when pool inactive", not ok_buy_p)
    ok_up, _ = send_tx(addr, cast_calldata("set_pool_active(bool)", "true"), sender=ACCT0)
    check("set_pool_active(true) succeeds", ok_up)

    return passed, failed


def main():
    work_dir = tempfile.mkdtemp(prefix="zork_ins_anvil_")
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
            print(f"[{status}] ParametricInsurance ({label}): {p} passed, {len(f)} failed")
            for err in f:
                print(f"    - {err}")
        print(f"TOTAL ParametricInsurance Anvil: {total_passed} passed, {total_failed} failed")
        if total_failed:
            sys.exit(1)
    finally:
        anvil.terminate()
        anvil.wait(timeout=5)
        shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
