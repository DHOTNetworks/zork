#!/usr/bin/env python3
"""Live Anvil end-to-end test suite for examples/conformance/all_features.zork.

Tests all 4 EVM build variants:
  1. Shanghai native asm (.bin)
  2. Cancun EIP-1153 native asm (.bin)
  3. solc Yul Shanghai
  4. solc Yul Cancun
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
CONTRACT = os.path.join(os.path.dirname(__file__), "all_features.zork")
ANVIL_PORT = 18548
RPC_URL = f"http://127.0.0.1:{ANVIL_PORT}"

# Anvil default deterministic accounts
ACCT0 = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
ACCT1 = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
ACCT2 = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"
CFG_ID = "0x" + "00" * 31 + "01"
LEDGER_ID = "0x" + "00" * 31 + "02"
VAULT_A = "0x" + "00" * 31 + "0a"
VAULT_B = "0x" + "00" * 31 + "0b"
CVAULT_A = "0x" + "00" * 31 + "1a"
CVAULT_B = "0x" + "00" * 31 + "1b"
SUB_ID = "0x" + "00" * 31 + "05"


def rpc(method, params=None):
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []}).encode()
    req = urllib.request.Request(RPC_URL, data=payload, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        data = json.loads(resp.read().decode())
    if "error" in data:
        raise RuntimeError(data["error"])
    return data["result"]


def cast_sig(sig):
    return subprocess.check_output(["cast", "sig", sig], text=True).strip()


def cast_abi_encode(sig, *args):
    return subprocess.check_output(["cast", "abi-encode", sig, *map(str, args)], text=True).strip()[2:]


def cast_calldata(sig, *args):
    return subprocess.check_output(["cast", "calldata", sig, *map(str, args)], text=True).strip()


def deploy_bytecode(hex_bc, init_args_hex):
    tx = {"from": ACCT0, "data": "0x" + hex_bc + init_args_hex, "gas": hex(5_000_000)}
    txh = rpc("eth_sendTransaction", [tx])
    rcpt = None
    for _ in range(20):
        rcpt = rpc("eth_getTransactionReceipt", [txh])
        if rcpt is not None:
            break
        time.sleep(0.05)
    assert rcpt and rcpt["status"] == "0x1", f"deploy failed: {rcpt}"
    return rcpt["contractAddress"]


def send_tx(to, data, sender=ACCT0, value=0):
    tx = {"from": sender, "to": to, "data": data, "gas": hex(3_000_000)}
    if value:
        tx["value"] = hex(value)
    try:
        txh = rpc("eth_sendTransaction", [tx])
        rcpt = None
        for _ in range(20):
            rcpt = rpc("eth_getTransactionReceipt", [txh])
            if rcpt is not None:
                break
            time.sleep(0.05)
        ok = bool(rcpt and rcpt["status"] == "0x1")
        return ok, rcpt
    except RuntimeError:
        return False, None


def eth_call(to, data):
    return rpc("eth_call", [{"to": to, "data": data}, "latest"])


def solc_yul_bin(yul_path, evm_version):
    out = subprocess.check_output(
        ["solc", "--strict-assembly", "--optimize", "--evm-version", evm_version, "--bin", yul_path],
        text=True,
        stderr=subprocess.DEVNULL,
    )
    lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
    return lines[-1]


def run_variant_suite(label, bytecode_hex):
    init_args = cast_abi_encode(
        "constructor(bytes32,address,address,uint128)",
        CFG_ID, ACCT0, ACCT1, 1000,
    )
    addr = deploy_bytecode(bytecode_hex, init_args)
    passed = 0
    failed = []

    def check(name, cond, detail=""):
        nonlocal passed
        if cond:
            passed += 1
        else:
            failed.append(f"{name}: {detail}")

    # 1. ping()
    ok, rcpt = send_tx(addr, cast_calldata("ping()"))
    check("ping_ok", ok and len(rcpt["logs"]) == 1, f"rcpt={rcpt}")

    # 2. test_arith_ops — verifies inlined helper compute_fee(2000, 50) == 100000/10000 == 10
    cd = cast_calldata("test_arith_ops(bytes32,uint128,uint128)", CFG_ID, 2000, 3)
    res_hex = eth_call(addr, cd)
    check("arith_helper_return_eq_10", int(res_hex, 16) == 10, f"got={int(res_hex, 16)}")
    ok, _ = send_tx(addr, cd)
    check("arith_helper_tx_ok", ok)
    total_hex = eth_call(addr, cast_calldata("get_total(bytes32)", CFG_ID))
    check("get_total_after_fee_eq_10", int(total_hex, 16) == 10, f"got={int(total_hex, 16)}")

    # 2b. test_owner_param — owner param shadows deployer; deployer MUST revert when owner=ACCT2
    ok_deployer_shadow, _ = send_tx(addr, cast_calldata("test_owner_param(bytes32,address)", CFG_ID, ACCT2), sender=ACCT0)
    ok_param_owner, _ = send_tx(addr, cast_calldata("test_owner_param(bytes32,address)", CFG_ID, ACCT2), sender=ACCT2)
    check("owner_param_rejects_deployer", not ok_deployer_shadow)
    check("owner_param_allows_param_owner", ok_param_owner)
    # Restore cfg.admin back to ACCT0
    ok_restore_admin, _ = send_tx(addr, cast_calldata("test_owner_param(bytes32,address)", CFG_ID, ACCT0), sender=ACCT0)
    check("owner_param_restore_admin", ok_restore_admin)

    # 3. test_owner_auth — MUST succeed for deployer (ACCT0) and REVERT for ACCT1
    ok_owner, _ = send_tx(addr, cast_calldata("test_owner_auth(bytes32,bool)", CFG_ID, "true"), sender=ACCT0)
    ok_non_owner, _ = send_tx(addr, cast_calldata("test_owner_auth(bytes32,bool)", CFG_ID, "false"), sender=ACCT1)
    check("owner_auth_allows_deployer", ok_owner)
    check("owner_auth_rejects_attacker", not ok_non_owner)
    # unpause as deployer
    ok_unpause, _ = send_tx(addr, cast_calldata("test_owner_auth(bytes32,bool)", CFG_ID, "false"), sender=ACCT0)
    check("owner_auth_unpause", ok_unpause)

    # 4. test_mut_local(cfg, 32) -> 42
    cd_mut = cast_calldata("test_mut_local(bytes32,uint128)", CFG_ID, 32)
    res_mut = int(eth_call(addr, cd_mut), 16)
    check("mut_local_eq_42", res_mut == 42, f"got={res_mut}")
    ok, _ = send_tx(addr, cd_mut)
    check("mut_local_tx_ok", ok)

    # 5. test_direct_assign
    ok, _ = send_tx(addr, cast_calldata("test_direct_assign(bytes32)", CFG_ID))
    check("direct_assign_ok", ok)

    # 6. test_small_ints (valid & out-of-range uint8 revert)
    ok, _ = send_tx(addr, cast_calldata("test_small_ints(bytes32,uint8,uint16,uint32,uint256)", CFG_ID, 7, 1000, 50000, 999999))
    check("small_ints_ok", ok)
    ok_bad, _ = send_tx(addr, cast_calldata("test_small_ints(bytes32,uint8,uint16,uint32,uint256)", CFG_ID, 7, 1000, 50000, 999999), sender=ACCT1)
    check("small_ints_rejects_non_admin", not ok_bad)
    # Raw ABI calldata with uint8 = 256 (overflows u8 bit-width)
    bad_u8_cd = cast_sig("test_small_ints(bytes32,uint8,uint16,uint32,uint256)") + CFG_ID[2:] + format(256, "064x") + format(1000, "064x") + format(50000, "064x") + format(999999, "064x")
    ok_u8_ovf, _ = send_tx(addr, bad_u8_cd, sender=ACCT0)
    check("small_ints_rejects_u8_overflow", not ok_u8_ovf)

    # 7. deposit/transfer/burn tokens
    ok, _ = send_tx(addr, cast_calldata("test_set_resource_owner(bytes32,address)", VAULT_A, ACCT1))
    check("set_resource_owner_ok", ok)
    ok, _ = send_tx(addr, cast_calldata("deposit_tokens(bytes32,bytes32,uint128)", CFG_ID, VAULT_A, 100), sender=ACCT0)
    check("deposit_tokens_ok", ok)
    ok_bad_xfer, _ = send_tx(addr, cast_calldata("transfer_tokens(bytes32,bytes32,bytes32,uint128)", CFG_ID, VAULT_A, VAULT_B, 40), sender=ACCT2)
    check("transfer_tokens_rejects_non_owner", not ok_bad_xfer)
    ok_xfer, _ = send_tx(addr, cast_calldata("transfer_tokens(bytes32,bytes32,bytes32,uint128)", CFG_ID, VAULT_A, VAULT_B, 40), sender=ACCT1)
    check("transfer_tokens_ok", ok_xfer)
    ok_burn, _ = send_tx(addr, cast_calldata("burn_tokens(bytes32,bytes32,uint128)", CFG_ID, VAULT_A, 60), sender=ACCT0)
    check("burn_tokens_ok", ok_burn)

    # 8. custom_balance_ops (mint + burn + transfer in one action!)
    ok, _ = send_tx(addr, cast_calldata("test_set_resource_owner(bytes32,address)", CVAULT_A, ACCT0))
    check("set_custom_owner_ok", ok)
    ok, _ = send_tx(addr, cast_calldata("custom_balance_ops(bytes32,bytes32,uint128)", CVAULT_A, CVAULT_B, 50), sender=ACCT0)
    # After mint 50, burn 50, transfer 50 fails with insufficient balance (expected revert!)
    check("custom_balance_ops_underflow_reverts", not ok)

    # 9. Dicts & arrays
    ok, _ = send_tx(addr, cast_calldata("test_dicts_and_arrays(bytes32,address,uint64,uint128)", LEDGER_ID, ACCT2, 2, 777))
    check("dicts_and_arrays_ok", ok)
    score = int(eth_call(addr, cast_calldata("get_score(bytes32,address)", LEDGER_ID, ACCT2)), 16)
    slot_v = int(eth_call(addr, cast_calldata("get_slot(bytes32,uint64)", LEDGER_ID, 2)), 16)
    check("get_score_eq_777", score == 777, f"got={score}")
    check("get_slot_eq_777", slot_v == 777, f"got={slot_v}")
    ok, _ = send_tx(addr, cast_calldata("test_dict_literal(bytes32,address,address)", LEDGER_ID, ACCT0, ACCT1))
    check("dict_literal_ok", ok)

    # 10. Automated subscription interval guard
    ok, _ = send_tx(addr, cast_calldata("test_set_sub(bytes32,address,uint64,bool)", SUB_ID, ACCT0, 60, "true"))
    check("set_sub_ok", ok)
    ok_auto1, _ = send_tx(addr, cast_calldata("test_automated(bytes32)", SUB_ID))
    ok_auto2, _ = send_tx(addr, cast_calldata("test_automated(bytes32)", SUB_ID))
    check("automated_first_ok", ok_auto1)
    check("automated_immediate_second_reverts", not ok_auto2)

    # 11. Lifecycle + events
    ok, rcpt = send_tx(addr, cast_calldata("test_lifecycle_and_call(bytes32,uint128)", CFG_ID, 123))
    check("lifecycle_and_call_ok", ok and len(rcpt["logs"]) == 3, f"logs={rcpt and len(rcpt['logs'])}")

    # 12. Pure views
    dbl = int(eth_call(addr, cast_calldata("compute_double(uint128)", 21)), 16)
    check("compute_double_eq_42", dbl == 42, f"got={dbl}")
    within_ok = int(eth_call(addr, cast_calldata("check_fee_within_limit(bytes32,uint128)", CFG_ID, 500)), 16)
    within_no = int(eth_call(addr, cast_calldata("check_fee_within_limit(bytes32,uint128)", CFG_ID, 1500)), 16)
    check("check_fee_within_limit_true", within_ok == 1, f"got={within_ok}")
    check("check_fee_within_limit_false", within_no == 0, f"got={within_no}")

    # 13. Non-payable ETH value rejection
    ok_eth, _ = send_tx(addr, cast_calldata("ping()"), value=1)
    check("rejects_nonzero_msg_value", not ok_eth)

    # 14. Unknown selector rejection
    ok_bad_sel, _ = send_tx(addr, "0xdeadbeef")
    check("rejects_unknown_selector", not ok_bad_sel)

    status = "PASS" if not failed else "FAIL"
    print(f"[{status}] {label}: {passed}/{passed + len(failed)} passed")
    for f in failed:
        print(f"   FAIL -> {f}")
    return len(failed) == 0


def main():
    tmp = tempfile.mkdtemp(prefix="zork_conf_anvil_")
    sh_dir = os.path.join(tmp, "shanghai")
    ca_dir = os.path.join(tmp, "cancun")
    anvil = None
    try:
        subprocess.check_call(
            ["cargo", "run", "-q", "-p", "zorkc", "--", "build", CONTRACT, "--target", "evm", "-o", sh_dir],
            cwd=ROOT,
        )
        subprocess.check_call(
            ["cargo", "run", "-q", "-p", "zorkc", "--", "build", CONTRACT, "--target", "evm", "--evm-version", "cancun", "-o", ca_dir],
            cwd=ROOT,
        )
        anvil = subprocess.Popen(
            ["anvil", "--port", str(ANVIL_PORT), "--hardfork", "cancun", "--silent"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        for _ in range(30):
            try:
                rpc("eth_blockNumber")
                break
            except Exception:
                time.sleep(0.1)

        with open(os.path.join(sh_dir, "allfeaturesconformance.bin")) as f:
            sh_native = f.read().strip()
        with open(os.path.join(ca_dir, "allfeaturesconformance.bin")) as f:
            ca_native = f.read().strip()
        sh_yul = solc_yul_bin(os.path.join(sh_dir, "allfeaturesconformance.yul"), "shanghai")
        ca_yul = solc_yul_bin(os.path.join(ca_dir, "allfeaturesconformance.yul"), "cancun")

        ok = True
        ok &= run_variant_suite("Shanghai native .bin", sh_native)
        ok &= run_variant_suite("Cancun EIP-1153 native .bin", ca_native)
        ok &= run_variant_suite("solc Yul Shanghai", sh_yul)
        ok &= run_variant_suite("solc Yul Cancun", ca_yul)
        sys.exit(0 if ok else 1)
    finally:
        if anvil:
            anvil.terminate()
            anvil.wait(timeout=5)
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
