#!/usr/bin/env python3
"""Live Anvil end-to-end test suite for SupplyChainLedger (all 4 EVM variants)."""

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
ANVIL_PORT = 18551
RPC_URL = f"http://127.0.0.1:{ANVIL_PORT}"

ACCT0 = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"  # manager / manufacturer
ACCT1 = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"  # carrier
ACCT2 = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"  # receiver
ACCT3 = "0x90F79bf6EB2c4f870365E785982E1f101E93b906"  # outsider
ZERO_ADDR = "0x0000000000000000000000000000000000000000"

WH_1 = "0x" + "00" * 31 + "01"
SHIP_1 = "0x" + "00" * 31 + "11"
SHIP_2 = "0x" + "00" * 31 + "12"
SHIP_3 = "0x" + "00" * 31 + "13"
SEAL_A = "0x" + "00" * 31 + "21"
SEAL_B = "0x" + "00" * 31 + "22"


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


def eth_call_i64(to, data, sender=ACCT0):
    v = int(eth_call_raw(to, data, sender), 16)
    return v - (1 << 256) if v >= (1 << 255) else v


def decode_abi_bytes(hex_data):
    raw = bytes.fromhex(hex_data[2:])
    if len(raw) < 64:
        return b""
    offset = int.from_bytes(raw[0:32], "big")
    length = int.from_bytes(raw[offset:offset + 32], "big")
    return raw[offset + 32:offset + 32 + length]


def solc_yul_bin(yul_path, evm_version):
    out = subprocess.check_output(
        ["solc", "--strict-assembly", "--optimize", "--evm-version", evm_version, "--bin", yul_path],
        text=True,
        stderr=subprocess.DEVNULL,
    )
    return [ln.strip() for ln in out.splitlines() if ln.strip()][-1]


def build_variants(work_dir):
    src = os.path.join(SUITE_DIR, "supply_chain.zork")
    zorkc = os.path.join(ROOT, "target", "release", "zorkc")
    sh_dir = os.path.join(work_dir, "sh")
    ca_dir = os.path.join(work_dir, "ca")
    subprocess.check_call([zorkc, "build", src, "--target", "evm", "--evm-version", "shanghai", "-o", sh_dir])
    subprocess.check_call([zorkc, "build", src, "--target", "evm", "--evm-version", "cancun", "-o", ca_dir])
    sh_bin = open(os.path.join(sh_dir, "supplychainledger.bin")).read().strip()
    ca_bin = open(os.path.join(ca_dir, "supplychainledger.bin")).read().strip()
    sh_yul = solc_yul_bin(os.path.join(sh_dir, "supplychainledger.yul"), "shanghai")
    ca_yul = solc_yul_bin(os.path.join(ca_dir, "supplychainledger.yul"), "cancun")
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

    # Negative init: zero manager must revert
    bad_init = cast_abi_encode("f(bytes32,address,uint16)", WH_1, ZERO_ADDR, 6500)
    check("init rejects zero manager", deploy_bytecode(bc, bad_init) is None)

    # Valid init
    init_args = cast_abi_encode("f(bytes32,address,uint16)", WH_1, ACCT0, 6500)
    addr = deploy_bytecode(bc, init_args)
    check("deploy valid init", addr is not None)
    if addr is None:
        return passed, failed

    # Initial views (including String & Bytes)
    cnt = eth_call_u256(addr, cast_calldata("shipment_count(bytes32)", WH_1))
    check("initial shipment_count == 0", cnt == 0, f"got {cnt}")

    lbl = decode_abi_bytes(eth_call_raw(addr, cast_calldata("warehouse_label(bytes32)", WH_1)))
    check("warehouse_label == ColdHub", lbl == b"ColdHub", f"got {lbl!r}")

    tag = decode_abi_bytes(eth_call_raw(addr, cast_calldata("warehouse_tag(bytes32)", WH_1)))
    check("warehouse_tag == WH-01", tag == b"WH-01", f"got {tag!r}")

    # Register shipment 1 (ACCT0 manufacturer, ACCT1 carrier, ACCT2 receiver)
    ok, logs = send_tx(
        addr,
        cast_calldata(
            "register_shipment(bytes32,bytes32,uint64,address,address,uint32,uint64,uint128)",
            WH_1, SHIP_1, 101, ACCT1, ACCT2, 10, 500, 25000,
        ),
        sender=ACCT0,
    )
    check("register_shipment 1 succeeds", ok)
    check("register_shipment 1 emits log", len(logs) >= 1, f"logs={len(logs)}")

    # Verify state after register_shipment
    cnt = eth_call_u256(addr, cast_calldata("shipment_count(bytes32)", WH_1))
    check("shipment_count == 1", cnt == 1, f"got {cnt}")
    st = eth_call_u256(addr, cast_calldata("shipment_status(bytes32)", SHIP_1))
    check("shipment 1 status == 1", st == 1, f"got {st}")
    val = eth_call_u256(addr, cast_calldata("shipment_value(bytes32)", SHIP_1))
    check("shipment 1 value == 25000", val == 25000, f"got {val}")

    # Negative: register_shipment with zero batch_count
    ok_zero, _ = send_tx(
        addr,
        cast_calldata(
            "register_shipment(bytes32,bytes32,uint64,address,address,uint32,uint64,uint128)",
            WH_1, SHIP_2, 102, ACCT1, ACCT2, 0, 500, 100,
        ),
        sender=ACCT0,
    )
    check("register_shipment rejects zero batch_count", not ok_zero)

    # Negative auth: outsider cannot log_checkpoint (only carrier ACCT1)
    ok_bad_c, _ = send_tx(
        addr,
        cast_calldata("log_checkpoint(bytes32,uint64,int64,uint16,uint64)", SHIP_1, 101, -5, 4500, 1000),
        sender=ACCT3,
    )
    check("log_checkpoint rejects non-carrier", not ok_bad_c)

    # Happy path if/else false branch: humidity <= 8000 stays status 1; negative i64 temp (-5)
    ok_cp1, logs_cp1 = send_tx(
        addr,
        cast_calldata("log_checkpoint(bytes32,uint64,int64,uint16,uint64)", SHIP_1, 101, -5, 4500, 1000),
        sender=ACCT1,
    )
    check("log_checkpoint normal humidity ok", ok_cp1 and len(logs_cp1) >= 1)
    st = eth_call_u256(addr, cast_calldata("shipment_status(bytes32)", SHIP_1))
    check("shipment 1 status stays 1", st == 1, f"got {st}")
    tmp = eth_call_i64(addr, cast_calldata("shipment_temp(bytes32)", SHIP_1))
    check("shipment 1 negative i64 temp == -5", tmp == -5, f"got {tmp}")

    # Negative auth: outsider cannot confirm_delivery (only receiver ACCT2)
    ok_bad_r, _ = send_tx(addr, cast_calldata("confirm_delivery(bytes32,uint64)", SHIP_1, 101), sender=ACCT1)
    check("confirm_delivery rejects non-receiver", not ok_bad_r)

    # Confirm delivery by receiver ACCT2 -> status 2
    ok_del, logs_del = send_tx(addr, cast_calldata("confirm_delivery(bytes32,uint64)", SHIP_1, 101), sender=ACCT2)
    check("confirm_delivery succeeds", ok_del and len(logs_del) >= 1)
    st = eth_call_u256(addr, cast_calldata("shipment_status(bytes32)", SHIP_1))
    check("shipment 1 status == 2 (delivered)", st == 2, f"got {st}")

    # Register shipment 2 and test high-humidity if/else true branch -> status 3 (disputed)
    ok2, _ = send_tx(
        addr,
        cast_calldata(
            "register_shipment(bytes32,bytes32,uint64,address,address,uint32,uint64,uint128)",
            WH_1, SHIP_2, 102, ACCT1, ACCT2, 5, 200, 10000,
        ),
        sender=ACCT0,
    )
    check("register_shipment 2 succeeds", ok2)
    ok_cp2, _ = send_tx(
        addr,
        cast_calldata("log_checkpoint(bytes32,uint64,int64,uint16,uint64)", SHIP_2, 102, 18, 9200, 2000),
        sender=ACCT1,
    )
    check("log_checkpoint high humidity ok", ok_cp2)
    st2 = eth_call_u256(addr, cast_calldata("shipment_status(bytes32)", SHIP_2))
    check("shipment 2 status == 3 (disputed via if branch)", st2 == 3, f"got {st2}")

    # Register shipment 3 and test open_dispute directly (auth + status 3 + event)
    ok3, _ = send_tx(
        addr,
        cast_calldata(
            "register_shipment(bytes32,bytes32,uint64,address,address,uint32,uint64,uint128)",
            WH_1, SHIP_3, 103, ACCT1, ACCT2, 3, 150, 7500,
        ),
        sender=ACCT0,
    )
    check("register_shipment 3 succeeds", ok3)
    ok_disp_bad, _ = send_tx(addr, cast_calldata("open_dispute(bytes32,uint64)", SHIP_3, 103), sender=ACCT1)
    check("open_dispute rejects non-receiver", not ok_disp_bad)
    ok_disp, logs_disp = send_tx(addr, cast_calldata("open_dispute(bytes32,uint64)", SHIP_3, 103), sender=ACCT2)
    check("open_dispute succeeds with event", ok_disp and len(logs_disp) >= 1)
    st3 = eth_call_u256(addr, cast_calldata("shipment_status(bytes32)", SHIP_3))
    check("shipment 3 status == 3 (open_dispute)", st3 == 3, f"got {st3}")

    # Resource CustodySeal lifecycle: issue -> transfer -> retire + seal_balance & auth checks
    ok_iss, logs_iss = send_tx(addr, cast_calldata("issue_seal(bytes32,bytes32,uint128)", WH_1, SEAL_A, 1000), sender=ACCT0)
    check("issue_seal succeeds", ok_iss and len(logs_iss) >= 1)
    ok_iss_bad, _ = send_tx(addr, cast_calldata("issue_seal(bytes32,bytes32,uint128)", WH_1, SEAL_A, 100), sender=ACCT3)
    check("issue_seal rejects non-manager", not ok_iss_bad)
    ok_tr_bad, _ = send_tx(addr, cast_calldata("transfer_seal(bytes32,bytes32,uint128)", SEAL_A, SEAL_B, 100), sender=ACCT3)
    check("transfer_seal rejects non-owner", not ok_tr_bad)
    ok_tr, logs_tr = send_tx(addr, cast_calldata("transfer_seal(bytes32,bytes32,uint128)", SEAL_A, SEAL_B, 400), sender=ACCT0)
    check("transfer_seal succeeds", ok_tr and len(logs_tr) >= 1)
    bal_a = eth_call_u256(addr, cast_calldata("seal_balance(bytes32)", SEAL_A))
    bal_b = eth_call_u256(addr, cast_calldata("seal_balance(bytes32)", SEAL_B))
    check("seal balances after transfer (600, 400)", bal_a == 600 and bal_b == 400, f"got {bal_a}, {bal_b}")
    ok_ret_bad, _ = send_tx(addr, cast_calldata("retire_seal(bytes32,bytes32,uint128)", WH_1, SEAL_B, 50), sender=ACCT3)
    check("retire_seal rejects non-manager", not ok_ret_bad)
    ok_ret, logs_ret = send_tx(addr, cast_calldata("retire_seal(bytes32,bytes32,uint128)", WH_1, SEAL_B, 100), sender=ACCT0)
    check("retire_seal succeeds", ok_ret and len(logs_ret) >= 1)
    bal_b2 = eth_call_u256(addr, cast_calldata("seal_balance(bytes32)", SEAL_B))
    check("seal B balance after retire == 300", bal_b2 == 300, f"got {bal_b2}")

    # ping_warehouse by anyone
    ping_v = eth_call_u256(addr, cast_calldata("ping_warehouse(bytes32)", WH_1), sender=ACCT3)
    check("ping_warehouse returns 3", ping_v == 3, f"got {ping_v}")

    # Pause & verify auth + register_shipment blocked while paused
    ok_p_bad, _ = send_tx(addr, cast_calldata("set_paused(bytes32,bool)", WH_1, "true"), sender=ACCT3)
    check("set_paused rejects non-manager", not ok_p_bad)
    ok_p, logs_p = send_tx(addr, cast_calldata("set_paused(bytes32,bool)", WH_1, "true"), sender=ACCT0)
    check("set_paused(true) succeeds", ok_p and len(logs_p) >= 1)
    ok_while_p, _ = send_tx(
        addr,
        cast_calldata(
            "register_shipment(bytes32,bytes32,uint64,address,address,uint32,uint64,uint128)",
            WH_1, SHIP_2, 103, ACCT1, ACCT2, 1, 10, 10,
        ),
        sender=ACCT0,
    )
    check("register_shipment blocked when paused", not ok_while_p)

    # Unpause
    ok_up, _ = send_tx(addr, cast_calldata("set_paused(bytes32,bool)", WH_1, "false"), sender=ACCT0)
    check("set_paused(false) succeeds", ok_up)

    return passed, failed


def main():
    work_dir = tempfile.mkdtemp(prefix="zork_sc_anvil_")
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
            print(f"[{status}] SupplyChainLedger ({label}): {p} passed, {len(f)} failed")
            for err in f:
                print(f"    - {err}")
        print(f"TOTAL SupplyChainLedger Anvil: {total_passed} passed, {total_failed} failed")
        if total_failed:
            sys.exit(1)
    finally:
        anvil.terminate()
        anvil.wait(timeout=5)
        shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
