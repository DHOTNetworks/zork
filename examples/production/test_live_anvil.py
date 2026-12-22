#!/usr/bin/env python3
"""Live Anvil end-to-end functional & adversarial test suite for examples/production/*.zork.

Tests all 5 production contracts across all 4 EVM build variants:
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
PROD_DIR = os.path.dirname(__file__)
ANVIL_PORT = 18549
RPC_URL = f"http://127.0.0.1:{ANVIL_PORT}"

ACCT0 = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
ACCT1 = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
ACCT2 = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"
ZERO_ADDR = "0x0000000000000000000000000000000000000000"

ID_1 = "0x" + "00" * 31 + "01"
ID_2 = "0x" + "00" * 31 + "02"
ID_3 = "0x" + "00" * 31 + "03"
ID_4 = "0x" + "00" * 31 + "04"
ID_5 = "0x" + "00" * 31 + "05"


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
        for _ in range(30):
            rcpt = rpc("eth_getTransactionReceipt", [txh])
            if rcpt is not None:
                break
            time.sleep(0.05)
        if rcpt and rcpt["status"] == "0x1":
            return rcpt["contractAddress"]
        return None
    except RuntimeError:
        return None


def send_tx(to, data, sender=ACCT0, value=0):
    tx = {"from": sender, "to": to, "data": data, "gas": hex(4_000_000)}
    if value:
        tx["value"] = hex(value)
    try:
        txh = rpc("eth_sendTransaction", [tx])
        rcpt = None
        for _ in range(30):
            rcpt = rpc("eth_getTransactionReceipt", [txh])
            if rcpt is not None:
                break
            time.sleep(0.05)
        return bool(rcpt and rcpt["status"] == "0x1")
    except RuntimeError:
        return False


def eth_call_u256(to, data):
    res = rpc("eth_call", [{"to": to, "data": data}, "latest"])
    return int(res, 16)


def solc_yul_bin(yul_path, evm_version):
    out = subprocess.check_output(
        ["solc", "--strict-assembly", "--optimize", "--evm-version", evm_version, "--bin", yul_path],
        text=True,
        stderr=subprocess.DEVNULL,
    )
    return [ln.strip() for ln in out.splitlines() if ln.strip()][-1]


def build_contract_variants(work_dir, name, stem):
    src = os.path.join(PROD_DIR, f"{name}.zork")
    sh_dir = os.path.join(work_dir, f"{name}_sh")
    ca_dir = os.path.join(work_dir, f"{name}_ca")
    subprocess.check_call(
        ["cargo", "run", "-q", "-p", "zorkc", "--", "build", src, "--target", "evm", "--evm-version", "shanghai", "-o", sh_dir],
        cwd=ROOT,
    )
    subprocess.check_call(
        ["cargo", "run", "-q", "-p", "zorkc", "--", "build", src, "--target", "evm", "--evm-version", "cancun", "-o", ca_dir],
        cwd=ROOT,
    )
    sh_bin = open(os.path.join(sh_dir, f"{stem}.bin")).read().strip()
    ca_bin = open(os.path.join(ca_dir, f"{stem}.bin")).read().strip()
    sh_yul = solc_yul_bin(os.path.join(sh_dir, f"{stem}.yul"), "shanghai")
    ca_yul = solc_yul_bin(os.path.join(ca_dir, f"{stem}.yul"), "cancun")
    return [
        ("Shanghai native .bin", sh_bin),
        ("Cancun native .bin", ca_bin),
        ("solc Yul Shanghai", sh_yul),
        ("solc Yul Cancun", ca_yul),
    ]


def test_prod_token(bc):
    # Invalid init: max_supply == 0
    assert deploy_bytecode(bc, cast_abi_encode("constructor(bytes32,address,uint128)", ID_1, ACCT0, 0)) is None
    addr = deploy_bytecode(bc, cast_abi_encode("constructor(bytes32,address,uint128)", ID_1, ACCT0, 1000))
    assert addr is not None

    # Unauthorized mint
    assert not send_tx(addr, cast_calldata("mint(bytes32,bytes32,address,uint128)", ID_1, ID_2, ACCT1, 100), sender=ACCT1)
    # Valid mint
    assert send_tx(addr, cast_calldata("mint(bytes32,bytes32,address,uint128)", ID_1, ID_2, ACCT1, 400), sender=ACCT0)
    assert eth_call_u256(addr, cast_calldata("get_supply(bytes32)", ID_1)) == 400
    assert eth_call_u256(addr, cast_calldata("balance_of(bytes32,address)", ID_2, ACCT1)) == 400
    # Over-cap mint reverts
    assert not send_tx(addr, cast_calldata("mint(bytes32,bytes32,address,uint128)", ID_1, ID_2, ACCT1, 601), sender=ACCT0)
    # Dirty upper 96-bit address reverts
    dirty_addr = "0x000000000000000000000001" + ACCT2[2:]
    raw_dirty = cast_calldata("transfer(bytes32,bytes32,address,uint128)", ID_1, ID_2, ACCT2, 10)
    raw_dirty = raw_dirty[:10 + 128] + dirty_addr[2:].rjust(64, "0") + raw_dirty[10 + 192:]
    assert not send_tx(addr, raw_dirty, sender=ACCT1)
    # Approve & transfer_from
    assert send_tx(addr, cast_calldata("approve(bytes32,bytes32,address,uint128)", ID_1, ID_2, ACCT2, 150), sender=ACCT1)
    assert eth_call_u256(addr, cast_calldata("allowance_of(bytes32,address,address)", ID_2, ACCT1, ACCT2)) == 150
    assert not send_tx(addr, cast_calldata("transfer_from(bytes32,bytes32,address,address,uint128)", ID_1, ID_2, ACCT1, ACCT2, 151), sender=ACCT2)
    assert send_tx(addr, cast_calldata("transfer_from(bytes32,bytes32,address,address,uint128)", ID_1, ID_2, ACCT1, ACCT2, 150), sender=ACCT2)
    assert eth_call_u256(addr, cast_calldata("balance_of(bytes32,address)", ID_2, ACCT1)) == 250
    assert eth_call_u256(addr, cast_calldata("balance_of(bytes32,address)", ID_2, ACCT2)) == 150
    # Burn
    assert send_tx(addr, cast_calldata("burn(bytes32,bytes32,uint128)", ID_1, ID_2, 50), sender=ACCT2)
    assert eth_call_u256(addr, cast_calldata("get_supply(bytes32)", ID_1)) == 350
    # Pause blocks actions
    assert send_tx(addr, cast_calldata("pause(bytes32)", ID_1), sender=ACCT0)
    assert not send_tx(addr, cast_calldata("transfer(bytes32,bytes32,address,uint128)", ID_1, ID_2, ACCT2, 10), sender=ACCT1)
    assert send_tx(addr, cast_calldata("unpause(bytes32)", ID_1), sender=ACCT0)
    # Non-payable ETH rejected & unknown selector / short calldata rejected
    assert not send_tx(addr, cast_calldata("transfer(bytes32,bytes32,address,uint128)", ID_1, ID_2, ACCT2, 10), sender=ACCT1, value=1)
    assert not send_tx(addr, "0xdeadbeef", sender=ACCT0)
    assert not send_tx(addr, "0x1234", sender=ACCT0)


def test_prod_vault(bc):
    addr = deploy_bytecode(bc, cast_abi_encode("constructor(bytes32,address,uint128,uint128)", ID_1, ACCT0, 10000, 200))
    assert addr is not None
    # Tiered helper fee: < 1000 uses 200 bps (2%); >= 1000 uses 100 bps (1%)
    assert eth_call_u256(addr, cast_calldata("preview_fee(bytes32,uint128)", ID_1, 500)) == 10
    assert eth_call_u256(addr, cast_calldata("preview_fee(bytes32,uint128)", ID_1, 2000)) == 20
    # Invalid fee_bps > 1000 reverts
    assert not send_tx(addr, cast_calldata("set_fee_bps(bytes32,uint128)", ID_1, 1001), sender=ACCT0)
    assert send_tx(addr, cast_calldata("set_fee_bps(bytes32,uint128)", ID_1, 400), sender=ACCT0)
    assert eth_call_u256(addr, cast_calldata("preview_fee(bytes32,uint128)", ID_1, 500)) == 20
    assert eth_call_u256(addr, cast_calldata("preview_fee(bytes32,uint128)", ID_1, 1000)) == 20
    # Unauthorized pause reverts
    assert not send_tx(addr, cast_calldata("pause(bytes32)", ID_1), sender=ACCT1)
    assert send_tx(addr, cast_calldata("pause(bytes32)", ID_1), sender=ACCT0)
    assert not send_tx(addr, cast_calldata("deposit(bytes32,bytes32,bytes32,bytes32,uint128)", ID_1, ID_2, ID_3, ID_4, 100), sender=ACCT1)
    assert send_tx(addr, cast_calldata("unpause(bytes32)", ID_1), sender=ACCT0)
    # Funded TokenBalance happy path: mint -> deposit (with tiered fee) -> withdraw
    assert not send_tx(addr, cast_calldata("mint_tokens(bytes32,bytes32,address,uint128)", ID_1, ID_3, ACCT1, 2000), sender=ACCT1)
    assert send_tx(addr, cast_calldata("mint_tokens(bytes32,bytes32,address,uint128)", ID_1, ID_3, ACCT1, 2000), sender=ACCT0)
    assert eth_call_u256(addr, cast_calldata("vault_balance(bytes32)", ID_3)) == 2000
    # 1000 deposit at 400 bps (eff = 200 bps = 2% -> fee = 20, net = 980)
    assert send_tx(addr, cast_calldata("deposit(bytes32,bytes32,bytes32,bytes32,uint128)", ID_1, ID_2, ID_3, ID_4, 1000), sender=ACCT1)
    assert eth_call_u256(addr, cast_calldata("shares_of(bytes32,address)", ID_2, ACCT1)) == 980
    assert eth_call_u256(addr, cast_calldata("vault_balance(bytes32)", ID_3)) == 1000
    assert eth_call_u256(addr, cast_calldata("vault_balance(bytes32)", ID_4)) == 1000
    # Over-share withdraw reverts; valid withdraw transfers back
    assert not send_tx(addr, cast_calldata("withdraw(bytes32,bytes32,bytes32,bytes32,uint128)", ID_1, ID_2, ID_3, ID_4, 981), sender=ACCT1)
    assert send_tx(addr, cast_calldata("withdraw(bytes32,bytes32,bytes32,bytes32,uint128)", ID_1, ID_2, ID_3, ID_4, 480), sender=ACCT1)
    assert eth_call_u256(addr, cast_calldata("shares_of(bytes32,address)", ID_2, ACCT1)) == 500
    assert eth_call_u256(addr, cast_calldata("vault_balance(bytes32)", ID_3)) == 1480
    assert eth_call_u256(addr, cast_calldata("vault_balance(bytes32)", ID_4)) == 520
    assert not send_tx(addr, "0xdeadbeef", sender=ACCT0)


def test_prod_escrow(bc):
    now = int(rpc("eth_getBlockByNumber", ["latest", False])["timestamp"], 16)
    deadline = now + 3600
    addr = deploy_bytecode(
        bc,
        cast_abi_encode("constructor(bytes32,address,address,address,uint128,uint64)", ID_1, ACCT0, ACCT1, ACCT2, 1000, deadline),
    )
    assert addr is not None
    assert eth_call_u256(addr, cast_calldata("get_deal_released(bytes32)", ID_1)) == 0
    # Zero buyer init rejected
    assert deploy_bytecode(bc, cast_abi_encode("constructor(bytes32,address,address,address,uint128,uint64)", ID_1, ZERO_ADDR, ACCT1, ACCT2, 1000, deadline)) is None
    # Unfunded release / dispute revert
    assert not send_tx(addr, cast_calldata("release_milestone(bytes32,bytes32,bytes32,uint128)", ID_1, ID_2, ID_3, 100), sender=ACCT0)
    assert not send_tx(addr, cast_calldata("raise_dispute(bytes32)", ID_1), sender=ACCT0)
    # Funded escrow lifecycle: arbiter mints -> buyer funds -> milestone release -> dispute -> refund
    assert not send_tx(addr, cast_calldata("mint_tokens(bytes32,bytes32,address,uint128)", ID_1, ID_2, ACCT0, 1000), sender=ACCT0)
    assert send_tx(addr, cast_calldata("mint_tokens(bytes32,bytes32,address,uint128)", ID_1, ID_2, ACCT0, 1000), sender=ACCT2)
    assert eth_call_u256(addr, cast_calldata("vault_balance(bytes32)", ID_2)) == 1000
    assert send_tx(addr, cast_calldata("fund(bytes32,bytes32,bytes32)", ID_1, ID_2, ID_3), sender=ACCT0)
    assert eth_call_u256(addr, cast_calldata("vault_balance(bytes32)", ID_2)) == 0
    assert eth_call_u256(addr, cast_calldata("vault_balance(bytes32)", ID_3)) == 1000
    assert send_tx(addr, cast_calldata("release_milestone(bytes32,bytes32,bytes32,uint128)", ID_1, ID_3, ID_4, 400), sender=ACCT0)
    assert eth_call_u256(addr, cast_calldata("get_deal_released(bytes32)", ID_1)) == 400
    assert eth_call_u256(addr, cast_calldata("vault_balance(bytes32)", ID_3)) == 600
    assert eth_call_u256(addr, cast_calldata("vault_balance(bytes32)", ID_4)) == 400
    assert send_tx(addr, cast_calldata("raise_dispute(bytes32)", ID_1), sender=ACCT0)
    assert not send_tx(addr, cast_calldata("release_milestone(bytes32,bytes32,bytes32,uint128)", ID_1, ID_3, ID_4, 100), sender=ACCT0)
    assert send_tx(addr, cast_calldata("resolve_refund(bytes32,bytes32,bytes32)", ID_1, ID_3, ID_2), sender=ACCT2)
    assert eth_call_u256(addr, cast_calldata("vault_balance(bytes32)", ID_3)) == 0
    assert eth_call_u256(addr, cast_calldata("vault_balance(bytes32)", ID_2)) == 600
    assert not send_tx(addr, "0xdeadbeef", sender=ACCT0)


def test_prod_multisig(bc):
    addr = deploy_bytecode(bc, cast_abi_encode("constructor(bytes32,address,uint64,uint64,uint64)", ID_1, ACCT0, 1, 1, 120))
    assert addr is not None
    # Invalid threshold init (threshold > owner_count)
    assert deploy_bytecode(bc, cast_abi_encode("constructor(bytes32,address,uint64,uint64,uint64)", ID_1, ACCT0, 1, 2, 120)) is None
    # Add owners & raise threshold to 2
    assert send_tx(addr, cast_calldata("add_owner(bytes32,address)", ID_1, ACCT1), sender=ACCT0)
    assert send_tx(addr, cast_calldata("add_owner(bytes32,address)", ID_1, ACCT2), sender=ACCT0)
    assert send_tx(addr, cast_calldata("set_threshold(bytes32,uint64)", ID_1, 2), sender=ACCT0)
    assert not send_tx(addr, cast_calldata("set_threshold(bytes32,uint64)", ID_1, 4), sender=ACCT0)
    # Submit, approve, revoke, approve x2
    assert not send_tx(addr, cast_calldata("submit_tx(bytes32,bytes32,uint64)", ID_1, ID_2, 1), sender=ZERO_ADDR)
    assert send_tx(addr, cast_calldata("submit_tx(bytes32,bytes32,uint64)", ID_1, ID_2, 1), sender=ACCT0)
    assert send_tx(addr, cast_calldata("approve_tx(bytes32,bytes32)", ID_1, ID_2), sender=ACCT0)
    # Double approve reverts
    assert not send_tx(addr, cast_calldata("approve_tx(bytes32,bytes32)", ID_1, ID_2), sender=ACCT0)
    assert eth_call_u256(addr, cast_calldata("get_approvals(bytes32)", ID_2)) == 1
    assert send_tx(addr, cast_calldata("revoke_tx(bytes32,bytes32)", ID_1, ID_2), sender=ACCT0)
    assert eth_call_u256(addr, cast_calldata("get_approvals(bytes32)", ID_2)) == 0
    assert send_tx(addr, cast_calldata("approve_tx(bytes32,bytes32)", ID_1, ID_2), sender=ACCT0)
    # Cannot queue with 1/2 approvals
    now = int(rpc("eth_getBlockByNumber", ["latest", False])["timestamp"], 16)
    assert not send_tx(addr, cast_calldata("queue_tx(bytes32,bytes32,uint64)", ID_1, ID_2, now + 200), sender=ACCT0)
    assert send_tx(addr, cast_calldata("approve_tx(bytes32,bytes32)", ID_1, ID_2), sender=ACCT1)
    assert eth_call_u256(addr, cast_calldata("get_approvals(bytes32)", ID_2)) == 2
    # Short ETA rejected
    assert not send_tx(addr, cast_calldata("queue_tx(bytes32,bytes32,uint64)", ID_1, ID_2, now + 10), sender=ACCT0)
    eta = now + 200
    assert send_tx(addr, cast_calldata("queue_tx(bytes32,bytes32,uint64)", ID_1, ID_2, eta), sender=ACCT0)
    # Pre-ETA execute reverts
    assert not send_tx(addr, cast_calldata("execute_tx(bytes32,bytes32)", ID_1, ID_2), sender=ACCT0)
    # Time warp past ETA and execute
    rpc("evm_increaseTime", [300])
    rpc("evm_mine", [])
    assert send_tx(addr, cast_calldata("execute_tx(bytes32,bytes32)", ID_1, ID_2), sender=ACCT2)
    # Double execute reverts
    assert not send_tx(addr, cast_calldata("execute_tx(bytes32,bytes32)", ID_1, ID_2), sender=ACCT0)


def test_prod_amm(bc):
    addr = deploy_bytecode(bc, cast_abi_encode("constructor(bytes32,address,uint128)", ID_1, ACCT0, 30))
    assert addr is not None
    # Invalid fee_bps > 500 init rejected
    assert deploy_bytecode(bc, cast_abi_encode("constructor(bytes32,address,uint128)", ID_1, ACCT0, 501)) is None
    # Quote on empty pool returns 0 (multi-block if/else view CFG)
    assert eth_call_u256(addr, cast_calldata("quote_a_for_b(bytes32,uint128)", ID_1, 100)) == 0
    assert eth_call_u256(addr, cast_calldata("lp_of(bytes32,address)", ID_1, ACCT0)) == 0
    # Unauthorized pause reverts; admin pause/unpause works
    assert not send_tx(addr, cast_calldata("pause(bytes32)", ID_1), sender=ACCT1)
    assert send_tx(addr, cast_calldata("pause(bytes32)", ID_1), sender=ACCT0)
    assert send_tx(addr, cast_calldata("unpause(bytes32)", ID_1), sender=ACCT0)
    # Swap on empty pool reverts
    assert not send_tx(addr, cast_calldata("swap_a_for_b(bytes32,bytes32,bytes32,bytes32,bytes32,uint128,uint128)", ID_1, ID_2, ID_3, ID_4, ID_5, 10, 1), sender=ACCT0)
    # Funded AMM lifecycle: mint -> add_liquidity -> quote -> swap_a_for_b -> swap_b_for_a -> remove_liquidity
    assert not send_tx(addr, cast_calldata("mint_tokens(bytes32,bytes32,address,uint128)", ID_1, ID_2, ACCT1, 2000), sender=ACCT1)
    assert send_tx(addr, cast_calldata("mint_tokens(bytes32,bytes32,address,uint128)", ID_1, ID_2, ACCT1, 2000), sender=ACCT0)
    assert send_tx(addr, cast_calldata("mint_tokens(bytes32,bytes32,address,uint128)", ID_1, ID_3, ACCT1, 2000), sender=ACCT0)
    assert send_tx(addr, cast_calldata("add_liquidity(bytes32,bytes32,bytes32,bytes32,bytes32,uint128,uint128)", ID_1, ID_2, ID_3, ID_4, ID_5, 1000, 1000), sender=ACCT1)
    assert eth_call_u256(addr, cast_calldata("lp_of(bytes32,address)", ID_1, ACCT1)) == 2000
    assert eth_call_u256(addr, cast_calldata("vault_balance(bytes32)", ID_4)) == 1000
    assert eth_call_u256(addr, cast_calldata("vault_balance(bytes32)", ID_5)) == 1000
    q = eth_call_u256(addr, cast_calldata("quote_a_for_b(bytes32,uint128)", ID_1, 100))
    assert q > 0
    assert not send_tx(addr, cast_calldata("swap_a_for_b(bytes32,bytes32,bytes32,bytes32,bytes32,uint128,uint128)", ID_1, ID_2, ID_3, ID_4, ID_5, 100, q + 1), sender=ACCT1)
    assert send_tx(addr, cast_calldata("swap_a_for_b(bytes32,bytes32,bytes32,bytes32,bytes32,uint128,uint128)", ID_1, ID_2, ID_3, ID_4, ID_5, 100, q), sender=ACCT1)
    assert eth_call_u256(addr, cast_calldata("vault_balance(bytes32)", ID_4)) == 1100
    assert eth_call_u256(addr, cast_calldata("vault_balance(bytes32)", ID_5)) == 1000 - q
    assert send_tx(addr, cast_calldata("swap_b_for_a(bytes32,bytes32,bytes32,bytes32,bytes32,uint128,uint128)", ID_1, ID_2, ID_3, ID_4, ID_5, 50, 1), sender=ACCT1)
    assert send_tx(addr, cast_calldata("remove_liquidity(bytes32,bytes32,bytes32,bytes32,bytes32,uint128)", ID_1, ID_2, ID_3, ID_4, ID_5, 1000), sender=ACCT1)
    assert eth_call_u256(addr, cast_calldata("lp_of(bytes32,address)", ID_1, ACCT1)) == 1000
    assert not send_tx(addr, "0xdeadbeef", sender=ACCT0)


def main():
    work_dir = tempfile.mkdtemp(prefix="zork_prod_anvil_")
    anvil = subprocess.Popen(
        ["anvil", "--port", str(ANVIL_PORT), "--silent"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        for _ in range(50):
            try:
                rpc("eth_blockNumber")
                break
            except Exception:
                time.sleep(0.1)
        else:
            raise RuntimeError("anvil failed to start")

        contracts = [
            ("prod_token", "prodtoken", test_prod_token),
            ("prod_vault", "prodvault", test_prod_vault),
            ("prod_escrow", "prodescrow", test_prod_escrow),
            ("prod_multisig", "prodmultisig", test_prod_multisig),
            ("prod_amm", "prodamm", test_prod_amm),
        ]
        total = 0
        for name, stem, fn in contracts:
            variants = build_contract_variants(work_dir, name, stem)
            for label, bc in variants:
                fn(bc)
                total += 1
                print(f"[PASS] {name:14s} | {label}")
        print(f"\nALL {total}/{total} PRODUCTION EVM VARIANT SUITES PASSED")
    finally:
        anvil.terminate()
        try:
            anvil.wait(timeout=5)
        except subprocess.TimeoutExpired:
            anvil.kill()
        shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
