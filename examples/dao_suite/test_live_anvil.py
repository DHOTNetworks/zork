#!/usr/bin/env python3
"""
Live Anvil deployment, functional, and adversarial security regression suite for Web3Dao.
Deploys and tests ALL EVM compiler targets:
  1) Native zorkc asm Shanghai (out/dao_suite/web3dao.bin)
  2) Native zorkc asm Cancun EIP-1153 (out/dao_suite_cancun/web3dao.bin)
  3) solc-compiled Yul Shanghai (out/dao_suite/web3dao.yul)
  4) solc-compiled Yul Cancun EIP-1153 (out/dao_suite_cancun/web3dao.yul)
Every fixed bug is individually reproduced and verified with proper prerequisites.
"""

import json
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path("/Users/karan/zork")
FOUNDRY = Path.home() / ".foundry" / "bin"
ANVIL = str(FOUNDRY / "anvil")
CAST = str(FOUNDRY / "cast")
SOLC = "solc"
RPC = "http://127.0.0.1:18545"

# Anvil default test accounts
DEPLOYER = ("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266", "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80")
OWNER    = ("0x70997970C51812dc3A010C7d01b50e0d17dc79C8", "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d")
GUARDIAN = ("0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC", "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a")
GOV      = ("0x90F79bf6EB2c4f870365E785982E1f101E93b906", "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6")
TIMELOCK = ("0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65", "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a")
MEMBER   = ("0x9965507D1a55bcC2695C58ba16FB37d819B0A4dc", "0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba")
MEMBER2  = ("0x976EA74026E726554dB657fA54763abd0C3a0aa9", "0x92db14e403b83dfe3df233f83dfa3a0d7096f21ca9b0d6d6b8d88b2b4ec1564e")
ATTACKER = ("0xa0Ee7A142d267C1f36714E4a8F75612F20a79720", "0x2a871d0798f97d79848a013d4936a73bf4cc922c825d33c1cf7073dff6d409c6")

ZERO_ADDR = "0x" + "00" * 20
DUMMY_B32 = "0x" + "00" * 32
ALT_B32 = "0x" + "00" * 31 + "01"
ALT2_B32 = "0x" + "00" * 31 + "02"
ALT3_B32 = "0x" + "00" * 31 + "03"
FAKE_CFG = "0x" + "ff" * 32

# Exact base slot numbers verified against out/dao_suite/web3dao.yul
SLOT_CFG_DELAY = 16
SLOT_CFG_FEE = 17
SLOT_CFG_SUPPLY = 18
SLOT_CFG_MCOUNT = 19
SLOT_CFG_PCOUNT = 20
SLOT_CFG_PAUSED = 21
SLOT_MEM_POWER = 22
SLOT_MEM_ACTIVE = 23
SLOT_PROP_VOTES = 24
SLOT_PROP_ETA = 26
SLOT_PROP_QUEUED = 27
SLOT_PROP_CANCELED = 28
SLOT_PROP_EXECUTED = 29
SLOT_COUNCIL_THRESH = 30
SLOT_COUNCIL_OWNERS = 31
SLOT_TX_APPROVALS = 32
SLOT_TX_EXECUTED = 33
SLOT_STREAM_INTERVAL = 34
SLOT_STREAM_LAST_PAID = 35
SLOT_STREAM_ACTIVE = 36
SLOT_SCHED_RELEASED = 37
SLOT_SCHED_INTERVAL = 38
SLOT_SCHED_LAST_CLAIMED = 39
SLOT_SCHED_REVOKED = 40
SLOT_DEAL_RELEASED = 41
SLOT_DEAL_REFUNDED = 42
SLOT_CFG_OWNER = 43
SLOT_CFG_GUARDIAN = 44
SLOT_CFG_GOV = 45
SLOT_CFG_TL = 46
SLOT_CFG_QUORUM = 47
SLOT_CFG_PENDING = 48
SLOT_MEM_ACCT = 49
SLOT_MEM_DELEGATE = 50
SLOT_TREASURY_AMT = 53
SLOT_TREASURY_OWNER = 54
SLOT_PROP_ID = 56
SLOT_PROP_AMT = 59
SLOT_DEAL_ARBITER = 75
SLOT_GRANT_VAULT_AMT = 76
SLOT_DEAL_AMT = 77


def run(cmd, check=True):
    return subprocess.run(cmd, capture_output=True, text=True, check=check)


def rpc_call(method, params):
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(RPC, data=payload, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req) as resp:
        return json.loads(resp.read().decode())


def block_timestamp():
    r = run([CAST, "block", "latest", "--rpc-url", RPC, "--field", "timestamp"])
    val = r.stdout.strip()
    return int(val, 16) if val.startswith("0x") else int(val)


def warp_time(seconds):
    rpc_call("evm_increaseTime", [seconds])
    rpc_call("evm_mine", [])


def map_slot(key_hex, base_slot):
    if key_hex.startswith("0x"):
        key_hex = key_hex[2:]
    key_hex = key_hex.rjust(64, "0")
    slot_hex = f"{base_slot:064x}"
    r = run([CAST, "keccak", "0x" + key_hex + slot_hex])
    return r.stdout.strip()


def mstorage(addr, key_hex, base_slot):
    return storage(addr, map_slot(key_hex, base_slot))


def mstorage_addr(addr, key_hex, base_slot):
    return storage_addr(addr, map_slot(key_hex, base_slot))


def enc_args(sig, *args):
    r = run([CAST, "abi-encode", sig, *[str(a) for a in args]])
    return r.stdout.strip()


def deploy_raw(bytecode_hex, ctor_args_hex, pk, value_wei=0):
    if bytecode_hex.startswith("0x"):
        bytecode_hex = bytecode_hex[2:]
    if ctor_args_hex.startswith("0x"):
        ctor_args_hex = ctor_args_hex[2:]
    data = "0x" + bytecode_hex + ctor_args_hex
    cmd = [CAST, "send", "--rpc-url", RPC, "--private-key", pk]
    if value_wei:
        cmd += ["--value", str(value_wei)]
    cmd += ["--create", data, "--json"]
    r = run(cmd, check=False)
    if r.returncode != 0:
        return None, r.stderr.strip()
    tx = json.loads(r.stdout)
    return tx.get("contractAddress"), tx


def send_tx(addr, sig, args, pk, value_wei=0):
    cmd = [CAST, "send", "--rpc-url", RPC, "--private-key", pk]
    if value_wei:
        cmd += ["--value", str(value_wei)]
    cmd += [addr, sig, *[str(a) for a in args], "--json"]
    r = run(cmd, check=False)
    if r.returncode != 0:
        return False, None, (r.stderr or r.stdout).strip()[:160]
    try:
        tx = json.loads(r.stdout)
        return tx.get("status") == "0x1", tx, ""
    except Exception:
        return False, None, r.stdout.strip()[:160]


def send_raw_tx(addr, calldata_hex, pk, value_wei=0):
    cmd = [CAST, "send", "--rpc-url", RPC, "--private-key", pk]
    if value_wei:
        cmd += ["--value", str(value_wei)]
    cmd += [addr, calldata_hex, "--json"]
    r = run(cmd, check=False)
    if r.returncode != 0:
        return False, None, (r.stderr or r.stdout).strip()[:160]
    try:
        tx = json.loads(r.stdout)
        return tx.get("status") == "0x1", tx, ""
    except Exception:
        return False, None, r.stdout.strip()[:160]


def call_raw(addr, calldata_hex):
    r = run([CAST, "call", "--rpc-url", RPC, addr, calldata_hex], check=False)
    return r.returncode == 0, r.stdout.strip() if r.returncode == 0 else r.stderr.strip()[:120]


def call_view(addr, sig, *args):
    r = run([CAST, "call", "--rpc-url", RPC, addr, sig, *[str(a) for a in args]], check=False)
    return r.returncode == 0, r.stdout.strip() if r.returncode == 0 else r.stderr.strip()[:120]


def storage(addr, slot):
    r = run([CAST, "storage", "--rpc-url", RPC, addr, str(slot)])
    return int(r.stdout.strip(), 16)


def storage_addr(addr, slot):
    r = run([CAST, "storage", "--rpc-url", RPC, addr, str(slot)])
    return "0x" + r.stdout.strip()[-40:]


def compile_yul_bin(yul_path):
    r = run([SOLC, "--strict-assembly", "--optimize", "--bin", str(yul_path)])
    lines = [l.strip() for l in r.stdout.splitlines() if l.strip()]
    return lines[-1]


def run_suite(label, bytecode_hex):
    print("\n" + "=" * 78)
    print(f"SUITE: {label}")
    print("=" * 78)
    results = []

    def record(category, name, ok, detail):
        results.append((category, name, ok, detail))
        status = "PASS" if ok else "VULN/FAIL"
        print(f"  [{status:9s}] {category:10s} | {name:42s} | {detail}")

    # 1. Constructor guards: zero owner, zero quorum, nonzero ETH (callvalue)
    bad_ctor = enc_args("f(bytes32,address,address,address,address,uint128)", DUMMY_B32, ZERO_ADDR, GUARDIAN[0], GOV[0], TIMELOCK[0], 100)
    bad_addr, _ = deploy_raw(bytecode_hex, bad_ctor, DEPLOYER[1])
    record("BUGFIX", "init zero owner rejected", bad_addr is None, f"deployed={bad_addr}")

    zero_q_ctor = enc_args("f(bytes32,address,address,address,address,uint128)", DUMMY_B32, OWNER[0], GUARDIAN[0], GOV[0], TIMELOCK[0], 0)
    zq_addr, _ = deploy_raw(bytecode_hex, zero_q_ctor, DEPLOYER[1])
    record("BUGFIX", "init zero quorum rejected", zq_addr is None, f"deployed={zq_addr}")

    ctor = enc_args("f(bytes32,address,address,address,address,uint128)", DUMMY_B32, OWNER[0], GUARDIAN[0], GOV[0], TIMELOCK[0], 100)
    eth_addr, _ = deploy_raw(bytecode_hex, ctor, DEPLOYER[1], value_wei=1000)
    record("BUGFIX", "init with 1000 wei ETH rejected", eth_addr is None, f"deployed={eth_addr}")

    # 2. Valid deployment
    addr, tx = deploy_raw(bytecode_hex, ctor, DEPLOYER[1])
    if not addr:
        print(f"FATAL: failed to deploy {label}: {tx}")
        return results
    print(f"\n  Deployed {label} at {addr}")

    owner_slot = mstorage_addr(addr, DUMMY_B32, SLOT_CFG_OWNER)
    guardian_slot = mstorage_addr(addr, DUMMY_B32, SLOT_CFG_GUARDIAN)
    gov_slot = mstorage_addr(addr, DUMMY_B32, SLOT_CFG_GOV)
    tl_slot = mstorage_addr(addr, DUMMY_B32, SLOT_CFG_TL)
    quorum_slot = mstorage(addr, DUMMY_B32, SLOT_CFG_QUORUM)
    delay_slot = mstorage(addr, DUMMY_B32, SLOT_CFG_DELAY)
    fee_slot = mstorage(addr, DUMMY_B32, SLOT_CFG_FEE)
    cthresh_slot = mstorage(addr, DUMMY_B32, SLOT_COUNCIL_THRESH)
    cowners_slot = mstorage(addr, DUMMY_B32, SLOT_COUNCIL_OWNERS)
    record("INIT", "owner/guardian/gov/tl/quorum stored",
           owner_slot.lower() == OWNER[0].lower() and guardian_slot.lower() == GUARDIAN[0].lower()
           and gov_slot.lower() == GOV[0].lower() and tl_slot.lower() == TIMELOCK[0].lower() and quorum_slot == 100,
           f"owner={owner_slot}, quorum={quorum_slot}")
    record("INIT", "entity defaults (delay/fee/council)",
           delay_slot == 172800 and fee_slot == 50 and cthresh_slot == 2 and cowners_slot == 3,
           f"delay={delay_slot}, fee={fee_slot}, thresh={cthresh_slot}, owners={cowners_slot}")

    # 3. Access Control: propose_owner(0x0) rejected + accept_owner clears pending_owner
    ok, _, _ = send_tx(addr, "propose_owner(bytes32,address)", [DUMMY_B32, MEMBER[0]], ATTACKER[1])
    record("AUTH", "attacker propose_owner blocked", not ok, f"reverted={not ok}")
    ok, _, _ = send_tx(addr, "propose_owner(bytes32,address)", [DUMMY_B32, ZERO_ADDR], OWNER[1])
    record("BUGFIX", "propose_owner(0x0) rejected", not ok, f"reverted={not ok}")
    ok, _, _ = send_tx(addr, "propose_owner(bytes32,address)", [DUMMY_B32, MEMBER[0]], OWNER[1])
    record("FUNC", "OWNER propose_owner(MEMBER)", ok, f"pending={mstorage_addr(addr, DUMMY_B32, SLOT_CFG_PENDING)}")
    ok, _, _ = send_tx(addr, "accept_owner(bytes32)", [DUMMY_B32], ATTACKER[1])
    record("AUTH", "attacker accept_owner blocked", not ok, f"reverted={not ok}")
    ok, _, _ = send_tx(addr, "accept_owner(bytes32)", [DUMMY_B32], MEMBER[1])
    pending_after = mstorage_addr(addr, DUMMY_B32, SLOT_CFG_PENDING)
    record("BUGFIX", "accept_owner transfers & clears pending",
           ok and mstorage_addr(addr, DUMMY_B32, SLOT_CFG_OWNER).lower() == MEMBER[0].lower() and pending_after == ZERO_ADDR,
           f"owner={mstorage_addr(addr, DUMMY_B32, SLOT_CFG_OWNER)}, pending={pending_after}")

    # 4. Pause / Unpause + is_paused view + FAKE_CFG pause bypass blocked
    ok_v, v_out = call_view(addr, "is_paused(bytes32)", DUMMY_B32)
    record("VIEW", "is_paused() == false initially", ok_v and int(v_out, 16) == 0, f"out={v_out}")
    ok, _, _ = send_tx(addr, "pause(bytes32)", [DUMMY_B32], ATTACKER[1])
    record("AUTH", "attacker pause blocked", not ok, f"reverted={not ok}")
    ok, _, _ = send_tx(addr, "pause(bytes32)", [DUMMY_B32], GUARDIAN[1])
    record("FUNC", "GUARDIAN pause()", ok, f"paused={mstorage(addr, DUMMY_B32, SLOT_CFG_PAUSED)}")
    ok_v, v_out = call_view(addr, "is_paused(bytes32)", DUMMY_B32)
    record("VIEW", "is_paused() == true after pause", ok_v and int(v_out, 16) == 1, f"out={v_out}")
    ok_pm, _, _ = send_tx(addr, "mint_treasury(bytes32,bytes32,uint128)", [DUMMY_B32, DUMMY_B32, 1000], GOV[1])
    record("AUTH", "mint_treasury blocked while paused", not ok_pm, f"reverted={not ok_pm}")
    ok_fc, _, _ = send_tx(addr, "create_proposal(bytes32,bytes32,uint128)", [FAKE_CFG, ALT3_B32, 100], ATTACKER[1])
    record("BUGFIX", "FAKE_CFG create_proposal bypass blocked", not ok_fc, f"reverted={not ok_fc}")
    ok, _, _ = send_tx(addr, "unpause(bytes32)", [DUMMY_B32], ATTACKER[1])
    record("AUTH", "attacker unpause blocked", not ok, f"reverted={not ok}")
    ok, _, _ = send_tx(addr, "unpause(bytes32)", [DUMMY_B32], GOV[1])
    record("FUNC", "GOV unpause()", ok, f"paused={mstorage(addr, DUMMY_B32, SLOT_CFG_PAUSED)}")

    # 5. Membership & Delegation
    ok, _, _ = send_tx(addr, "add_member(bytes32,bytes32,address,uint128)", [DUMMY_B32, DUMMY_B32, MEMBER[0], 60], GOV[1])
    record("FUNC", "GOV add_member(MEMBER, 60)", ok and mstorage(addr, DUMMY_B32, SLOT_MEM_POWER) == 60, f"power={mstorage(addr, DUMMY_B32, SLOT_MEM_POWER)}")
    ok, _, _ = send_tx(addr, "add_member(bytes32,bytes32,address,uint128)", [DUMMY_B32, ALT_B32, MEMBER2[0], 50], GOV[1])
    record("FUNC", "GOV add_member(MEMBER2, 50)", ok and mstorage(addr, ALT_B32, SLOT_MEM_POWER) == 50, f"power={mstorage(addr, ALT_B32, SLOT_MEM_POWER)}")
    ok_zero_m, _, _ = send_tx(addr, "add_member(bytes32,bytes32,address,uint128)", [DUMMY_B32, DUMMY_B32, ATTACKER[0], 0], GOV[1])
    record("AUTH", "overwrite member / 0 power blocked", not ok_zero_m, f"reverted={not ok_zero_m}")
    ok, _, _ = send_tx(addr, "delegate_vote(bytes32,bytes32,address)", [DUMMY_B32, DUMMY_B32, GOV[0]], MEMBER[1])
    record("FUNC", "MEMBER delegate_vote(GOV)", ok, f"delegate={mstorage_addr(addr, DUMMY_B32, SLOT_MEM_DELEGATE)}")

    # 6. Treasury: uint128 bounds, dirty address upper bits, set_token_owner, deposit_treasury
    ok_u200, _, _ = send_tx(addr, "mint_treasury(bytes32,bytes32,uint128)", [DUMMY_B32, DUMMY_B32, 1 << 200], GOV[1])
    record("BUGFIX", "mint_treasury(2^200) u128 check reverts", not ok_u200, f"reverted={not ok_u200}")
    u128_max = (1 << 128) - 1
    ok_max1, _, _ = send_tx(addr, "mint_treasury(bytes32,bytes32,uint128)", [DUMMY_B32, ALT3_B32, u128_max], GOV[1])
    ok_max2, _, _ = send_tx(addr, "mint_treasury(bytes32,bytes32,uint128)", [DUMMY_B32, ALT3_B32, 1], GOV[1])
    record("BUGFIX", "mint_treasury u128::MAX+1 overflow reverts", ok_max1 and not ok_max2, f"max1={ok_max1}, max2_reverted={not ok_max2}")
    # Burn ALT3 back down so supply stays clean
    send_tx(addr, "burn_treasury(bytes32,bytes32,uint128)", [DUMMY_B32, ALT3_B32, u128_max], GOV[1])

    ok, _, _ = send_tx(addr, "mint_treasury(bytes32,bytes32,uint128)", [DUMMY_B32, DUMMY_B32, 500], GOV[1])
    record("FUNC", "GOV mint_treasury(500)", ok and mstorage(addr, DUMMY_B32, SLOT_TREASURY_AMT) == 500, f"treasury={mstorage(addr, DUMMY_B32, SLOT_TREASURY_AMT)}")
    ok_iso, _, _ = send_tx(addr, "mint_treasury(bytes32,bytes32,uint128)", [DUMMY_B32, ALT_B32, 777], GOV[1])
    record("ISOLATION", "treasury IDs isolated via keccak", ok_iso and mstorage(addr, DUMMY_B32, SLOT_TREASURY_AMT) == 500 and mstorage(addr, ALT_B32, SLOT_TREASURY_AMT) == 777, f"id0={mstorage(addr, DUMMY_B32, SLOT_TREASURY_AMT)}, id1={mstorage(addr, ALT_B32, SLOT_TREASURY_AMT)}")
    ok, _, _ = send_tx(addr, "burn_treasury(bytes32,bytes32,uint128)", [DUMMY_B32, DUMMY_B32, 100], GOV[1])
    record("FUNC", "GOV burn_treasury(100)", ok and mstorage(addr, DUMMY_B32, SLOT_TREASURY_AMT) == 400, f"treasury={mstorage(addr, DUMMY_B32, SLOT_TREASURY_AMT)}")

    # Dirty upper 96 bits on address arg to set_token_owner
    sel_sto = run([CAST, "sig", "set_token_owner(bytes32,bytes32,address)"]).stdout.strip()
    dirty_addr_word = "deadbeef" + "0" * 16 + MEMBER[0][2:].lower()
    dirty_calldata = sel_sto + DUMMY_B32[2:] + ALT_B32[2:] + dirty_addr_word
    ok_dirty, _, _ = send_raw_tx(addr, dirty_calldata, GOV[1])
    record("BUGFIX", "dirty upper 96-bit address rejected", not ok_dirty, f"reverted={not ok_dirty}")
    ok_sto0, _, _ = send_tx(addr, "set_token_owner(bytes32,bytes32,address)", [DUMMY_B32, ALT_B32, ZERO_ADDR], GOV[1])
    record("BUGFIX", "set_token_owner(0x0) rejected", not ok_sto0, f"reverted={not ok_sto0}")
    ok_sto, _, _ = send_tx(addr, "set_token_owner(bytes32,bytes32,address)", [DUMMY_B32, ALT_B32, MEMBER[0]], GOV[1])
    record("FUNC", "set_token_owner(ALT, MEMBER)", ok_sto and mstorage_addr(addr, ALT_B32, SLOT_TREASURY_OWNER).lower() == MEMBER[0].lower(), f"owner={mstorage_addr(addr, ALT_B32, SLOT_TREASURY_OWNER)}")
    ok_dep, _, _ = send_tx(addr, "deposit_treasury(bytes32,bytes32,bytes32,uint128)", [DUMMY_B32, ALT_B32, DUMMY_B32, 50], MEMBER[1])
    record("FUNC", "deposit_treasury(ALT->DUMMY, 50)", ok_dep and mstorage(addr, DUMMY_B32, SLOT_TREASURY_AMT) == 450, f"treasury={mstorage(addr, DUMMY_B32, SLOT_TREASURY_AMT)}")

    # 7. Governance & Timelock: proposal overwrite, membership vote, double-vote, callvalue, timelock
    ok, _, _ = send_tx(addr, "create_proposal(bytes32,bytes32,uint128)", [DUMMY_B32, DUMMY_B32, 200], MEMBER[1])
    record("FUNC", "MEMBER create_proposal(200)", ok and mstorage(addr, DUMMY_B32, SLOT_PROP_ID) == 1, f"prop_id={mstorage(addr, DUMMY_B32, SLOT_PROP_ID)}")
    ok_ow, _, _ = send_tx(addr, "create_proposal(bytes32,bytes32,uint128)", [DUMMY_B32, DUMMY_B32, 999], MEMBER[1])
    record("BUGFIX", "create_proposal overwrite blocked", not ok_ow and mstorage(addr, DUMMY_B32, SLOT_PROP_AMT) == 200, f"reverted={not ok_ow}")
    ok_fv, _, _ = send_tx(addr, "vote(bytes32,bytes32,bytes32)", [FAKE_CFG, DUMMY_B32, DUMMY_B32], MEMBER[1])
    record("BUGFIX", "FAKE_CFG vote bypass blocked", not ok_fv, f"reverted={not ok_fv}")
    ok_eth_v, _, _ = send_tx(addr, "vote(bytes32,bytes32,bytes32)", [DUMMY_B32, DUMMY_B32, DUMMY_B32], MEMBER[1], value_wei=5000)
    record("BUGFIX", "vote with 5000 wei ETH rejected", not ok_eth_v, f"reverted={not ok_eth_v}")
    ok_nm, _, _ = send_tx(addr, "vote(bytes32,bytes32,bytes32)", [DUMMY_B32, DUMMY_B32, ALT2_B32], ATTACKER[1])
    record("BUGFIX", "non-member vote blocked", not ok_nm, f"reverted={not ok_nm}")
    ok_v1, _, _ = send_tx(addr, "vote(bytes32,bytes32,bytes32)", [DUMMY_B32, DUMMY_B32, DUMMY_B32], MEMBER[1])
    ok_vdup, _, _ = send_tx(addr, "vote(bytes32,bytes32,bytes32)", [DUMMY_B32, DUMMY_B32, DUMMY_B32], MEMBER[1])
    ok_v2, _, _ = send_tx(addr, "vote(bytes32,bytes32,bytes32)", [DUMMY_B32, DUMMY_B32, ALT_B32], MEMBER2[1])
    ok_pv, pv_out = call_view(addr, "proposal_votes(bytes32)", DUMMY_B32)
    record("BUGFIX", "vote tracks member power & blocks dup",
           ok_v1 and (not ok_vdup) and ok_v2 and ok_pv and int(pv_out, 16) == 110,
           f"v1={ok_v1}, dup_reverted={not ok_vdup}, v2={ok_v2}, votes={int(pv_out, 16) if ok_pv else -1}")

    now_ts = block_timestamp()
    ok_q_early, _, _ = send_tx(addr, "queue_proposal(bytes32,bytes32,uint64)", [DUMMY_B32, DUMMY_B32, now_ts + 10], GOV[1])
    record("BUGFIX", "queue_proposal short ETA rejected", not ok_q_early, f"reverted={not ok_q_early}")
    eta = now_ts + 172800 + 60
    ok_q, _, _ = send_tx(addr, "queue_proposal(bytes32,bytes32,uint64)", [DUMMY_B32, DUMMY_B32, eta], GOV[1])
    record("FUNC", "GOV queue_proposal(valid eta)", ok_q and mstorage(addr, DUMMY_B32, SLOT_PROP_QUEUED) == 1, f"eta={eta}")
    ok_exec_early, _, _ = send_tx(addr, "execute_proposal(bytes32,bytes32,bytes32,bytes32)", [DUMMY_B32, DUMMY_B32, DUMMY_B32, ALT_B32], TIMELOCK[1])
    record("BUGFIX", "execute_proposal before ETA blocked", not ok_exec_early, f"reverted={not ok_exec_early}")
    warp_time(172800 + 120)
    ok_exec, _, _ = send_tx(addr, "execute_proposal(bytes32,bytes32,bytes32,bytes32)", [DUMMY_B32, DUMMY_B32, DUMMY_B32, ALT_B32], TIMELOCK[1])
    record("FUNC", "execute_proposal after ETA succeeds", ok_exec and mstorage(addr, DUMMY_B32, SLOT_PROP_EXECUTED) == 1, f"executed={mstorage(addr, DUMMY_B32, SLOT_PROP_EXECUTED)}")
    ok_exec2, _, _ = send_tx(addr, "execute_proposal(bytes32,bytes32,bytes32,bytes32)", [DUMMY_B32, DUMMY_B32, DUMMY_B32, ALT_B32], TIMELOCK[1])
    record("AUTH", "DOUBLE execute_proposal blocked", not ok_exec2, f"reverted={not ok_exec2}")

    # 8. Multisig Council: FAKE_CFG, membership, double-approval, set_council_threshold
    ok_fca, _, _ = send_tx(addr, "council_approve(bytes32,bytes32,bytes32)", [FAKE_CFG, ALT_B32, DUMMY_B32], MEMBER[1])
    record("BUGFIX", "FAKE_CFG council_approve blocked", not ok_fca, f"reverted={not ok_fca}")
    ok_ca1, _, _ = send_tx(addr, "council_approve(bytes32,bytes32,bytes32)", [DUMMY_B32, ALT_B32, DUMMY_B32], MEMBER[1])
    ok_cadup, _, _ = send_tx(addr, "council_approve(bytes32,bytes32,bytes32)", [DUMMY_B32, ALT_B32, DUMMY_B32], MEMBER[1])
    ok_ca2, _, _ = send_tx(addr, "council_approve(bytes32,bytes32,bytes32)", [DUMMY_B32, ALT_B32, ALT_B32], MEMBER2[1])
    record("BUGFIX", "council_approve tracks & blocks dup", ok_ca1 and (not ok_cadup) and ok_ca2 and mstorage(addr, ALT_B32, SLOT_TX_APPROVALS) == 2, f"approvals={mstorage(addr, ALT_B32, SLOT_TX_APPROVALS)}")
    ok_sct0, _, _ = send_tx(addr, "set_council_threshold(bytes32,bytes32,uint64)", [DUMMY_B32, ALT_B32, 0], GOV[1])
    ok_sct, _, _ = send_tx(addr, "set_council_threshold(bytes32,bytes32,uint64)", [DUMMY_B32, ALT_B32, 2], GOV[1])
    ok_ce, _, _ = send_tx(addr, "council_execute(bytes32,bytes32,bytes32,bytes32,bytes32)", [DUMMY_B32, ALT_B32, ALT_B32, DUMMY_B32, ALT_B32], GOV[1])
    record("BUGFIX", "set_council_threshold(ALT) & execute", (not ok_sct0) and ok_sct and ok_ce, f"ce_ok={ok_ce}")

    # 9. Automated Payroll: set_payroll_stream, dest check, per-record-ID keeper timestamps
    ok_sps1, _, _ = send_tx(addr, "set_payroll_stream(bytes32,bytes32,address,uint128,uint64)", [DUMMY_B32, ALT_B32, MEMBER[0], 10, 3600], GOV[1])
    ok_sps2, _, _ = send_tx(addr, "set_payroll_stream(bytes32,bytes32,address,uint128,uint64)", [DUMMY_B32, ALT2_B32, MEMBER[0], 15, 3600], GOV[1])
    ok_bad_dest, _, _ = send_tx(addr, "run_payroll(bytes32,bytes32,bytes32,bytes32)", [DUMMY_B32, ALT_B32, DUMMY_B32, DUMMY_B32], ATTACKER[1])
    ok_p1, _, _ = send_tx(addr, "run_payroll(bytes32,bytes32,bytes32,bytes32)", [DUMMY_B32, ALT_B32, DUMMY_B32, ALT_B32], ATTACKER[1])
    ok_p1_dup, _, _ = send_tx(addr, "run_payroll(bytes32,bytes32,bytes32,bytes32)", [DUMMY_B32, ALT_B32, DUMMY_B32, ALT_B32], ATTACKER[1])
    ok_p2, _, _ = send_tx(addr, "run_payroll(bytes32,bytes32,bytes32,bytes32)", [DUMMY_B32, ALT2_B32, DUMMY_B32, ALT_B32], ATTACKER[1])
    record("BUGFIX", "payroll dest check & per-ID keeper",
           ok_sps1 and ok_sps2 and (not ok_bad_dest) and ok_p1 and (not ok_p1_dup) and ok_p2,
           f"bad_dest_rev={not ok_bad_dest}, p1={ok_p1}, p1_dup_rev={not ok_p1_dup}, p2={ok_p2}")

    # 10. Vesting: set_vesting_total(0) rejected, drain blocked, dest check, revoke_vesting
    ok_svt0, _, _ = send_tx(addr, "set_vesting_total(bytes32,bytes32,uint128)", [DUMMY_B32, ALT_B32, 0], GOV[1])
    record("BUGFIX", "set_vesting_total(0) rejected", not ok_svt0, f"reverted={not ok_svt0}")
    ok_svs, _, _ = send_tx(addr, "set_vesting_schedule(bytes32,bytes32,address,uint128,uint64)", [DUMMY_B32, ALT_B32, MEMBER[0], 100, 3600], GOV[1])
    ok_v_drain, _, _ = send_tx(addr, "release_vesting(bytes32,bytes32,bytes32,bytes32,uint128)", [DUMMY_B32, ALT_B32, DUMMY_B32, ALT_B32, 101], ATTACKER[1])
    ok_v_ok, _, _ = send_tx(addr, "release_vesting(bytes32,bytes32,bytes32,bytes32,uint128)", [DUMMY_B32, ALT_B32, DUMMY_B32, ALT_B32, 50], ATTACKER[1])
    ok_rev, _, _ = send_tx(addr, "revoke_vesting(bytes32,bytes32)", [DUMMY_B32, ALT_B32], GOV[1])
    warp_time(3700)
    ok_after_rev, _, _ = send_tx(addr, "release_vesting(bytes32,bytes32,bytes32,bytes32,uint128)", [DUMMY_B32, ALT_B32, DUMMY_B32, ALT_B32, 10], ATTACKER[1])
    record("BUGFIX", "vesting drain blocked & revoke works",
           ok_svs and (not ok_v_drain) and ok_v_ok and ok_rev and (not ok_after_rev),
           f"drain_rev={not ok_v_drain}, rel_ok={ok_v_ok}, after_rev_rev={not ok_after_rev}")

    # 11. Grant Escrow: set_grant_arbiter(0x0) rejected + valid setter works
    ok_sga0, _, _ = send_tx(addr, "set_grant_arbiter(bytes32,bytes32,address)", [DUMMY_B32, DUMMY_B32, ZERO_ADDR], GOV[1])
    ok_sga, _, _ = send_tx(addr, "set_grant_arbiter(bytes32,bytes32,address)", [DUMMY_B32, DUMMY_B32, GOV[0]], GOV[1])
    ok_gr_att, _, _ = send_tx(addr, "release_grant(bytes32,bytes32,bytes32,bytes32)", [DUMMY_B32]*4, ATTACKER[1])
    record("BUGFIX", "set_grant_arbiter rejects 0x0 & sets",
           (not ok_sga0) and ok_sga and (not ok_gr_att) and mstorage_addr(addr, DUMMY_B32, SLOT_DEAL_ARBITER).lower() == GOV[0].lower(),
           f"arbiter={mstorage_addr(addr, DUMMY_B32, SLOT_DEAL_ARBITER)}")

    # 12. Chainlink upkeep parity (checkUpkeep + performUpkeep) & malformed calldata
    ok_chk, chk_out = call_raw(addr, "0x6e04ff0d" + "00" * 32)
    record("FUNC", "checkUpkeep(bytes) returns 1", ok_chk and chk_out.endswith("1"), f"out={chk_out}")
    sel_perf = run([CAST, "sig", "performUpkeep(bytes)"]).stdout.strip()
    ok_perf, _, _ = send_raw_tx(addr, sel_perf + "00" * 32, ATTACKER[1])
    record("BUGFIX", "performUpkeep(bytes) succeeds", ok_perf, f"ok={ok_perf}")
    ok_bad, _ = call_raw(addr, "0xdeadbeef")
    record("AUTH", "unknown selector reverts", not ok_bad, f"reverted={not ok_bad}")
    ok_short, _ = call_raw(addr, "0x12")
    record("AUTH", "short calldata reverts", not ok_short, f"reverted={not ok_short}")

    vulns = [r for r in results if not r[2]]
    print(f"\n  SUMMARY ({label}): {len(results)-len(vulns)}/{len(results)} passed, {len(vulns)} VULN/FAIL findings")
    return vulns


def main():
    anvil_proc = subprocess.Popen(
        [ANVIL, "--port", "18545", "--silent"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    all_vulns = 0
    try:
        for _ in range(30):
            r = run([CAST, "block-number", "--rpc-url", RPC], check=False)
            if r.returncode == 0:
                break
            time.sleep(0.1)

        targets = [
            ("Native zorkc asm Shanghai (web3dao.bin)", (ROOT / "out/dao_suite/web3dao.bin").read_text().strip()),
            ("Native zorkc asm Cancun EIP-1153 (web3dao.bin)", (ROOT / "out/dao_suite_cancun/web3dao.bin").read_text().strip()),
            ("solc-compiled Yul Shanghai (web3dao.yul)", compile_yul_bin(ROOT / "out/dao_suite/web3dao.yul")),
            ("solc-compiled Yul Cancun EIP-1153 (web3dao.yul)", compile_yul_bin(ROOT / "out/dao_suite_cancun/web3dao.yul")),
        ]
        for label, bc in targets:
            all_vulns += len(run_suite(label, bc))

        # Deploy and smoke-check all 9 standalone sub-modules on Anvil
        print("\n" + "=" * 78)
        print("SUITE: All 9 Standalone Sub-Modules Live Anvil Deployment")
        print("=" * 78)
        submodules = [
            ("daoaccess",     "f(bytes32,address,address,address)", [DUMMY_B32, OWNER[0], GUARDIAN[0], GOV[0]]),
            ("daomembers",    "f(bytes32,address)",                 [DUMMY_B32, GOV[0]]),
            ("daotreasury",   "f(bytes32,address,address)",         [DUMMY_B32, GOV[0], OWNER[0]]),
            ("daogovernance", "f(bytes32,address,address,uint128)", [DUMMY_B32, GOV[0], GUARDIAN[0], 100]),
            ("daotimelock",   "f(bytes32,address,address,uint64)",  [DUMMY_B32, GOV[0], GUARDIAN[0], 3600]),
            ("daomultisig",   "f(bytes32,address,uint64,uint64)",   [DUMMY_B32, GOV[0], 2, 3]),
            ("daopayroll",    "f(bytes32,address)",                 [DUMMY_B32, GOV[0]]),
            ("daovesting",    "f(bytes32,address)",                 [DUMMY_B32, GOV[0]]),
            ("daoescrow",     "f(bytes32,address,address,address)", [DUMMY_B32, OWNER[0], MEMBER[0], GOV[0]]),
        ]
        sub_ok = 0
        for name, ctor_sig, ctor_vals in submodules:
            native = (ROOT / f"out/dao_suite/{name}.bin").read_text().strip()
            yul = compile_yul_bin(ROOT / f"out/dao_suite/{name}.yul")
            ctor_hex = enc_args(ctor_sig, *ctor_vals)
            n_addr, _ = deploy_raw(native, ctor_hex, DEPLOYER[1])
            y_addr, _ = deploy_raw(yul, ctor_hex, DEPLOYER[1])
            bad_n, _ = call_raw(n_addr, "0xdeadbeef") if n_addr else (True, "")
            bad_y, _ = call_raw(y_addr, "0xdeadbeef") if y_addr else (True, "")
            passed = bool(n_addr) and bool(y_addr) and (not bad_n) and (not bad_y)
            if passed:
                sub_ok += 1
            print(f"  [{'PASS' if passed else 'FAIL':4s}] {name:14s} | native={n_addr} yul={y_addr} revert_bad_sel={not bad_n and not bad_y}")
        print(f"\n  SUMMARY (Standalone Sub-Modules): {sub_ok}/{len(submodules)} deployed & verified on Anvil")
        if sub_ok != len(submodules) or all_vulns > 0:
            sys.exit(1)
    finally:
        anvil_proc.terminate()
        try:
            anvil_proc.wait(timeout=3)
        except Exception:
            anvil_proc.kill()


if __name__ == "__main__":
    main()
