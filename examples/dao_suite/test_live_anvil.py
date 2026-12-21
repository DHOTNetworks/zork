#!/usr/bin/env python3
"""
Live Anvil deployment, functional, and adversarial hijack test suite for Web3Dao.
Deploys BOTH:
  1) Native zorkc bytecode (out/dao_suite/web3dao.bin)
  2) solc-compiled Yul bytecode (out/dao_suite/web3dao.yul)
and runs identical happy-path + hijack tests against both to expose any
contract-level OR compiler-backend vulnerabilities / divergences.
"""

import json
import os
import subprocess
import sys
import time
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
ATTACKER = ("0x976EA74026E726554dB657fA54763abd0C3a0aa9", "0x92db14e403b83dfe3df233f83dfa3a0d7096f21ca9b0d6d6b8d88b2b4ec1564e")

DUMMY_B32 = "0x" + "00" * 32
ALT_B32 = "0x" + "00" * 31 + "01"
ALT2_B32 = "0x" + "00" * 31 + "02"

# Base slot numbers for Web3Dao entities/resources (must match web3dao.yul & web3dao.bin)
SLOT_CFG_DELAY = 16
SLOT_CFG_FEE = 17
SLOT_CFG_SUPPLY = 18
SLOT_CFG_MCOUNT = 19
SLOT_CFG_PCOUNT = 20
SLOT_CFG_PAUSED = 21
SLOT_MEM_POWER = 22
SLOT_MEM_ACTIVE = 23
SLOT_PROP_VOTES = 24
SLOT_PROP_QUEUED = 27
SLOT_PROP_CANCELED = 28
SLOT_PROP_EXECUTED = 29
SLOT_COUNCIL_THRESH = 30
SLOT_COUNCIL_OWNERS = 31
SLOT_TX_APPROVALS = 32
SLOT_TX_EXECUTED = 33
SLOT_STREAM_ACTIVE = 36
SLOT_CFG_OWNER = 43
SLOT_CFG_GUARDIAN = 44
SLOT_CFG_GOV = 45
SLOT_CFG_TL = 46
SLOT_CFG_QUORUM = 47
SLOT_CFG_PENDING = 48
SLOT_MEM_ACCT = 49
SLOT_MEM_DELEGATE = 50
SLOT_TREASURY_AMT = 53
SLOT_SENDER_OWNER = 55
SLOT_PROP_ID = 57
SLOT_PROP_AMT = 59
SLOT_DEAL_ARBITER = 70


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


def run(cmd, check=True):
    return subprocess.run(cmd, capture_output=True, text=True, check=check)


def enc_args(sig, *args):
    r = run([CAST, "abi-encode", sig, *[str(a) for a in args]])
    return r.stdout.strip()


def deploy_raw(bytecode_hex, ctor_args_hex, pk):
    if bytecode_hex.startswith("0x"):
        bytecode_hex = bytecode_hex[2:]
    if ctor_args_hex.startswith("0x"):
        ctor_args_hex = ctor_args_hex[2:]
    data = "0x" + bytecode_hex + ctor_args_hex
    r = run([CAST, "send", "--rpc-url", RPC, "--private-key", pk, "--create", data, "--json"], check=False)
    if r.returncode != 0:
        return None, r.stderr.strip()
    tx = json.loads(r.stdout)
    return tx.get("contractAddress"), tx


def send_tx(addr, sig, args, pk):
    cmd = [CAST, "send", "--rpc-url", RPC, "--private-key", pk, addr, sig, *[str(a) for a in args], "--json"]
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
        print(f"  [{status:9s}] {category:10s} | {name:38s} | {detail}")

    # 1. Constructor zero-address guard test
    bad_ctor = enc_args("f(bytes32,address,address,address,address,uint128)", DUMMY_B32, "0x" + "00"*20, GUARDIAN[0], GOV[0], TIMELOCK[0], 100)
    bad_addr, _ = deploy_raw(bytecode_hex, bad_ctor, DEPLOYER[1])
    record("HIJACK", "init zero owner rejected", bad_addr is None, f"deployed={bad_addr}")

    # 2. Constructor zero-quorum test (should revert if `requires quorum > 0` works)
    zero_q_ctor = enc_args("f(bytes32,address,address,address,address,uint128)", DUMMY_B32, OWNER[0], GUARDIAN[0], GOV[0], TIMELOCK[0], 0)
    zq_addr, _ = deploy_raw(bytecode_hex, zero_q_ctor, DEPLOYER[1])
    record("HIJACK", "init zero quorum rejected", zq_addr is None, f"deployed={zq_addr} (if non-None, `requires quorum > 0` bypassed!)")

    # 3. Valid deployment
    ctor = enc_args("f(bytes32,address,address,address,address,uint128)", DUMMY_B32, OWNER[0], GUARDIAN[0], GOV[0], TIMELOCK[0], 100)
    addr, tx = deploy_raw(bytecode_hex, ctor, DEPLOYER[1])
    if not addr:
        print(f"FATAL: failed to deploy {label}: {tx}")
        return results
    print(f"\n  Deployed {label} at {addr}")
    # Verify keccak-keyed slots and entity field defaults initialized in init
    owner_slot = mstorage_addr(addr, DUMMY_B32, SLOT_CFG_OWNER)
    guardian_slot = mstorage_addr(addr, DUMMY_B32, SLOT_CFG_GUARDIAN)
    gov_slot = mstorage_addr(addr, DUMMY_B32, SLOT_CFG_GOV)
    tl_slot = mstorage_addr(addr, DUMMY_B32, SLOT_CFG_TL)
    quorum_slot = mstorage(addr, DUMMY_B32, SLOT_CFG_QUORUM)
    paused_slot = mstorage(addr, DUMMY_B32, SLOT_CFG_PAUSED)
    delay_slot = mstorage(addr, DUMMY_B32, SLOT_CFG_DELAY)
    fee_slot = mstorage(addr, DUMMY_B32, SLOT_CFG_FEE)
    cthresh_slot = mstorage(addr, DUMMY_B32, SLOT_COUNCIL_THRESH)
    cowners_slot = mstorage(addr, DUMMY_B32, SLOT_COUNCIL_OWNERS)
    print(f"  Storage after init: owner={owner_slot}, guardian={guardian_slot}, gov={gov_slot}, tl={tl_slot}, quorum={quorum_slot}, paused={paused_slot}, delay={delay_slot}, fee={fee_slot}, council_thresh={cthresh_slot}")
    record("INIT", "owner stored == arg OWNER", owner_slot.lower() == OWNER[0].lower(), f"got {owner_slot} (deployer={DEPLOYER[0]})")
    record("INIT", "guardian/gov/tl/quorum stored", guardian_slot.lower() == GUARDIAN[0].lower() and gov_slot.lower() == GOV[0].lower() and tl_slot.lower() == TIMELOCK[0].lower() and quorum_slot == 100, f"quorum={quorum_slot}")
    record("INIT", "entity defaults (delay/fee/council)", delay_slot == 172800 and fee_slot == 50 and cthresh_slot == 2 and cowners_slot == 3, f"delay={delay_slot}, fee={fee_slot}, thresh={cthresh_slot}, owners={cowners_slot}")

    # 4. Access Control: propose_owner & accept_owner
    ok, _, _ = send_tx(addr, "propose_owner(bytes32,address)", [DUMMY_B32, MEMBER[0]], ATTACKER[1])
    record("HIJACK", "attacker propose_owner blocked", not ok, f"reverted={not ok}")
    ok, _, _ = send_tx(addr, "propose_owner(bytes32,address)", [DUMMY_B32, MEMBER[0]], OWNER[1])
    record("FUNC", "OWNER propose_owner(MEMBER)", ok, f"pending={mstorage_addr(addr, DUMMY_B32, SLOT_CFG_PENDING)}")
    ok, _, _ = send_tx(addr, "accept_owner(bytes32)", [DUMMY_B32], ATTACKER[1])
    record("HIJACK", "attacker accept_owner blocked", not ok, f"reverted={not ok}")
    ok, _, _ = send_tx(addr, "accept_owner(bytes32)", [DUMMY_B32], MEMBER[1])
    record("FUNC", "MEMBER accept_owner()", ok, f"new owner={mstorage_addr(addr, DUMMY_B32, SLOT_CFG_OWNER)}")

    # 5. Pause / Unpause
    ok, _, _ = send_tx(addr, "pause(bytes32)", [DUMMY_B32], ATTACKER[1])
    record("HIJACK", "attacker pause blocked", not ok, f"reverted={not ok}")
    ok, _, _ = send_tx(addr, "pause(bytes32)", [DUMMY_B32], GUARDIAN[1])
    record("FUNC", "GUARDIAN pause()", ok, f"paused={mstorage(addr, DUMMY_B32, SLOT_CFG_PAUSED)}")
    ok_paused_mint, _, _ = send_tx(addr, "mint_treasury(bytes32,bytes32,uint128)", [DUMMY_B32, DUMMY_B32, 1000], GOV[1])
    record("HIJACK", "mint_treasury blocked while paused", not ok_paused_mint, f"treasury={mstorage(addr, DUMMY_B32, SLOT_TREASURY_AMT)}, supply={mstorage(addr, DUMMY_B32, SLOT_CFG_SUPPLY)}")
    ok, _, _ = send_tx(addr, "unpause(bytes32)", [DUMMY_B32], ATTACKER[1])
    record("HIJACK", "attacker unpause blocked", not ok, f"reverted={not ok}")
    ok, _, _ = send_tx(addr, "unpause(bytes32)", [DUMMY_B32], GOV[1])
    record("FUNC", "GOV unpause()", ok, f"paused={mstorage(addr, DUMMY_B32, SLOT_CFG_PAUSED)}")

    # 6. Membership & Delegation
    ok, _, _ = send_tx(addr, "add_member(bytes32,bytes32,address,uint128)", [DUMMY_B32, DUMMY_B32, MEMBER[0], 50], ATTACKER[1])
    record("HIJACK", "attacker add_member blocked", not ok, f"reverted={not ok}")
    ok, _, _ = send_tx(addr, "add_member(bytes32,bytes32,address,uint128)", [DUMMY_B32, DUMMY_B32, MEMBER[0], 50], GOV[1])
    record("FUNC", "GOV add_member(MEMBER, 50)", ok, f"acct={mstorage_addr(addr, DUMMY_B32, SLOT_MEM_ACCT)}, power={mstorage(addr, DUMMY_B32, SLOT_MEM_POWER)}, count={mstorage(addr, DUMMY_B32, SLOT_CFG_MCOUNT)}")
    ok_zero_m, _, _ = send_tx(addr, "add_member(bytes32,bytes32,address,uint128)", [DUMMY_B32, DUMMY_B32, ATTACKER[0], 0], GOV[1])
    record("HIJACK", "overwrite member / 0 power blocked", not ok_zero_m, f"acct={mstorage_addr(addr, DUMMY_B32, SLOT_MEM_ACCT)}, count={mstorage(addr, DUMMY_B32, SLOT_CFG_MCOUNT)}")
    ok, _, _ = send_tx(addr, "delegate_vote(bytes32,bytes32,address)", [DUMMY_B32, DUMMY_B32, GOV[0]], ATTACKER[1])
    record("HIJACK", "attacker delegate_vote blocked", not ok, f"reverted={not ok}")
    ok, _, _ = send_tx(addr, "delegate_vote(bytes32,bytes32,address)", [DUMMY_B32, DUMMY_B32, GOV[0]], MEMBER[1])
    record("FUNC", "MEMBER delegate_vote(GOV)", ok, f"delegate={mstorage_addr(addr, DUMMY_B32, SLOT_MEM_DELEGATE)}")

    # 7. Treasury: mint, burn, deposit + per-ID isolation
    ok, _, _ = send_tx(addr, "mint_treasury(bytes32,bytes32,uint128)", [DUMMY_B32, DUMMY_B32, 500], ATTACKER[1])
    record("HIJACK", "attacker mint_treasury blocked", not ok, f"reverted={not ok}")
    ok, _, _ = send_tx(addr, "mint_treasury(bytes32,bytes32,uint128)", [DUMMY_B32, DUMMY_B32, 500], GOV[1])
    record("FUNC", "GOV mint_treasury(500)", ok and mstorage(addr, DUMMY_B32, SLOT_CFG_SUPPLY) == 500 and mstorage(addr, DUMMY_B32, SLOT_TREASURY_AMT) == 500, f"supply={mstorage(addr, DUMMY_B32, SLOT_CFG_SUPPLY)}, treasury={mstorage(addr, DUMMY_B32, SLOT_TREASURY_AMT)}")
    ok_iso_t, _, _ = send_tx(addr, "mint_treasury(bytes32,bytes32,uint128)", [DUMMY_B32, ALT_B32, 777], GOV[1])
    record("ISOLATION", "treasury IDs isolated via keccak", ok_iso_t and mstorage(addr, DUMMY_B32, SLOT_TREASURY_AMT) == 500 and mstorage(addr, ALT_B32, SLOT_TREASURY_AMT) == 777, f"id0={mstorage(addr, DUMMY_B32, SLOT_TREASURY_AMT)}, id1={mstorage(addr, ALT_B32, SLOT_TREASURY_AMT)}")
    ok, _, _ = send_tx(addr, "burn_treasury(bytes32,bytes32,uint128)", [DUMMY_B32, DUMMY_B32, 100], ATTACKER[1])
    record("HIJACK", "attacker burn_treasury blocked", not ok, f"reverted={not ok}")
    ok, _, _ = send_tx(addr, "burn_treasury(bytes32,bytes32,uint128)", [DUMMY_B32, DUMMY_B32, 100], GOV[1])
    record("FUNC", "GOV burn_treasury(100)", ok and mstorage(addr, DUMMY_B32, SLOT_CFG_SUPPLY) == 1177 and mstorage(addr, DUMMY_B32, SLOT_TREASURY_AMT) == 400, f"supply={mstorage(addr, DUMMY_B32, SLOT_CFG_SUPPLY)}, treasury={mstorage(addr, DUMMY_B32, SLOT_TREASURY_AMT)}")
    ok_dep, _, dep_err = send_tx(addr, "deposit_treasury(bytes32,bytes32,bytes32,uint128)", [DUMMY_B32, DUMMY_B32, DUMMY_B32, 10], MEMBER[1])
    record("FUNC", "deposit_treasury blocked (uninit owner)", not ok_dep, f"owner={mstorage_addr(addr, DUMMY_B32, SLOT_SENDER_OWNER)}")

    # 8. Governance: create_proposal, vote, queue, cancel, execute + multi-ID isolation
    ok, _, _ = send_tx(addr, "create_proposal(bytes32,bytes32,uint128)", [DUMMY_B32, DUMMY_B32, 200], MEMBER[1])
    record("FUNC", "MEMBER create_proposal(200)", ok and mstorage(addr, DUMMY_B32, SLOT_PROP_ID) == 1 and mstorage(addr, DUMMY_B32, SLOT_PROP_AMT) == 200, f"prop_id={mstorage(addr, DUMMY_B32, SLOT_PROP_ID)}, prop_amt={mstorage(addr, DUMMY_B32, SLOT_PROP_AMT)}")
    ok_p2, _, _ = send_tx(addr, "create_proposal(bytes32,bytes32,uint128)", [DUMMY_B32, ALT_B32, 500], MEMBER[1])
    record("ISOLATION", "proposal IDs isolated via keccak", ok_p2 and mstorage(addr, DUMMY_B32, SLOT_PROP_ID) == 1 and mstorage(addr, ALT_B32, SLOT_PROP_ID) == 2 and mstorage(addr, DUMMY_B32, SLOT_PROP_AMT) == 200 and mstorage(addr, ALT_B32, SLOT_PROP_AMT) == 500, f"p0=({mstorage(addr, DUMMY_B32, SLOT_PROP_ID)},{mstorage(addr, DUMMY_B32, SLOT_PROP_AMT)}), p1=({mstorage(addr, ALT_B32, SLOT_PROP_ID)},{mstorage(addr, ALT_B32, SLOT_PROP_AMT)})")
    ok_q0, _, _ = send_tx(addr, "queue_proposal(bytes32,bytes32,uint64)", [DUMMY_B32, DUMMY_B32, 1], GOV[1])
    record("HIJACK", "queue_proposal with 0 votes blocked", not ok_q0, f"queued={mstorage(addr, DUMMY_B32, SLOT_PROP_QUEUED)}, votes={mstorage(addr, DUMMY_B32, SLOT_PROP_VOTES)}")
    ok, _, _ = send_tx(addr, "vote(bytes32,bytes32,uint128)", [DUMMY_B32, DUMMY_B32, 150], MEMBER[1])
    record("FUNC", "MEMBER vote(150) isolates PROP_2", ok and mstorage(addr, DUMMY_B32, SLOT_PROP_VOTES) == 150 and mstorage(addr, ALT_B32, SLOT_PROP_VOTES) == 0, f"p0_votes={mstorage(addr, DUMMY_B32, SLOT_PROP_VOTES)}, p1_votes={mstorage(addr, ALT_B32, SLOT_PROP_VOTES)}")
    ok, _, _ = send_tx(addr, "queue_proposal(bytes32,bytes32,uint64)", [DUMMY_B32, DUMMY_B32, 1], ATTACKER[1])
    record("HIJACK", "attacker queue_proposal blocked", not ok, f"reverted={not ok}")
    ok, _, _ = send_tx(addr, "cancel_proposal(bytes32,bytes32)", [DUMMY_B32, DUMMY_B32], ATTACKER[1])
    record("HIJACK", "attacker cancel_proposal blocked", not ok, f"reverted={not ok}")
    ok, _, _ = send_tx(addr, "execute_proposal(bytes32,bytes32,bytes32,bytes32)", [DUMMY_B32, DUMMY_B32, DUMMY_B32, DUMMY_B32], ATTACKER[1])
    record("HIJACK", "attacker execute_proposal blocked", not ok, f"reverted={not ok}")
    ok, _, _ = send_tx(addr, "cancel_proposal(bytes32,bytes32)", [DUMMY_B32, DUMMY_B32], GUARDIAN[1])
    record("FUNC", "GUARDIAN cancel_proposal() isolates P2", ok and mstorage(addr, DUMMY_B32, SLOT_PROP_CANCELED) == 1 and mstorage(addr, ALT_B32, SLOT_PROP_CANCELED) == 0, f"p0_c={mstorage(addr, DUMMY_B32, SLOT_PROP_CANCELED)}, p1_c={mstorage(addr, ALT_B32, SLOT_PROP_CANCELED)}")
    ok_exec_c, _, _ = send_tx(addr, "execute_proposal(bytes32,bytes32,bytes32,bytes32)", [DUMMY_B32, DUMMY_B32, DUMMY_B32, DUMMY_B32], TIMELOCK[1])
    record("HIJACK", "execute CANCELED proposal blocked", not ok_exec_c, f"executed={mstorage(addr, DUMMY_B32, SLOT_PROP_EXECUTED)}, treasury={mstorage(addr, DUMMY_B32, SLOT_TREASURY_AMT)}")
    ok_exec2, _, _ = send_tx(addr, "execute_proposal(bytes32,bytes32,bytes32,bytes32)", [DUMMY_B32, DUMMY_B32, DUMMY_B32, DUMMY_B32], TIMELOCK[1])
    record("HIJACK", "DOUBLE execute_proposal blocked", not ok_exec2, f"treasury={mstorage(addr, DUMMY_B32, SLOT_TREASURY_AMT)}")

    # 9. Multisig Council: approve & execute with 0 approvals (threshold default == 2)
    ok, _, _ = send_tx(addr, "council_execute(bytes32,bytes32,bytes32,bytes32,bytes32)", [DUMMY_B32]*5, ATTACKER[1])
    record("HIJACK", "attacker council_execute blocked", not ok, f"reverted={not ok}")
    ok_c0, _, _ = send_tx(addr, "council_execute(bytes32,bytes32,bytes32,bytes32,bytes32)", [DUMMY_B32]*5, GOV[1])
    record("HIJACK", "0-approval council_execute blocked", not ok_c0, f"executed={mstorage(addr, DUMMY_B32, SLOT_TX_EXECUTED)}, approvals={mstorage(addr, DUMMY_B32, SLOT_TX_APPROVALS)}, threshold={mstorage(addr, DUMMY_B32, SLOT_COUNCIL_THRESH)}")
    ok, _, _ = send_tx(addr, "council_approve(bytes32,bytes32)", [DUMMY_B32, DUMMY_B32], MEMBER[1])
    record("FUNC", "MEMBER council_approve()", ok, f"approvals={mstorage(addr, DUMMY_B32, SLOT_TX_APPROVALS)}")

    # 10. Automated Payroll & Vesting (attacker calls `by anyone`!)
    ok_pay, _, _ = send_tx(addr, "run_payroll(bytes32,bytes32,bytes32,bytes32)", [DUMMY_B32, ALT2_B32, DUMMY_B32, DUMMY_B32], ATTACKER[1])
    record("FUNC", "run_payroll (uninit stream ID)", not ok_pay, f"reverted={not ok_pay}, active={mstorage(addr, ALT2_B32, SLOT_STREAM_ACTIVE)}")
    # Top up treasury for vesting drain test
    send_tx(addr, "mint_treasury(bytes32,bytes32,uint128)", [DUMMY_B32, DUMMY_B32, 1000], GOV[1])
    before_t = mstorage(addr, DUMMY_B32, SLOT_TREASURY_AMT)
    ok_v1, _, _ = send_tx(addr, "release_vesting(bytes32,bytes32,bytes32,bytes32,uint128)", [DUMMY_B32, DUMMY_B32, DUMMY_B32, DUMMY_B32, 250], ATTACKER[1])
    ok_v2, _, _ = send_tx(addr, "release_vesting(bytes32,bytes32,bytes32,bytes32,uint128)", [DUMMY_B32, DUMMY_B32, DUMMY_B32, DUMMY_B32, 250], ATTACKER[1])
    after_t = mstorage(addr, DUMMY_B32, SLOT_TREASURY_AMT)
    record("HIJACK", "attacker vesting drain blocked", not (ok_v1 and ok_v2), f"treasury {before_t}->{after_t}, v1={ok_v1}, v2={ok_v2}")

    # 11. Grant Escrow
    ok_gr, _, gr_err = send_tx(addr, "release_grant(bytes32,bytes32,bytes32,bytes32)", [DUMMY_B32]*4, ATTACKER[1])
    record("HIJACK", "attacker release_grant blocked", not ok_gr, f"reverted={not ok_gr} (arbiter={mstorage_addr(addr, DUMMY_B32, SLOT_DEAL_ARBITER)})")
    ok_rf, _, rf_err = send_tx(addr, "refund_grant(bytes32,bytes32,bytes32,bytes32)", [DUMMY_B32]*4, ATTACKER[1])
    record("HIJACK", "attacker refund_grant blocked", not ok_rf, f"reverted={not ok_rf}")

    # 12. Edge cases: checkUpkeep, bad selector, short calldata
    ok_chk, chk_out = call_raw(addr, "0x6e04ff0d" + "00"*32)
    record("FUNC", "checkUpkeep(bytes) returns 1", ok_chk and chk_out.endswith("1"), f"out={chk_out}")
    ok_bad, _ = call_raw(addr, "0xdeadbeef")
    record("HIJACK", "unknown selector reverts", not ok_bad, f"reverted={not ok_bad}")
    ok_short, _ = call_raw(addr, "0x12")
    record("HIJACK", "short calldata reverts", not ok_short, f"reverted={not ok_short}")

    # Summary
    vulns = [r for r in results if not r[2]]
    print(f"\n  SUMMARY ({label}): {len(results)-len(vulns)}/{len(results)} passed, {len(vulns)} VULN/FAIL findings")
    return results


def main():
    anvil_proc = subprocess.Popen(
        [ANVIL, "--port", "18545", "--silent"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        # Wait for Anvil RPC
        for _ in range(30):
            r = run([CAST, "block-number", "--rpc-url", RPC], check=False)
            if r.returncode == 0:
                break
            time.sleep(0.1)

        native_bin = (ROOT / "out/dao_suite/web3dao.bin").read_text().strip()
        yul_bin = compile_yul_bin(ROOT / "out/dao_suite/web3dao.yul")

        run_suite("Native zorkc asm (web3dao.bin)", native_bin)
        cancun_path = ROOT / "out/dao_suite_cancun/web3dao.bin"
        if cancun_path.exists():
            run_suite("Native zorkc asm Cancun EIP-1153 (web3dao.bin)", cancun_path.read_text().strip())
        run_suite("solc-compiled Yul (web3dao.yul)", yul_bin)

        # Deploy and smoke-check all 9 standalone sub-modules on Anvil
        print("\n" + "=" * 78)
        print("SUITE: All 9 Standalone Sub-Modules Live Anvil Deployment")
        print("=" * 78)
        submodules = [
            "daoaccess", "daomembers", "daotreasury", "daogovernance",
            "daotimelock", "daomultisig", "daopayroll", "daovesting", "daoescrow",
        ]
        sub_ok = 0
        for name in submodules:
            native = (ROOT / f"out/dao_suite/{name}.bin").read_text().strip()
            yul = compile_yul_bin(ROOT / f"out/dao_suite/{name}.yul")
            n_addr, n_err = deploy_raw(native, "", DEPLOYER[1])
            y_addr, y_err = deploy_raw(yul, "", DEPLOYER[1])
            bad_n, _ = call_raw(n_addr, "0xdeadbeef") if n_addr else (True, "")
            bad_y, _ = call_raw(y_addr, "0xdeadbeef") if y_addr else (True, "")
            passed = bool(n_addr) and bool(y_addr) and (not bad_n) and (not bad_y)
            if passed:
                sub_ok += 1
            print(f"  [{'PASS' if passed else 'FAIL':4s}] {name:14s} | native={n_addr} yul={y_addr} revert_bad_sel={not bad_n and not bad_y}")
        print(f"\n  SUMMARY (Standalone Sub-Modules): {sub_ok}/{len(submodules)} deployed & verified on Anvil")
        if sub_ok != len(submodules):
            sys.exit(1)
    finally:
        anvil_proc.terminate()
        try:
            anvil_proc.wait(timeout=3)
        except Exception:
            anvil_proc.kill()


if __name__ == "__main__":
    main()
