# Web3 DAO Template & Multi-File Compiler Test Suite (`examples/dao_suite/`)

A modular, copy-ready Web3 DAO template written in **Zork v0.3** that exercises **all 8 `std::*` standard library modules** and **9 local sub-file imports** (`import modules::*`), covering every core requirement of a full production Web3 DAO.

## Architecture

| File | Imports | Web3 DAO Pillar | Key Actions |
|---|---|---|---|
| `modules/access.zork` | `std::access` | 2-step ownership, role rotation, emergency pause/unpause | `propose_owner`, `accept_owner`, `rotate_guardian`, `rotate_governance`, `pause`, `unpause` |
| `modules/members.zork` | `std::token` | Membership registry, delegation, token staking | `add_member`, `remove_member`, `delegate`, `stake_tokens` |
| `modules/treasury.zork` | `std::token`, `std::math` | Treasury mint/burn/deposit/disburse, fee bps math | `mint_tokens`, `burn_tokens`, `deposit`, `disburse`, `set_fee_bps` |
| `modules/governance.zork` | `std::dao`, `std::math` | Proposals, for/against voting, guardian cancel, quorum | `create_proposal`, `vote_for`, `vote_against`, `cancel_proposal`, `update_quorum` |
| `modules/timelock.zork` | `std::dao`, `std::access` | Queued execution delay, cancel, delay governance | `queue_tx`, `execute_tx`, `cancel_tx`, `set_delay` |
| `modules/multisig.zork` | `std::multisig` | Guardian council approvals & threshold execution | `approve_tx`, `execute_tx`, `set_threshold` |
| `modules/payroll.zork` | `std::autopay` | Automated recurring contributor payroll streams | `create_stream`, `cancel_stream`, `run_payroll` (`automated`) |
| `modules/vesting.zork` | `std::vesting` | Cliff + periodic contributor vesting schedules | `create_schedule`, `release` (`automated`), `revoke` |
| `modules/escrow.zork` | `std::escrow` | Arbiter-backed milestone grant escrow | `fund_grant`, `release_grant`, `refund_grant` |
| `dao.zork` | All 8 `std::*` + all 9 `modules::*` | Unified `Web3Dao` orchestrator contract | All 20 DAO actions + `init` + `checkUpkeep` / `performUpkeep` |

## Commands

Run from `/Users/karan/zork`:

```bash
# 1. Check all files + imports
for f in examples/dao_suite/modules/*.zork examples/dao_suite/dao.zork; do
  ./target/debug/zorkc check "$f"
done

# 2. Verify invariants with Z3
for f in examples/dao_suite/modules/*.zork examples/dao_suite/dao.zork; do
  ./target/debug/zorkc verify "$f"
done

# 3. Build EVM (.bin, .yul, .abi.json) + Solana (.ll, .idl.json)
for f in examples/dao_suite/modules/*.zork examples/dao_suite/dao.zork; do
  ./target/debug/zorkc build "$f" --target all -o out/dao_suite
done

# 4. Compile generated Yul with solc
solc --strict-assembly --optimize --bin out/dao_suite/web3dao.yul

# 5. Deploy & run live Anvil functional + adversarial hijack tests
python3 examples/dao_suite/test_live_anvil.py
```

## Live Anvil Security Audit Summary

Tested both **native `zorkc` bytecode** (`out/dao_suite/web3dao.bin`) and **`solc`-compiled Yul** (`out/dao_suite/web3dao.yul`) against local Foundry `anvil`:

- **`zorkc check`**: 10/10 files pass (`Web3Dao`: 8 entities, 2 resources, 20 actions, 3 invariants).
- **`zorkc verify` (Z3)**: 10/10 files report `VERIFIED` (note: `zork-verify` currently emits invariants as comments and treats `sat` as proved).
- **`solc --strict-assembly`**: Compiles `web3dao.yul` cleanly with zero warnings/errors.
- **Native `zorkc` `.bin` vs Yul**: `asm.rs` allocates `StorageLayout` slots runtime-first while `emit_yul_from_mir` allocates init-first, causing storage slot shifts in `web3dao.bin` (`owner(15)` = `0x0`, `gov(17)` = `GUARDIAN`, `quorum(19)` = `GOV` address).

### Critical Vulnerabilities Found During Hijack Testing (`web3dao.yul`)

1. **`requires` comparison/negation bypass (`if iszero(1)`)**: `not config.paused`, `amount > 0`, `quorum > 0`, `proposal.votes_for >= config.quorum`, `not proposal.canceled`, `not proposal.executed`, and `tx.approvals >= council.threshold` all lower to `if iszero(1) { revert(0, 0) }`, enabling:
   - Zero-quorum deployment
   - Minting while paused
   - Overwriting existing members with 0 voting power
   - Queueing proposals with 0 votes
   - Executing canceled proposals and double-executing proposals
   - Executing multisig council transactions with 0 approvals
2. **Constructor `owner` parameter hijacked to `caller()`**: The `owner` keyword lowers to `MirValue::Owner`, so `config.owner = owner` emits `sstore(15, caller())` in Yul and `sstore(15, 0)` in native `.bin`.
3. **Same-block automated vesting drain (`release_vesting`)**: `by anyone` automated guard stores `timestamp()` instead of `timestamp() + interval`, and `requires not schedule.revoked` / `requires not config.paused` are no-ops — an unprivileged attacker drained treasury from `2000` to `1500` in two back-to-back calls.
4. **Dead/permanently reverting actions**: `deposit_treasury` (`sender.owner`, slot 29) and `release_grant`/`refund_grant` (`deal.arbiter`, slot 54) have no initializer/setter, so they permanently revert.
5. **Single global slot per entity/resource**: Calldata `bytes32` record IDs (`arg_proposal`, `arg_treasury`, `arg_dest`, etc.) are unused in `sload`/`sstore`, so all proposals/balances alias to the same storage slots.
6. **Silent import resolution**: `crates/zorkc/src/main.rs` parses and checks imported files (ignoring missing files or parse errors) without merging their symbols into the importing contract's AST/IR.

### What Passed Correctly

- Role-based `by <expr>` authorization checks (`propose_owner`, `accept_owner`, `pause`, `unpause`, `add_member`, `delegate_vote`, `mint_treasury`, `burn_treasury`, `queue_proposal`, `cancel_proposal`, `execute_proposal`, `council_execute`) all properly reverted unauthorized `ATTACKER` calls.
- `checkUpkeep(bytes)` returned `1`.
- Unknown function selectors and short calldata (`< 4` bytes) reverted.
- Reentrancy guard (`slot 0`) properly entered/exited on every action.
