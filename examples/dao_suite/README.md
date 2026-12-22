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
| `dao.zork` | All 8 `std::*` + all 9 `modules::*` | Unified `Web3Dao` orchestrator contract | 27 DAO actions + 2 views (`is_paused`, `proposal_votes`) + `init` + `checkUpkeep` / `performUpkeep` |

## Commands

Run from `/Users/karan/zork`:

```bash
# 1. Check all files + imports
for f in examples/dao_suite/modules/*.zork examples/dao_suite/dao.zork; do
  ./target/debug/zorkc check "$f"
done

# 2. Build EVM (.bin, .yul, .abi.json) + Solana (.ll, .idl.json, .rs)
for f in examples/dao_suite/modules/*.zork examples/dao_suite/dao.zork; do
  ./target/debug/zorkc build "$f" --target all -o out/dao_suite
done

# 3. Build Cancun EIP-1153 transient storage variant (tload/tstore reentrancy guard)
./target/debug/zorkc build examples/dao_suite/dao.zork --target evm --evm-version cancun -o out/dao_suite_cancun

# 4. Compile generated Yul with solc
solc --strict-assembly --optimize --bin out/dao_suite/web3dao.yul
solc --strict-assembly --optimize --bin out/dao_suite_cancun/web3dao.yul

# 5. Run live Anvil functional + adversarial security regression suite across all 4 EVM targets + 9 sub-modules
python3 examples/dao_suite/test_live_anvil.py
```

## Security Audit & Fix Summary

All previously discovered critical vulnerabilities in `Web3Dao`, the EVM backends (`asm.rs` & `lib.rs`), and the Solana backend (`zork-backend-solana`) have been fixed and retested.

### Latest Verification Results

- **`cargo test --workspace`**: **117/117 passing, 0 warnings** (`evm`: 12, `solana`: 11, `checker`: 27, `fmt`: 3, `lsp`: 11, `syntax`: 21, `verify`: 32).
- **`cargo clippy --workspace --all-targets -- -D warnings`**: **0 errors, 0 warnings**.
- **`zorkc check`**: 10/10 files pass (`Web3Dao`: 25 entities, 4 resources, 27 actions, 3 invariants).
- **`zorkc verify` (Z3)**: **`VERIFIED: Web3Dao (3 invariants proved with Z3)`** (exit `0`).
- **`solc --strict-assembly --optimize`**: Compiles both Shanghai and Cancun `web3dao.yul` cleanly.
- **Standalone LLVM IR → SBPF v3**: `zorkc build --target solana --emit-sbf` compiles `web3dao.ll` → `web3dao.so` with **0 undefined symbols** (`llvm-nm -u`) and deploys cleanly on Agave `4.4.2`.
- **Solana SBF (`cargo-build-sbf`)**: Compiles `web3dao.rs` to `.so` cleanly and deploys on Agave `4.4.2`.
- **Live `solana-test-validator` (prior run)**: **18/18 PASS, 0 FAIL** (verified IDL arg/account separation, `owner != program_id` → `Custom(8)`, uninitialized action → `Custom(18)`, truncated `ix_data` → `Custom(9)`, zero-address `init` arg → `Custom(17)`, valid `init` & double-`init` → `Custom(5)`, attacker reject → `Custom(13)`, multi-signer `pause`/`unpause` with signer #2, `mint_treasury`, `set_token_owner`, `set_payroll_stream`, `run_payroll` Clock sysvar repeat block → `Custom(16)`, per-record-ID keeper isolation, and full 64-byte KV table error → `Custom(4)`).
- **Live Anvil (`examples/dao_suite/test_live_anvil.py`)**:
  - Native `zorkc` asm Shanghai (`web3dao.bin`): **53/53 PASS, 0 VULN/FAIL**
  - Native `zorkc` asm Cancun EIP-1153 (`web3dao.bin`): **53/53 PASS, 0 VULN/FAIL**
  - `solc`-compiled Yul Shanghai (`web3dao.yul`): **53/53 PASS, 0 VULN/FAIL**
  - `solc`-compiled Yul Cancun EIP-1153 (`web3dao.yul`): **53/53 PASS, 0 VULN/FAIL**
  - All 9 standalone sub-modules (`daoaccess` .. `daoescrow`): **9/9 deployed & verified** (native `.bin` + Yul)

### Fixed Issues

#### Previously Reported in This README
1. **`requires` comparison/negation bypass (`if iszero(1)`)** — Fixed. All comparisons and negations emit real Yul/EVM/SBF checks; zero-quorum deploy, mint-while-paused, 0-power overwrite, 0-vote queue, canceled/double execution, and 0-approval multisig execution all revert.
2. **Constructor `owner` parameter hijacked to `caller()`** — Fixed. `config.owner` stores the constructor `owner` argument identically across native `.bin` and Yul.
3. **Same-block automated vesting drain (`release_vesting`)** — Fixed. Per-record-ID keeper timestamps enforce `timestamp >= last_run`, and `amount <= schedule.total_amount - schedule.released` prevents draining beyond the schedule total.
4. **Dead/permanently reverting actions** — Fixed. Added `set_token_owner`, `set_grant_arbiter`, `set_council_threshold`, `set_payroll_stream`, `set_vesting_schedule`, and `revoke_vesting` with zero-address and pause checks.
5. **Single global slot per entity/resource** — Fixed. All entity/resource fields use deterministic `keccak256(abi.encode(record_id, base_slot))` mapping slots on EVM and `hash_combine_128(field_key, record_id)` on Solana.
6. **Silent import resolution** — Fixed. `crates/zorkc/src/main.rs` recursively resolves, parses, checks, and merges imported modules, exiting non-zero on missing or invalid imports.
7. **Storage slot layout mismatch between native `.bin` and Yul** — Fixed. `StorageLayout::from_mir` preallocates init-first in both backends, giving identical slot assignments.
8. **`zork-verify` fake `VERIFIED` output** — Fixed. Z3 now encodes invariants as real SMT assertions and reports counterexamples (`FAILED`) when violated (note: `dao.zork` and `modules/governance.zork` currently report `quorum_positive` counterexample because Z3 checks unconstrained initial entity fields).

#### EVM Backend (`crates/zork-backend-evm/src/{asm.rs,lib.rs}`)
- Added `performUpkeep(bytes)` to `asm.rs` for full parity with `lib.rs`.
- Keyed `automated` keeper `last_run` timestamps per record ID (`mapSlot(arg_<record>, base_slot)`).
- Added ABI bit-width range checks on decoded params (`shr(160, addr)`, `gt(bool, 1)`, `shr(bits, uint)` for `< 256`-bit types) and overflow checks on `< 256`-bit `Add`/`Mint`/`Transfer`.
- Added `callvalue()` rejection in both constructor and runtime (all functions are `nonpayable`).
- Added `emit_yul_from_mir_with_options(mir, use_transient_guard)` so Cancun/Osaka Yul emits EIP-1153 `tload`/`tstore` reentrancy guards.
- Added `timestamp` builtin expression support in both Yul and native asm.

#### Solana Backend (`crates/zork-backend-solana/src/lib.rs`)
- Added `sol_get_clock_sysvar` (`0xd56b_5fe9`) check for `automated every` actions with per-record-ID `last_run` keys and `timestamp` builtin support.
- Added `state_owner == program_id` verification in `entrypoint` (returns error `8` on mismatch).
- Tracked all transaction signers (`signers: [u128; MAX_ACCOUNTS]`) for `by <expr>` authorization checks.
- Added `has_signer` check and zero-address argument rejection (`17`) in `zork_init`, plus `INIT_KEY` check (`18`) in every action when an `init` exists.
- Added strict `ix_len` bounds check (`9`) and removed silent zero-padding/8-byte truncation in `read_arg_u128`.
- Fixed `emit_idl_json_from_mir` so scalar arguments are placed in `"args":[...]` and only `MirType::Record(_)` params are placed in `"accounts":[...]` with `"isSigner":false`.
- Changed `kv_get` to call `sol_abort()` (`0xb6fc_1a11`) when the KV table is completely full (missing keys at empty slots still return `0`).

#### Contract (`examples/dao_suite/dao.zork`)
- Blocked pause bypass via uninitialized `FAKE_CFG = 0xff..ff` with `requires config.quorum > 0`.
- Enforced timelock delay in `queue_proposal` (`eta >= timestamp + config.timelock_delay`) and `execute_proposal` (`timestamp >= proposal.eta`).
- Prevented vesting drain (`amount <= schedule.total_amount - schedule.released`), disallowed `set_vesting_total(0)`, and added `revoke_vesting` and `set_vesting_schedule`.
- Added `propose_owner(0x0)` guard, `config.pending_owner = 0` clearing in `accept_owner`, and zero-address guards in `set_token_owner`/`set_grant_arbiter`.
- Added `proposal.id == 0` guard and `proposal.eta = 0` reset in `create_proposal`.
- Connected `vote` and `council_approve` to `MemberRecord` with `Dict<Address, Bool>` double-vote/double-approval tracking keyed by `member.account` (safe for both single-signer EVM and multi-signer Solana transactions).
- Added zero-address guards on `add_member` (`account != 0`) and `delegate_vote` (`target != 0`).
- Added `dest.owner == stream.recipient` and `dest.owner == schedule.beneficiary` checks in `run_payroll` and `release_vesting`, and removed duplicate `requires stream.active`.
- Added `set_council_threshold`, `set_payroll_stream`, `set_vesting_schedule`, and `revoke_vesting` setters.

### Current Status Notes
- **Fixed since earlier drafts**: `ContractItem::Helper` lowering (`compute_fee`, `calc_fee`, `quote_swap`, imported helpers), standalone `.ll` → SBPF v3 `.so` direct syscalls (`0` undefined symbols), `min_accounts` parity (`Custom(1)`) between `.ll` and `.rs`, and Z3 `INIT_CHECK` + SSA `init` + inductive action-step proofs (`zorkc verify` now reports `VERIFIED: Web3Dao (3 invariants proved with Z3)`).
- Entity field defaults for types not passed to `init(...)` are written to mapping key `0` at deploy time; non-zero record IDs initialize via explicit setters (`set_council_threshold`, `set_payroll_stream`, `set_vesting_schedule`).
- `Web3Dao` `.ll` and `.rs` SBPF v3 `.so` binaries both build and deploy cleanly on Agave `4.4.2`; full 18/18 live action checks passed on the prior run (`test_live_solana.py` focuses its deep multi-action matrix on `all_features` + the 5 `production/` contracts).
