---
name: zork-contracts
description: Write, check, Z3-verify, compile, deploy, and audit smart contracts in the Zork language for both EVM (Yul/solc bytecode) and Solana (SBF/LLVM IR). Use whenever the user asks to create, edit, test, or review a .zork contract.
---

# Zork Smart Contract Language — Complete Agent Reference (v0.4.5)

Zork is a flat, 2-space-indented, declarative, safety-first smart contract language that replaces Solidity (EVM) and Anchor/Rust (Solana). Every contract compiles through a single typed Control-Flow MIR (`MirModule`) to:

- **EVM**: Pure-Rust Shanghai/Cancun/Osaka bytecode assembler (`.bin`, zero `solc` dependency, optional EIP-1153 `TLOAD`/`TSTORE` guard, gas opts) + strict auditable Yul (`.yul`) + Ethereum Keccak-256 `.abi.json` (MetaMask-ready `singleton entity`, explicit `payable` + `msg_value`, real `ExternalCall` `CALL`/`STATICCALL`, `indexed` event topics, dynamic `String`/`Bytes` storage/returns/events, and Chainlink `checkUpkeep(bytes checkData)` / `performUpkeep(bytes)`).
- **Solana**: `sbf-solana-solana` LLVM IR (`.ll`) + Anchor-compatible `.idl.json` (exact error codes `1`–`19`) + native SBPF v3 `no_std` Rust crate (`.rs`) and `--emit-sbf` `.so` binary with **32-byte native `Pubkey` wire ABI**, **Anchor/Borsh `String`/`Bytes`** (length-prefixed 16-byte KV chunks + `u32 LE` wire format), `Map<_, String>`/`Map<_, Bytes>` inference, typed `seed [...]` PDA support (including 32-byte LE `u256`/`i256`), `MAX_ACCOUNTS = 16`, and `sol_invoke_signed_c` CPI helpers with pre-CPI owner/writable guards.

> Quick syntax lookup: see [`CHEATSHEET.md`](../../CHEATSHEET.md).

## Compiler Pipeline Architecture

```text
.zork source
  -> zork-diagnostics    (Span, Severity, Diagnostic shared types)
  -> zork-syntax         (indentation-aware lexer, AST, clause parser)
  -> zork-checker        (safety rules E0201-E0209 + opt-in E0210 + AST -> ZirModule / MirModule)
  -> zork-ir             (ZirModule + Control-Flow MirModule)
  -> zork-verify         (QF_LIA SMT-LIB2 encoder + Z3 solver)
  -> zork-backend-evm    (MIR -> strict Yul, pure-Rust Keccak-256 ABI, native .bin asm)
  -> zork-backend-solana (MIR -> sbf-solana-solana LLVM IR + .idl.json + .rs / .so SBPF v3)
  -> zork-fmt            (trailing-whitespace & newline normalizer)
  -> zork-lsp            (stdio JSON-RPC 2.0 diagnostics, completions, hover)
  -> zorkc               (CLI: check, verify, build, fmt)
```

---

## 1. Non-Negotiable Lexical Rules (`E0001`–`E0005`)

1. **2-space indentation convention** — NO tabs (`E0001`), NO curly braces `{}`. The lexer tracks an indentation stack and raises `E0002` when a dedent does not match any enclosing indent level.
2. **Boolean negation is `not`**, never `!` (`E0003`). `!=` is valid for inequality.
3. **Boolean combinators are `and` / `or`**, never `&&` / `||` (unexpected chars raise `E0005`).
4. **Strings** use double quotes `"` with escapes `\n`, `\"`, `\\`. Unterminated strings raise `E0004`.
5. **Comments** start with `#` and run to end of line (full-line or inline).
6. **Numeric literals**:
   - Decimal integers with optional `_` separators and optional typed suffixes (`u8`/`u16`/`u32`/`u64`/`u128`/`u256`, `i8`/`i16`/`i32`/`i64`/`i128`/`i256`): `1_000_000`, `1u8`, `42u64`, `0xffu8`, `-5i32`, `0`
   - Fixed-point decimals: `1.5`, `0.001`
   - Hex literals: `0x...` / `0X...` (empty hex before suffix like `0xu8` raises `E0006`)
   - Out-of-range or negative-unsigned typed literals raise `E0221`.
7. **Keywords**: `contract`, `version`, `upgradeable`, `import`, `interface`, `implements`, `const`, `role`, `struct`, `enum`, `singleton`, `entity`, `resource`, `seed`, `event`, `indexed`, `error`, `invariant`, `init`, `action`, `view`, `helper`, `by`, `anyone`, `caller`, `owner`, `requires`, `automated`, `every`, `when`, `ensures`, `does`, `emits`, `else`, `fail`, `let`, `mut`, `if`, `match`, `for`, `in`, `return`, `transfer`, `mint`, `burn`, `create`, `destroy`, `from`, `to`, `call`, `and`, `or`, `not`, `true`, `false`, `old`.
8. **Contextual identifiers**: `caller`, `owner`, `from`, `to`, `mint`, `transfer`, `burn`, and `by` may also be used as field/parameter/variable/event-param names (`expect_ident`).

---

## 2. Full Grammar & Declaration Reference

### Program Top Level
```zork
import std::token            # resolved as std/token.zork (relative to CWD or source dir)
import std::access           # supports ::, ., / in import paths

interface Fungible           # indented block; parsed and skipped into AST
  view total_supply() -> u128

contract MyContract implements Fungible
  version 2
  upgradeable by governance  # optional upgradeability auth expr
  @evm(slot: 0)              # @attr(...) lines accepted at contract/init/action scope (currently skipped)
```

### Contract Items

| Construct | Exact Syntax | Purpose |
|---|---|---|
| `version` | `version 2` | Contract version integer (`u64`, defaults to `1` in IR). |
| `upgradeable` | `upgradeable by <expr>` | Declares upgrade authorization expression (parsed, skipped into IR). |
| `const` | `const FEE_BPS: u128 = 50` | Typed constant declaration. |
| `role` | `role Guardian = config.guardian` | Named authority alias expression. |
| `enum` | `enum Status`<br>`  Open`<br>`  Closed(u64)` | Variant enum (optional parenthesized payload tokens). |
| `struct` | `struct Pair`<br>`  a: u128 = 0` | Plain composite data record. |
| `entity` | `entity Pool`<br>`  seed ["pool", authority]`<br>`  authority: Address`<br>`  paused: Bool = false` | Shared on-chain state record with optional Solana-style PDA `seed [...]` and default field values. |
| `singleton entity` | `singleton entity TokenLedger`<br>`  balances: Dict<Address, u256>` | Single-instance contract-wide state record (Solidity-style global storage; duplicate params rejected by `E0220`). |
| `resource` | `resource TokenBalance`<br>`  owner: Address`<br>`  amount: Amount<u128, decimals: 6>` | Linear Move-style value holding tokens/assets. Cannot be double-destroyed (`E0203`) or self-transferred (`E0208`). |
| `event` | `event Transfer(from: indexed Address, to: indexed Address, value: u256)` | On-chain event declaration (up to 3 `indexed` topic parameters, `E0309`). |
| `error` | `error InsufficientFunds("not enough")`<br>`error BadAmount(amt: u128)` | Custom error with either a string message or typed parameters. |
| `invariant` | `invariant supply_non_negative`<br>`  pool.total >= 0` | Contract property indented under `invariant <name>`. |
| `init` | `init(config: mut Config, admin: Address)`<br>`  requires quorum > 0`<br>`  does`<br>`    config.admin = admin` | Deploy-time constructor. No `by` clause required. On EVM, `Address` params automatically revert if `0x0`. |
| `action` | `action foo(a: mut Pool, x: u128) -> u128`<br>`  by a.authority`<br>`  automated every a.interval when a.active`<br>`  requires x > 0 else "zero"`<br>`  does`<br>`    ...`<br>`  ensures a.total >= old(a.total)`<br>`  emits Foo(caller, x)` | State-changing entrypoint. `by` is **mandatory** (`E0201`). Clauses inside `action` may appear in any order, though canonical order is `by` -> `automated` -> `requires` -> `does` -> `ensures` -> `emits`. |
| `view` | `view balance_of(v: TokenBalance) -> u128`<br>`  return v.amount` | Read-only pure query function. Return type `-> Type` is **mandatory**. State mutation, transfer, mint, burn, create, destroy, and call are rejected (`E0206`). |
| `helper` | `helper apply_bps(amount: u128, bps: u128) -> u128`<br>`  return (amount * bps) / 10000` | Internal helper function (`-> Type` optional). |

### Authorization Clause (`by`)
- `by caller` — any transaction signer (`msg.sender` / Solana signer).
- `by anyone` — permissionless (cannot contain `mint`, `burn`, or `destroy`, `E0209`).
- `by owner` — special keyword expression (`MirValue::Owner`).
- `by <expr>` — e.g. `by vault.owner`, `by config.governance`, `by config.admin`. On EVM, non-`anyone`/non-`caller` auth automatically checks `caller() != 0` and `caller() == <expr>`.

### Automation Clause (`automated`)
```zork
automated every sub.interval when sub.active
```
- `when <cond>` is optional.
- On EVM, emits a timestamp guard and auto-generates Chainlink-compatible `checkUpkeep(bytes)` (Yul + native asm) and `performUpkeep(bytes)` (Yul).
- On Solana, sets `"automated": true` in `.idl.json` (and sets `isSigner: false` for accounts on that instruction) and emits a `Clock::unix_timestamp` guard comment in LLVM IR.

---

## 3. Type System & EVM ABI Mapping

| Zork Type | EVM ABI Type (`abi.rs`) | Notes |
|---|---|---|
| `Bool` | `bool` | Literals: `true`, `false` |
| `Address` | `address` | In `init`, EVM rejects `address(0)` automatically |
| `String` | `string` | Double-quoted string literal (supports dynamic ABI-encoded `String` returns on EVM) |
| `Bytes` | `bytes` | Raw byte slice (supports dynamic ABI-encoded `Bytes` returns on EVM) |
| `u8`, `u16`, `u32`, `u64`, `u128`, `u256` | `uint8`..`uint256` | Checked unsigned ints; `>= 0` assumed in Z3 |
| `i8`, `i16`, `i32`, `i64`, `i128`, `i256` | `int8`..`int256` | Signed ints |
| `Amount<T, decimals: N>` | `uint128` | Domain-unit-safe decimal amount (`E0204`). `lower_mir.rs` hardcodes `bits: 128` regardless of `T` (e.g., `Amount<u256, decimals: 18>` also becomes `uint128`). |
| `List<T>` | `<abi(T)>[]` | Dynamic list |
| `Array<T, N>` | `<abi(T)>[N]` | Fixed-length array (indexed with `arr[idx]`) |
| `Dict<K, V>` | mapping | Key-value mapping type (supports nested `Dict<Address, Dict<Address, u256>>`) |
| `Bps` | `bytes32` (fallback) | Recognized as non-negative `Int` in `zork-verify` |
| Any `entity`/`resource`/`struct`/`enum` | `bytes32` | Treated as `MirType::Record(name)` |

**Parameter mutability**:
- Immutable: `config: Config`
- Mutable: `config: mut Config` (required to assign `config.field = ...`, else `E0205`)

---

## 4. Statements, Expressions & Operator Precedence

### Statements
```zork
let x = a + b                 # immutable local; binary RHS lowers to CheckedBinOp!
let mut y = 0                 # mutable local
target.field = value          # state mutation (requires `mut` param)
arr.scores[idx] = value       # array/index write (slot-0 wrap-around guard in EVM asm)
transfer amount from src to dst
mint amount to dst            # forbidden under `by anyone` (E0209)
burn amount from src          # forbidden under `by anyone` (E0209)
create Deposit(owner: caller, amount: amt)
destroy ticket                # forbidden twice (E0203) or under `by anyone` (E0209)
call target_fn(a, b)          # external interaction (sets CEI barrier)
call mod::target_fn(a, b)     # module-qualified external call
if cond
  ...
else
  ...
for item in items
  ...
fail "reason"
return                        # or `return expr`
```

> **Note**: `match` is a reserved keyword in the lexer, but not yet implemented in `parse_stmt`.

### Operator Precedence (Lowest -> Highest)
1. `or`
2. `and`
3. `==`, `!=`, `<`, `<=`, `>`, `>=`
4. `+`, `-` (`safeAdd` / `safeSub`)
5. `*`, `/`, `%` (`safeMul` / `safeDiv` / `safeMod`)
6. `not` (prefix unary)
7. `.field`, `[index]` (postfix), `fn(args)`, `old(expr)`, `(expr)`

---

## 5. Compile-Time Safety & Error Codes (`E0001`–`E0309`)

| Code | Stage | Meaning | How to Fix |
|---|---|---|---|
| `E0001` | Lexer | Tab character used for indentation | Replace tabs with 2 spaces |
| `E0002` | Lexer | Inconsistent indentation level on dedent | Align strictly to enclosing 2-space blocks |
| `E0003` | Lexer | Unexpected `!` operator | Replace `!cond` with `not cond` |
| `E0004` | Lexer | Unterminated string literal | Close the `"` string |
| `E0005` | Lexer | Unexpected character (e.g. `{`, `}`, `&&`, `||`) | Remove braces; use `and`/`or` |
| `E0100` | Parser | Syntax / unexpected token error | Check clause keywords and newlines |
| `E0201` | Checker | `action` missing mandatory `by` clause | Add `by caller`, `by anyone`, `by owner`, or `by <expr>` |
| `E0202` | Checker | CEI / reentrancy violation: assignment, `mint`, or `burn` after `transfer` or `call` | Move all state writes, `mint`, and `burn` **before** `transfer`/`call` |
| `E0203` | Checker | Linear resource destroyed more than once (`destroy x` twice) | Destroy each resource at most once per action |
| `E0204` | Checker | `Amount<T, decimals: N>` unit mismatch on assignment | Use matching `decimals:` values |
| `E0205` | Checker | Mutating a parameter field without `mut` | Declare parameter as `name: mut Type` |
| `E0206` | Checker | Impure `view` (contains assignment, transfer, mint, burn, create, destroy, or call) | Keep `view` read-only (`let` / `return` only) |
| `E0207` | Checker | Division or modulo by literal `0` | Guard denominator with `requires b > 0` and never divide/mod by `0` |
| `E0208` | Checker | Self-transfer double-spend hazard (`transfer amt from x to x`) | Ensure `from` and `to` are distinct |
| `E0209` | Checker | Privilege escalation: `mint`, `burn`, or `destroy` on a `by anyone` action | Restrict `by` to an authority (e.g. `by supply.authority`, `by owner`, `by caller`) |
| `E0210` | Checker (warning, opt-in) | Unguarded zero-amount `transfer` (or `transfer`/`transferFrom` action). Silent by default; enabled via `--warn-zero-transfer` | Add `requires amount > 0` (or keep silent for EIP-20 zero-value transfers) |
| `E0220` | Checker | Duplicate parameters of the same `singleton entity` in one function | Pass each `singleton entity` at most once per function |
| `E0221` | Checker | Out-of-range or negative-unsigned typed integer literal (`300u8`, `-1u8`, `128i8`) | Use a literal within the suffix's bit-width bounds |
| `E0309` | Checker | Event declares more than 3 `indexed` parameters | Keep at most 3 `indexed` parameters per event |

---

## 6. Critical Compiler Semantics & Current Limitations (Read Before Generating Code!)

AI agents must account for what the v0.4.1 compiler **actually lowers and checks**:

1. **Checked arithmetic (`let r = a <op> b`) & native `asm.rs` local-slot caveat**:
   - `lower_mir.rs` lowers `Stmt::Let` with a binary RHS into `MirStmt::CheckedBinOp` (`safeAdd`/`safeSub`/`safeMul`/`safeDiv`/`safeMod` in Yul and checked opcodes in native asm). Hardcoded to `MirType::Uint(128)`.
   - Assigning a binary expression directly (`pool.total = pool.total + amount`) passes `Expr::Binary` into `lower_value`, which falls through to `MirValue::Local("expr")` and emits literal `1` in EVM Yul/asm!
   - **Native `.bin` caveat (`asm.rs`)**: `CheckedBinOp` stores `dst` at `layout.slot_of_field(&func.name, dst)` (e.g., `"deposit.next_total"`), and `return r` reads from that same slot. However, assigning `config.total_deposited = next_total` reads `MirValue::Local("next_total")` via `layout.slot_of("next_total")`, which misses and returns slot `0` (the active reentrancy guard, holding `1`!). Yul uses `let arg_next_total` correctly, whereas native `.bin` currently writes `1` for `state.field = local_var`.
   - **Comparison op caveat**: Both Yul and `asm.rs` map `+`, `-`, `*`, `/`, `%`, `==`, `<`, `>`, `and`, `or` in `CheckedBinOp`, but `!=`, `<=`, and `>=` fall through to `add` / `Op::Add`.
   - Likewise, `requires cond` passes complex expressions (`a >= b`, `not paused`) through `lower_value`, so they become placeholder `1` in lowered EVM bytecode unless `cond` is a direct field/local/bool.
   - Nested field access (`a.b.c`) loses its base in `lower_value`, becoming `MirValue::Field { base: "expr", field: "c" }`.
2. **MIR lowering scope**:
   - `lower_contract_to_mir` lowers `init` and `action` declarations only. `view`, `helper`, `const`, `role`, `enum`, `struct`, `error`, and `ensures` are parsed (and `view` purity is checked), but not emitted as EVM/Solana functions.
   - Inside `action`/`init` bodies, `if`, `for`, `fail`, and bare expression statements are parsed but skipped by `lower_stmt`. Use `requires` guards and flat CEI sequences for executable actions.
3. **Static check scope**:
   - `check_action_security` (`E0207`–`E0209`) and CEI/linear/mutability checks (`E0202`–`E0205`) scan **top-level** statements in `action.body` (not nested inside `if`/`for` blocks or `init`/`helper` bodies).
   - `E0204` decimal checking matches parameter and field names in a flat map across the contract (`field_decimals` / `param_decimals`).
4. **EVM backend specifics (`zork-backend-evm`)**:
   - Native bytecode (`.bin`) is assembled directly by `asm.rs` with **no `solc` required**. Uses Shanghai `PUSH0` (`0x5f`) by default; pass `--evm-version cancun` for EIP-1153 `TLOAD`/`TSTORE` (`0x5c`/`0x5d`) transient-storage reentrancy guards (`--evm-version cancun` affects `.bin` only, not `.yul`).
   - Storage slot `0` is **always reserved** for the reentrancy guard. Default deploy-time init (when no `init` is declared) stores `caller()` at slot `1`.
   - With `init(...)`, constructor args are appended to initcode and decoded with `codecopy(0, sub(codesize(), 32*N), 32*N)`. Each `Address` param reverts if zero. In `asm.rs`, `init` assignments only emit when `!init.params.is_empty()`, `init.requires` are not emitted (Yul emits them), and `caller`/`owner` values in `init` fall back to `PUSH0`.
   - `asm.rs` `push_decimal` only parses `u64`; integers `> u64::MAX`, decimals, and hex literals silently emit `PUSH0`.
   - `ExternalCall`, `Create`, and `Destroy` are currently comment stubs in Yul and no-ops in native asm.
   - `Array`/index writes in native asm include a wrap-around check preventing overwrites of slot `0`.
   - Function selectors use genuine Ethereum Keccak-256 (`0x01` domain padding). Event `log1` currently emits the 4-byte `function_selector(event_name)` (bare name only) rather than a full 32-byte `keccak256("Event(type1,type2)")` topic.
   - `emit_abi_json_from_mir` emits `"type"`, `"name"`, and `"inputs"` only (no `"outputs"`, `"stateMutability"`, or event entries).
5. **Solana backend specifics (`zork-backend-solana`)**:
   - Emits `sbf-solana-solana` LLVM IR with instruction discriminant dispatch (`0..N-1`) and minimum account count check (`icmp sge i64 %num_accounts, min_accounts`), plus `.idl.json`.
   - Action bodies in `.ll` currently emit descriptive IR comments (`; require`, `; store`, `; checked transfer`, etc.) rather than full BPF memory ops.
   - `emit_sbf_rust_crate` generates a `no_std` SBPF v3 Rust entrypoint stub.
6. **Z3 verifier specifics (`zork-verify`)**:
   - Emits `QF_LIA` SMT-LIB2 declaring numeric fields (`u*`, `i*`, `Amount`, `Bps`) as `Int` with `(assert (>= ... 0))` for unsigned/`Amount`/`Bps`.
   - `invariant` conditions are currently emitted as SMT comments (`; invariant name: cond`), and `verify_module` treats both `sat` and `unsat` output as `Proved` (and returns `SolverUnavailable` when `z3` is not in `PATH`).
7. **Imports**:
   - `zorkc` parses and runs `check_program` on imported `.zork` files found at `<rel>` or `<source_dir>/<rel>`, where `::` maps to `/`. Missing files or parse errors in imports are silently skipped. Contracts should still declare the `entity`/`resource` types they reference locally.

---

## 7. Standard Library (`std/`) Reference

| Import | Contract | Key Types | Actions / Helpers |
|---|---|---|---|
| `std::token` | `StdToken` | `resource TokenBalance { owner, amount: Amount<u128, decimals: 6> }`<br>`entity Supply { authority, total: Amount<u128, decimals: 6> = 0 }` | `mint(supply: mut Supply, recipient: mut TokenBalance, amount)` (`by supply.authority`)<br>`transfer(sender: mut TokenBalance, recipient: mut TokenBalance, amount)` (`by sender.owner`) |
| `std::access` | `StdAccess` | `entity AccessControl { owner, pending_owner, guardian, paused: Bool = false }`<br>Events: `OwnershipProposed`, `OwnershipAccepted`, `Paused` | `propose_owner(ac: mut AccessControl, next_owner: Address)` (`by ac.owner`)<br>`accept_owner(ac: mut AccessControl)` (`by ac.pending_owner`)<br>`pause(ac: mut AccessControl)` (`by ac.guardian`) |
| `std::dao` | `StdDao` | Roles: `Guardian`, `Governance`<br>`resource TokenBalance`, `entity Config`, `entity Proposal` | `vote(config: Config, proposal: mut Proposal, weight: u128)` (`by caller`)<br>`execute_proposal(config: Config, proposal: mut Proposal, treasury: mut TokenBalance, dest: mut TokenBalance)` (`by config.governance`) |
| `std::autopay` | `StdAutoPay` | `resource TokenBalance`, `entity Subscription { payer, payee, amount, interval = 2592000, last_paid = 0, active = true }` | `charge(sub: mut Subscription, from_vault: mut TokenBalance, to_vault: mut TokenBalance)` (`by anyone`, `automated every sub.interval when sub.active`) |
| `std::math` | `StdMath` | `entity MathState { result: u128 = 0 }`<br>Event: `MathComputed(op: String, result: u128)` | `helper apply_bps(amount: u128, bps: u128) -> u128`<br>`checked_add`, `checked_sub`, `checked_mul`, `checked_div` (`(state: mut MathState, a: u128, b: u128) -> u128`, `by anyone`, use `let r = a <op> b`) |
| `std::erc20` | `StdErc20` | `singleton entity TokenConfig`, `singleton entity TokenLedger` | MetaMask-ready EIP-20: `name`, `symbol`, `decimals`, `totalSupply`, `balanceOf`, `allowance`, `transfer`, `approve`, `transferFrom`, `mint`, `burn` (`by caller`) |
| `std::solana` | `StdSolana` | Typed CPI wrappers (`by owner`) | `system_create_account`, `spl_initialize_mint`, `spl_mint_to`, `spl_transfer`, `spl_burn`, `require_owner` |
| `std::escrow` | `StdEscrow` | `resource Deposit { owner, amount: Amount<u128, decimals: 6> }`<br>`entity Deal { buyer, seller, amount, released: Bool = false }` | `release(deal: mut Deal, escrow_vault: mut Deposit, seller_vault: mut Deposit)` (`by deal.buyer`) |
| `std::vesting` | `StdVesting` | `resource TokenBalance`, `entity VestingSchedule { beneficiary, total_amount, released = 0, cliff_ts, interval = 2592000, last_claimed = 0 }` | `release(schedule: mut VestingSchedule, source: mut TokenBalance, dest: mut TokenBalance, amount)` (`by anyone`, `automated every schedule.interval when schedule.total_amount > schedule.released`) |
| `std::multisig` | `StdMultisig` | `resource TokenBalance`, `entity MultisigConfig { threshold: u64, owner_count: u64 }`, `entity TxProposal { id: u64, amount, approvals: u64 = 0, executed: Bool = false }` | `approve(proposal: mut TxProposal)` (`by caller`)<br>`execute(config: MultisigConfig, proposal: mut TxProposal, vault: mut TokenBalance, dest: mut TokenBalance)` (`by caller`) |

---

## 8. Reference Examples (`examples/`)

| File | Demonstrates |
|---|---|
| `examples/token_suite/modules/erc20_standard.zork` | MetaMask-ready EIP-20 using `singleton entity`, `indexed` events, `Dict`, and dynamic `String` returns |
| `examples/production/prod_vault.zork` | Production vault with `helper`, `Dict` shares, `indexed` events, and guarded transfers |
| `examples/solana_cpi/` | Native Solana `sol_invoke_signed_c` CPI helpers (`system_create_account`, `spl_initialize_mint`, `spl_mint_to`, `spl_transfer`, `spl_burn`, `require_owner`) and `seed [...]` PDAs |
| `examples/token.zork` | Minimal token `mint` and `transfer` |
| `examples/vault.zork` | Deposit/withdraw vault with CEI ordering |
| `examples/escrow.zork` | Two-party escrow release |
| `examples/dao.zork` | Governance proposal voting and execution |
| `examples/autopay.zork` | Recurring `automated` subscription payments |
| `examples/production_dao.zork` | Multi-import DAO with `upgradeable`, `role`, pause/unpause, timelock, and `automated` payroll |
| `examples/voting.zork` | Election/candidate vote tallying and closing |
| `examples/named_token.zork` | Token metadata (`String`), `mint`, `transfer`, and `burn` |
| `examples/init_vault.zork` | Deploy-time `init(...)` constructor with `requires` |
| `examples/registry.zork` | `Array<u128, 4>`, `List<Address>`, and `board.scores[idx]` read/write |
| `examples/staking.zork` | Staking pool with `init`, `stake`, `unstake`, `pause` |
| `examples/marketplace.zork` | Listing, atomic `buy_item`, and `cancel_listing` |
| `examples/crowdfund.zork` | Campaign `init`, `contribute`, `finalize`, `cancel` |

---

## 9. CLI Workflow (Always Run After Writing a Contract)

```bash
# 0. Scaffold a new project with std/{math,token,erc20,solana}.zork + CI
cargo run -q -p zorkc -- init my-project

# 1. Static type & Web3 safety checks (E0001-E0209, E0220, E0221, E0309) + imported std modules
cargo run -q -p zorkc -- check path/to/contract.zork

# 1b. Optional: enable opt-in E0210 warning for unguarded zero-amount transfers
cargo run -q -p zorkc -- check --warn-zero-transfer path/to/contract.zork

# 2. Formal SMT check with Z3 (requires `z3` in PATH)
cargo run -q -p zorkc -- verify path/to/contract.zork

# 3. Build for EVM (.bin via native asm, .yul, .abi.json) and/or Solana (.ll, .idl.json, .rs)
cargo run -q -p zorkc -- build path/to/contract.zork --target all -o out

# 3b. Optional: EVM build with Cancun/Osaka EIP-1153 transient-storage reentrancy guard
cargo run -q -p zorkc -- build path/to/contract.zork --target evm --evm-version cancun -o out

# 3c. Optional: Solana SBPF v3 ELF build (.so)
cargo run -q -p zorkc -- build path/to/contract.zork --target solana --emit-sbf -o out

# 4. Format (prints to stdout; trims trailing whitespace, normalizes newlines)
cargo run -q -p zorkc -- fmt path/to/contract.zork

# 5. Run full workspace tests
cargo test --workspace
```

---

## 10. Idiomatic Contract Template

```zork
import std::token
import std::math

contract SafeVault
  version 2

  entity Config
    admin: Address
    total_deposited: Amount<u128, decimals: 6> = 0
    interval: u64 = 86400
    paused: Bool = false

  resource TokenBalance
    owner: Address
    amount: Amount<u128, decimals: 6>

  event Deposited(user: Address, amount: Amount<u128, decimals: 6>)
  event Withdrawn(user: Address, amount: Amount<u128, decimals: 6>)
  event Paused(by: Address)

  invariant total_non_negative
    config.total_deposited >= 0

  init(config: mut Config, admin: Address)
    does
      config.admin = admin
      config.paused = false

  action deposit(config: mut Config, user_vault: mut TokenBalance, pool_vault: mut TokenBalance, amount: Amount<u128, decimals: 6>)
    by caller
    requires not config.paused
    requires amount > 0
    requires user_vault.amount >= amount
    does
      let next_total = config.total_deposited + amount
      config.total_deposited = next_total
      transfer amount from user_vault to pool_vault
    emits Deposited(caller, amount)

  action withdraw(config: mut Config, user_vault: mut TokenBalance, pool_vault: mut TokenBalance, amount: Amount<u128, decimals: 6>)
    by user_vault.owner
    requires not config.paused
    requires amount > 0
    requires pool_vault.amount >= amount
    does
      let next_total = config.total_deposited - amount
      config.total_deposited = next_total
      transfer amount from pool_vault to user_vault
    emits Withdrawn(caller, amount)

  action pause(config: mut Config)
    by config.admin
    requires not config.paused
    does
      config.paused = true
    emits Paused(caller)
```

---

## 11. Agent Audit & Review Checklist

When reviewing or writing any `.zork` contract, verify:
- [ ] Pure 2-space indentation, zero tabs, zero braces, `not`/`and`/`or` (no `!`/`&&`/`||`).
- [ ] Every `action` declares an explicit `by` clause (`E0201`).
- [ ] Every mutated parameter is marked `mut` (`E0205`).
- [ ] All state assignments, `mint`, and `burn` happen **before** any `transfer` or `call` (`E0202`).
- [ ] No resource is destroyed twice (`E0203`) or self-transferred (`E0208`).
- [ ] No `mint`, `burn`, or `destroy` appears on a `by anyone` action (`E0209`).
- [ ] No mixing of `Amount<u128, decimals: 6>` and `Amount<u128, decimals: 18>` (`E0204`).
- [ ] No division or modulo by `0` (`E0207`); guard divisors with `requires b > 0`.
- [ ] Every `view` is completely pure (`E0206`).
- [ ] Checked arithmetic in actions uses `let r = a <op> b` so `CheckedBinOp` lowers to `safeAdd`/`safeSub`/`safeMul`/`safeDiv`/`safeMod`.
- [ ] `zorkc check`, `zorkc verify` (if `z3` installed), and `zorkc build --target all -o out` all succeed cleanly.
