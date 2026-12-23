<p align="center">
  <img src="assets/zork-logo.svg" alt="Zork Logo" width="84" height="84" />
</p>

# Zork Cheat Sheet & Comparison Guide (v0.4.1)

**Coming from Solidity (`0.8.x` / Cancun / Osaka) or Rust / Anchor (`0.30+` / Agave `4.4.2`)?**

This guide maps **every single keyword, type, declaration, statement, safety rule, error code, and backend behavior** in Zork directly against **Solidity** and **Rust / Anchor** so you can read, write, verify, and ship cross-chain smart contracts from day one.

> Everything in this guide is verified against the `v0.4.1` Zork compiler source (`zork-syntax`, `zork-checker`, `zork-backend-evm`, `zork-backend-solana`) and live-tested examples.

---

## Table of Contents

1. [At-a-Glance Comparison](#1-at-a-glance-comparison)
2. [How Zork Contracts Actually Work](#2-how-zork-contracts-actually-work)
3. [Lexical Rules & Syntax Foundations](#3-lexical-rules--syntax-foundations)
4. [Complete Keyword Reference (All 54 Keywords + Contextual)](#4-complete-keyword-reference)
5. [Type System & ABI / Runtime Mapping](#5-type-system--abi--runtime-mapping)
6. [Declarations & Contract Structure](#6-declarations--contract-structure)
7. [Authorization, Mutability & Automation](#7-authorization-mutability--automation)
8. [Statements, Expressions & Operator Precedence](#8-statements-expressions--operator-precedence)
9. [Side-by-Side Patterns](#9-side-by-side-patterns)
10. [Complete Error & Safety Code Reference (`E0001`–`E0309` + Solana `Custom`)](#10-complete-error--safety-code-reference)
11. [Standard Library (`std/`) Quick Reference](#11-standard-library-std-quick-reference)
12. [CLI, Verification & Build Cheat Sheet](#12-cli-verification--build-cheat-sheet)
13. [Migration Gotchas (Solidity & Rust/Anchor)](#13-migration-gotchas)

---

## 1. At-a-Glance Comparison

| Concept | Solidity (`0.8.x`) | Rust / Anchor (`0.30+`) | **Zork (`v0.4.1`)** |
|---|---|---|---|
| **Syntax style** | C-like, `{}` braces, `;`, inheritance | Rust macros (`#[program]`, `#[derive(Accounts)]`) | **Flat, 2-space indented, clause-based** |
| **Contract container** | `contract Foo is Bar { ... }` | `#[program] pub mod foo { ... }` | `contract Foo implements Bar` |
| **Global singleton state** | Contract storage variables (`uint256 totalSupply;`) | Single PDA account (`seeds = [b"config"]`) | `singleton entity Config` (omits record ID on EVM) |
| **Keyed / multi-instance state** | `mapping(bytes32 => Pool) pools;` | `Account<'info, Pool>` per PDA/keypair | `entity Pool` (with optional `seed ["..."]` on Solana) |
| **Tokens / linear assets** | `mapping(address => uint256)` | SPL Token + CPI | `resource TokenBalance` (no double `destroy`, no self-transfer) |
| **Nested mappings** | `mapping(address => mapping(address => uint256))` | Separate PDA per `(owner, spender)` | `Dict<Address, Dict<Address, u256>>` (or `Map<K, V>`) |
| **Caller identity** | `msg.sender` | `ctx.accounts.signer.key()` | `caller` |
| **Contract owner** | `owner` state var (`Ownable`) | `config.owner` field | `owner` (slot `1` on EVM; `OWNER_KEY` on Solana) |
| **Authorization** | Manual `require(msg.sender == ...)` / modifiers | `Signer<'info>` + `has_one = ...` | **Mandatory `by <expr>`** on every `action` (`E0201`) |
| **Mutability** | Implicit (except `view` / `pure`) | `#[account(mut)]` | Explicit `param: mut Type` (`E0205`) |
| **Read-only queries** | `function foo() external view returns (T)` | Simulation / RPC `getAccountInfo` | `view foo(...) -> T` (`E0206` purity enforced) |
| **Constructor** | `constructor(...) { ... }` | `pub fn initialize(ctx: Context<Init>, ...)` | `init(...)` |
| **Reentrancy protection** | Manual `ReentrancyGuard` | Runtime checks | **Compile-time CEI (`E0202`) + slot `0` / EIP-1153 `TLOAD`/`TSTORE`** |
| **Decimal-safe amounts** | Raw `uint256` (easy to mix USDC 6 & ETH 18) | Raw `u64` (manual decimals) | `Amount<u128, decimals: 6>` (`E0204` unit check) |
| **Checked arithmetic** | Default in `0.8+` | `checked_add` / `.unwrap()` | Default checked ops (`safeAdd`/`safeSub`/`safeMul`/`safeDiv`/`safeMod`) |
| **Indexed events** | `event Transfer(address indexed from, ...)` | `#[event]` + `emit!(...)` | `event Transfer(from: indexed Address, ...)` (max 3 `indexed`, `E0309`) |
| **Custom errors** | `error InsufficientFunds();` | `#[error_code] pub enum ErrorCode` | `error InsufficientFunds("...")` or typed params |
| **Scheduled automation** | External Chainlink / Gelato | External Clockwork | Built-in `automated every <interval> when <cond>` |
| **Formal verification** | External tools (Certora, Halmos) | External tools (Kani, Verus) | **Built-in Z3 SMT (`zorkc verify`)** |
| **Compilation targets** | EVM only | Solana SBF only | **EVM + Solana from one `.zork` file** |

---

## 2. How Zork Contracts Actually Work

### Compiler Pipeline

```text
.zork source
  -> zork-syntax         (2-space indent lexer, AST, Dict literals, indexed events, singleton)
  -> zork-checker        (safety checks E0201-E0220 & E0309 + AST -> ZIR & typed CFG MIR)
  -> zork-ir             (ZirModule + Control-Flow MirModule)
  -> zork-verify         (SMT-LIB2 encoder + inductive action proofs -> Z3 solver)
  -> zork-backend-evm    (MIR -> direct .bin bytecode + strict Yul + Keccak-256 ABI JSON)
  -> zork-backend-solana (MIR -> SBPF v3 LLVM IR .ll/.so + no_std Rust SBF crate + IDL JSON)
  -> zorkc / zork-lsp / zork-fmt / zork-wasm (Zork Studio IDE)
```

### How State Works on Each Chain

| Zork Construct | On EVM (`zork-backend-evm`) | On Solana (`zork-backend-solana`) |
|---|---|---|
| `singleton entity Config` | Fields bound directly to fixed storage slots; **omits `bytes32` record ID** from ABI, selectors, and calldata (MetaMask / ERC-20 ready). Cannot pass two params of the same singleton (`E0220`). | Normal account/KV record layout (Solana unaffected by `singleton`). |
| `entity Pool` | Passed by `bytes32` record ID; field slots allocated deterministically via `StorageLayout`. | Stored in 128-bit dual-hash KV store (`const_hash_key_128`, FNV-1a + SplitMix, lowest bit `1`). |
| `entity DaoState` + `seed ["dao_state"]` | Parsed and ignored on EVM. | Validates `accounts[0]` matches `find_program_address(["dao_state"], program_id)` (`Custom(19)` on mismatch); reuses PDA + bump for `sol_invoke_signed_c`. Exported in `.idl.json`. |
| `resource TokenBalance` | Linear value semantics enforced at compile time (`E0203`, `E0208`); fields stored in slots like entities. | Same linear checks at compile time; 128-bit KV storage at runtime. |
| `Dict<K, V>` / `Map<K, V>` | Keccak-256 keyed EVM mappings (supports nested `Dict<K1, Dict<K2, V>>`). ABI fallback type `bytes32`. | 128-bit `hash_combine_128` keys. |
| `Address` | 20-byte `address` (`0x0` rejected on `init` / non-`anyone` auth). | **Lossless 32-byte `Pubkey`** stored as paired `(lo: u128, hi: u128)` slots with exact 32-byte equality. |
| `String` / `Bytes` returns | Dynamic ABI head/tail encoding (`name()`, `symbol()` work directly in wallets/ethers/viem). | Returned via `sol_set_return_data`. |

### EVM Runtime Layout & Hardforks

- **Slot `0`** (`REENTRANCY_GUARD_SLOT`): Always reserved for the compiler-managed reentrancy guard.
  - **Default / `--evm-version shanghai`**: Uses `SLOAD` / `SSTORE` + `PUSH0` (default in `zorkc` for universal L1/L2 compatibility).
  - `--evm-version cancun`: Uses EIP-1153 `TLOAD` / `TSTORE` + `MCOPY` transient storage guard.
  - `--evm-version osaka`: Enables EIP-1153 transient storage guard (assembler `Op` enum also includes EIP-7939 `CLZ`).
- **Slot `1`** (`OWNER_SLOT`): Always reserved for the contract deployer (`owner`).
- **Selectors**: Genuine Ethereum Keccak-256 4-byte function selectors.
- **Events**: `LOG1`–`LOG4` with canonical 32-byte `keccak256("Event(type1,type2,...)")` topic0 plus up to 3 `indexed` topics.
- **No `solc` required**: `zork-backend-evm` emits deployable `.bin` directly in pure Rust, plus auditable strict `.yul` and `.abi.json`.

### Solana Runtime Model (`v0.4.1`)

- **Dual SBPF v3 backends**:
  - Standalone LLVM IR (`zorkc build --target solana --emit-sbf`) -> `.ll` -> SBPF v3 `.so` (**0 undefined symbols**, direct `murmur3_32` syscalls).
  - Zero-dependency `no_std` Rust SBF crate (`cargo-build-sbf`) -> `.so`.
- **Sysvars & Returns**: `sol_get_clock_sysvar` (for `timestamp` / `automated`), `sol_set_return_data`.
- **Native CPI (`sol_invoke_signed_c`)**:
  - Custom program-to-program CPI (e.g. `CpiDao -> VotingToken`).
  - Built-in System Program & SPL Token CPI helpers: `system_create_account`, `spl_initialize_mint`, PDA-signed `spl_mint_to`, `spl_transfer`, `spl_burn`, and `require_owner`.
  - Runtime guards: `num_accounts > 0` before PDA read, `num_accounts >= 3` on CPI (`Custom(1)`), `executable != 0` & owner check (`Custom(8)`), PDA mismatch (`Custom(19)`).

---

## 3. Lexical Rules & Syntax Foundations

| Rule | Solidity | Rust / Anchor | **Zork** |
|---|---|---|---|
| **Blocks / Indentation** | `{ ... }` | `{ ... }` | **2 spaces, no tabs (`E0001`), strict dedent (`E0002`)** |
| **Line termination** | `;` required | `;` required | Newline-terminated (no `;`) |
| **Comments** | `//` and `/* ... */` | `//` and `/* ... */` | `# comment` to end of line |
| **Logical NOT** | `!cond` | `!cond` | `not cond` (`!` raises `E0003`; `!=` is allowed) |
| **Logical AND / OR** | `&&` / `||` | `&&` / `||` | `and` / `or` |
| **Booleans** | `true`, `false` | `true`, `false` | `true`, `false` |
| **Integers** | `1_000_000`, `0xFF` | `1_000_000`, `0xFF` | `1_000_000`, `0xFF` (`_` separators allowed) |
| **Decimals** | Not native | `f64` (avoid on-chain) | `1.5`, `0.001` (parsed as `Decimal`) |
| **Strings** | `"..."` | `"..."` | `"..."` (UTF-8; escapes `\n`, `\r`, `\t`, `\0`, `\"`, `\\`; unclosed raises `E0004`) |
| **Dict literal** | N/A | N/A | `{ addr: 100, other: 200 }` (uses `{}` only for Dict literals) |
| **Decorators** | N/A | `#[attr(...)]` | `@evm(slot: 0)` (accepted and skipped at contract/init/action/interface scope) |

---

## 4. Complete Keyword Reference

Every keyword in `crates/zork-syntax/src/token.rs` (`lookup_keyword`), plus contextual keywords recognized by the parser:

| Zork Keyword | Solidity Equivalent | Rust / Anchor Equivalent | Meaning in Zork |
|---|---|---|---|
| `contract` | `contract` | `#[program] pub mod` | Declares a smart contract |
| `version` | *(comment / NatSpec)* | *(crate version)* | Contract version integer (`version 2`) |
| `upgradeable` | UUPS / Transparent Proxy | BPF Loader Upgradeable | Declares upgrade auth (`upgradeable by governance`) |
| `import` | `import "file.sol";` | `use crate::foo::{A, B};` | Imports module (`import std::token` or `import mod::{A, B}`) |
| `interface` | `interface IFoo` | `trait IFoo` | Declares contract interface |
| `implements` | `contract A is IFoo` | `impl IFoo for A` | Checked interface conformance (`E0219`) |
| `const` | `uint256 constant X = 1;` | `const X: u64 = 1;` | Typed contract constant |
| `role` | `bytes32 constant ROLE` / AccessControl | Authority pubkey field | Named authority alias (`role Guardian = config.guardian`) |
| `struct` | `struct Foo { ... }` | `#[derive(AnchorSerialize)] struct Foo` | Plain composite data type |
| `enum` | `enum Status { ... }` | `enum Status { ... }` | Variant enum (lowers to `u8` discriminant) |
| `entity` | `struct` in `mapping` | `#[account] pub struct` | Shared on-chain state record |
| `resource` | *(no equivalent)* | Move linear `resource` | Linear value/token container (checked against double `destroy` & self-transfer) |
| `seed` | *(no equivalent)* | `seeds = [b"..."]` | PDA seed list inside `entity` (`seed ["dao_state"]`) |
| `event` | `event Foo(...)` | `#[event] pub struct Foo` | On-chain event declaration (max 3 `indexed`) |
| `error` | `error Foo(...)` | `#[error_code]` | Custom error message or typed error |
| `invariant` | *(Certora / Echidna rule)* | *(Kani / Verus invariant)* | Formal property checked by Z3 |
| `init` | `constructor(...)` | `pub fn initialize(...)` | Deploy-time initializer |
| `action` | `function foo(...) external` | `pub fn foo(ctx: Context<...>)` | State-changing entrypoint (requires `by`) |
| `view` | `function foo(...) external view` | Read-only helper / RPC | Pure read-only query (`-> Type` mandatory, `E0206`) |
| `helper` | `function foo(...) internal pure` | `fn foo(...)` | Internal reusable helper (inlined during MIR lowering) |
| `by` | `onlyOwner` / `require(msg.sender == ...)` | `Signer<'info>` / `has_one` | Mandatory authorization clause on `action` (`E0201`) |
| `anyone` | *(no modifier)* | *(no signer check)* | Permissionless `by anyone` (forbids `mint`/`burn`/`destroy`, `E0209`) |
| `caller` | `msg.sender` | `ctx.accounts.signer.key()` | Transaction sender / signer |
| `owner` | `owner` (Ownable) | `config.owner` | Contract deployer / owner |
| `requires` | `require(cond, "msg");` | `require!(cond, Err);` | Precondition (`requires cond else "msg"`) |
| `automated` | Chainlink `AutomationCompatible` | Clockwork cron trigger | Declares recurring execution |
| `every` | `interval` check | cron schedule interval | Interval expression in `automated every <expr>` |
| `when` | `checkUpkeep` condition | trigger predicate | Optional guard in `automated every <x> when <cond>` |
| `ensures` | *(postcondition / assert)* | *(postcondition / assert)* | Postcondition verified after `does` |
| `does` | `{ ... }` body of function | `{ ... }` body of fn | Begins statement block of `init` / `action` |
| `emits` | `emit Foo(...);` | `emit!(Foo { ... });` | Emits event (`E0218` checks existence & arity) |
| `else` | `else` / revert message | `else` / error arg | `if`/`else` branch **or** `requires cond else "err"` |
| `fail` | `revert("reason");` | `return err!(...);` | Explicitly aborts execution |
| `let` | `<type> x = ...;` | `let x = ...;` | Local immutable binding |
| `mut` | *(default mutable)* | `mut` / `#[account(mut)]` | Mutable parameter (`x: mut T`) or local (`let mut x = ...`) |
| `if` | `if (cond) { ... }` | `if cond { ... }` | Conditional branch (supports `else if` & `else`) |
| `match` | *(no native match)* | `match x { ... }` | Reserved keyword (not yet implemented in parser) |
| `for` | `for (uint i = 0; i < N; i++)` | `for item in items` | Bounded loop (`Array<T, N>` or const `<= 64`, `E0216`) |
| `in` | *(N/A)* | `in` | Iterator keyword in `for item in iter` |
| `return` | `return expr;` | `return expr;` | Returns value (or exits unit action) |
| `transfer` | `balances[a] -= x; balances[b] += x;` | `token::transfer(...)` | First-class transfer (`transfer amt from src to dst`) |
| `mint` | `_mint(to, amt)` | `token::mint_to(...)` | First-class mint (`mint amt to dst`; blocked under `by anyone`) |
| `burn` | `_burn(from, amt)` | `token::burn(...)` | First-class burn (`burn amt from src`; blocked under `by anyone`) |
| `create` | `new Struct(...)` / push | `init` account | First-class creation (`create Type(field: val, ...)`) |
| `destroy` | `delete x` / close | `close = dest` | Consumes linear resource (`E0203` double-destroy, `E0209`) |
| `from` | source param | `from` account | Source clause in `transfer` / `burn` |
| `to` | recipient param | `to` account | Destination clause in `transfer` / `mint` |
| `call` | `target.foo(...)` | `CpiContext` invoke | External / CPI call (triggers CEI barrier `E0202`) |
| `and` | `&&` | `&&` | Short-circuit logical AND |
| `or` | `||` | `||` | Short-circuit logical OR |
| `not` | `!` | `!` | Logical negation |
| `true` | `true` | `true` | Boolean true literal |
| `false` | `false` | `false` | Boolean false literal |
| `old` | *(Certora `old(x)`)* | *(Verus `old(x)`)* | Pre-state expression inside `ensures` |
| *`singleton`* *(contextual)* | contract storage var | singleton PDA | `singleton entity Name` (no EVM record ID) |
| *`indexed`* *(contextual)* | `indexed` event param | *(N/A)* | Marks event param as EVM log topic (max 3, `E0309`) |

> **Contextual identifiers:** `caller`, `owner`, `from`, `to`, `mint`, `transfer`, `burn`, `by`, `version`, `role`, `seed`, and `error` can also be used as field, parameter, or variable names where an identifier is expected.

---

## 5. Type System & ABI / Runtime Mapping

| Zork Type | Solidity | Rust / Anchor | EVM ABI (`abi.rs`) | Solana / Notes |
|---|---|---|---|---|
| `Bool` | `bool` | `bool` | `bool` | `true` / `false` |
| `Address` | `address` | `Pubkey` | `address` | **Lossless 32-byte Pubkey** `(lo: u128, hi: u128)` |
| `String` | `string` | `String` | `string` | Dynamic head/tail ABI encoding on EVM |
| `Bytes` | `bytes` | `Vec<u8>` | `bytes` | Dynamic head/tail ABI encoding on EVM |
| `u8`..`u256` | `uint8`..`uint256` | `u8`..`u128` (`[u8;32]`) | `uint8`..`uint256` | Checked unsigned ints; `>= 0` in Z3 |
| `i8`..`i256` | `int8`..`int256` | `i8`..`i128` | `int8`..`int256` | Checked signed ints |
| `Amount<T, decimals: N>` | `uint<bits>` *(untyped)* | `u<bits>` *(untyped)* | `uint<bits>` (preserves `T` width) | Domain-unit checked (`E0204`) — cannot mix `decimals: 6` & `18` |
| `List<T>` | `T[]` | `Vec<T>` | `<abi(T)>[]` | Dynamic list |
| `Array<T, N>` | `T[N]` | `[T; N]` | `<abi(T)>[N]` | Fixed-length; valid in bounded `for` if `N <= 64` |
| `Dict<K, V>` / `Map<K, V>` | `mapping(K => V)` | PDA per key / `BTreeMap` | `bytes32` (keccak-keyed slots) | 128-bit `hash_combine_128` keys; key/value type-checked (`E0211`–`E0215`) |
| `enum` | `enum` | `enum` | `uint8` | Variant discriminant |
| `entity` / `resource` / `struct` | `struct` | `#[account] struct` | `bytes32` (record ID; omitted for `singleton entity`) | 128-bit KV record |

---

## 6. Declarations & Contract Structure

| Feature | Zork | Solidity | Rust / Anchor |
|---|---|---|---|
| **Imports** | `import std::token`<br>`import mod::{A, B}` | `import "./Token.sol";`<br>`import {A, B} from "./Mod.sol";` | `use std::token;`<br>`use crate::mod::{A, B};` |
| **Interface** | `interface Fungible`<br>`  view totalSupply() -> u256` | `interface IFungible {`<br>`  function totalSupply() external view returns (uint256);`<br>`}` | `trait Fungible { ... }` |
| **Contract** | `contract MyToken implements Fungible`<br>`  version 1`<br>`  upgradeable by governance` | `contract MyToken is IFungible { ... }` | `#[program] pub mod my_token { ... }` |
| **Constant** | `const FEE_BPS: u128 = 50` | `uint128 public constant FEE_BPS = 50;` | `pub const FEE_BPS: u128 = 50;` |
| **Role** | `role Guardian = config.guardian` | `bytes32 public constant GUARDIAN = keccak256(...);` | `pub guardian: Pubkey` |
| **Enum** | `enum Status`<br>`  Open`<br>`  Closed` | `enum Status { Open, Closed }` | `pub enum Status { Open, Closed }` |
| **Singleton Entity** | `singleton entity TokenConfig`<br>`  owner: Address`<br>`  total_supply: u256 = 0` | `address public owner;`<br>`uint256 public totalSupply = 0;` | `#[account(seeds = [b"config"], bump)]` |
| **PDA Entity** | `entity DaoState`<br>`  seed ["dao_state"]`<br>`  proposal_count: u64 = 0` | *(N/A)* | `#[account(seeds = [b"dao_state"], bump)] pub dao: Account<'info, DaoState>` |
| **Linear Resource** | `resource TokenBalance`<br>`  owner: Address`<br>`  amount: Amount<u128, decimals: 6>` | *(no linear types)* | *(Move-inspired linear type)* |
| **Indexed Event** | `event Transfer(from: indexed Address, to: indexed Address, value: u256)` | `event Transfer(address indexed from, address indexed to, uint256 value);` | `#[event] pub struct Transfer { ... }` |
| **Error** | `error InsufficientFunds("not enough")`<br>`error BadAmount(amt: u128)` | `error InsufficientFunds();`<br>`error BadAmount(uint128 amt);` | `#[error_code] pub enum ErrorCode { ... }` |
| **Invariant** | `invariant solvency`<br>`  cfg.total_supply >= 0` | *(external spec)* | *(external spec)* |
| **Constructor** | `init(cfg: mut TokenConfig, owner_addr: Address)`<br>`  requires owner_addr != 0`<br>`  does`<br>`    cfg.owner = owner_addr` | `constructor(address ownerAddr) {`<br>`  require(ownerAddr != address(0));`<br>`  owner = ownerAddr;`<br>`}` | `pub fn initialize(ctx: Context<Init>, owner_addr: Pubkey) -> Result<()>` |
| **Action** | `action foo(a: mut Pool, x: u128) -> Bool`<br>`  by a.owner`<br>`  requires x > 0 else "zero"`<br>`  does`<br>`    ...`<br>`  ensures a.total >= old(a.total)`<br>`  emits Foo(caller, x)` | `function foo(uint128 x) external returns (bool) { ... }` | `pub fn foo(ctx: Context<Foo>, x: u128) -> Result<bool> { ... }` |
| **View** | `view balanceOf(ledger: TokenLedger, account: Address) -> u256`<br>`  return ledger.balances[account]` | `function balanceOf(address account) external view returns (uint256)` | *(RPC read)* |
| **Helper** | `helper apply_bps(amount: u128, bps: u128) -> u128`<br>`  return (amount * bps) / 10000` | `function applyBps(uint128 amount, uint128 bps) internal pure returns (uint128)` | `fn apply_bps(amount: u128, bps: u128) -> u128` |

---

## 7. Authorization, Mutability & Automation

### Authorization (`by` Clause — Mandatory on Every `action`)

| Zork | Solidity | Rust / Anchor | Behavior |
|---|---|---|---|
| `by caller` | Any EOA/contract (`msg.sender`) | `Signer<'info>` | Any signer; rejects `0x0` on EVM |
| `by anyone` | Permissionless public fn | No signer constraint | Allows anyone; **forbids `mint`/`burn`/`destroy` (`E0209`)** |
| `by owner` | `onlyOwner` | `constraint = signer.key() == state.owner` | Matches deployer/owner (`OWNER_SLOT = 1` on EVM) |
| `by pool.authority` | `require(msg.sender == pool.authority)` | `has_one = authority` | Matches field expression; rejects `0x0` on EVM |

### Parameter Mutability

- **Read-only**: `pool: Pool` (Solidity `memory` / read-only; Anchor `Account<'info, Pool>` without `mut`). Writing `pool.x = ...` triggers **`E0205`**.
- **Mutable**: `pool: mut Pool` (Anchor `#[account(mut)]`). Required for any field or index assignment.

### First-Class Automation (`automated`)

```zork
action charge(sub: mut Subscription, from_vault: mut TokenBalance, to_vault: mut TokenBalance)
  by anyone
  automated every sub.interval when sub.active
  requires from_vault.amount >= sub.amount
  does
    sub.last_paid = sub.last_paid + sub.interval
    transfer sub.amount from from_vault to to_vault
```

- **EVM**: Emits timestamp guard + auto-generates Chainlink-compatible `checkUpkeep(bytes)` and `performUpkeep(bytes)`.
- **Solana**: Sets `"automated": true` in `.idl.json` and emits `sol_get_clock_sysvar` timestamp guard.

---

## 8. Statements, Expressions & Operator Precedence

### Statements

```zork
let x = a + b                               # immutable local
let mut y = 0                               # mutable local
pool.total = next_total                     # field write (requires `mut` param, E0205)
ledger.balances[caller] = amount            # Dict write (type-checked E0214/E0215)
board.scores[idx] = val                     # Array write (slot-0 guard on EVM)
transfer amount from src to dst             # sets CEI barrier; E0208 if src == dst
mint amount to dst                          # E0209 if `by anyone`; E0202 after transfer/call
burn amount from src                        # E0209 if `by anyone`; E0202 after transfer/call
create Deposit(owner: caller, amount: amt)  # creates record
destroy ticket                              # E0203 if twice; E0209 if `by anyone`; E0202 after interaction
call mod::target_fn(a, b)                   # external / CPI call; sets CEI barrier
if cond
  ...
else if other
  ...
else
  ...
for item in fixed_array                     # bounded: Array<T, N> or const <= 64 (E0216)
  ...
fail "reason"
return                                      # or `return expr`
```

### Operator Precedence (Lowest -> Highest)

| Priority | Operators | Solidity / Rust |
|---|---|---|
| 1 | `or` | `||` |
| 2 | `and` | `&&` |
| 3 | `==`, `!=`, `<`, `<=`, `>`, `>=` | same |
| 4 | `+`, `-` | same (checked) |
| 5 | `*`, `/`, `%` | same (checked; `/ 0` and `% 0` rejected by `E0207`) |
| 6 | `not`, unary `-` | `!`, unary `-` |
| 7 | `.field`, `[index]`, `fn(args)`, `old(expr)`, `(expr)` | same |

---

## 9. Side-by-Side Patterns

### Pattern A: MetaMask-Ready ERC-20 (`singleton entity` + Nested `Dict` + `indexed` Events)

Verified example from [`examples/token_suite/modules/erc20_standard.zork`](examples/token_suite/modules/erc20_standard.zork):

```zork
contract Erc20Standard
  version 1

  singleton entity TokenConfig
    owner: Address
    total_supply: u256 = 0

  singleton entity TokenLedger
    balances: Dict<Address, u256>
    allowances: Dict<Address, Dict<Address, u256>>

  event Transfer(from: indexed Address, to: indexed Address, value: u256)
  event Approval(owner: indexed Address, spender: indexed Address, value: u256)

  invariant supply_non_negative
    cfg.total_supply >= 0

  init(cfg: mut TokenConfig, owner_addr: Address)
    requires owner_addr != 0
    does
      cfg.owner = owner_addr
      cfg.total_supply = 0

  view name() -> String
    return "Zork Token"

  view symbol() -> String
    return "ZORK"

  view decimals() -> u8
    return 18

  view balanceOf(ledger: TokenLedger, account: Address) -> u256
    return ledger.balances[account]

  action transfer(ledger: mut TokenLedger, recipient: Address, amount: u256) -> Bool
    by caller
    requires recipient != 0
    requires ledger.balances[caller] >= amount
    does
      ledger.balances[caller] = ledger.balances[caller] - amount
      ledger.balances[recipient] = ledger.balances[recipient] + amount
      return true
    emits Transfer(caller, recipient, amount)
```

- **Solidity equivalent**: `mapping(address => uint256) balances;` + `mapping(address => mapping(address => uint256)) allowances;` + `event Transfer(address indexed from, address indexed to, uint256 value);`
- **Anchor equivalent**: Separate Mint, TokenAccount, and Delegate PDAs managed via SPL Token CPI.

### Pattern B: CEI-Safe Vault with Decimal Safety

```zork
contract SafeVault
  version 1

  entity Pool
    authority: Address
    total_deposited: Amount<u128, decimals: 6> = 0
    paused: Bool = false

  resource TokenBalance
    owner: Address
    amount: Amount<u128, decimals: 6>

  event Withdrawn(user: indexed Address, amount: Amount<u128, decimals: 6>)

  invariant pool_solvency
    pool.total_deposited >= 0

  action withdraw(pool: mut Pool, vault: mut TokenBalance, dest: mut TokenBalance, amount: Amount<u128, decimals: 6>)
    by vault.owner
    requires not pool.paused
    requires amount > 0
    requires vault.amount >= amount
    does
      let next_total = pool.total_deposited - amount
      pool.total_deposited = next_total
      transfer amount from vault to dest
    emits Withdrawn(caller, amount)
```

Putting `pool.total_deposited = next_total` *after* `transfer` is a compile-time **`E0202`** error — the exact bug behind classic Solidity reentrancy exploits.

### Pattern C: Solana PDA Validation + Custom CPI + SPL Token CPI (`v0.4.1`)

Verified patterns from [`examples/solana_cpi/`](examples/solana_cpi/README.md):

```zork
entity DaoState
  seed ["dao_state"]
  total_distributed: u64
  proposal_count: u64

action distribute_votes(d: mut DaoState, recipient: Address, amount: u64)
  by owner
  requires amount > 0
  does
    d.total_distributed = d.total_distributed + amount
    call voting_token_mint(0, 0, recipient, amount)

action check_token_owner(d: mut DaoState)
  by owner
  does
    call require_owner(2, 1)
```

Built-in System Program & SPL Token CPI helpers (`SplBridge`):

| Zork Call | Anchor / Solana Equivalent |
|---|---|
| `call system_create_account(lamports, 82, 3)` | `system_program::create_account(CpiContext, lamports, 82, &spl_token::ID)` |
| `call spl_initialize_mint(decimals)` | `token::initialize_mint(CpiContext, decimals, authority, None)` |
| `call spl_mint_to(amount)` | `token::mint_to(CpiContext::new_with_signer(...), amount)` |
| `call spl_transfer(amount)` | `token::transfer(CpiContext::new_with_signer(...), amount)` |
| `call spl_burn(amount)` | `token::burn(CpiContext::new_with_signer(...), amount)` |
| `call require_owner(acct_idx, prog_idx)` | `require_keys_eq!(*accts[acct_idx].owner, *accts[prog_idx].key)` |

- **State is always flushed before CPI** (CEI-safe).
- **`accounts[0]`** is automatically validated against `find_program_address(["dao_state"], program_id)` (`Custom(19)` on mismatch).

---

## 10. Complete Error & Safety Code Reference

### Compile-Time Diagnostics (`zork-syntax` & `zork-checker`)

| Code | Stage | Meaning | Fix |
|---|---|---|---|
| `E0001` | Lexer | Tab used for indentation | Use 2 spaces |
| `E0002` | Lexer | Inconsistent dedent / indentation level | Align strictly to enclosing 2-space block |
| `E0003` | Lexer | Unexpected `!` operator | Use `not cond` (`!=` is valid) |
| `E0004` | Lexer | Unterminated string literal | Close `"` |
| `E0005` | Lexer | Unexpected character (e.g. `&&`, `||`, `;`) | Use `and` / `or`; remove semicolons |
| `E0100` | Parser | Syntax / unexpected token error | Check grammar & clause order |
| `E0201` | Checker | `action` missing mandatory `by` clause | Add `by caller`, `by anyone`, `by owner`, or `by <expr>` |
| `E0202` | Checker | CEI / reentrancy violation (write / `mint` / `burn` / `destroy` after `transfer` or `call`) | Move state effects **before** interactions |
| `E0203` | Checker | Linear resource destroyed more than once | Destroy each resource at most once |
| `E0204` | Checker | `Amount<T, decimals: N>` unit mismatch | Match `decimals:` across assignments/transfers |
| `E0205` | Checker | Mutating a non-`mut` parameter | Mark parameter as `name: mut Type` |
| `E0206` | Checker | Impure `view` (mutation, transfer, mint, burn, create, destroy, or call) | Keep `view` read-only |
| `E0207` | Checker | Division or modulo by zero literal (`0` or `0x0`) | Guard divisor with `requires b > 0` |
| `E0208` | Checker | Self-transfer / double-spend hazard (`transfer amt from x to x`) | Ensure distinct source and destination |
| `E0209` | Checker | `mint`, `burn`, or `destroy` under `by anyone` | Restrict `by` to an authority |
| `E0211` | Checker | `Dict` / `Map` without exactly 2 type args `<K, V>` | Supply both key and value types |
| `E0212` | Checker | Dictionary key type mismatch in literal | Match declared key type |
| `E0213` | Checker | Dictionary value type mismatch in literal | Match declared value type |
| `E0214` | Checker | Dictionary index key type mismatch | Index with matching key type |
| `E0215` | Checker | Dictionary assignment value type mismatch | Assign matching value type |
| `E0216` | Checker | Unsupported / unbounded `for` loop iterator | Use `Array<T, N>` or const int with `N <= 64` |
| `E0217` | Checker | Duplicate declaration in contract namespace | Rename duplicate `const`/`role`/`entity`/`resource`/`struct`/`enum`/`event`/`error`/`helper`/`action`/`view` |
| `E0218` | Checker | Undeclared event or wrong argument count in `emits` | Match declared `event` name and arity |
| `E0219` | Checker | `implements` mismatch (undeclared interface, missing method, arity, or return type mismatch) | Implement every required method with matching signature |
| `E0220` | Checker | Multiple parameters of the same `singleton entity` in one function | Pass each singleton at most once |
| `E0309` | Checker | Event has more than 3 `indexed` parameters | Keep `indexed` count `<= 3` (EVM `LOG4` limit) |

### Solana Runtime Custom Error Codes (`v0.4.1`)

| Code | Meaning |
|---|---|
| `Custom(1)` | Missing required account(s) (`num_accounts == 0` on PDA or `< 3` on CPI) |
| `Custom(8)` | Account owner mismatch (`require_owner`) or CPI target program is not executable |
| `Custom(19)` | PDA mismatch (`accounts[0]` does not match declared `seed [...]`) |

---

## 11. Standard Library (`std/`) Quick Reference

| Import | Contract | Provides |
|---|---|---|
| `std::token` | `StdToken` | `TokenBalance`, `Supply`, `mint`, `transfer` |
| `std::access` | `StdAccess` | `AccessControl`, two-step `propose_owner` / `accept_owner`, `pause` |
| `std::dao` | `StdDao` | `Config`, `Proposal`, `vote`, CEI-safe `execute_proposal` |
| `std::autopay` | `StdAutoPay` | `Subscription` with `automated every ... when ...` `charge` |
| `std::math` | `StdMath` | `apply_bps` helper + `checked_add`, `checked_sub`, `checked_mul`, `checked_div` |
| `std::escrow` | `StdEscrow` | `Deposit`, `Deal`, atomic `release` |
| `std::vesting` | `StdVesting` | `VestingSchedule` with `automated` periodic `release` |
| `std::multisig` | `StdMultisig` | `MultisigConfig`, `TxProposal`, M-of-N `approve`, CEI-safe `execute` |

---

## 12. CLI, Verification & Build Cheat Sheet

| Task | Foundry / Solidity | Anchor / Solana | **Zork (`zorkc`)** |
|---|---|---|---|
| **Type & safety check** | `forge build` | `anchor check` | `zorkc check contract.zork` |
| **Formal SMT proof** | External (Certora/Halmos) | External (Kani) | `zorkc verify contract.zork` |
| **Build for EVM** | `solc` / `forge build` | *(N/A)* | `zorkc build contract.zork --target evm --evm-version cancun -o out` |
| **Build for Solana `.ll` + `.so`** | *(N/A)* | `anchor build` | `zorkc build contract.zork --target solana --emit-sbf -o out` |
| **Build for BOTH chains** | *(N/A)* | *(N/A)* | `zorkc build contract.zork --target all -o out` |
| **Format source** | `forge fmt` | `cargo fmt` | `zorkc fmt contract.zork` |
| **EVM versions** | `--evm-version shanghai\|cancun\|osaka` | *(N/A)* | `--evm-version shanghai\|cancun\|osaka` |

Outputs in `-o out`:
- EVM: `<Contract>.bin` (pure-Rust native bytecode), `<Contract>.yul` (strict auditable Yul), `<Contract>.abi.json` (Keccak-256 ABI).
- Solana: `<Contract>.ll` (LLVM IR), `<Contract>.so` (with `--emit-sbf`), `<Contract>.idl.json` (includes `seeds` & `automated`).

---

## 13. Migration Gotchas

### If You're Coming from Solidity
1. **No `{}` blocks or `;`**: Use 2-space indentation; `{}` is only for Dict literals and `import mod::{A, B}`.
2. **Use `not`, `and`, `or`**: `!` (`E0003`), `&&`, `||` (`E0005`) are rejected.
3. **Every `action` needs `by`**: Even public ones must explicitly declare `by anyone` (`E0201`).
4. **CEI is enforced by the compiler**: Move every field write, `mint`, `burn`, and `destroy` *before* `transfer` and `call` (`E0202`).
5. **Use `singleton entity` for Solidity-style contracts**: Without `singleton`, EVM adds a `bytes32` record ID argument to every ABI function taking that entity.
6. **No inheritance hierarchies**: Use `interface` + `implements` (`E0219`) and `import` composition instead.
7. **Max 3 `indexed` event params**: Matches EVM `LOG4` (`E0309`).

### If You're Coming from Rust / Anchor
1. **No `#[derive(Accounts)]` boilerplate**: Account mutability is just `param: mut Type`; PDA validation is just `seed ["..."]` inside the `entity`.
2. **No `ctx.accounts.*`**: Parameters are passed directly into `action`, `init`, and `view`.
3. **Use `let` with `not`/`and`/`or`**, not `!`/`&&`/`||`, and no `Result<()>` wrapper on `action`.
4. **Linear `resource` types**: A `resource` cannot be destroyed twice (`E0203`) or self-transferred (`E0208`).
5. **No unbounded loops**: `for` loops require a fixed-length `Array<T, N>` or integer constant `<= 64` (`E0216`).
6. **`match` is reserved, not yet parsed**: Use `if` / `else if` / `else` or `requires` clauses.
7. **Solana CPI uses flat account indices**: e.g. `call voting_token_mint(0, 0, recipient, amount)` and `call system_create_account(lamports, 82, 3)`.
