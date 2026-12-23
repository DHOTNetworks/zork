<p align="center">
  <img src="assets/zork-logo.svg" alt="Zork Logo" width="128" height="128" />
</p>

<h1 align="center">Zork</h1>

<p align="center">
  <strong>A flat, declarative, safety-first smart contract language that compiles directly from one <code>.zork</code> file to EVM (native bytecode / Yul) and Solana (standalone LLVM IR SBPF v3 &amp; Rust SBF).</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/crates/v/zorkc?style=flat-square&color=00D4AA&label=crates.io" alt="crates.io" />
  <img src="https://img.shields.io/badge/tests-124%2F124%20passing-22C55E?style=flat-square" alt="Tests" />
  <img src="https://img.shields.io/badge/warnings-0%20%7C%20clippy%20clean-22C55E?style=flat-square" alt="Warnings" />
  <img src="https://img.shields.io/badge/Z3%20SMT-7%2F7%20VERIFIED-6366F1?style=flat-square" alt="Z3" />
  <img src="https://img.shields.io/badge/EVM-Shanghai%20%7C%20Cancun%20%7C%20Osaka-F59E0B?style=flat-square" alt="EVM" />
  <img src="https://img.shields.io/badge/Solana-Agave%204.4.2%20SBPF%20v3-9945FF?style=flat-square" alt="Solana" />
  <img src="https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-blue?style=flat-square" alt="License" />
</p>

```bash
cargo install zorkc        # Compiler (macOS / Linux / Windows, ARM64 & x86_64)
cargo install zork-lsp     # Optional Language Server
```

<p align="center">
  <a href="https://ide.zephyria.site"><strong>Try Zork Studio IDE</strong></a> &bull;
  <a href="https://github.com/DHOTNetworks/zork-starter-token/generate"><strong>Use Token Template</strong></a> &bull;
  <a href="https://github.com/DHOTNetworks/zork-starter-dao/generate"><strong>Use DAO Template</strong></a> &bull;
  <a href="SYNTAX.md">Language Spec</a> &bull;
  <a href="CHEATSHEET.md">Cheat Sheet (Solidity &amp; Anchor)</a> &bull;
  <a href="examples/README.md">Examples &amp; Parity Matrix</a> &bull;
  <a href="skills/zork-contracts/SKILL.md">AI Agent Skill</a>
</p>

---

Zork reads like a real contract — no inheritance mazes, no `#[derive(Accounts)]` boilerplate, and no silent missing auth checks — while enforcing **Move-like linear resource safety**, **compile-time Checks-Effects-Interactions (CEI)**, **checked arithmetic with decimal units**, **mandatory authorization**, and **Z3 SMT invariant proofs**.

## Highlights (v0.4.1)

- **Native Solana CPI, PDAs & SPL Token (`v0.4.1`)**: Real `sol_invoke_signed_c` cross-program calls (`CpiDao → VotingToken`), `seed ["..."]` PDA validation (`Custom(19)`), lossless 32-byte `Pubkey` storage, and built-in System Program & PDA-signed SPL Token CPI helpers — live-verified on **Agave `4.4.2`** in **both** `.ll` SBPF v3 and `.rs` SBF (`21/21` each, 0 undefined symbols). See [examples/solana_cpi/README.md](examples/solana_cpi/README.md).
- **Solidity-Style EVM Singletons & MetaMask-Ready ERC-20 (`v0.4`)**: Explicit `singleton entity` omits `bytes32` record IDs from EVM ABIs/selectors/calldata and binds fields directly to fixed storage slots (Solana stays untouched); dynamic ABI `String`/`Bytes` return encoding powers [erc20_standard.zork](examples/token_suite/modules/erc20_standard.zork) (`name`, `symbol`, `decimals`, `totalSupply`, `balanceOf`, `transfer`, `approve`, `transferFrom`).
- **Zero-`solc` Direct EVM Bytecode Assembler**: Emits deployable `.bin` directly in pure Rust across **Shanghai** (`PUSH0`), **Cancun** (EIP-1153 `TLOAD`/`TSTORE`/`MCOPY`), and **Osaka** (EIP-7939 `CLZ`), alongside auditable strict **Yul** and Ethereum **Keccak-256 ABI JSON**.
- **Dual Solana SBPF v3 Backends**: Both standalone **LLVM IR → SBPF v3 `.so`** (`zorkc build --target solana --emit-sbf`, **0 undefined symbols**, direct murmur3_32 syscalls) and **zero-dependency `no_std` Rust SBF crate** (`cargo-build-sbf`) run live on **Agave `4.4.2`** with 128-bit KV storage, multi-signer verification, `sol_get_clock_sysvar`, and `sol_set_return_data`.
- **Full `Dict<K, V>`, `List<T>`, `Array<T, N>` & Indexed Events**: Lexer → parser → scoped type checker → MIR → EVM keccak-keyed mappings & Solana 128-bit `hash_combine_128` keys, plus `LOG1`–`LOG4` events with canonical `keccak256("Event(type1,...)")` topics and dynamic ABI head/tail `String`/`Bytes` encoding.
- **Sound Formal Verification (`zork-verify` + Z3)**: Inductive action-step proofs, SSA `init` modeling, entity defaults, multi-instance safety checks, and `INIT_CHECK` satisfiability guards (zero false `Proved` results).
- **Developer Tooling**: `zork-lsp` language server, VS Code extension (`editors/vscode-zork/`), `zork-fmt` formatter, and browser-based **Zork Studio** Web IDE (`crates/zork-wasm/`, [ide.zephyria.site](https://ide.zephyria.site)).

---

## Live Cross-Chain Verification Matrix

Every production and conformance contract below passes **Z3 formal verification**, **all 4 EVM variants** on live **Anvil**, and **both Solana SBPF v3 backends** (`.ll` & `.rs`) on live **Agave `4.4.2`**. See [examples/README.md](examples/README.md) for full details.

| Suite / Contract | Anvil EVM (4 variants) | Solana `.ll` SBPF v3 | Solana `.rs` SBF | Z3 `zorkc verify` |
|---|---|---|---|---|
| [`all_features`](examples/conformance/all_features.zork) | **36/36 × 4** | **16/16** | **16/16** | `VERIFIED (3)` |
| [`prod_token`](examples/production/prod_token.zork) | **PASS × 4** | **20/20** | **20/20** | `VERIFIED (2)` |
| [`prod_vault`](examples/production/prod_vault.zork) | **PASS × 4** | **18/18** | **18/18** | `VERIFIED (2)` |
| [`prod_escrow`](examples/production/prod_escrow.zork) | **PASS × 4** | **18/18** | **18/18** | `VERIFIED (2)` |
| [`prod_multisig`](examples/production/prod_multisig.zork) | **PASS × 4** | **16/16** | **16/16** | `VERIFIED (2)` |
| [`prod_amm`](examples/production/prod_amm.zork) | **PASS × 4** | **18/18** | **18/18** | `VERIFIED (3)` |
| [`dao` (`Web3Dao`)](examples/dao_suite/dao.zork) | **53/53 × 4 + 9/9 sub-modules** | Deployed (0 undef) | **18/18** (prior run) | `VERIFIED (3)` |
| [`token_suite` (11 contracts)](examples/token_suite/) | **684/684** | **104/104 + 10 modules** | **104/104** | `VERIFIED (11/11)` |
| [`solana_cpi` (`CpiDao`, `SplBridge`)](examples/solana_cpi/) | *(Solana-native)* | **21/21** | **21/21** | — |

---

## Why Zork?

| Concept | Solidity (EVM) | Anchor / Rust (Solana) | Move (Sui / Aptos) | **Zork** |
|---|---|---|---|---|
| **Syntax** | C-like, braces, inheritance | Rust macros & account boilerplate | Rust-like modules | **Flat, clause-based, 2-space indented** |
| **Shared State** | Implicit global mappings | Explicit `Account<T>` + PDAs | Shared objects | **`entity`** (explicitly `mut` or read-only) |
| **Tokens / Value** | Loose integers in mappings | SPL Token + CPI | Linear `resource` | **`resource`** (linear, no copy/drop) |
| **Auth / Signer** | Manual `require(msg.sender == ...)` | `Signer<'info>` + `has_one` | Capability / signer ref | **Mandatory `by <signer>`** (`E0201`) + zero-address guard |
| **Reentrancy / CEI** | Manual `ReentrancyGuard` | Runtime checks | Static model | **Compile-time CEI (`E0202`) + EIP-1153 / slot `0` guard** |
| **Automation** | External Gelato/Chainlink glue | External Clockwork glue | Off-chain | **First-class `automated every ... when ...`** |
| **Formal Proofs** | Separate tools | Separate tools | Move Prover | **Built-in Z3 SMT (`zorkc verify`)** |
| **Targets** | EVM only | Solana only | Move VM only | **EVM + Solana from one `.zork` file** |

---

## Example Contract

```zork
import std::token

contract Vault
  version 1

  resource TokenBalance
    owner: Address
    amount: Amount<u128, decimals: 6>

  entity Pool
    authority: Address
    total_deposited: Amount<u128, decimals: 6> = 0
    paused: Bool = false

  event Withdrawn(user: indexed Address, amount: Amount<u128, decimals: 6>)

  invariant pool_solvency
    pool.total_deposited >= 0

  action withdraw(pool: mut Pool, vault: mut TokenBalance, amount: Amount<u128, decimals: 6>)
    by vault.owner
    requires not pool.paused
    requires amount > 0
    requires vault.amount >= amount
    does
      pool.total_deposited = pool.total_deposited - amount
      transfer amount from vault to caller
    emits Withdrawn(caller, amount)
```

---

## Compile-Time Web3 Safety Checks

| Code | Guarantee |
|---|---|
| `E0001`–`E0005` | Strict lexing (2-space indent, no tabs, no `!`, closed strings) |
| `E0201` | Every `action` must declare an explicit `by` authorization clause |
| `E0202` | Compile-time Checks-Effects-Interactions (CEI) / reentrancy prevention |
| `E0203` | Linear resource safety — rejects double `destroy` |
| `E0204` | Domain unit safety — rejects mixing `Amount<u128, decimals: 6>` and `18` |
| `E0205` | Mutability safety — rejects mutating a non-`mut` parameter |
| `E0206` | `view` purity — rejects state writes, transfers, or external calls in `view` |
| `E0207` | Rejects division or modulo by zero literal |
| `E0208` | Rejects self-transfer / double-spend hazard (`transfer amt from v to v`) |
| `E0209` | Rejects `mint` / `burn` / `destroy` under `by anyone` |

---

## Architecture

```text
.zork source
  -> zork-syntax         (indentation-aware lexer, AST, Dict/indexed-event parser)
  -> zork-checker        (safety checks E0201-E0209, scoped DictEnv, AST -> typed MIR lowering)
  -> zork-ir             (ZIR + Control-Flow MirModule)
  -> zork-verify         (SMT-LIB2 encoder, SSA init & inductive action proofs -> Z3 solver)
  -> zork-backend-evm    (MIR -> direct Shanghai/Cancun/Osaka .bin + strict Yul + Keccak-256 ABI JSON)
  -> zork-backend-solana (MIR -> standalone SBPF v3 LLVM IR .ll/.so + no_std Rust SBF crate + IDL JSON)
  -> zork-lsp / zork-fmt / zork-wasm / zorkc
```

---

## Standard Library (`std/`)

- `std/token.zork` — `TokenBalance`, `Supply`, `mint`, `transfer`
- `std/access.zork` — two-step ownership (`propose_owner` / `accept_owner`), `Guardian` `pause`
- `std/dao.zork` — `Config`, `Proposal`, `vote`, CEI-safe `execute_proposal`
- `std/autopay.zork` — `Subscription` with `automated every ... when ...`
- `std/math.zork` — checked arithmetic (`checked_add`, `checked_sub`, `checked_mul`, `checked_div`) and basis-point helpers
- `std/escrow.zork` — two-party atomic escrow
- `std/vesting.zork` — cliff + `automated` periodic release
- `std/multisig.zork` — M-of-N `approve` and CEI-safe `execute`

---

## Usage

### Install

Install `zorkc` (and optionally `zork-lsp`) directly with Cargo on any OS / CPU architecture:

```bash
# Install from GitHub (works immediately on macOS, Linux, Windows, ARM64 & x86_64)
cargo install --git https://github.com/DHOTNetworks/zork zorkc
cargo install --git https://github.com/DHOTNetworks/zork zork-lsp

# Or from crates.io (once published)
cargo install zorkc
```

### Prerequisites
- Rust (`rustup`)
- Optional: **Z3** (`brew install z3`) for `zorkc verify`
- Optional: **Solidity `solc`** (`brew install solidity`) for compiling generated `.yul`
- Optional: **Foundry** (`anvil`, `cast`) and **Agave / Solana CLI `4.4.2`** (`cargo-build-sbf`) + **LLVM 20** (`llc`, `ld.lld`) for local VM deployment and `--emit-sbf`

### Commands
```bash
# Run the full workspace test suite (117/117 passing, 0 warnings)
cargo test --workspace

# Type & Web3 safety check
cargo run -p zorkc -- check examples/production/prod_amm.zork

# Formal invariant verification with Z3
cargo run -p zorkc -- verify examples/production/prod_amm.zork

# Build for EVM (shanghai | cancun | osaka), Solana, or both
cargo run -p zorkc -- build examples/production/prod_amm.zork --target all --evm-version cancun -o out

# Emit a standalone SBPF v3 .so directly from LLVM IR
cargo run -p zorkc -- build examples/production/prod_amm.zork --target solana --emit-sbf -o out

# Format a Zork contract
cargo run -p zorkc -- fmt examples/vault.zork
```

---

## Contributing

1. Fork the repo and create a feature branch.
2. Add tests for any new syntax, safety rule, or backend lowering pass.
3. Ensure `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings` pass cleanly before opening a PR.

---

## License

Dual-licensed under **MIT** (see [LICENSE](LICENSE)) or **Apache-2.0**.
