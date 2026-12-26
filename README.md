<p align="center">
  <img src="assets/zork-logo.svg" alt="Zork Logo" width="128" height="128" />
</p>

<h1 align="center">Zork</h1>

<p align="center">
  <strong>A flat, declarative, safety-first smart contract language that compiles directly from one <code>.zork</code> file to EVM (native bytecode / Yul) and Solana (standalone LLVM IR SBPF v3 &amp; Rust SBF).</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/crates/v/zorkc?style=flat-square&color=00D4AA&label=crates.io" alt="crates.io" />
  <img src="https://img.shields.io/badge/tests-164%2B%20passing-22C55E?style=flat-square" alt="Tests" />
  <img src="https://img.shields.io/badge/warnings-0%20%7C%20clippy%20clean-22C55E?style=flat-square" alt="Warnings" />
  <img src="https://img.shields.io/badge/Z3%20SMT-10%2F10%20VERIFIED-6366F1?style=flat-square" alt="Z3" />
  <img src="https://img.shields.io/badge/EVM-Shanghai%20%7C%20Cancun%20%7C%20Osaka-F59E0B?style=flat-square" alt="EVM" />
  <img src="https://img.shields.io/badge/Solana-Agave%204.4.2%20SBPF%20v3-9945FF?style=flat-square" alt="Solana" />
  <img src="https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-blue?style=flat-square" alt="License" />
</p>

```bash
cargo install zorkc        # Compiler (macOS / Linux / Windows, ARM64 & x86_64)
cargo install zork-lsp     # Optional Language Server
zorkc init my-contract     # Scaffold a new project with std/ + CI
```

<p align="center">
  <a href="https://dhotnetworks.github.io/zork-starter-lending/"><strong>Try Live ZorkLend dApp</strong></a> &bull;
  <a href="https://ide.zephyria.site"><strong>Zork Studio IDE</strong></a> &bull;
  <a href="SYNTAX.md">Language Spec</a> &bull;
  <a href="CHEATSHEET.md">Cheat Sheet</a> &bull;
  <a href="examples/README.md">Examples &amp; Parity Matrix</a> &bull;
  <a href="skills/zork-contracts/SKILL.md">AI Agent Skill</a>
</p>

<p align="center">
  <strong>1-Click Template Repos:</strong>
  <a href="https://github.com/DHOTNetworks/zork-starter-token/generate">Token</a> &bull;
  <a href="https://github.com/DHOTNetworks/zork-starter-dao/generate">DAO</a> &bull;
  <a href="https://github.com/DHOTNetworks/zork-starter-lending/generate">Lending (+ dApp)</a> &bull;
  <a href="https://github.com/DHOTNetworks/zork-starter-insurance/generate">Insurance</a> &bull;
  <a href="https://github.com/DHOTNetworks/zork-starter-supply-chain/generate">Supply Chain</a>
</p>

---

Zork reads like a real contract — no inheritance mazes, no `#[derive(Accounts)]` boilerplate, and no silent missing auth checks — while enforcing **Move-like linear resource safety**, **compile-time Checks-Effects-Interactions (CEI)**, **checked arithmetic with decimal units**, **mandatory authorization**, and **Z3 SMT invariant proofs**.

## Highlights (v0.4.5+)

- **Full Anchor/Borsh `String`/`Bytes` & 32-Byte `Pubkey` Parity on Solana**: Length-prefixed 16-byte chunked KV storage (with trailing-chunk clearing on shrink/overwrite), Borsh `u32 LE + raw bytes` wire encoding/decoding (`Custom(9)` on truncation/overflow), `Map<_, String>` / `Map<_, Bytes>` inference, and lossless 32-byte `Pubkey` args, fields, owner checks, and multi-signer verification (`MAX_ACCOUNTS = 16`).
- **Native Solana CPI, PDAs & SPL Token**: Real `sol_invoke_signed_c` cross-program calls (`CpiDao → VotingToken`), typed Anchor-style PDA `seed [...]` validation (including `u8`–`u256`/`i8`–`i256` 32-byte LE literal seeds, `Custom(19)`), System Program & PDA-signed SPL Token CPI helpers with pre-CPI owner/writable guards — live-verified on **Agave `4.4.2`** in **both** `.ll` SBPF v3 and `.rs` SBF. See [examples/solana_cpi/README.md](examples/solana_cpi/README.md).
- **Solidity-Style EVM Singletons, `payable`, `ExternalCall` & Gas Opts**: Explicit `singleton entity` omits `bytes32` record IDs from EVM ABIs/selectors/calldata; explicit opt-in `payable action` + `msg_value` (non-payable default, rejected atomically on Solana under `--target all`); real `CALL`/`STATICCALL` `ExternalCall` with revert bubbling; Chainlink `checkUpkeep(bytes checkData)` / `performUpkeep(bytes)` with `checkData` forwarding; overflow-safe dynamic calldata bounds checks; and native assembler gas optimizations.
- **Typed Integer Suffixes & Range Validation (`E0221`)**: First-class `1u8`, `42u64`, `0xffu8`, `1_000u64`, `-5i32`, `u256`, `i256` literals parsed end-to-end across lexer, parser, checker (`E0221` out-of-range/negative-unsigned errors), Z3 verifier, EVM, and Solana.
- **Zero-`solc` Direct EVM Bytecode Assembler**: Emits deployable `.bin` directly in pure Rust across **Shanghai** (`PUSH0`), **Cancun** (EIP-1153 `TLOAD`/`TSTORE`/`MCOPY`), and **Osaka** (EIP-7939 `CLZ`), alongside auditable strict **Yul** and Ethereum **Keccak-256 ABI JSON**.
- **Sound Formal Verification (`zork-verify` + Z3)**: Inductive action-step proofs, SSA `init` modeling, entity defaults, sound pre-state nested `Dict`/`Array` domain bounds, and `INIT_CHECK` satisfiability guards.
- **Showcase dApp & Developer Tooling**: Live [**ZorkLend** dApp](https://dhotnetworks.github.io/zork-starter-lending/) (GitHub Pages, Anvil + MetaMask + Solana IDL inspector), `zorkc init <name>` project scaffolder, `zork-lsp`, VS Code extension (`editors/vscode-zork/`), `zork-fmt`, and **Zork Studio** Web IDE ([ide.zephyria.site](https://ide.zephyria.site)).

---

## Live Cross-Chain Verification Matrix

Every suite below passes **Z3 formal verification**, **all 4 EVM variants** on live **Anvil**, and **both Solana SBPF v3 backends** (`.ll` & `.rs`) on live **Agave `4.4.2`**. See [examples/README.md](examples/README.md) for full details.

| Suite / Contract | Anvil EVM (4 variants) | Solana `.ll` SBPF v3 | Solana `.rs` SBF | Z3 `zorkc verify` |
|---|---|---|---|---|
| [`all_features`](examples/conformance/all_features.zork) | **36/36 × 4** | **16/16** | **16/16** | `VERIFIED (3)` |
| [`prod_token`](examples/production/prod_token.zork) | **PASS × 4** | **20/20** | **20/20** | `VERIFIED (2)` |
| [`prod_vault`](examples/production/prod_vault.zork) | **PASS × 4** | **18/18** | **18/18** | `VERIFIED (2)` |
| [`prod_escrow`](examples/production/prod_escrow.zork) | **PASS × 4** | **18/18** | **18/18** | `VERIFIED (2)` |
| [`prod_multisig`](examples/production/prod_multisig.zork) | **PASS × 4** | **16/16** | **16/16** | `VERIFIED (2)` |
| [`prod_amm`](examples/production/prod_amm.zork) | **PASS × 4** | **18/18** | **18/18** | `VERIFIED (3)` |
| [`dao` (`Web3Dao`)](examples/dao_suite/dao.zork) | **65/65 × 4 + 9/9 sub-modules** | Deployed (0 undef) | **18/18** (prior run) | `VERIFIED (3)` |
| [`token_suite` (11 contracts)](examples/token_suite/) | **684/684** | **104/104 + 10 modules** | **104/104** | `VERIFIED (11/11)` |
| [`supply_chain_suite`](examples/supply_chain_suite/) | **152/152** (38 × 4) | **37/37** | **37/37** | `VERIFIED (2)` |
| [`insurance_suite`](examples/insurance_suite/) | **116/116** (29 × 4) | **28/28** | **28/28** | `VERIFIED (2)` |
| [`lending_suite` (+ dApp)](examples/lending_suite/) | **140/140** (35 × 4) | **33/33** | **33/33** | `VERIFIED (2)` |
| [`solana_cpi` (`CpiDao`, `SplBridge`)](examples/solana_cpi/) | *(Solana-native)* | **24/24** | **24/24** | — |

---

## Why Zork?

| Concept | Solidity (EVM) | Anchor / Rust (Solana) | Move (Sui / Aptos) | **Zork** |
|---|---|---|---|---|
| **Syntax** | C-like, braces, inheritance | Rust macros & account boilerplate | Rust-like modules | **Flat, clause-based, 2-space indented** |
| **Shared State** | Implicit global mappings | Explicit `Account<T>` + PDAs | Shared objects | **`singleton entity` / keyed `entity`** |
| **Tokens / Value** | Loose integers in mappings | SPL Token + CPI | Linear `resource` | **`resource`** (linear, no copy/drop) |
| **Auth / Signer** | Manual `require(msg.sender == ...)` | `Signer<'info>` + `has_one` | Capability / signer ref | **Mandatory `by <signer>`** (`E0201`) |
| **Reentrancy / CEI** | Manual `ReentrancyGuard` | Runtime checks | Static model | **Compile-time CEI (`E0202`) + EIP-1153 / slot `0` guard** |
| **Automation** | External Gelato/Chainlink glue | External Clockwork glue | Off-chain | **First-class `automated every ... when ...` + `checkData`** |
| **Formal Proofs** | Separate tools | Separate tools | Move Prover | **Built-in Z3 SMT (`zorkc verify`)** |
| **Targets** | EVM only | Solana only | Move VM only | **EVM + Solana from one `.zork` file** |

---

## Compile-Time Web3 Safety Checks

| Code | Guarantee |
|---|---|
| `E0001`–`E0006` | Strict lexing (2-space indent, no tabs, no `!`, closed strings, valid hex/suffixes) |
| `E0201` | Every `action` must declare an explicit `by` authorization clause |
| `E0202` | Compile-time Checks-Effects-Interactions (CEI) / reentrancy prevention |
| `E0203` | Linear resource safety — rejects double `destroy` |
| `E0204` | Domain unit safety — rejects mixing `Amount<u128, decimals: 6>` and `18` |
| `E0205` | Mutability safety — rejects mutating a non-`mut` parameter |
| `E0206` | `view` purity — rejects state writes, transfers, or external calls in `view` |
| `E0207` | Rejects division or modulo by zero literal |
| `E0208` | Rejects self-transfer / double-spend hazard (`transfer amt from v to v`) |
| `E0209` | Rejects `mint` / `burn` / `destroy` under `by anyone` |
| `E0210` | Opt-in warning (`--warn-zero-transfer`) for unguarded zero-amount transfers |
| `E0220` | Rejects duplicate parameters of the same `singleton entity` in one function |
| `E0221` | Rejects out-of-range or negative-unsigned typed integer literals (`300u8`, `-1u8`, `128i8`) |
| `E0309` | Limits events to at most 3 `indexed` parameters |

---

## Standard Library (`std/`)

- `std/erc20.zork` — MetaMask-ready EIP-20 (`singleton entity`, `indexed` events, holder `burn`)
- `std/solana.zork` — typed wrappers for Solana CPI intrinsics (`system_create_account`, `spl_*`, `require_owner`)
- `std/token.zork` — `TokenBalance`, `Supply`, `mint`, `transfer`
- `std/access.zork` — two-step ownership (`propose_owner` / `accept_owner`), `Guardian` `pause`
- `std/dao.zork` — `Config`, `Proposal`, `vote`, CEI-safe `execute_proposal`
- `std/autopay.zork` — `Subscription` with `automated every ... when ...`
- `std/math.zork` — checked arithmetic (`checked_add`, `checked_sub`, `checked_mul`, `checked_div`) and bps helpers
- `std/escrow.zork` — two-party atomic escrow
- `std/vesting.zork` — cliff + `automated` periodic release
- `std/multisig.zork` — M-of-N `approve` and CEI-safe `execute`

---

## Usage

```bash
# Install from crates.io
cargo install zorkc
cargo install zork-lsp

# Scaffold a new project with std/ + GitHub Actions CI
zorkc init my-project

# Check (optional --warn-zero-transfer), Z3-verify, and build
zorkc check examples/lending_suite/lending.zork
zorkc verify examples/lending_suite/lending.zork
zorkc build examples/lending_suite/lending.zork --target all --evm-version cancun -o out

# Emit a standalone SBPF v3 .so directly from LLVM IR
zorkc build examples/lending_suite/lending.zork --target solana --emit-sbf -o out

# Format
zorkc fmt examples/vault.zork
```

---

## Contributing

1. Fork the repo and create a feature branch.
2. Add tests for any new syntax, safety rule, or backend lowering pass.
3. Ensure `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings` pass cleanly before opening a PR.

---

## License

Dual-licensed under **MIT** (see [LICENSE](LICENSE)) or **Apache-2.0**.
