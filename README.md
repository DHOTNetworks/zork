<p align="center">
  <img src="assets/zork-logo.svg" alt="Zork Logo" width="120" height="120" />
</p>

<h1 align="center">Zork</h1>

<p align="center">
  <strong>A flat, declarative, safety-first smart contract language that compiles directly to both EVM (Yul / bytecode) and Solana (SBF / LLVM IR).</strong>
</p>

Zork reads like a real contract — no inheritance mazes, no `#[derive(Accounts)]` boilerplate, and no silent missing auth checks — while enforcing Move-like resource safety, compile-time Checks-Effects-Interactions (CEI), checked arithmetic with decimal units, mandatory authorization, and Z3 SMT invariant proofs.

- Full specification & EBNF grammar: [SYNTAX.md](SYNTAX.md)
- AI agent skill for writing `.zork` contracts: [skills/zork-contracts/SKILL.md](skills/zork-contracts/SKILL.md)

---

## Why Zork?

| Concept | Solidity (EVM) | Anchor / Rust (Solana) | Move (Sui / Aptos) | **Zork** |
|---|---|---|---|---|
| **Syntax** | C-like, braces, inheritance | Rust macros & account boilerplate | Rust-like modules | **Flat, clause-based, 2-space indented** |
| **Shared State** | Implicit global mappings | Explicit `Account<T>` + PDAs | Shared objects | **`entity`** (explicitly `mut` or read-only) |
| **Tokens / Value** | Loose integers in mappings | SPL Token + CPI | Linear `resource` | **`resource`** (linear, no copy/drop) |
| **Auth / Signer** | Manual `require(msg.sender == ...)` | `Signer<'info>` + `has_one` | Capability / signer ref | **Mandatory `by <signer>`** (`E0201`) + zero-address guard |
| **Reentrancy / CEI** | Manual `ReentrancyGuard` | Runtime checks | Static model | **Compile-time CEI (`E0202`) + slot `0` guard** |
| **Automation** | External Gelato/Chainlink glue | External Clockwork glue | Off-chain | **First-class `automated every ... when ...`** |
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

  event Withdrawn(user: Address, amount: Amount<u128, decimals: 6>)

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
  -> zork-syntax         (indentation-aware lexer, AST, clause parser)
  -> zork-checker        (safety checks E0201-E0209 + AST -> typed MIR lowering)
  -> zork-ir             (ZIR + Control-Flow MirModule)
  -> zork-verify         (SMT-LIB2 encoder + Z3 solver)
  -> zork-backend-evm    (MIR -> strict Yul + pure-Rust Ethereum Keccak-256 -> solc .bin)
  -> zork-backend-solana (MIR -> sbf-solana-solana LLVM IR + IDL JSON)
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

### Prerequisites
- Rust (`rustup`)
- Optional: **Z3** (`brew install z3`) for `zorkc verify`
- Optional: **Solidity `solc`** (`brew install solidity`) for `.yul` -> `.bin` bytecode compilation
- Optional: **Foundry** (`anvil`, `cast`) and **Agave / Solana CLI** for local VM deployment

### Commands
```bash
# Run the workspace test suite (23 tests)
cargo test --workspace

# Type & Web3 safety check
cargo run -p zorkc -- check examples/production_dao.zork

# Formal invariant verification with Z3
cargo run -p zorkc -- verify examples/production_dao.zork

# Build for EVM, Solana, or both
cargo run -p zorkc -- build examples/production_dao.zork --target all -o out

# Format a Zork contract
cargo run -p zorkc -- fmt examples/vault.zork
```

---

## Contributing

1. Fork the repo and create a feature branch.
2. Add tests for any new syntax, safety rule, or backend lowering pass.
3. Run `cargo test --workspace` before opening a pull request.

---

## License

Dual-licensed under **MIT** (see [LICENSE](LICENSE)) or **Apache-2.0**.
