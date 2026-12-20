---
name: zork-contracts
description: Write, check, Z3-verify, compile, deploy, and audit smart contracts in the Zork language for both EVM (Yul/solc bytecode) and Solana (SBF/LLVM IR). Use whenever the user asks to create, edit, test, or review a .zork contract.
---

# Writing Zork Smart Contracts

Zork is a flat, 2-space-indented, declarative smart contract language compiling from a shared typed Control-Flow MIR (`MirModule`) to both **EVM** (strict Yul -> `solc` `.bin` + Keccak-256 `.abi.json`) and **Solana** (`sbf-solana-solana` LLVM IR + `.idl.json`).

## Non-Negotiable Syntax Rules
1. **2-space indentation only** — NO tabs (`E0001`), NO curly braces `{}`.
2. Use `not` instead of `!` (`E0003`), `and`/`or` instead of `&&`/`||`.
3. Every `action` **must** declare `by <caller|anyone|owner|expr>` (`E0201`).
4. Mutated parameters **must** be marked `mut` (`name: mut Type`, `E0205`).
5. **Checks-Effects-Interactions (CEI)**: Perform all assignments, `mint`, and `burn` **before** `transfer` or `call` (`E0202`).
6. **Linear resources**: Never `destroy` a `resource` twice (`E0203`), and never `transfer amt from x to x` (`E0208`).
7. **Privilege safety**: Never put `mint`, `burn`, or `destroy` on a `by anyone` action (`E0209`).
8. **Unit safety**: Never mix `Amount<u128, decimals: 6>` and `Amount<u128, decimals: 18>` (`E0204`).
9. **Pure views**: `view` functions cannot mutate state, transfer, or call externally (`E0206`).
10. **Constructors**: Use `init(...)` with explicit `requires` checks for deploy-time configuration (EVM automatically rejects `address(0)` for `Address` params and emits `"type":"constructor"` in `.abi.json`).
11. **Automation**: Add `automated every <interval> [when <cond>]` on keeper-triggered actions (EVM auto-emits `checkUpkeep(bytes)` and `performUpkeep(bytes)`).
12. **Checked math**: Use `let r = a + b` / `-` / `*` / `/` / `%` to lower directly to `safeAdd`/`safeSub`/`safeMul`/`safeDiv`/`safeMod`.

## Standard Library Imports
Reuse audited modules from `std/`:
- `import std::token` (`TokenBalance`, `Supply`, `mint`, `transfer`)
- `import std::access` (`AccessControl`, two-step ownership, `pause`)
- `import std::dao` (`Config`, `Proposal`, `vote`, `execute_proposal`)
- `import std::autopay` (`Subscription`, `automated` `charge`)
- `import std::math` (`checked_add`, `checked_sub`, `checked_mul`, `checked_div`, `apply_bps`)
- `import std::escrow` (`Deal`, `Deposit`, `release`)
- `import std::vesting` (`VestingSchedule`, `automated` `release`)
- `import std::multisig` (`MultisigConfig`, `TxProposal`, `approve`, `execute`)

## Verification Workflow (Always Run After Writing a Contract)
```bash
# 1. Static type & Web3 safety checks (E0201-E0209)
cargo run -q -p zorkc -- check path/to/contract.zork

# 2. Formal invariant proof with Z3
cargo run -q -p zorkc -- verify path/to/contract.zork

# 3. Compile for EVM (.yul, .abi.json, .bin) and Solana (.ll, .idl.json)
cargo run -q -p zorkc -- build path/to/contract.zork --target all -o out

# 4. Run full workspace tests
cargo test --workspace
```

## Minimal Contract Template
```zork
import std::token

contract MyContract
  version 2

  entity Config
    admin: Address
    paused: Bool = false

  resource TokenBalance
    owner: Address
    amount: Amount<u128, decimals: 6>

  event Paused(by: Address)

  invariant balance_non_negative
    tokenbalance.amount >= 0

  init(config: mut Config, admin: Address)
    does
      config.admin = admin
      config.paused = false

  action pause(config: mut Config)
    by config.admin
    requires not config.paused
    does
      config.paused = true
    emits Paused(caller)
```
