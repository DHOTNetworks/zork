# Zork Examples & Cross-Chain Parity Showcase

<p align="center">
  <img src="../assets/zork-logo.svg" alt="Zork Logo" width="88" height="88" />
</p>

<p align="center">
  <strong>Production smart contracts written once in Zork — formally proved with Z3, executed live on Ethereum (Anvil), and executed live on Solana (Agave 4.4.2 SBPF v3).</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/EVM%20Parity-4%20variants%20%E2%9C%93-F59E0B?style=flat-square" alt="EVM Parity" />
  <img src="https://img.shields.io/badge/Solana%20SBPF%20v3-.ll%20%26%20.rs%20%E2%9C%93-9945FF?style=flat-square" alt="Solana Parity" />
  <img src="https://img.shields.io/badge/Z3%20SMT-7%2F7%20VERIFIED-6366F1?style=flat-square" alt="Z3 Verified" />
  <img src="https://img.shields.io/badge/workspace%20tests-124%2F124-22C55E?style=flat-square" alt="Tests" />
</p>

---

## Live Verification Achievement

Every contract in our **Production**, **Conformance**, and **Web3 DAO** suites compiles from a **single `.zork` source file** into:

1. **Direct EVM native bytecode** (`.bin`, zero `solc` dependency) — **Shanghai** & **Cancun** (EIP-1153 `TLOAD`/`TSTORE`)
2. **Strict EVM Yul IR** (`.yul`, compiled with `solc --strict-assembly --optimize`) — **Shanghai** & **Cancun**
3. **Standalone Solana LLVM IR → SBPF v3 ELF** (`.ll` → `.so` via `llc -mcpu=v3` + `ld.lld`, **0 undefined symbols**)
4. **Zero-dependency `no_std` Solana Rust SBF crate** (`.rs` → `.so` via `cargo-build-sbf`)

| Contract | Directory | Anvil EVM (4 variants) | Solana `.ll` SBPF v3 | Solana `.rs` SBF | Z3 `zorkc verify` | What It Proves |
|---|---|---|---|---|---|---|
| **`AllFeaturesConformance`** | [`conformance/`](conformance/) | **36/36 × 4** | **16/16** | **16/16** | `VERIFIED (3)` | Full language surface: helpers, imports, `Dict`, `Array`, `u8` overflow, `Clock` `Custom(16)`, `create`/`destroy`, multi-instance transfers, `min_accounts` |
| **`ProdToken`** | [`production/`](production/prod_token.zork) | **PASS × 4** | **20/20** | **20/20** | `VERIFIED (2)` | `mint`, over-cap revert, `get_supply`, `balance_of`, `approve`, `allowance_of`, `transfer_from`, `burn`, `pause`/`transfer`/`unpause`, dirty-addr & non-payable guards |
| **`ProdVault`** | [`production/`](production/prod_vault.zork) | **PASS × 4** | **18/18** | **18/18** | `VERIFIED (2)` | Tiered `helper calc_fee`, `set_fee_bps`, `mint_tokens`, `deposit` with fee math, `withdraw`, `vault_balance`, `shares_of`, `pause`/`unpause` |
| **`ProdEscrow`** | [`production/`](production/prod_escrow.zork) | **PASS × 4** | **18/18** | **18/18** | `VERIFIED (2)` | Arbiter `mint_tokens`, `fund`, `release_milestone`, `raise_dispute`, disputed release block, `resolve_refund`, `vault_balance`, `get_deal_released` |
| **`ProdMultisig`** | [`production/`](production/prod_multisig.zork) | **PASS × 4** | **16/16** | **16/16** | `VERIFIED (2)` | Multi-owner M-of-N `add_owner`, `set_threshold`, `submit_tx`, `approve_tx`, `revoke_tx`, `queue_tx`, live `Clock`/timestamp ETA enforcement, `execute_tx` |
| **`ProdAmm`** | [`production/`](production/prod_amm.zork) | **PASS × 4** | **18/18** | **18/18** | `VERIFIED (3)` | Constant-product `quote_swap` helper, `mint_tokens`, `add_liquidity`, slippage revert (`Custom(12)`), `swap_a_for_b`, `swap_b_for_a`, `remove_liquidity`, `lp_of` |
| **`Web3Dao`** | [`dao_suite/`](dao_suite/) | **53/53 × 4 + 9/9 sub-modules** | Deployed (0 undef) | **18/18** (prior run) | `VERIFIED (3)` | Full modular DAO importing all 8 `std::*` modules + 9 local sub-files, 27 actions, 2 views, `checkUpkeep`/`performUpkeep`, full security regression suite |
| **`FullToken` (11 contracts)** | [`token_suite/`](token_suite/) | **684/684** | **104/104 + 10 modules** | **104/104** | `VERIFIED (11/11)` | Full ERC-20 suite: `singleton` [`erc20_core`](token_suite/modules/erc20_core.zork), MetaMask-ready [`erc20_standard`](token_suite/modules/erc20_standard.zork), capped, burnable, pausable, roles, taxable, permit, votes, snapshot, vesting |
| **`CpiDao` & `SplBridge`** | [`solana_cpi/`](solana_cpi/) | *(Solana-native)* | **21/21** | **21/21** | — | Real `sol_invoke_signed_c` CPI (`CpiDao → VotingToken`), PDA `seed` checks (`Custom(19)`), System Program `create_account`, PDA-signed SPL Token `mint_to`/`transfer`/`burn` |

---

## Directory Guide

| Folder / File | Purpose |
|---|---|
| [`production/`](production/) | 5 production DeFi/governance contracts + [`adversarial/`](production/adversarial/) negative tests + live Anvil & Agave runners |
| [`conformance/`](conformance/) | Single-pass language conformance contract ([`all_features.zork`](conformance/all_features.zork), [`helpers.zork`](conformance/helpers.zork)) + live Anvil runner |
| [`dao_suite/`](dao_suite/) | Copy-ready modular Web3 DAO template with 9 sub-modules & dedicated [README](dao_suite/README.md) |
| [`token_suite/`](token_suite/) | ERC-20 community token suite (`FullToken`, `singleton` [`erc20_core`](token_suite/modules/erc20_core.zork), MetaMask-ready [`erc20_standard`](token_suite/modules/erc20_standard.zork), 10 modules) & [README](token_suite/README.md) |
| [`solana_cpi/`](solana_cpi/) | Native Solana CPI, PDA `seed` validation, System Program & SPL Token bridge (`CpiDao`, `VotingToken`, `SplBridge`) & [README](solana_cpi/README.md) |
| `*.zork` | Focused starter examples (`token`, `vault`, `escrow`, `dao`, `autopay`, `production_dao`, `init_vault`, `named_token`, `registry`, `voting`, `staking`, `marketplace`, `crowdfund`) |

---

## Run the Suites Yourself

```bash
# 1. Z3 formal verification on all 7 flagship contracts
for f in \
  examples/conformance/all_features.zork \
  examples/dao_suite/dao.zork \
  examples/production/prod_token.zork \
  examples/production/prod_vault.zork \
  examples/production/prod_escrow.zork \
  examples/production/prod_multisig.zork \
  examples/production/prod_amm.zork; do
  cargo run -q -p zorkc -- verify "$f"
done

# 2. Live EVM (Anvil — Shanghai & Cancun × native .bin & solc .yul)
python3 examples/conformance/test_live_anvil.py    # 36/36 × 4
python3 examples/dao_suite/test_live_anvil.py      # 53/53 × 4 + 9/9 sub-modules
python3 examples/production/test_live_anvil.py     # 20/20 production suites

# 3. Live Solana (Agave 4.4.2 — .ll SBPF v3 .so & .rs cargo-build-sbf .so)
python3 examples/production/test_live_solana.py
python3 examples/token_suite/test_live_solana.py   # 284/284 PASS
python3 examples/solana_cpi/test_live_cpi.py       # 21/21 (.ll) + 21/21 (.rs) PASS
```

### Extra Host & Static Checks Passing
- `HOST_HARNESS_PASS: 15/15` — native `clang -O2` execution of `ProdToken .ll`
- **7/7** standalone `.ll` → SBPF v3 `.so` artifacts built with **0 undefined symbols** (`llvm-nm -u`)
- `cargo test --workspace --quiet` — **124/124 passed, 0 failures, 0 warnings**
- `cargo clippy --workspace --all-targets -- -D warnings` — **0 errors, 0 warnings**
