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
  <img src="https://img.shields.io/badge/Z3%20SMT-10%2F10%20VERIFIED-6366F1?style=flat-square" alt="Z3 Verified" />
  <img src="https://img.shields.io/badge/live%20dApp-ZorkLend-00D4AA?style=flat-square" alt="ZorkLend dApp" />
</p>

---

## Live Verification Achievement

Every contract in our **Production**, **Conformance**, **DAO**, **Token**, **Supply Chain**, **Insurance**, and **Lending** suites compiles from a **single `.zork` source file** into:

1. **Direct EVM native bytecode** (`.bin`, zero `solc` dependency) — **Shanghai**, **Cancun** (EIP-1153 `TLOAD`/`TSTORE`), & **Osaka**
2. **Strict EVM Yul IR** (`.yul`, compiled with `solc --strict-assembly --optimize`) — **Shanghai** & **Cancun**
3. **Standalone Solana LLVM IR → SBPF v3 ELF** (`.ll` → `.so` via `llc -mcpu=v3` + `ld.lld`, **0 undefined symbols**, Borsh `String`/`Bytes`, 32-byte `Pubkey` wire ABI)
4. **Zero-dependency `no_std` Solana Rust SBF crate** (`.rs` → `.so` via `cargo-build-sbf`)

| Contract | Directory | Anvil EVM (4 variants) | Solana `.ll` SBPF v3 | Solana `.rs` SBF | Z3 `zorkc verify` | Template Repo / Live Demo |
|---|---|---|---|---|---|---|
| **`AllFeaturesConformance`** | [`conformance/`](conformance/) | **36/36 × 4** | **16/16** | **16/16** | `VERIFIED (3)` | — |
| **`ProdToken`** | [`production/`](production/prod_token.zork) | **PASS × 4** | **20/20** | **20/20** | `VERIFIED (2)` | — |
| **`ProdVault`** | [`production/`](production/prod_vault.zork) | **PASS × 4** | **18/18** | **18/18** | `VERIFIED (2)` | — |
| **`ProdEscrow`** | [`production/`](production/prod_escrow.zork) | **PASS × 4** | **18/18** | **18/18** | `VERIFIED (2)` | — |
| **`ProdMultisig`** | [`production/`](production/prod_multisig.zork) | **PASS × 4** | **16/16** | **16/16** | `VERIFIED (2)` | — |
| **`ProdAmm`** | [`production/`](production/prod_amm.zork) | **PASS × 4** | **18/18** | **18/18** | `VERIFIED (3)` | — |
| **`Web3Dao`** | [`dao_suite/`](dao_suite/) | **65/65 × 4 + 9/9 sub-modules** | Deployed (0 undef) | **18/18** (prior run) | `VERIFIED (3)` | [zork-starter-dao](https://github.com/DHOTNetworks/zork-starter-dao) |
| **`FullToken` (11 contracts)** | [`token_suite/`](token_suite/) | **684/684** | **104/104 + 10 modules** | **104/104** | `VERIFIED (11/11)` | [zork-starter-token](https://github.com/DHOTNetworks/zork-starter-token) |
| **`SupplyChainLedger`** | [`supply_chain_suite/`](supply_chain_suite/) | **152/152** (38 × 4) | **37/37** | **37/37** | `VERIFIED (2)` | [zork-starter-supply-chain](https://github.com/DHOTNetworks/zork-starter-supply-chain) |
| **`ParametricInsurance`** | [`insurance_suite/`](insurance_suite/) | **116/116** (29 × 4) | **28/28** | **28/28** | `VERIFIED (2)` | [zork-starter-insurance](https://github.com/DHOTNetworks/zork-starter-insurance) |
| **`CrossChainLending`** | [`lending_suite/`](lending_suite/) | **140/140** (35 × 4) | **33/33** | **33/33** | `VERIFIED (2)` | [zork-starter-lending](https://github.com/DHOTNetworks/zork-starter-lending) · [Live dApp](https://dhotnetworks.github.io/zork-starter-lending/) |
| **`CpiDao` & `SplBridge`** | [`solana_cpi/`](solana_cpi/) | *(Solana-native)* | **24/24** | **24/24** | — | — |

---

## Directory Guide

| Folder / File | Purpose |
|---|---|
| [`lending_suite/`](lending_suite/) | Cross-chain lending protocol (`LoanVault`, `CollateralNote`, `checkUpkeep`, liquidation branches) + [**ZorkLend dApp**](lending_suite/dapp/README.md) |
| [`insurance_suite/`](insurance_suite/) | Parametric insurance pool (multi-file policy types, `risk_balance` resource, Chainlink automation, `String`/`Bytes` metadata) |
| [`supply_chain_suite/`](supply_chain_suite/) | Supply chain ledger (multi-file types, `seal` resource, disputes, `String`/`Bytes` labels, role-based auth) |
| [`production/`](production/) | 5 production DeFi/governance contracts + [`adversarial/`](production/adversarial/) negative tests + live Anvil & Agave runners |
| [`conformance/`](conformance/) | Single-pass language conformance contract ([`all_features.zork`](conformance/all_features.zork), [`helpers.zork`](conformance/helpers.zork)) + live Anvil runner |
| [`dao_suite/`](dao_suite/) | Copy-ready modular Web3 DAO template with 9 sub-modules & dedicated [README](dao_suite/README.md) |
| [`token_suite/`](token_suite/) | ERC-20 community token suite (`FullToken`, `singleton` [`erc20_core`](token_suite/modules/erc20_core.zork), MetaMask-ready [`erc20_standard`](token_suite/modules/erc20_standard.zork), 10 modules) & [README](token_suite/README.md) |
| [`solana_cpi/`](solana_cpi/) | Native Solana CPI, PDA `seed` validation, System Program & SPL Token bridge (`CpiDao`, `VotingToken`, `SplBridge`) & [README](solana_cpi/README.md) |
| [`test_new_suites_solana.py`](test_new_suites_solana.py) | Unified live Agave `4.4.2` runner for `supply_chain_suite`, `insurance_suite`, and `lending_suite` (real decoded Borsh `String`/`Bytes`) |

---

## Run the Suites Yourself

```bash
# 1. Live EVM (Anvil — Shanghai & Cancun × native .bin & solc .yul)
python3 examples/conformance/test_live_anvil.py          # 36/36 × 4
python3 examples/dao_suite/test_live_anvil.py            # 65/65 × 4 + 9/9 sub-modules + 4/4 INT256_MIN % -1
python3 examples/production/test_live_anvil.py           # 20/20 production suites
python3 examples/token_suite/test_live_anvil.py          # 684/684 PASS
python3 examples/supply_chain_suite/test_live_anvil.py   # 152/152 PASS
python3 examples/insurance_suite/test_live_anvil.py      # 116/116 PASS
python3 examples/lending_suite/test_live_anvil.py        # 140/140 PASS

# 2. Live Solana (Agave 4.4.2 — .ll SBPF v3 .so & .rs cargo-build-sbf .so)
python3 examples/production/test_live_solana.py
python3 examples/token_suite/test_live_solana.py         # 284/284 PASS
python3 examples/solana_cpi/test_live_cpi.py             # 24/24 (.ll) + 24/24 (.rs) PASS
python3 examples/test_new_suites_solana.py               # 196/196 PASS (decoded Borsh String/Bytes)
```
