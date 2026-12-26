# ZorkLend dApp (Cross-Chain Lending Showcase)

**Live Demo (GitHub Pages):** https://dhotnetworks.github.io/zork-starter-lending/

A zero-build-step DeFi frontend driven directly by `examples/lending_suite/lending.zork` (compiled with `zorkc v0.4.5`):
- **EVM Live**: Deploy native Zork bytecode (`3,807 B`) directly in the browser, connect **Local Anvil** (`http://127.0.0.1:8545`) or **MetaMask**, and run every lending, `CollateralNote` resource, and Chainlink `checkUpkeep` operation live.
- **Solana IDL & Borsh**: Inspect the exact Anchor-compatible `.idl.json`, program error table (`1`–`19`), and live wire-format instruction bytes (32-byte Pubkey + Borsh `String`/`Bytes`).
- **Zork Source**: View the single `.zork` source file powering both chains with Z3-verified invariants.

## Run Locally

```bash
# Terminal 1: start a local EVM node
anvil

# Terminal 2: serve the dApp
cd examples/lending_suite/dapp
python3 -m http.server 8080
```

Open http://localhost:8080, click **Local Anvil**, and click **Deploy**.
