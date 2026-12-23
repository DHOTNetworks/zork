# Native Solana CPI, PDAs & SPL Token Suite (`examples/solana_cpi/`)

<p align="center">
  <img src="../../assets/zork-logo.svg" alt="Zork Logo" width="84" height="84" />
</p>

<p align="center">
  <strong>Real cross-program invocation (<code>sol_invoke_signed_c</code>), PDA seed validation, lossless 32-byte <code>Pubkey</code> storage, System Program <code>create_account</code>, and PDA-signed SPL Token CPI — live on Agave <code>4.4.2</code> across both <code>.ll</code> SBPF v3 and <code>.rs</code> SBF backends.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Solana%20.ll%20SBPF%20v3-21%2F21%20PASS-9945FF?style=flat-square" alt="Solana ll" />
  <img src="https://img.shields.io/badge/Solana%20.rs%20SBF-21%2F21%20PASS-22C55E?style=flat-square" alt="Solana rs" />
  <img src="https://img.shields.io/badge/undefined%20symbols-0-22C55E?style=flat-square" alt="Zero undef" />
  <img src="https://img.shields.io/badge/EVM%20backend-untouched-blue?style=flat-square" alt="EVM untouched" />
</p>

---

## Achievement (`v0.4.1`)

Both Zork Solana backends (`emit_llvm_ir_with_options` `.ll` SBPF v3 **and** `emit_sbf_rust_crate` `.rs` SBF) now follow the **exact native Solana programming model** out of the box — with **zero lexer/parser changes** and **zero changes to `crates/zork-backend-evm/src/`**:

- **Real `sol_invoke_signed_c` CPI** across two separately deployed Zork `.so` programs (`CpiDao → VotingToken`).
- **PDA derivation & enforcement** via `seed ["..."]` (`sol_try_find_program_address`, rejecting mismatched accounts with `Custom(19)`).
- **Lossless 32-byte `Pubkey` KV storage** (paired `(lo: u128, hi: u128)` slots) and exact 32-byte equality checks.
- **Built-in System Program & SPL Token CPI** (`create_account`, `initialize_mint`, PDA-signed `mint_to`, `transfer`, and `burn`).
- **Account & program security guards**: `num_accounts > 0` before PDA reads, `num_accounts >= 3` (`Custom(1)`) on CPI, `prog_info.executable != 0` (`Custom(8)`), and `require_owner(acct_idx, owner_prog_idx)` (`Custom(8)`).

| Suite | `.ll` SBPF v3 `.so` | `.rs` `cargo-build-sbf` `.so` | Undefined Symbols |
|---|---|---|---|
| `examples/solana_cpi/test_live_cpi.py` (Agave `4.4.2`) | **21/21 PASS, 0 FAIL** | **21/21 PASS, 0 FAIL** | **0** |

Verified live on Agave `4.4.2`:
- PDA mismatch rejected (`Custom(19)`) & valid PDA accepted
- Spoofed / non-executable target program rejected (`Custom(8)`)
- Missing callee account rejected (`Custom(1)`)
- `CpiDao → VotingToken` CPI `mint` and `transfer` updating state inside `VotingToken`'s own account
- `SystemProgram::create_account` creating an 82-byte mint owned by `TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA`
- `SplToken::initialize_mint` with PDA mint authority
- PDA-signed `SplToken::mint_to(1000)` → `transfer(400)` → `burn(150)` with RPC-verified token balances **`600` & `250`**

---

## Files

| File | Role |
|---|---|
| [`voting_token.zork`](voting_token.zork) | Standalone custom Zork voting token program deployed once to `TOKEN_PROGRAM_ID` |
| [`cpi_dao.zork`](cpi_dao.zork) | PDA-backed DAO invoking `VotingToken` via real `sol_invoke_signed_c` CPI |
| [`spl_bridge.zork`](spl_bridge.zork) | PDA-backed bridge invoking System Program & SPL Token via built-in CPI helpers |
| [`test_live_cpi.py`](test_live_cpi.py) | End-to-end Agave `4.4.2` live test runner for both `.ll` and `.rs` SBPF v3 `.so` binaries |

---

## Usage Guide

### 1. PDA Validation (`seed ["..."]`)
Declare `seed ["..."]` inside an `entity` — no new keywords needed:

```zork
entity DaoState
  seed ["dao_state"]
  total_distributed: u64
  proposal_count: u64
```

- Automatically validates `accounts[0]` matches `find_program_address(["dao_state"], program_id)` (`Custom(19)` on mismatch).
- Reuses that PDA + bump automatically for PDA-signed `sol_invoke_signed_c` calls.
- Exported in `*.idl.json` so clients derive the same address.

### 2. Custom Zork-to-Zork CPI (`CpiDao → VotingToken`)
```zork
action distribute_votes(d: mut DaoState, recipient: Address, amount: u64)
  by owner
  requires amount > 0
  does
    d.total_distributed = d.total_distributed + amount
    call voting_token_mint(0, 0, recipient, amount)

action transfer_via_cpi(d: mut DaoState, sender: Address, recipient: Address, amount: u64)
  by owner
  requires amount > 0
  does
    call voting_token_transfer(1, 0, sender, recipient, amount)

action check_token_owner(d: mut DaoState)
  by owner
  does
    call require_owner(2, 1)
```

- **State is flushed before CPI** (CEI-safe).
- **Transaction accounts**:
  - `accounts[0]`: DAO PDA state account (`writable`, owned by DAO)
  - `accounts[1]`: `VotingToken` program ID (`executable`)
  - `accounts[2]`: `VotingToken` state account (`writable`, owned by `VotingToken`)
  - `accounts[3+]`: signer / authority accounts

### 3. System Program & SPL Token CPI (`SplBridge`)
```zork
action create_mint_acct(s: mut BridgeState, lamports: u64)
  by owner
  does
    call system_create_account(lamports, 82, 3)

action init_spl_mint(s: mut BridgeState, decimals: u64)
  by owner
  does
    call spl_initialize_mint(decimals)

action mint_spl(s: mut BridgeState, amount: u64)
  by owner
  requires amount > 0
  does
    s.minted = s.minted + amount
    call spl_mint_to(amount)

action transfer_spl(s: mut BridgeState, amount: u64)
  by owner
  requires amount > 0
  does
    s.transferred = s.transferred + amount
    call spl_transfer(amount)

action burn_spl(s: mut BridgeState, amount: u64)
  by owner
  requires amount > 0
  does
    s.burned = s.burned + amount
    call spl_burn(amount)
```

- `system_create_account(lamports, space, owner_acct_idx)`: calls System Program `CreateAccount`, assigning ownership to `accounts[owner_acct_idx]` (`3` = SPL Token Program; defaults to `program_id` when omitted).
- `spl_initialize_mint(decimals)`: initializes the mint with `accounts[3].key` as mint authority when `num_accounts >= 4`.
- `spl_mint_to` / `spl_transfer` / `spl_burn`: automatically signs with `[seeds..., bump]` via `sol_invoke_signed_if_pda` when the authority is your contract's PDA (otherwise passes wallet signers with `null, 0`).

---

## Error Codes

| Code | Meaning |
|---|---|
| `Custom(1)` | Missing required account(s) (`num_accounts == 0` on PDA or `< 3` on CPI) |
| `Custom(8)` | Account owner mismatch or CPI target program is not executable |
| `Custom(19)` | PDA mismatch (`accounts[0]` does not match declared `seed [...]`) |

---

## Run It Yourself

```bash
# Build standalone SBPF v3 .so binaries from LLVM IR
zorkc build examples/solana_cpi/voting_token.zork --target solana --emit-sbf -o out/cpi
zorkc build examples/solana_cpi/cpi_dao.zork      --target solana --emit-sbf -o out/cpi
zorkc build examples/solana_cpi/spl_bridge.zork   --target solana --emit-sbf -o out/cpi

# Run live Agave 4.4.2 CPI + PDA + SPL Token suite (both .ll and .rs .so)
python3 examples/solana_cpi/test_live_cpi.py
```
