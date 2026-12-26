<p align="center">
  <img src="assets/zork-logo.svg" alt="Zork Logo" width="84" height="84" />
</p>

# Zork Language — Complete Specification & EBNF Grammar (v0.4.5)

## Design Philosophy
**Zork** is a flat, declarative, safety-first smart contract language designed to replace **Solidity** (EVM) and **Anchor/Rust** (Solana), compiling from a shared typed Control-Flow MIR (`MirModule`) directly to:
- **EVM**: Pure-Rust native bytecode assembler (`.bin`, Shanghai/Cancun/Osaka, zero `solc` required) + auditable strict Yul (`.yul`) + Keccak-256 `.abi.json` (with `singleton entity`, explicit `payable`, dynamic `String`/`Bytes`, `indexed` event topics, and Chainlink `checkUpkeep(bytes checkData)` / `performUpkeep(bytes)`).
- **Solana**: Standalone `sbf-solana-solana` LLVM IR (`.ll` → SBPF v3 `.so` via `--emit-sbf`, 0 undefined symbols) + zero-dependency `no_std` Rust SBF crate (`.rs`) + Anchor-compatible `.idl.json` (32-byte native `Pubkey` wire ABI, Anchor/Borsh `String`/`Bytes`, typed PDA seeds up to 32-byte LE, `MAX_ACCOUNTS = 16`, and `sol_invoke_signed_c` CPI helpers).

## Safety & Diagnostic Codes (`E0001`–`E0309`)
- `E0001`–`E0006`: 2-space indent, no tabs, no `!` (use `not`), closed strings, valid hex literals & typed integer suffixes.
- `E0100`: Parse error.
- `E0201`: Missing mandatory `by` auth clause.
- `E0202`: CEI / reentrancy violation.
- `E0203`: Double `destroy` of linear resource.
- `E0204`: `Amount<T, decimals: N>` unit mismatch.
- `E0205`: Mutating non-`mut` parameter.
- `E0206`: Impure `view` function.
- `E0207`: Division/modulo by zero literal.
- `E0208`: Self-transfer / double-spend hazard.
- `E0209`: `mint` / `burn` / `destroy` under `by anyone`.
- `E0210`: Opt-in warning (`--warn-zero-transfer`) for unguarded zero-amount transfers.
- `E0220`: Duplicate parameters of the same `singleton entity` in one function.
- `E0221`: Out-of-range or negative-unsigned typed integer literal (e.g., `300u8`, `-1u8`, `128i8`).
- `E0309`: More than 3 `indexed` parameters on an event.

## Typed Integer Literals & Suffixes
- Supported suffixes: `u8`, `u16`, `u32`, `u64`, `u128`, `u256`, `i8`, `i16`, `i32`, `i64`, `i128`, `i256`.
- Forms: decimal (`42u64`, `1_000u64`), hex (`0xffu8`), signed negative (`-5i32`, `-128i8`, `-1i256`).
- Empty hex digits before a suffix (`0xu8`, `0Xu64`, `0x_u8`) are rejected (`E0006`).
- Out-of-range magnitudes and negative unsigned literals are rejected at compile time (`E0221`).
- In Solana PDA `seed [...]`, each integer literal serializes as little-endian bytes of its exact width (`u8`=1B .. `u128`=16B, `u256`/`i256`=32B LE matching `MAX_SEED_LEN = 32`).

## Standard Library (`std/`)
- `std/erc20.zork`, `std/solana.zork`, `std/token.zork`, `std/access.zork`, `std/dao.zork`, `std/autopay.zork`, `std/math.zork`, `std/escrow.zork`, `std/vesting.zork`, `std/multisig.zork`

## Operator Precedence (Low → High)
1. `or`
2. `and`
3. `==`, `!=`, `<`, `<=`, `>`, `>=`
4. `+`, `-` (`safeAdd` / `safeSub` / `safeSAdd` / `safeSSub`)
5. `*`, `/`, `%` (`safeMul` / `safeDiv` / `safeMod` / `safeSMul` / `safeSDiv` / `safeSMod`)
6. `not`
7. `.field`, `[index]`, `fn(...)`, `old(...)`, `(...)`

## Full EBNF Grammar
```ebnf
program        ::= { import_decl } { top_decl } EOF
import_decl    ::= "import" module_path [ "::" "{" ident_list "}" ] NEWLINE
contract_decl  ::= "contract" IDENT [ "implements" type_list ] NEWLINE
                   INDENT { contract_item } DEDENT
entity_decl    ::= [ "singleton" ] "entity" IDENT NEWLINE
                   INDENT [ "seed" "[" expr_list "]" NEWLINE ] { field_decl } DEDENT
event_decl     ::= "event" IDENT "(" [ event_param_list ] ")" NEWLINE
event_param    ::= IDENT ":" [ "indexed" ] type_expr
init_decl      ::= "init" "(" [ param_list ] ")" NEWLINE
                   INDENT { req_clause } does_block { ensure_clause } DEDENT
action_decl    ::= { attr_line } [ "payable" ] "action" IDENT "(" [ param_list ] ")" [ "->" type_expr ] NEWLINE
                   INDENT by_clause [ auto_clause ] { req_clause } does_block { ensure_clause } { emit_clause } DEDENT
by_clause      ::= "by" ( "caller" | "anyone" | "owner" | expr ) NEWLINE
auto_clause    ::= "automated" "every" expr [ "when" expr ] NEWLINE
req_clause     ::= "requires" expr [ "else" expr ] NEWLINE
ensure_clause  ::= "ensures" expr NEWLINE
emit_clause    ::= "emits" IDENT "(" [ expr_list ] ")" NEWLINE
does_block     ::= "does" NEWLINE stmt_block
stmt_block     ::= INDENT { stmt } DEDENT
```

> **Note on `payable` & `msg_value`**: Actions are **non-payable by default** (reverting on non-zero `callvalue()`). Add explicit `payable` before `action` to accept ETH on EVM and read `msg_value`. On Solana, `payable` / unshadowed `msg_value` is rejected at compile time (and `zorkc build --target all` pre-validates Solana before writing any EVM artifacts).
