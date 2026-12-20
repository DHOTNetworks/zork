<p align="center">
  <img src="assets/zork-logo.svg" alt="Zork Logo" width="84" height="84" />
</p>

# Zork Language — Complete Specification & EBNF Grammar (v0.2)

See full specification in this file.

## Design Philosophy
**Zork** is a flat, declarative, safety-first smart contract language designed to directly replace **Solidity** (EVM) and **Anchor/Rust** (Solana), compiling from a shared typed Control-Flow MIR (`MirModule`) directly to:
- **EVM**: Strict Yul → `solc 0.9.0` `.bin` bytecode + Ethereum Keccak-256 `.abi.json` (with `"type":"constructor"` and Chainlink `checkUpkeep`/`performUpkeep`).
- **Solana**: `sbf-solana-solana` LLVM IR + `.idl.json` (deployable via `cargo-build-sbf` on Agave `4.4.2`).

## Safety Codes (`E0001`–`E0209`)
- `E0001`–`E0005`: 2-space indent, no tabs, no `!` (use `not`), closed strings.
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

## Standard Library (`std/`)
- `std/token.zork`, `std/access.zork`, `std/dao.zork`, `std/autopay.zork`, `std/math.zork`, `std/escrow.zork`, `std/vesting.zork`, `std/multisig.zork`

## Operator Precedence (Low → High)
1. `or`
2. `and`
3. `==`, `!=`, `<`, `<=`, `>`, `>=`
4. `+`, `-` (`safeAdd` / `safeSub`)
5. `*`, `/`, `%` (`safeMul` / `safeDiv` / `safeMod`)
6. `not`
7. `.field`, `fn(...)`, `old(...)`, `(...)`

## Full EBNF Grammar
```ebnf
program        ::= { import_decl } { top_decl } EOF
import_decl    ::= "import" module_path [ "::" "{" ident_list "}" ] NEWLINE
contract_decl  ::= "contract" IDENT [ "implements" type_list ] NEWLINE
                   INDENT { contract_item } DEDENT
init_decl      ::= "init" "(" [ param_list ] ")" NEWLINE
                   INDENT { req_clause } does_block { ensure_clause } DEDENT
action_decl    ::= { attr_line } "action" IDENT "(" [ param_list ] ")" [ "->" type_expr ] NEWLINE
                   INDENT by_clause [ auto_clause ] { req_clause } does_block { ensure_clause } { emit_clause } DEDENT
by_clause      ::= "by" ( "caller" | "anyone" | "owner" | expr ) NEWLINE
auto_clause    ::= "automated" "every" expr [ "when" expr ] NEWLINE
req_clause     ::= "requires" expr [ "else" expr ] NEWLINE
ensure_clause  ::= "ensures" expr NEWLINE
emit_clause    ::= "emits" IDENT "(" [ expr_list ] ")" NEWLINE
does_block     ::= "does" NEWLINE stmt_block
stmt_block     ::= INDENT { stmt } DEDENT
```
