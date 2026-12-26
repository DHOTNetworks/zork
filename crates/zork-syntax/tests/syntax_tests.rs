use zork_syntax::parse_source;

#[test]
fn parses_token_escrow_vault_examples() {
    let token = include_str!("../../../examples/token.zork");
    let escrow = include_str!("../../../examples/escrow.zork");
    let vault = include_str!("../../../examples/vault.zork");

    let p_token = parse_source(token).expect("token.zork should parse");
    assert_eq!(p_token.contracts.len(), 1);
    assert_eq!(p_token.contracts[0].name, "Token");

    let p_escrow = parse_source(escrow).expect("escrow.zork should parse");
    assert_eq!(p_escrow.contracts[0].name, "Escrow");

    let p_vault = parse_source(vault).expect("vault.zork should parse");
    assert_eq!(p_vault.contracts[0].name, "Vault");
}

#[test]
fn rejects_tab_indentation() {
    let src = "contract Bad\n\tversion 1\n";
    let err = parse_source(src).unwrap_err();
    assert_eq!(err.code, "E0001");
}

#[test]
fn rejects_bang_operator() {
    let src = "contract Bad\n  invariant ok\n    !true\n";
    let err = parse_source(src).unwrap_err();
    assert_eq!(err.code, "E0003");
}

#[test]
fn rejects_unterminated_string() {
    let src = "contract Bad\n  error Oops(\"oops\n";
    let err = parse_source(src).unwrap_err();
    assert_eq!(err.code, "E0004");
}

#[test]
fn rejects_inconsistent_indentation() {
    let src = "contract Bad\n    version 1\n  invariant ok\n    true\n";
    let err = parse_source(src).unwrap_err();
    assert_eq!(err.code, "E0002");
}

#[test]
fn parses_role_enum_upgradeable_and_for() {
    let src = r#"
contract Governance
  version 2
  upgradeable by admin
  role Admin = pool.authority
  enum Status
    Open
    Closed
  entity Pool
    authority: Address
  action sweep(pool: mut Pool, items: List<u128>)
    by caller
    does
      for x in items
        return
"#;
    let prog = parse_source(src).expect("should parse extended syntax");
    assert_eq!(prog.contracts[0].name, "Governance");
}

#[test]
fn parses_import_interface_attr_map_and_list() {
    let src = r#"
import std::token
interface Fungible
  view total_supply() -> u128
contract Ledger
  version 1
  @evm(slot: 0)
  entity State
    balances: Map<Address, u128>
    holders: List<Address>
  action noop(s: State)
    by anyone
    does
      return
"#;
    let prog = parse_source(src).expect("should parse import/interface/@attr/Map/List");
    assert_eq!(prog.imports.len(), 1);
    assert_eq!(prog.contracts[0].name, "Ledger");
}

#[test]
fn parses_arrays_and_indexing() {
    let src = include_str!("../../../examples/registry.zork");
    let prog = parse_source(src).expect("registry.zork with Array<u128, 4> and indexing should parse");
    assert_eq!(prog.contracts[0].name, "Registry");
}

#[test]
fn parses_dict_types_literals_and_nested_indexing() {
    let src = r#"
contract Book
  entity State
    balances: Dict<Address, u128>
    allowances: Map<Address, Map<Address, u128>>
    labels: Dict<String, u64> = {
      "alpha": 1,
      "beta": 2,
    }
    empty: Dict<String, u64> = {}
  action set(s: mut State, who: Address, spender: Address, amt: u128)
    by caller
    does
      s.balances[who] = amt
      s.allowances[who][spender] = amt
"#;
    let prog = parse_source(src).expect("dict types, literals, and nested indexing should parse");
    assert_eq!(prog.contracts[0].name, "Book");
}

#[test]
fn rejects_unterminated_dict_literal() {
    let src = r#"
contract BadDict
  entity State
    m: Dict<String, u64> = { "a": 1
"#;
    let err = parse_source(src).unwrap_err();
    assert_eq!(err.code, "E0100");
}

#[test]
fn parses_indexed_event_params() {
    let src = "\
contract EvTest
  version 1
  event Transfer(from: indexed Address, to: indexed Address, amount: Amount<u128, decimals: 6>)
";
    let program = parse_source(src).expect("indexed event should parse");
    match &program.contracts[0].items[0] {
        zork_syntax::ast::ContractItem::Event(ev) => {
            assert_eq!(ev.name, "Transfer");
            assert_eq!(ev.params.len(), 3);
            assert_eq!(ev.indexed, vec![true, true, false]);
            assert!(ev.is_indexed(0));
            assert!(ev.is_indexed(1));
            assert!(!ev.is_indexed(2));
        }
        other => panic!("expected Event, got {other:?}"),
    }
}

#[test]
fn parses_utf8_and_escape_strings() {
    let src = "\
contract StrTest
  error Greeting(\"héllo 世界 🚀\\r\\n\\t\\0\\\"\\\\\")
  action emit_str(x: u64) -> String
    by anyone
    does
      return \"café\\t☕\\n\"
";
    let prog = parse_source(src).expect("UTF-8 and escaped strings should parse");
    match &prog.contracts[0].items[0] {
        zork_syntax::ast::ContractItem::Error(err) => {
            assert_eq!(
                err.message.as_deref(),
                Some("héllo 世界 🚀\r\n\t\0\"\\")
            );
        }
        other => panic!("expected Error, got {other:?}"),
    }
}

#[test]
fn rejects_missing_commas_in_all_lists() {
    let cases = [
        // param list
        "contract C\n  action f(a: u64 b: u64)\n    by anyone\n    does\n      return\n",
        // arg list
        "contract C\n  action f(a: u64, b: u64)\n    by anyone\n    does\n      let x = g(a b)\n",
        // event params
        "contract C\n  event E(a: u64 b: u64)\n",
        // error params
        "contract C\n  error E(a: u64 b: u64)\n",
        // entity seed list
        "contract C\n  entity E\n    seed [\"cfg\" admin]\n    admin: Address\n",
        // create field list
        "contract C\n  resource R\n    a: u64\n    b: u64\n  action f()\n    by anyone\n    does\n      create R(a: 1 b: 2)\n",
        // type args
        "contract C\n  entity E\n    m: Map<Address u128>\n",
    ];
    for case in cases {
        let err = parse_source(case).expect_err(&format!("expected E0100 for:\n{case}"));
        assert_eq!(err.code, "E0100", "wrong code for:\n{case}");
    }
}

#[test]
fn allows_trailing_commas_in_lists() {
    let src = "\
contract C
  event E(a: u64,)
  resource R
    a: u64
    b: u64
  action f(x: u64,)
    by anyone
    does
      create R(a: x, b: 2,)
";
    parse_source(src).expect("trailing commas should remain valid");
}

#[test]
fn rejects_invalid_or_out_of_range_decimals() {
    let overflow = "\
contract BadDec
  entity State
    amt: Amount<u128, decimals: 999>
";
    let err = parse_source(overflow).unwrap_err();
    assert_eq!(err.code, "E0100");

    let non_int = "\
contract BadDec2
  entity State
    amt: Amount<u128, decimals: six>
";
    let err = parse_source(non_int).unwrap_err();
    assert_eq!(err.code, "E0100");

    let dup = "\
contract BadDec3
  entity State
    amt: Amount<u128, decimals: 6, decimals: 8>
";
    let err = parse_source(dup).unwrap_err();
    assert_eq!(err.code, "E0100");
}

#[test]
fn retains_interfaces_and_upgradeable_in_ast() {
    let src = "\
interface TokenLike
  view total_supply() -> u128
  action transfer(to: Address, amt: u128) -> Bool

contract Impl implements TokenLike
  version 2
  upgradeable by cfg.admin
  entity Config
    admin: Address
  view total_supply() -> u128
    return 0
  action transfer(to: Address, amt: u128) -> Bool
    by caller
    does
      return true
";
    let prog = parse_source(src).expect("should parse interface & upgradeable");
    assert_eq!(prog.interfaces.len(), 1);
    let iface = &prog.interfaces[0];
    assert_eq!(iface.name, "TokenLike");
    assert_eq!(iface.methods.len(), 2);
    assert_eq!(iface.methods[0].name, "total_supply");
    assert!(iface.methods[0].is_view);
    assert_eq!(iface.methods[0].params.len(), 0);
    assert_eq!(iface.methods[1].name, "transfer");
    assert!(!iface.methods[1].is_view);
    assert_eq!(iface.methods[1].params.len(), 2);

    let contract = &prog.contracts[0];
    assert_eq!(contract.implements, vec!["TokenLike"]);
    assert!(matches!(
        &contract.upgradeable,
        Some(zork_syntax::ast::Expr::FieldAccess { field, .. }) if field == "admin"
    ));
}

#[test]
fn parses_else_if_chains() {
    let src = "\
contract Branchy
  action classify(x: u64) -> u64
    by anyone
    does
      if x == 0
        return 10
      else if x == 1
        return 20
      else if x == 2
        return 30
      else
        return 40
";
    let prog = parse_source(src).expect("else if chain should parse");
    let action = match &prog.contracts[0].items[0] {
        zork_syntax::ast::ContractItem::Action(a) => a,
        other => panic!("expected Action, got {other:?}"),
    };
    match &action.body[0] {
        zork_syntax::ast::Stmt::If { else_body, .. } => {
            assert_eq!(else_body.len(), 1);
            match &else_body[0] {
                zork_syntax::ast::Stmt::If { else_body: inner_else, .. } => {
                    assert_eq!(inner_else.len(), 1);
                    assert!(matches!(inner_else[0], zork_syntax::ast::Stmt::If { .. }));
                }
                other => panic!("expected nested Stmt::If, got {other:?}"),
            }
        }
        other => panic!("expected Stmt::If, got {other:?}"),
    }
}

#[test]
fn parses_unary_minus_preserving_arrow_and_binary_minus() {
    let src = "\
contract SignedMath
  action neg(a: i64, b: i64) -> i64
    by anyone
    does
      let x = -1
      let y = -a
      let z = a - -b
      return z + x - y
";
    let prog = parse_source(src).expect("unary minus should parse");
    let action = match &prog.contracts[0].items[0] {
        zork_syntax::ast::ContractItem::Action(a) => a,
        other => panic!("expected Action, got {other:?}"),
    };
    assert!(action.ret_ty.as_ref().is_some_and(|t| t.name == "i64"));
    assert_eq!(action.body.len(), 4);
}

#[test]
fn parses_import_brace_syntax() {
    let src = "\
import std::{token, access}
import std::math::{min, max,}
import helpers

contract Foo
  version 1
";
    let prog = parse_source(src).expect("brace imports should parse");
    assert_eq!(
        prog.imports,
        vec![
            "std::token",
            "std::access",
            "std::math::min",
            "std::math::max",
            "helpers",
        ]
    );

    let bad = "import std::{token access}\ncontract Foo\n  version 1\n";
    assert_eq!(parse_source(bad).unwrap_err().code, "E0100");

    let empty = "import std::{}\ncontract Foo\n  version 1\n";
    assert_eq!(parse_source(empty).unwrap_err().code, "E0100");
}

#[test]
fn allows_contextual_keywords_as_identifiers() {
    let src = "\
contract Contextual
  version 1
  entity State
    seed [\"state\", role]
    role: Address
    version: u64
    seed: u64
    error: u64
  action check_ctx(s: mut State, version: u64, role: Address, seed: u64, error: u64) -> u64
    by role
    does
      s.version = version
      s.role = role
      s.seed = seed
      s.error = error
      return version + seed + error
";
    let prog = parse_source(src).expect("contextual keywords should work as identifiers");
    assert_eq!(prog.contracts[0].version, Some(1));
}

#[test]
fn parses_all_examples_and_std_zork_files() {
    fn collect_zork_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("read_dir") {
            let entry = entry.expect("entry");
            let path = entry.path();
            if path.is_dir() {
                collect_zork_files(&path, out);
            } else if path.extension().and_then(|e| e.to_str()) == Some("zork") {
                out.push(path);
            }
        }
    }

    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir.parent().unwrap().parent().unwrap();
    let mut files = Vec::new();
    collect_zork_files(&root.join("examples"), &mut files);
    collect_zork_files(&root.join("std"), &mut files);
    files.sort();
    assert!(!files.is_empty(), "expected .zork files in examples/ and std/");

    for path in files {
        let src = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        parse_source(&src)
            .unwrap_or_else(|e| panic!("failed to parse {}: {}", path.display(), e.message));
    }
}

#[test]
fn parses_singleton_entity_and_keeps_singleton_as_contextual_ident() {
    let src = "\
contract SingletonDemo
  singleton entity Config
    admin: Address
    singleton: u64 = 0

  entity Vault
    balance: u64 = 0

  action set_flag(cfg: mut Config, singleton: u64)
    by anyone
    does
      cfg.singleton = singleton
";
    let prog = parse_source(src).expect("singleton entity should parse");
    let items = &prog.contracts[0].items;
    match &items[0] {
        zork_syntax::ast::ContractItem::Entity(e) => {
            assert_eq!(e.name, "Config");
            assert!(e.is_singleton);
            assert_eq!(e.fields[1].name, "singleton");
        }
        other => panic!("expected Entity Config, got {other:?}"),
    }
    match &items[1] {
        zork_syntax::ast::ContractItem::Entity(e) => {
            assert_eq!(e.name, "Vault");
            assert!(!e.is_singleton);
        }
        other => panic!("expected Entity Vault, got {other:?}"),
    }
    match &items[2] {
        zork_syntax::ast::ContractItem::Action(a) => {
            assert_eq!(a.params[1].name, "singleton");
        }
        other => panic!("expected Action set_flag, got {other:?}"),
    }
}

#[test]
fn parses_payable_action_and_keeps_payable_as_contextual_ident() {
    let src = "\
contract PayableDemo
  entity Vault
    balance: u256 = 0
    payable: Bool = false

  payable action deposit(v: mut Vault)
    by anyone
    does
      v.balance = v.balance + msg_value

  action set_flag(v: mut Vault, payable: Bool)
    by anyone
    does
      v.payable = payable
";
    let prog = parse_source(src).expect("payable action should parse");
    let items = &prog.contracts[0].items;
    match &items[1] {
        zork_syntax::ast::ContractItem::Action(a) => {
            assert_eq!(a.name, "deposit");
            assert!(a.is_payable);
        }
        other => panic!("expected payable Action deposit, got {other:?}"),
    }
    match &items[2] {
        zork_syntax::ast::ContractItem::Action(a) => {
            assert_eq!(a.name, "set_flag");
            assert!(!a.is_payable);
            assert_eq!(a.params[1].name, "payable");
        }
        other => panic!("expected non-payable Action set_flag, got {other:?}"),
    }
}

#[test]
fn parses_typed_integer_suffixes_and_rejects_invalid_suffixes() {
    let src = "\
contract TypedIntSeeds
  entity Vault
    seed [\"vault\", 1u8, 2u16, 3u32, 4u64, 5u128, 6u256, 7i8, 8i16, 9i32, 10i64, 11i128, 12i256, 1_000u64, 42]
    val: u64 = 0u64

  view get_vals(v: Vault) -> u64
    let a = 1u8
    let b = 0xffu8
    let c = 1_000u64
    return c
";
    let prog = parse_source(src).expect("typed integer suffixes should parse");
    match &prog.contracts[0].items[0] {
        zork_syntax::ast::ContractItem::Entity(e) => {
            assert_eq!(e.seeds.len(), 15);
            let expected = [
                "1u8", "2u16", "3u32", "4u64", "5u128", "6u256",
                "7i8", "8i16", "9i32", "10i64", "11i128", "12i256",
                "1000u64", "42",
            ];
            for (i, exp) in expected.iter().enumerate() {
                match &e.seeds[i + 1] {
                    zork_syntax::ast::Expr::Int(v, _) => assert_eq!(v, exp),
                    other => panic!("seed {} expected Int({exp}), got {other:?}", i + 1),
                }
            }
        }
        other => panic!("expected Entity Vault, got {other:?}"),
    }

    // Invalid suffixes and empty hex digits before suffix must fail with E0006
    for bad in [
        "let x = 1u9\n",
        "let x = 1u8x\n",
        "let x = 1i4\n",
        "let x = 0xffu9\n",
        "let x = 0xu8\n",
        "let x = 0Xu64\n",
        "let x = 0x_u8\n",
    ] {
        let err = zork_syntax::lexer::lex(bad).expect_err(&format!("should reject: {bad}"));
        assert_eq!(err.code, "E0006", "unexpected error code for {bad}: {err:?}");
    }

    // Unsuffixed literals and decimals still lex normally
    let tokens = zork_syntax::lexer::lex("let a = 42\nlet b = 1.5\nlet c = 0xdeadbeef\n").expect("lex ok");
    assert!(tokens.iter().any(|t| matches!(&t.kind, zork_syntax::token::TokenKind::Int(v) if v == "42")));
    assert!(tokens.iter().any(|t| matches!(&t.kind, zork_syntax::token::TokenKind::Decimal(v) if v == "1.5")));
    assert!(tokens.iter().any(|t| matches!(&t.kind, zork_syntax::token::TokenKind::Hex(v) if v == "0xdeadbeef")));
}
