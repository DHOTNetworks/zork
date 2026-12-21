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
