use zork_checker::check_program;
use zork_syntax::parse_source;

#[test]
fn accepts_valid_examples() {
    for src in [
        include_str!("../../../examples/token.zork"),
        include_str!("../../../examples/escrow.zork"),
        include_str!("../../../examples/vault.zork"),
    ] {
        let prog = parse_source(src).expect("example should parse");
        check_program(&prog).expect("example should pass checker");
    }
}

#[test]
fn rejects_missing_by_clause() {
    let src = r#"
contract NoAuth
  action ping()
    does
      return
"#;
    let prog = parse_source(src).unwrap();
    let errs = check_program(&prog).unwrap_err();
    assert!(errs.iter().any(|e| e.code == "E0201"), "expected E0201, got {errs:?}");
}

#[test]
fn rejects_cei_reentrancy_violation() {
    let src = r#"
contract Reentrant
  entity Pool
    total: u128 = 0
  resource Vault
    owner: Address
    amount: u128
  action bad(pool: mut Pool, v: mut Vault, amt: u128)
    by caller
    does
      transfer amt from v to caller
      pool.total = pool.total - amt
"#;
    let prog = parse_source(src).unwrap();
    let errs = check_program(&prog).unwrap_err();
    assert!(errs.iter().any(|e| e.code == "E0202"), "expected E0202, got {errs:?}");
}

#[test]
fn rejects_double_destroy_of_linear_resource() {
    let src = r#"
contract DoubleDestroy
  resource Ticket
    owner: Address
  action burn_twice(t: mut Ticket)
    by caller
    does
      destroy t
      destroy t
"#;
    let prog = parse_source(src).unwrap();
    let errs = check_program(&prog).unwrap_err();
    assert!(errs.iter().any(|e| e.code == "E0203"), "expected E0203, got {errs:?}");
}

#[test]
fn rejects_mismatched_token_decimals() {
    let src = r#"
contract UnitMismatch
  entity Pool
    usdc: Amount<u128, decimals: 6>
    eth: Amount<u128, decimals: 18>
  action bad(pool: mut Pool)
    by anyone
    does
      pool.usdc = pool.eth
"#;
    let prog = parse_source(src).unwrap();
    let errs = check_program(&prog).unwrap_err();
    assert!(errs.iter().any(|e| e.code == "E0204"), "expected E0204, got {errs:?}");
}

#[test]
fn lowers_vault_contract_to_mir() {
    let prog = parse_source(include_str!("../../../examples/vault.zork")).unwrap();
    let mir = zork_checker::lower_mir::lower_contract_to_mir(&prog.contracts[0]);
    assert_eq!(mir.name, "Vault");
    assert_eq!(mir.functions.len(), 2);
    assert_eq!(mir.functions[0].name, "deposit");
    assert_eq!(mir.functions[1].name, "withdraw");
}

#[test]
fn rejects_mutating_immutable_param() {
    let src = r#"
contract ImmutErr
  entity Pool
    total: u128 = 0
  action bad(pool: Pool)
    by anyone
    does
      pool.total = 1
"#;
    let prog = parse_source(src).unwrap();
    let errs = check_program(&prog).unwrap_err();
    assert!(errs.iter().any(|e| e.code == "E0205"), "expected E0205, got {errs:?}");
}

#[test]
fn rejects_impure_view() {
    let src = r#"
contract ImpureView
  entity Pool
    total: u128 = 0
  view bad(pool: mut Pool) -> u128
    pool.total = 1
    return pool.total
"#;
    let prog = parse_source(src).unwrap();
    let errs = check_program(&prog).unwrap_err();
    assert!(errs.iter().any(|e| e.code == "E0206"), "expected E0206, got {errs:?}");
}

#[test]
fn rejects_division_by_zero() {
    let src = r#"
contract DivZero
  entity Pool
    total: u128 = 0
  action bad(pool: mut Pool, x: u128)
    by caller
    does
      pool.total = x / 0
"#;
    let prog = parse_source(src).unwrap();
    let errs = check_program(&prog).unwrap_err();
    assert!(errs.iter().any(|e| e.code == "E0207"), "expected E0207, got {errs:?}");
}

#[test]
fn rejects_self_transfer_double_spend() {
    let src = r#"
contract SelfTransfer
  resource Vault
    owner: Address
    amount: u128
  action bad(v: mut Vault, amt: u128)
    by v.owner
    does
      transfer amt from v to v
"#;
    let prog = parse_source(src).unwrap();
    let errs = check_program(&prog).unwrap_err();
    assert!(errs.iter().any(|e| e.code == "E0208"), "expected E0208, got {errs:?}");
}

#[test]
fn rejects_unprotected_mint_by_anyone() {
    let src = r#"
contract FreeMint
  resource Token
    owner: Address
    amount: u128
  action free(t: mut Token, amt: u128)
    by anyone
    does
      mint amt to t
"#;
    let prog = parse_source(src).unwrap();
    let errs = check_program(&prog).unwrap_err();
    assert!(errs.iter().any(|e| e.code == "E0209"), "expected E0209, got {errs:?}");
}

#[test]
fn accepts_valid_dict_contract_and_lowers_to_mir() {
    use zork_checker::lower_mir::lower_contract_to_mir;
    use zork_ir::mir::{MirStmt, MirType, MirValue};
    let src = r#"
contract DictBook
  entity State
    balances: Dict<Address, u128>
    counts: Map<String, u64> = { "init": 1, "ready": 2 }
  action populate(s: mut State, who: Address)
    by caller
    does
      s.balances[who] = 42
      s.counts = { "a": 10, "b": 20 }
"#;
    let prog = parse_source(src).unwrap();
    check_program(&prog).expect("valid dict contract should pass checker");
    let mir = lower_contract_to_mir(&prog.contracts[0]);
    let init = mir.init.expect("entity with dict default should synthesize init");
    assert_eq!(init.blocks[0].stmts.len(), 2, "dict default should expand to 2 index assigns");
    let populate = &mir.functions[0];
    assert!(populate.params.iter().any(|(_, ty, _)| matches!(ty, MirType::Record(_))));
    assert!(populate.blocks[0].stmts.iter().any(|st| matches!(
        st,
        MirStmt::Assign { target: MirValue::Index { .. }, value: MirValue::Int(v) } if v == "10"
    )));
}

#[test]
fn rejects_dict_type_errors() {
    let bad_arity = r#"
contract BadArity
  entity State
    m: Dict<Address>
"#;
    let errs = check_program(&parse_source(bad_arity).unwrap()).unwrap_err();
    assert!(errs.iter().any(|e| e.code == "E0211"), "expected E0211, got {errs:?}");

    let bad_key = r#"
contract BadKey
  entity State
    m: Dict<String, u64> = { "a": 1, 2: 3 }
"#;
    let errs = check_program(&parse_source(bad_key).unwrap()).unwrap_err();
    assert!(errs.iter().any(|e| e.code == "E0212"), "expected E0212, got {errs:?}");

    let bad_val = r#"
contract BadVal
  entity State
    m: Dict<String, u64> = { "a": 1, "b": true }
"#;
    let errs = check_program(&parse_source(bad_val).unwrap()).unwrap_err();
    assert!(errs.iter().any(|e| e.code == "E0213"), "expected E0213, got {errs:?}");

    let bad_idx = r#"
contract BadIdx
  entity State
    m: Dict<Address, u128>
  action set(s: mut State)
    by caller
    does
      s.m["wrong"] = 10
"#;
    let errs = check_program(&parse_source(bad_idx).unwrap()).unwrap_err();
    assert!(errs.iter().any(|e| e.code == "E0214"), "expected E0214, got {errs:?}");

    let bad_assign_val = r#"
contract BadAssignVal
  entity State
    m: Dict<Address, u128>
  action set(s: mut State, who: Address)
    by caller
    does
      s.m[who] = "nope"
"#;
    let errs = check_program(&parse_source(bad_assign_val).unwrap()).unwrap_err();
    assert!(errs.iter().any(|e| e.code == "E0215"), "expected E0215, got {errs:?}");
}

#[test]
fn lowers_entity_field_defaults_into_init_with_overrides() {
    use zork_checker::lower_mir::lower_contract_to_mir;
    use zork_ir::mir::{MirStmt, MirValue};
    let src = r#"
contract Defaulted
  entity Config
    threshold: u64 = 2
    active: Bool = true
    paused: Bool = false
  entity Council
    quorum: u64 = 3
  init(cfg: mut Config)
    does
      cfg.paused = true
  action noop(cfg: Config, c: Council)
    by anyone
    does
      return
"#;
    let prog = parse_source(src).unwrap();
    check_program(&prog).unwrap();
    let mir = lower_contract_to_mir(&prog.contracts[0]);
    let init = mir.init.expect("init must exist");
    let assigns: Vec<(&str, &str, &MirValue)> = init.blocks[0].stmts.iter().filter_map(|s| match s {
        MirStmt::Assign { target: MirValue::Field { base, field }, value } => Some((base.as_str(), field.as_str(), value)),
        _ => None,
    }).collect();
    assert!(assigns.iter().any(|(b, f, v)| *b == "cfg" && *f == "threshold" && **v == MirValue::Int("2".into())));
    assert!(assigns.iter().any(|(b, f, v)| *b == "cfg" && *f == "active" && **v == MirValue::Bool(true)));
    assert!(assigns.iter().any(|(b, f, v)| *b == "Council" && *f == "quorum" && **v == MirValue::Int("3".into())));
    // Last assignment to cfg.paused must be the explicit init override (true)
    let last_paused = assigns.iter().rev().find(|(b, f, _)| *b == "cfg" && *f == "paused").unwrap();
    assert_eq!(*last_paused.2, MirValue::Bool(true));
}

#[test]
fn merges_imported_contracts_without_clobbering_caller() {
    use zork_checker::merge_imported_contracts;
    let lib_src = r#"
contract SharedLib
  const MAX_BPS: u128 = 1000
  entity SharedCfg
    fee: u64 = 50
  event LibEvent(x: u64)
"#;
    let main_src = r#"
contract App
  const MAX_BPS: u128 = 500
  action noop(c: SharedCfg)
    by anyone
    does
      return
"#;
    let lib_prog = parse_source(lib_src).unwrap();
    let mut main_prog = parse_source(main_src).unwrap();
    merge_imported_contracts(&mut main_prog.contracts[0], &lib_prog.contracts);
    let mods = check_program(&main_prog).unwrap();
    assert_eq!(mods[0].entities.len(), 1);
    assert_eq!(mods[0].entities[0].name, "SharedCfg");
    assert_eq!(mods[0].events.len(), 1);
    assert_eq!(mods[0].events[0].name, "LibEvent");
}

#[test]
fn lowers_resource_custom_balance_field_for_mint_burn_transfer() {
    let src = "\
contract CustomVault
  version 1
  resource Vault
    owner: Address
    funds: Amount<u128, decimals: 6>
  action move_funds(src: mut Vault, dst: mut Vault, amt: Amount<u128, decimals: 6>)
    by src.owner
    requires src.funds >= amt
    does
      mint amt to dst
      burn amt from src
      transfer amt from src to dst
";
    let program = parse_source(src).expect("parse ok");
    let res = check_program(&program);
    assert!(res.is_ok(), "check errors: {:?}", res.err());
    let mir = zork_checker::lower_mir::lower_contract_to_mir(&program.contracts[0]);
    let stmts = &mir.functions[0].blocks[0].stmts;
    assert!(stmts.iter().any(|s| matches!(
        s,
        zork_ir::mir::MirStmt::Mint { to: zork_ir::mir::MirValue::Field { base, field }, .. }
        if base == "dst" && field == "funds"
    )));
    assert!(stmts.iter().any(|s| matches!(
        s,
        zork_ir::mir::MirStmt::Burn { from: zork_ir::mir::MirValue::Field { base, field }, .. }
        if base == "src" && field == "funds"
    )));
    assert!(stmts.iter().any(|s| matches!(
        s,
        zork_ir::mir::MirStmt::Transfer {
            from: zork_ir::mir::MirValue::Field { base: fb, field: ff },
            to: zork_ir::mir::MirValue::Field { base: tb, field: tf },
            ..
        } if fb == "src" && ff == "funds" && tb == "dst" && tf == "funds"
    )));
}

#[test]
fn rejects_event_with_more_than_three_indexed_params() {
    let src = "\
contract TooManyIndexed
  version 1
  event Bad(a: indexed Address, b: indexed Address, c: indexed u64, d: indexed u64)
";
    let program = parse_source(src).expect("parse ok");
    let diags = check_program(&program).expect_err("should reject >3 indexed params");
    assert!(diags.iter().any(|d| d.code == "E0309"));
}

#[test]
fn scopes_dict_fields_and_checks_nested_expr_and_local_keys() {
    // Same field name `data` in two entities with different key types must not collide.
    let ok_src = r#"
contract ScopedDict
  entity A
    data: Dict<Address, u128>
  entity B
    data: Dict<String, u64>
  action update(a: mut A, b: mut B, who: Address)
    by caller
    does
      a.data[who] = 10
      b.data["ok"] = 20
"#;
    let prog = parse_source(ok_src).unwrap();
    check_program(&prog).expect("distinct entity dict fields with same name should not collide");

    // Wrong key type inside RHS expression must produce E0214.
    let rhs_bad = r#"
contract RhsBad
  entity State
    total: u128
    balances: Dict<Address, u128>
  action bad(s: mut State)
    by caller
    does
      s.total = s.balances["not_an_addr"]
"#;
    let errs = check_program(&parse_source(rhs_bad).unwrap()).unwrap_err();
    assert!(errs.iter().any(|d| d.code == "E0214"), "expected E0214 in RHS, got: {errs:?}");

    // Wrong key type via scalar local variable must produce E0214.
    let local_bad = r#"
contract LocalBad
  entity State
    balances: Dict<Address, u128>
  action bad(s: mut State)
    by caller
    does
      let flag = true
      s.balances[flag] = 10
"#;
    let errs = check_program(&parse_source(local_bad).unwrap()).unwrap_err();
    assert!(errs.iter().any(|d| d.code == "E0214"), "expected E0214 for bool local key, got: {errs:?}");

    // Wrong key type inside nested `let` dict literal must produce E0214.
    let nested_bad = r#"
contract NestedLetBad
  action bad()
    by caller
    does
      let d = { "a": { "b": 1 } }
      let x = d["a"][true]
"#;
    let errs = check_program(&parse_source(nested_bad).unwrap()).unwrap_err();
    assert!(errs.iter().any(|d| d.code == "E0214"), "expected E0214 for nested let dict key, got: {errs:?}");

    // Wrong key type inside view body must produce E0214.
    let view_bad = r#"
contract ViewBad
  entity State
    balances: Dict<Address, u128>
  view get(s: State) -> u128
    return s.balances[123]
"#;
    let errs = check_program(&parse_source(view_bad).unwrap()).unwrap_err();
    assert!(errs.iter().any(|d| d.code == "E0214"), "expected E0214 in view, got: {errs:?}");
}

#[test]
fn lowers_views_and_preserves_amount_bit_widths() {
    use zork_ir::mir::MirType;
    let src = r#"
contract ViewAndAmount
  entity State
    balances: Dict<Address, Amount<u64, decimals: 6>>
  view balance_of(s: State, who: Address) -> Amount<u256, decimals: 18>
    return s.balances[who]
"#;
    let prog = parse_source(src).expect("parse failed");
    assert!(check_program(&prog).is_ok());
    let mir = zork_checker::lower_mir::lower_contract_to_mir(&prog.contracts[0]);
    assert_eq!(mir.functions.len(), 1);
    let view = &mir.functions[0];
    assert_eq!(view.name, "balance_of");
    assert!(!view.is_action);
    assert_eq!(view.ret_ty, MirType::Amount { bits: 256, decimals: 18 });
}
