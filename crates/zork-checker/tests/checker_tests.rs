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

#[test]
fn inlines_pure_helper_calls_into_actions_and_views() {
    let src = r#"
contract HelperInline
  version 1
  entity State
    total: u128 = 0
  helper add_one(x: u128) -> u128
    return x + 1
  helper compute_fee(amount: u128, bps: u128) -> u128
    let prod = amount * bps
    let fee = prod / 10000
    return fee
  action charge(st: mut State, amount: u128, bps: u128) -> u128
    by anyone
    does
      let f = compute_fee(amount, bps)
      let bumped = add_one(f)
      st.total = bumped
      return bumped
  view preview_fee(amount: u128, bps: u128) -> u128
    return compute_fee(amount, bps)
"#;
    let prog = parse_source(src).expect("parse ok");
    check_program(&prog).expect("check ok");
    let mir = zork_checker::lower_mir::lower_contract_to_mir(&prog.contracts[0]);
    let charge = mir.functions.iter().find(|f| f.name == "charge").unwrap();
    let stmts = &charge.blocks[0].stmts;
    assert!(
        stmts.iter().any(|s| matches!(
            s,
            zork_ir::mir::MirStmt::CheckedBinOp { op: zork_ir::mir::MirBinOp::Mul, .. }
        )),
        "compute_fee's multiplication must be inlined as CheckedBinOp"
    );
    assert!(
        stmts.iter().any(|s| matches!(
            s,
            zork_ir::mir::MirStmt::CheckedBinOp { op: zork_ir::mir::MirBinOp::Div, .. }
        )),
        "compute_fee's division must be inlined as CheckedBinOp"
    );
    assert!(
        stmts.iter().any(|s| matches!(
            s,
            zork_ir::mir::MirStmt::CheckedBinOp { op: zork_ir::mir::MirBinOp::Add, .. }
        )),
        "add_one's addition must be inlined as CheckedBinOp"
    );
    // Neither action nor view may fall through to placeholder Local("expr")
    let preview = mir.functions.iter().find(|f| f.name == "preview_fee").unwrap();
    assert!(
        !matches!(
            &preview.blocks[0].terminator,
            zork_ir::mir::MirTerminator::Return(Some(zork_ir::mir::MirValue::Local(n))) if n == "expr"
        ),
        "view return helper call must not lower to placeholder 'expr'"
    );
}

#[test]
fn owner_param_shadows_auth_clause_and_inlines_nested_helper_in_assign() {
    let src = r#"
contract ShadowAndNested
  entity Cfg
    admin: Address
    note: u128 = 0
  helper dbl(x: u128) -> u128
    return x * 2
  action set_admin(cfg: mut Cfg, owner: Address)
    by owner
    does
      cfg.admin = owner
  action set_note(cfg: mut Cfg, x: u128)
    by owner
    does
      cfg.note = dbl(x) + 1
"#;
    let program = parse_source(src).expect("parse ok");
    check_program(&program).expect("check ok");
    let mir = zork_checker::lower_mir::lower_contract_to_mir(&program.contracts[0]);
    let set_admin = mir.functions.iter().find(|f| f.name == "set_admin").unwrap();
    assert_eq!(
        set_admin.auth_check,
        Some(zork_ir::mir::MirValue::Local("owner".to_string())),
        "action with `owner` param and `by owner` must auth against the parameter, not deployer"
    );
    let set_note = mir.functions.iter().find(|f| f.name == "set_note").unwrap();
    assert_eq!(
        set_note.auth_check,
        Some(zork_ir::mir::MirValue::Owner),
        "action without `owner` param and `by owner` must auth against deployer MirValue::Owner"
    );
    assert!(
        set_note.blocks[0].stmts.iter().any(|s| matches!(
            s,
            zork_ir::mir::MirStmt::CheckedBinOp { op: zork_ir::mir::MirBinOp::Mul, .. }
        )),
        "nested helper call dbl(x) inside `cfg.note = dbl(x) + 1` must be inlined"
    );
}

#[test]
fn inlines_helper_calls_inside_index_dict_literal_and_field_access() {
    let src = r#"
contract NestedHelpers
  entity Ledger
    scores: Dict<u64, u128>
    note: u128 = 0
  helper add_one(x: u64) -> u64
    return x + 1
  helper scale(v: u128) -> u128
    return v * 2
  helper id_rec(l: Ledger) -> Ledger
    return l
  action test_nested(ledger: mut Ledger, k: u64, v: u128)
    by owner
    does
      ledger.scores[add_one(k)] = scale(v)
      ledger.scores = { add_one(k): scale(v) }
      ledger.note = id_rec(ledger).note
  view read_nested(ledger: Ledger, k: u64) -> u128
    return ledger.scores[add_one(k)]
"#;
    let program = parse_source(src).expect("parse ok");
    check_program(&program).expect("check ok");
    let mir = zork_checker::lower_mir::lower_contract_to_mir(&program.contracts[0]);
    let act = mir.functions.iter().find(|f| f.name == "test_nested").unwrap();
    let add_count = act.blocks[0].stmts.iter().filter(|s| matches!(
        s,
        zork_ir::mir::MirStmt::CheckedBinOp { op: zork_ir::mir::MirBinOp::Add, .. }
    )).count();
    let mul_count = act.blocks[0].stmts.iter().filter(|s| matches!(
        s,
        zork_ir::mir::MirStmt::CheckedBinOp { op: zork_ir::mir::MirBinOp::Mul, .. }
    )).count();
    assert!(add_count >= 2, "expected add_one inlined in index target and dict literal, got {add_count}");
    assert!(mul_count >= 2, "expected scale inlined in assign RHS and dict literal, got {mul_count}");
    let view = mir.functions.iter().find(|f| f.name == "read_nested").unwrap();
    assert!(
        view.blocks[0].stmts.iter().any(|s| matches!(
            s,
            zork_ir::mir::MirStmt::CheckedBinOp { op: zork_ir::mir::MirBinOp::Add, .. }
        )),
        "expected add_one inlined inside view index expression"
    );
}

#[test]
fn checks_branch_join_cei_and_double_destroy() {
    // Mutually exclusive then/else branches must NOT falsely trigger E0202 or E0203
    let valid_src = r#"
contract BranchJoinOk
  entity Pool
    total: u128 = 0
  resource Vault
    owner: Address
    amount: u128
  action branch_ok(pool: mut Pool, v: mut Vault, flag: Bool)
    by caller
    does
      if flag
        transfer 10 from v to caller
      else
        pool.total = pool.total + 1
  action destroy_branch_ok(v: mut Vault, flag: Bool)
    by caller
    does
      if flag
        destroy v
      else
        destroy v
"#;
    let prog = parse_source(valid_src).unwrap();
    check_program(&prog).expect("mutually exclusive branches should pass CEI and double-destroy");

    // Mutation AFTER if where one branch interacted MUST trigger E0202
    let cei_after_if = r#"
contract CeiAfterIf
  entity Pool
    total: u128 = 0
  resource Vault
    owner: Address
    amount: u128
  action bad(pool: mut Pool, v: mut Vault, flag: Bool)
    by caller
    does
      if flag
        transfer 10 from v to caller
      pool.total = 1
"#;
    let errs = check_program(&parse_source(cei_after_if).unwrap()).unwrap_err();
    assert!(errs.iter().any(|e| e.code == "E0202"), "expected E0202 after if, got {errs:?}");

    // Destroy AFTER if where one branch destroyed MUST trigger E0203
    let destroy_after_if = r#"
contract DestroyAfterIf
  resource Ticket
    owner: Address
  action bad(t: mut Ticket, flag: Bool)
    by caller
    does
      if flag
        destroy t
      destroy t
"#;
    let errs = check_program(&parse_source(destroy_after_if).unwrap()).unwrap_err();
    assert!(errs.iter().any(|e| e.code == "E0203"), "expected E0203 after if, got {errs:?}");
}

#[test]
fn scopes_decimals_by_record_and_checks_binary_amount_compat() {
    // Same field name `amount` on two different records with different decimals must NOT collide
    let valid_src = r#"
contract ScopedDecimalsOk
  entity UsdcPool
    amount: Amount<u128, decimals: 6> = 0
  entity EthPool
    amount: Amount<u128, decimals: 18> = 0
  action add_both(u: mut UsdcPool, e: mut EthPool, da: Amount<u128, decimals: 6>, db: Amount<u128, decimals: 18>)
    by anyone
    does
      u.amount = u.amount + da
      e.amount = e.amount + db
"#;
    check_program(&parse_source(valid_src).unwrap()).expect("scoped decimals should not collide");

    // Adding or comparing mismatched decimals must produce E0204
    let mismatch_binop = r#"
contract MismatchBinop
  entity UsdcPool
    amount: Amount<u128, decimals: 6> = 0
  entity EthPool
    amount: Amount<u128, decimals: 18> = 0
  action bad(u: mut UsdcPool, e: EthPool)
    by anyone
    requires u.amount == e.amount
    does
      u.amount = u.amount + e.amount
"#;
    let errs = check_program(&parse_source(mismatch_binop).unwrap()).unwrap_err();
    assert!(errs.iter().any(|e| e.code == "E0204"), "expected E0204, got {errs:?}");
}

#[test]
fn catches_indexed_immut_mutation_impure_view_and_nested_security() {
    let immut_idx = r#"
contract ImmutIdx
  entity State
    balances: Dict<Address, u128>
  action bad(s: State, who: Address)
    by caller
    does
      s.balances[who] = 42
"#;
    let errs = check_program(&parse_source(immut_idx).unwrap()).unwrap_err();
    assert!(errs.iter().any(|e| e.code == "E0205"), "expected E0205, got {errs:?}");

    let impure_nested_view = r#"
contract ImpureNestedView
  entity State
    x: u64 = 0
  view bad(s: mut State, flag: Bool) -> u64
    if flag
      s.x = 1
    return s.x
"#;
    let errs = check_program(&parse_source(impure_nested_view).unwrap()).unwrap_err();
    assert!(errs.iter().any(|e| e.code == "E0206"), "expected E0206, got {errs:?}");

    let div0_in_helper_and_req = r#"
contract Div0Nested
  entity State
    x: u64 = 0
  helper bad_h(a: u64) -> u64
    return a / 0
  action bad(s: mut State, a: u64)
    by anyone
    requires a % 0 == 0
    does
      if a > 0
        s.x = bad_h(a)
"#;
    let errs = check_program(&parse_source(div0_in_helper_and_req).unwrap()).unwrap_err();
    let div0_count = errs.iter().filter(|e| e.code == "E0207").count();
    assert!(div0_count >= 2, "expected multiple E0207 diagnostics, got {errs:?}");

    let self_xfer_if = r#"
contract SelfXferIf
  resource Vault
    owner: Address
    amount: u128
  action bad(v: mut Vault, flag: Bool)
    by anyone
    does
      if flag
        transfer 1 from v to v
        mint 1 to v
"#;
    let errs = check_program(&parse_source(self_xfer_if).unwrap()).unwrap_err();
    assert!(errs.iter().any(|e| e.code == "E0208"), "expected E0208, got {errs:?}");
    assert!(errs.iter().any(|e| e.code == "E0209"), "expected E0209, got {errs:?}");
}

#[test]
fn validates_duplicates_emits_implements_and_for_loops() {
    let dup_src = r#"
contract Dup
  entity Foo
    x: u64
  entity Foo
    y: u64
"#;
    let errs = check_program(&parse_source(dup_src).unwrap()).unwrap_err();
    assert!(errs.iter().any(|e| e.code == "E0217"), "expected E0217, got {errs:?}");

    let bad_emit = r#"
contract BadEmit
  event Ping(x: u64)
  action a()
    by anyone
    does
      return
    emits Ping()
"#;
    let errs = check_program(&parse_source(bad_emit).unwrap()).unwrap_err();
    assert!(errs.iter().any(|e| e.code == "E0218"), "expected E0218, got {errs:?}");

    let bad_iface = r#"
interface IToken
  action mint(amt: u64)
  view total() -> u64

contract MissingImpl implements IToken
  action mint(amt: u64)
    by anyone
    does
      return
"#;
    let errs = check_program(&parse_source(bad_iface).unwrap()).unwrap_err();
    assert!(errs.iter().any(|e| e.code == "E0219"), "expected E0219, got {errs:?}");

    let bad_for = r#"
contract BadFor
  entity S
    items: List<u64>
  action loop_it(s: S)
    by anyone
    does
      for x in s.items
        return
"#;
    let errs = check_program(&parse_source(bad_for).unwrap()).unwrap_err();
    assert!(errs.iter().any(|e| e.code == "E0216"), "expected E0216, got {errs:?}");
}

#[test]
fn lowers_cfg_types_consts_roles_enums_and_signed_ints_to_mir_and_zir_meta() {
    use zork_checker::check_program_with_meta;
    use zork_checker::lower_mir::lower_contract_to_mir;
    use zork_ir::mir::{MirBinOp, MirStmt, MirTerminator, MirType, MirValue};
    use zork_ir::ZirInstr;

    let src = r#"
contract ProdPatterns
  version 1
  const FEE_BPS: u64 = 250
  role Admin = cfg.admin
  enum State
    Open
    Paused
    Closed
  struct Inner
    val: u32 = 0
  entity Cfg
    admin: Address
    status: State = State.Open
    count: u64 = 0
    delta: i32 = 0
    arr: Array<u64, 4>
    inner: Inner
  helper add_fee(x: u64) -> u64
    return x + FEE_BPS
  action step(cfg: mut Cfg, flag: Bool, neg_in: i32) -> u64
    by Admin
    requires cfg.status == State.Open
    does
      let bumped = add_fee(cfg.count)
      cfg.count = cfg.count + 1
      cfg.delta = -5
      cfg.delta = cfg.delta + neg_in
      cfg.inner.val = 7
      let mut acc = 0
      for item in cfg.arr
        acc = acc + item
      if flag
        cfg.status = State.Paused
        return bumped
      else if cfg.count > 10
        fail "too high"
      else
        return acc
    ensures cfg.count >= old(cfg.count)
"#;
    let prog = parse_source(src).expect("parse ok");
    let checked = check_program_with_meta(&prog).expect("check ok");
    let (zir, meta) = &checked[0];

    assert_eq!(meta.consts.len(), 1);
    assert_eq!(meta.roles.len(), 1);
    assert_eq!(meta.enums.len(), 1);
    assert_eq!(meta.helpers.len(), 1);
    assert!(meta.action_meta[0].ensures.len() == 1);
    assert!(zir.actions[0].effects.iter().any(|i| matches!(i, ZirInstr::Let { name, .. } if name == "bumped")));
    assert!(zir.actions[0].effects.iter().any(|i| matches!(i, ZirInstr::If { .. })));
    assert!(zir.actions[0].effects.iter().any(|i| matches!(i, ZirInstr::Ensure { .. })));

    let mir = lower_contract_to_mir(&prog.contracts[0]);
    let step = mir.functions.iter().find(|f| f.name == "step").unwrap();

    // Role Admin substituted into auth_check
    assert_eq!(
        step.auth_check,
        Some(MirValue::Field { base: "cfg".into(), field: "admin".into() })
    );

    // Multi-block CFG (for loop + if / else if / else)
    assert!(step.blocks.len() >= 6, "expected multi-block CFG, got {} blocks", step.blocks.len());
    assert!(step.blocks.iter().any(|b| matches!(b.terminator, MirTerminator::Branch { .. })));
    assert!(step.blocks.iter().any(|b| matches!(b.terminator, MirTerminator::Revert(ref r) if r == "too high")));

    let all_stmts: Vec<&MirStmt> = step.blocks.iter().flat_map(|b| b.stmts.iter()).collect();
    // Const FEE_BPS substituted in CheckedBinOp with exact Uint(64) type (NOT Uint(128))
    assert!(all_stmts.iter().any(|s| matches!(
        s,
        MirStmt::CheckedBinOp {
            op: MirBinOp::Add,
            rhs: MirValue::Int(v),
            ty: MirType::Uint(64),
            ..
        } if v == "250"
    )), "expected FEE_BPS=250 with Uint(64)");

    // Assign binary RHS `cfg.count = cfg.count + 1` lowered via CheckedBinOp with __tmp_ prefix & Uint(64)
    assert!(all_stmts.iter().any(|s| matches!(
        s,
        MirStmt::CheckedBinOp {
            dst,
            op: MirBinOp::Add,
            lhs: MirValue::Field { base, field },
            rhs: MirValue::Int(v),
            ty: MirType::Uint(64),
        } if dst.starts_with("__tmp_") && base == "cfg" && field == "count" && v == "1"
    )), "expected __tmp_ CheckedBinOp for cfg.count + 1");

    // Signed Int(32) arithmetic and folded -5 literal
    assert!(all_stmts.iter().any(|s| matches!(
        s,
        MirStmt::Assign {
            target: MirValue::Field { base, field },
            value: MirValue::Int(v),
        } if base == "cfg" && field == "delta" && v == "-5"
    )), "expected folded -5 literal");
    assert!(all_stmts.iter().any(|s| matches!(
        s,
        MirStmt::CheckedBinOp {
            op: MirBinOp::Add,
            ty: MirType::Int(32),
            ..
        }
    )), "expected Int(32) CheckedBinOp for cfg.delta + neg_in");

    // Enum State.Paused lowered to MirValue::Int("1")
    assert!(all_stmts.iter().any(|s| matches!(
        s,
        MirStmt::Assign {
            target: MirValue::Field { base, field },
            value: MirValue::Int(v),
        } if base == "cfg" && field == "status" && v == "1"
    )), "expected State.Paused -> Int(1)");

    // Nested field access `cfg.inner.val = 7` preserved without collapsing to "expr"
    assert!(all_stmts.iter().any(|s| matches!(
        s,
        MirStmt::Assign {
            target: MirValue::Field { base, field },
            value: MirValue::Int(v),
        } if base == "cfg.inner" && field == "val" && v == "7"
    )), "expected nested field access cfg.inner.val");
}

#[test]
fn rejects_duplicate_singleton_entity_params_and_populates_mir_metadata() {
    let bad_src = r#"
contract BadSingleton
  singleton entity CoreLedger
    balances: Dict<Address, u128>

  action swap_ledgers(a: mut CoreLedger, b: mut CoreLedger, who: Address)
    by anyone
    does
      a.balances[who] = b.balances[who]
"#;
    let bad_prog = parse_source(bad_src).expect("parse ok");
    let errs = check_program(&bad_prog).expect_err("duplicate singleton params must fail");
    assert!(
        errs.iter().any(|d| d.code == "E0220"),
        "expected E0220 diagnostic, got {errs:?}"
    );

    let ok_src = r#"
contract GoodSingleton
  singleton entity Config
    total: u128 = 0

  entity Vault
    balance: u128 = 0

  init(cfg: mut Config)
    does
      cfg.total = 0

  action move_vault(cfg: mut Config, from_v: mut Vault, to_v: mut Vault, amt: u128)
    by anyone
    does
      cfg.total = cfg.total + amt
      from_v.balance = from_v.balance - amt
      to_v.balance = to_v.balance + amt
"#;
    let ok_prog = parse_source(ok_src).expect("parse ok");
    check_program(&ok_prog).expect("multi-param non-singleton entity must remain allowed");
    let mir = zork_checker::lower_mir::lower_contract_to_mir(&ok_prog.contracts[0]);
    assert!(mir.singleton_records.contains("Config"));
    assert!(!mir.singleton_records.contains("Vault"));
}

#[test]
fn checks_and_lowers_typed_integer_suffixes_in_seeds_and_exprs() {
    let src = r#"
contract SuffixedSeeds
  const MAX_STEPS: u64 = 4u64

  entity TypedVault
    seed ["vault", 1u8, 2u16, 3u32, 4u64, 5u128, 6u256]
    val: u64 = 0u64
    delta: i32 = -5i32

  init(v: mut TypedVault)
    does
      v.val = 42u64
      v.delta = -5i32

  action bump(v: mut TypedVault)
    by anyone
    does
      for i in 4u64
        v.val = v.val + 1u64
"#;
    let prog = parse_source(src).expect("parse ok");
    check_program(&prog).expect("check ok");
    let mir = zork_checker::lower_mir::lower_contract_to_mir(&prog.contracts[0]);
    let seeds = mir.record_seeds.get("TypedVault").expect("TypedVault seeds must exist");
    use zork_ir::mir::MirValue;
    assert_eq!(
        seeds,
        &vec![
            MirValue::Str("vault".into()),
            MirValue::Int("1u8".into()),
            MirValue::Int("2u16".into()),
            MirValue::Int("3u32".into()),
            MirValue::Int("4u64".into()),
            MirValue::Int("5u128".into()),
            MirValue::Int("6u256".into()),
        ]
    );
}

#[test]
fn rejects_out_of_range_typed_integer_literals_e0221() {
    let invalid_cases = [
        ("300u8", "u8"),
        ("0x100u8", "u8"),
        ("-1u8", "u8"),
        ("70000u16", "u16"),
        ("128i8", "i8"),
        ("-129i8", "i8"),
    ];
    for (lit, suffix) in invalid_cases {
        let src = format!(
            "contract Oob\n  action f() -> {suffix}\n    by anyone\n    does\n      let x = {lit}\n      return x\n"
        );
        let prog = parse_source(&src).unwrap_or_else(|e| panic!("parse failed for {lit}: {e:?}"));
        let errs = check_program(&prog).expect_err(&format!("expected E0221 for {lit}"));
        assert!(
            errs.iter().any(|d| d.code == "E0221"),
            "expected E0221 for {lit}, got: {errs:?}"
        );
    }

    // Valid boundary literals must pass
    let valid_src = r#"
contract ValidBounds
  const U8_MAX: u8 = 255u8
  const U8_HEX: u8 = 0xffu8
  const I8_MAX: i8 = 127i8
  const I8_MIN: i8 = -128i8
  const I8_MIN_HEX: i8 = -0x80i8
  const U16_MAX: u16 = 65535u16
  const U8_ZERO: u8 = 0u8
  const U256_MAX: u256 = 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffu256
"#;
    let prog = parse_source(valid_src).expect("valid bounds should parse");
    check_program(&prog).expect("valid bounds should pass checker");
}
