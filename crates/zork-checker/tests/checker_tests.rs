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
