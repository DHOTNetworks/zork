use zork_backend_evm::emit_yul_from_mir;
use zork_ir::mir::*;

#[test]
fn emits_strict_yul_from_mir() {
    let mir = MirModule {
        name: "Vault".into(),
        version: 1,
        init: None,
        functions: vec![MirFunction {
            name: "withdraw".into(),
            is_action: true,
            automated: false,
            auth_check: Some(MirValue::Field {
                base: "vault".into(),
                field: "owner".into(),
            }),
            params: vec![
                ("vault".into(), MirType::Record("TokenBalance".into()), true),
                ("amount".into(), MirType::Amount { bits: 128, decimals: 6 }, false),
            ],
            ret_ty: MirType::Unit,
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![
                    MirStmt::Require { cond: MirValue::Bool(true), reason: None },
                    MirStmt::CheckedBinOp {
                        dst: "next_bal".into(),
                        op: MirBinOp::Sub,
                        lhs: MirValue::Field { base: "vault".into(), field: "amount".into() },
                        rhs: MirValue::Local("amount".into()),
                        ty: MirType::Amount { bits: 128, decimals: 6 },
                    },
                    MirStmt::Assign {
                        target: MirValue::Field { base: "vault".into(), field: "amount".into() },
                        value: MirValue::Local("next_bal".into()),
                    },
                    MirStmt::Emit { event_name: "Withdrawn".into(), args: vec![] },
                ],
                terminator: MirTerminator::Return(None),
            }],
        }],
    };

    let yul = emit_yul_from_mir(&mir);
    assert!(yul.contains("object \"Vault\""));
    assert!(yul.contains("enterGuard()"));
    assert!(yul.contains("safeSub("));
    assert!(yul.contains("sstore(") && yul.contains(", arg_next_bal)"));
    assert!(yul.contains("log1(0, 0,"));
    assert!(yul.contains("if lt(calldatasize(), 68)"));
}

#[test]
fn keccak256_matches_ethereum_mainnet_selectors() {
    use zork_backend_evm::abi::function_selector;
    // Canonical ERC-20 function selectors verified on Ethereum mainnet
    assert_eq!(function_selector("transfer(address,uint256)"), 0xa9059cbb);
    assert_eq!(function_selector("balanceOf(address)"), 0x70a08231);
    assert_eq!(function_selector("approve(address,uint256)"), 0x095ea7b3);
}

#[test]
fn abi_maps_list_and_fixed_array() {
    use zork_backend_evm::abi::abi_type_name;
    assert_eq!(abi_type_name(&MirType::List(Box::new(MirType::Address))), "address[]");
    assert_eq!(
        abi_type_name(&MirType::Array { elem: Box::new(MirType::Uint(128)), len: 4 }),
        "uint128[4]"
    );
}
