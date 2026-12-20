use zork_backend_solana::{emit_idl_json_from_mir, emit_llvm_ir_from_mir};
use zork_ir::mir::*;

#[test]
fn emits_solana_sbf_llvm_ir_and_idl_from_mir() {
    let mir = MirModule {
        name: "ProductionDao".into(),
        version: 1,
        init: None,
        functions: vec![MirFunction {
            name: "execute_proposal".into(),
            is_action: true,
            automated: false,
            auth_check: Some(MirValue::Field {
                base: "config".into(),
                field: "governance".into(),
            }),
            params: vec![
                ("config".into(), MirType::Record("Config".into()), false),
                ("proposal".into(), MirType::Record("Proposal".into()), true),
            ],
            ret_ty: MirType::Unit,
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![],
                terminator: MirTerminator::Return(None),
            }],
        }],
    };

    let ll = emit_llvm_ir_from_mir(&mir);
    assert!(ll.contains("target triple = \"sbf-solana-solana\""));
    assert!(ll.contains("define i64 @entrypoint(ptr %input)"));
    assert!(ll.contains("icmp sge i64 %num_accounts, 2"));
    assert!(ll.contains("switch i8 %disc"));

    let idl = emit_idl_json_from_mir(&mir);
    assert!(idl.contains("\"target\":\"sbf-solana-solana\""));
    assert!(idl.contains("\"discriminant\":0"));
}
