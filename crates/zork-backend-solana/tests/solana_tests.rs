use zork_backend_solana::{emit_idl_json_from_mir, emit_llvm_ir_from_mir};
use zork_ir::mir::*;

#[test]
fn emits_solana_sbf_llvm_ir_and_idl_from_mir() {
    let mir = MirModule {
        name: "ProductionDao".into(),
        version: 1,
        events: vec![],
        init: None,
        functions: vec![MirFunction {
            name: "execute_proposal".into(),
            is_action: true,
            automated: false,
            automated_interval: None,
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

#[test]
fn emits_map_type_in_solana_idl() {
    let mir = MirModule {
        name: "DictStore".into(),
        version: 1,
        events: vec![],
        init: None,
        functions: vec![MirFunction {
            name: "set_balance".into(),
            is_action: true,
            automated: false,
            automated_interval: None,
            auth_check: Some(MirValue::Caller),
            params: vec![(
                "balances".into(),
                MirType::Map {
                    key: Box::new(MirType::Address),
                    value: Box::new(MirType::Uint(128)),
                },
                true,
            )],
            ret_ty: MirType::Unit,
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![],
                terminator: MirTerminator::Return(None),
            }],
        }],
    };
    let idl = emit_idl_json_from_mir(&mir);
    assert!(idl.contains("\"type\":\"map<pubkey,u128>\""));
}

#[test]
fn emits_sbf_rust_crate_with_init_defaults_dict_and_per_id_keys() {
    let mir = MirModule {
        name: "DictLedger".into(),
        version: 1,
        events: vec![],
        init: Some(MirFunction {
            name: "init".into(),
            is_action: false,
            automated: false,
            automated_interval: None,
            auth_check: None,
            params: vec![("cfg".into(), MirType::Record("Config".into()), true)],
            ret_ty: MirType::Unit,
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![
                    MirStmt::Assign {
                        target: MirValue::Field {
                            base: "cfg".into(),
                            field: "threshold".into(),
                        },
                        value: MirValue::Int("2".into()),
                    },
                    MirStmt::Assign {
                        target: MirValue::Field {
                            base: "cfg".into(),
                            field: "balances".into(),
                        },
                        value: MirValue::MapLiteral(vec![(
                            MirValue::Int("1".into()),
                            MirValue::Int("100".into()),
                        )]),
                    },
                ],
                terminator: MirTerminator::Return(None),
            }],
        }),
        functions: vec![MirFunction {
            name: "set_balance".into(),
            is_action: true,
            automated: false,
            automated_interval: None,
            auth_check: Some(MirValue::Caller),
            params: vec![
                ("cfg".into(), MirType::Record("Config".into()), true),
                ("user".into(), MirType::Uint(64), false),
                ("amount".into(), MirType::Uint(64), false),
            ],
            ret_ty: MirType::Unit,
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![
                    MirStmt::Assign {
                        target: MirValue::Index {
                            base: Box::new(MirValue::Field {
                                base: "cfg".into(),
                                field: "balances".into(),
                            }),
                            index: Box::new(MirValue::Local("user".into())),
                        },
                        value: MirValue::Local("amount".into()),
                    },
                    MirStmt::Emit {
                        event_name: "Updated".into(),
                        args: vec![],
                    },
                ],
                terminator: MirTerminator::Return(None),
            }],
        }],
    };

    let rs = zork_backend_solana::emit_sbf_rust_crate(&mir);
    assert!(rs.contains("SYSCALL_SOL_LOG: u64 = 0x2075_59bd"));
    assert!(rs.contains("SYSCALL_SOL_SET_RETURN_DATA: u64 = 0xa226_d3eb"));
    assert!(rs.contains("fn zork_init("));
    assert!(rs.contains("fn zork_action_0("));
    assert!(rs.contains("hash_combine_128("));
    assert!(rs.contains("sol_log_bytes(b\"Updated\")"));

    let idl = emit_idl_json_from_mir(&mir);
    assert!(idl.contains("\"name\":\"init\",\"discriminant\":1"));

    let ll = emit_llvm_ir_from_mir(&mir);
    assert!(ll.contains("%num_accounts = load i64, ptr %input"));
    assert!(ll.contains("%ixdata_ptr = getelementptr i8, ptr %input, i64 %ixdata_off"));
    assert!(ll.contains("%disc = load i8, ptr %ixdata_ptr, align 1"));
    assert!(ll.contains("dispatch_init:"));
}

#[test]
fn enforces_owner_and_field_auth_checks_after_binding_params() {
    let mir = MirModule {
        name: "AuthVault".into(),
        version: 1,
        events: vec![],
        init: None,
        functions: vec![
            MirFunction {
                name: "admin_only".into(),
                is_action: true,
                automated: false,
                automated_interval: None,
                auth_check: Some(MirValue::Owner),
                params: vec![("cfg".into(), MirType::Record("Config".into()), true)],
                ret_ty: MirType::Unit,
                blocks: vec![MirBlock {
                    id: 0,
                    stmts: vec![],
                    terminator: MirTerminator::Return(None),
                }],
            },
            MirFunction {
                name: "guardian_pause".into(),
                is_action: true,
                automated: false,
                automated_interval: None,
                auth_check: Some(MirValue::Field {
                    base: "cfg".into(),
                    field: "guardian".into(),
                }),
                params: vec![("cfg".into(), MirType::Record("Config".into()), true)],
                ret_ty: MirType::Unit,
                blocks: vec![MirBlock {
                    id: 0,
                    stmts: vec![],
                    terminator: MirTerminator::Return(None),
                }],
            },
        ],
    };

    let rs = zork_backend_solana::emit_sbf_rust_crate(&mir);
    assert!(rs.contains("if !has_signer || caller != kv_get(data, data_len, OWNER_KEY) { return 13; }"));
    let fn1_start = rs.find("unsafe fn zork_action_1(").expect("zork_action_1 missing");
    let fn1 = &rs[fn1_start..];
    let param_pos = fn1.find("let mut cfg: u128 = read_arg_u128(").expect("cfg param missing");
    let auth_pos = fn1.find("if caller != (kv_get(").expect("field auth check missing");
    assert!(param_pos < auth_pos, "params must be bound before field auth check");
}

#[test]
fn resource_mint_burn_transfer_share_record_amount_key() {
    let mir = MirModule {
        name: "TreasuryVault".into(),
        version: 1,
        events: vec![],
        init: None,
        functions: vec![
            MirFunction {
                name: "mint_v".into(),
                is_action: true,
                automated: false,
                automated_interval: None,
                auth_check: Some(MirValue::Owner),
                params: vec![
                    ("treasury".into(), MirType::Record("Vault".into()), true),
                    ("amt".into(), MirType::Uint(64), false),
                ],
                ret_ty: MirType::Unit,
                blocks: vec![MirBlock {
                    id: 0,
                    stmts: vec![MirStmt::Mint {
                        amount: MirValue::Local("amt".into()),
                        to: MirValue::Local("treasury".into()),
                    }],
                    terminator: MirTerminator::Return(None),
                }],
            },
            MirFunction {
                name: "burn_v".into(),
                is_action: true,
                automated: false,
                automated_interval: None,
                auth_check: Some(MirValue::Owner),
                params: vec![
                    ("src".into(), MirType::Record("Vault".into()), true),
                    ("dst".into(), MirType::Record("Vault".into()), true),
                    ("amt".into(), MirType::Uint(64), false),
                ],
                ret_ty: MirType::Unit,
                blocks: vec![MirBlock {
                    id: 0,
                    stmts: vec![
                        MirStmt::Require {
                            cond: MirValue::Binary {
                                op: MirBinOp::GtEq,
                                lhs: Box::new(MirValue::Field {
                                    base: "src".into(),
                                    field: "amount".into(),
                                }),
                                rhs: Box::new(MirValue::Local("amt".into())),
                            },
                            reason: None,
                        },
                        MirStmt::Burn {
                            amount: MirValue::Local("amt".into()),
                            from: MirValue::Local("src".into()),
                        },
                        MirStmt::Transfer {
                            amount: MirValue::Local("amt".into()),
                            from: MirValue::Local("src".into()),
                            to: MirValue::Local("dst".into()),
                        },
                    ],
                    terminator: MirTerminator::Return(None),
                }],
            },
        ],
    };

    let rs = zork_backend_solana::emit_sbf_rust_crate(&mir);
    // Extract the key prefix used in `requires src.amount >= amt`
    let req_marker = "kv_get(data, data_len, hash_combine_128(0x";
    let req_pos = rs.find(req_marker).expect("src.amount require missing");
    let key_hex = &rs[req_pos + req_marker.len()..req_pos + req_marker.len() + 32];

    // Mint, Burn, and Transfer must all use that exact same `Vault.amount` 128-bit key prefix
    assert!(
        rs.contains(&format!("let _tk = hash_combine_128(0x{key_hex}u128, treasury);")),
        "Mint must target Vault.amount key 0x{key_hex}:\n{rs}"
    );
    assert!(
        rs.contains(&format!("let _fk = hash_combine_128(0x{key_hex}u128, src);")),
        "Burn/Transfer from must target Vault.amount key 0x{key_hex}:\n{rs}"
    );
    assert!(
        rs.contains(&format!("let _tk = hash_combine_128(0x{key_hex}u128, dst);")),
        "Transfer to must target Vault.amount key 0x{key_hex}:\n{rs}"
    );
}

#[test]
fn preserves_u128_values_and_lowers_llvm_ir_bodies() {
    let big = "34028236692093846346337460743176821145"; // > u64::MAX
    let mir = MirModule {
        name: "BigLedger".into(),
        version: 1,
        events: vec![],
        init: Some(MirFunction {
            name: "init".into(),
            is_action: false,
            automated: false,
            automated_interval: None,
            auth_check: None,
            params: vec![("cfg".into(), MirType::Record("Config".into()), true)],
            ret_ty: MirType::Unit,
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![MirStmt::Assign {
                    target: MirValue::Field {
                        base: "cfg".into(),
                        field: "cap".into(),
                    },
                    value: MirValue::Int(big.into()),
                }],
                terminator: MirTerminator::Return(None),
            }],
        }),
        functions: vec![MirFunction {
            name: "credit".into(),
            is_action: true,
            automated: false,
            automated_interval: None,
            auth_check: Some(MirValue::Owner),
            params: vec![("vault".into(), MirType::Record("Vault".into()), true)],
            ret_ty: MirType::Unit,
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![
                    MirStmt::Mint {
                        amount: MirValue::Int(big.into()),
                        to: MirValue::Field {
                            base: "vault".into(),
                            field: "funds".into(),
                        },
                    },
                    MirStmt::Emit {
                        event_name: "Credited".into(),
                        args: vec![],
                    },
                ],
                terminator: MirTerminator::Return(None),
            }],
        }],
    };

    let rs = zork_backend_solana::emit_sbf_rust_crate(&mir);
    assert!(rs.contains("const KV_SLOT_BYTES: usize = 32;"));
    assert!(rs.contains(&format!("{big}u128")), "u128 literal must not truncate to u64:\n{rs}");
    assert!(rs.contains("read_arg_u128("));
    assert!(rs.contains("set_return_u128("));

    let ll = emit_llvm_ir_from_mir(&mir);
    assert!(ll.contains("call i64 @zork_kv_set("), "LLVM IR init/action must emit real KV stores:\n{ll}");
    assert!(ll.contains("@llvm.uadd.with.overflow.i128("), "LLVM IR mint must emit checked i128 add:\n{ll}");
    assert!(ll.contains("call void @sol_log_(ptr @.ev_0, i64 8)"), "LLVM IR emit must call sol_log_:\n{ll}");
    assert!(!ll.contains("; checked mint"), "LLVM IR must not leave comment placeholder for mint:\n{ll}");
}

#[test]
fn llvm_ir_combines_record_id_and_dict_index_keys() {
    let mir = MirModule {
        name: "KeyIso".into(),
        version: 1,
        events: vec![],
        init: None,
        functions: vec![MirFunction {
            name: "move_and_log".into(),
            is_action: true,
            automated: false,
            automated_interval: None,
            auth_check: Some(MirValue::Bool(true)),
            params: vec![
                ("src".into(), MirType::Record("Vault".into()), true),
                ("dst".into(), MirType::Record("Vault".into()), true),
                ("amt".into(), MirType::Uint(128), false),
                ("who".into(), MirType::Address, false),
            ],
            ret_ty: MirType::Unit,
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![
                    MirStmt::Transfer {
                        amount: MirValue::Local("amt".into()),
                        from: MirValue::Field {
                            base: "src".into(),
                            field: "shares".into(),
                        },
                        to: MirValue::Field {
                            base: "dst".into(),
                            field: "shares".into(),
                        },
                    },
                    MirStmt::Assign {
                        target: MirValue::Index {
                            base: Box::new(MirValue::Field {
                                base: "dst".into(),
                                field: "notes".into(),
                            }),
                            index: Box::new(MirValue::Local("who".into())),
                        },
                        value: MirValue::Local("amt".into()),
                    },
                ],
                terminator: MirTerminator::Return(None),
            }],
        }],
    };

    let ll = emit_llvm_ir_from_mir(&mir);
    assert!(
        ll.contains("define internal i128 @zork_hash_combine(i128 %seed, i128 %val)"),
        "missing self-contained zork_hash_combine definition:\n{ll}"
    );
    assert!(
        ll.contains("define internal i128 @zork_kv_get(ptr %data, i64 %data_len, i128 %key)"),
        "missing self-contained zork_kv_get definition:\n{ll}"
    );
    assert!(
        ll.contains("define internal i64 @zork_kv_set(ptr %data, i64 %data_len, i128 %key, i128 %val)"),
        "missing self-contained zork_kv_set definition:\n{ll}"
    );
    assert!(!ll.contains("declare i128 @zork_hash_combine"));
    assert!(!ll.contains("declare i128 @zork_kv_get"));
    assert!(!ll.contains("declare i64 @zork_kv_set"));
    assert!(
        ll.contains("%fkey_"),
        "record fields must combine field hash with record ID via @zork_hash_combine:\n{ll}"
    );
    assert!(
        ll.contains("%ikey_"),
        "dict/map index keys must combine base key with index via @zork_hash_combine:\n{ll}"
    );
    // Ensure transfer uses two distinct key SSA registers, not a single colliding constant
    let rc1_line = ll.lines().find(|l| l.contains("%rc1_")).expect("missing rc1 store");
    let rc2_line = ll.lines().find(|l| l.contains("%rc2_")).expect("missing rc2 store");
    assert_ne!(
        rc1_line.split(", i128 ").nth(1),
        rc2_line.split(", i128 ").nth(1),
        "transfer must not write both legs to the same key:\n{rc1_line}\n{rc2_line}"
    );
}
