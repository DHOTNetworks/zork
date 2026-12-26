use zork_backend_solana::{emit_idl_json_from_mir, emit_llvm_ir_from_mir};
use zork_ir::mir::*;

#[test]
fn emits_solana_sbf_llvm_ir_and_idl_from_mir() {
    let mir = MirModule {
        name: "ProductionDao".into(),
        version: 1,
        events: vec![],
        singleton_records: Default::default(),
        record_seeds: Default::default(),
        init: None,
        functions: vec![MirFunction {
            name: "execute_proposal".into(),
            is_action: true,
            is_payable: false,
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
        singleton_records: Default::default(),
        record_seeds: Default::default(),
        init: None,
        functions: vec![MirFunction {
            name: "set_balance".into(),
            is_action: true,
            is_payable: false,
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
        singleton_records: Default::default(),
        record_seeds: Default::default(),
        init: Some(MirFunction {
            name: "init".into(),
            is_action: false,
            is_payable: false,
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
            is_payable: false,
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
        singleton_records: Default::default(),
        record_seeds: Default::default(),
        init: None,
        functions: vec![
            MirFunction {
                name: "admin_only".into(),
                is_action: true,
            is_payable: false,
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
            is_payable: false,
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
    assert!(rs.contains("let _owner_pk = kv_get_pubkey(data, data_len, OWNER_KEY); if !has_signer || caller_pk.is_null() || !pubkey_eq(caller_pk, _owner_pk.as_ptr()) { return 13; }"));
    let fn1_start = rs.find("unsafe fn zork_action_1(").expect("zork_action_1 missing");
    let fn1 = &rs[fn1_start..];
    let param_pos = fn1.find("let mut cfg: u128 = read_arg_u128_at(ix_data, ix_len, 1);").expect("cfg param missing");
    let auth_pos = fn1.find("if caller != (kv_get(").expect("field auth check missing");
    assert!(param_pos < auth_pos, "params must be bound before field auth check");
}

#[test]
fn resource_mint_burn_transfer_share_record_amount_key() {
    let mir = MirModule {
        name: "TreasuryVault".into(),
        version: 1,
        events: vec![],
        singleton_records: Default::default(),
        record_seeds: Default::default(),
        init: None,
        functions: vec![
            MirFunction {
                name: "mint_v".into(),
                is_action: true,
            is_payable: false,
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
            is_payable: false,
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
        singleton_records: Default::default(),
        record_seeds: Default::default(),
        init: Some(MirFunction {
            name: "init".into(),
            is_action: false,
            is_payable: false,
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
            is_payable: false,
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
        singleton_records: Default::default(),
        record_seeds: Default::default(),
        init: None,
        functions: vec![MirFunction {
            name: "move_and_log".into(),
            is_action: true,
            is_payable: false,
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
    assert!(
        ll.contains("%tr_same_") && ll.contains("icmp eq i128"),
        "LLVM IR transfer must guard against self-transfer (fk == tk):\n{ll}"
    );
}

#[test]
fn llvm_ir_lowers_view_return_data_and_multiblock_cfg() {
    let mir = MirModule {
        name: "ViewCfg".into(),
        version: 1,
        events: vec![],
        singleton_records: Default::default(),
        record_seeds: Default::default(),
        init: None,
        functions: vec![
            MirFunction {
                name: "get_total".into(),
                is_action: false,
            is_payable: false,
                automated: false,
                automated_interval: None,
                auth_check: None,
                params: vec![("cfg".into(), MirType::Record("Config".into()), false)],
                ret_ty: MirType::Uint(128),
                blocks: vec![MirBlock {
                    id: 0,
                    stmts: vec![],
                    terminator: MirTerminator::Return(Some(MirValue::Field {
                        base: "cfg".into(),
                        field: "total".into(),
                    })),
                }],
            },
            MirFunction {
                name: "branching_check".into(),
                is_action: true,
            is_payable: false,
                automated: false,
                automated_interval: None,
                auth_check: None,
                params: vec![("flag".into(), MirType::Bool, false)],
                ret_ty: MirType::Unit,
                blocks: vec![
                    MirBlock {
                        id: 0,
                        stmts: vec![],
                        terminator: MirTerminator::Branch {
                            cond: MirValue::Local("flag".into()),
                            then_bb: 1,
                            else_bb: 2,
                        },
                    },
                    MirBlock {
                        id: 1,
                        stmts: vec![],
                        terminator: MirTerminator::Return(None),
                    },
                    MirBlock {
                        id: 2,
                        stmts: vec![],
                        terminator: MirTerminator::Revert("bad flag".into()),
                    },
                ],
            },
        ],
    };

    let ll = emit_llvm_ir_from_mir(&mir);
    let view_start = ll.find("define i64 @zork_viewcfg_get_total(").expect("get_total missing");
    let view_end = ll[view_start..].find("}\n").unwrap() + view_start;
    let view_fn = &ll[view_start..view_end];
    assert!(
        view_fn.contains("call i128 @zork_kv_get("),
        "view function must read state from KV store:\n{view_fn}"
    );
    assert!(
        view_fn.contains("call void @sol_set_return_data(ptr %ret_slot_"),
        "view function must call sol_set_return_data:\n{view_fn}"
    );
    assert!(
        view_fn.contains(", i64 16)"),
        "view function must return 16-byte u128 via sol_set_return_data:\n{view_fn}"
    );

    let br_start = ll.find("define i64 @zork_viewcfg_branching_check(").expect("branching_check missing");
    let br_end = ll[br_start..].find("}\n").unwrap() + br_start;
    let br_fn = &ll[br_start..br_end];
    assert!(br_fn.contains("br i1 %br_cond_") && br_fn.contains("label %bb_1, label %bb_2"), "{br_fn}");
    assert!(br_fn.contains("bb_1:") && br_fn.contains("bb_2:"), "{br_fn}");
    assert!(br_fn.contains("ret i64 12"), "Revert terminator must return 12:\n{br_fn}");

    // Verify parameter decoding and bounds check in LLVM IR
    assert!(
        view_fn.contains("icmp sge i64 %ix_len, 17") && view_fn.contains("ret i64 9"),
        "view function must bounds-check ix_len for 1 param:\n{view_fn}"
    );
    assert!(
        view_fn.contains("getelementptr i8, ptr %ix_data, i64 1")
            && view_fn.contains("load i128, ptr %arg_ptr_"),
        "view function must decode param 0 from ix_data[1..]:\n{view_fn}"
    );

    // Verify entrypoint passes account 0 data buffer (offset 96) and data_len (offset 88)
    let ep_start = ll.find("define i64 @entrypoint(").expect("entrypoint missing");
    let ep_fn = &ll[ep_start..];
    assert!(
        ep_fn.contains("getelementptr i8, ptr %input, i64 88")
            && ep_fn.contains("getelementptr i8, ptr %input, i64 96")
            && ep_fn.contains("ptr %acct0_data, i64 %acct0_dlen, ptr %ixdata_ptr, i64 %ixlen"),
        "entrypoint must pass account 0 data buffer and ix_data separately:\n{ep_fn}"
    );
}

fn build_full_parity_mir() -> MirModule {
    MirModule {
        name: "FullParity".into(),
        version: 1,
        events: vec![],
        singleton_records: Default::default(),
        record_seeds: Default::default(),
        init: Some(MirFunction {
            name: "init".into(),
            is_action: false,
            is_payable: false,
            automated: false,
            automated_interval: None,
            auth_check: None,
            params: vec![
                ("cfg".into(), MirType::Record("Config".into()), true),
                ("guardian".into(), MirType::Address, false),
                ("start_bal".into(), MirType::Uint(64), false),
            ],
            ret_ty: MirType::Unit,
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![
                    MirStmt::Assign {
                        target: MirValue::Field {
                            base: "cfg".into(),
                            field: "guardian".into(),
                        },
                        value: MirValue::Local("guardian".into()),
                    },
                    MirStmt::CheckedBinOp {
                        dst: "init_sum".into(),
                        op: MirBinOp::Add,
                        lhs: MirValue::Local("start_bal".into()),
                        rhs: MirValue::Int("10".into()),
                        ty: MirType::Uint(64),
                    },
                    MirStmt::Assign {
                        target: MirValue::Field {
                            base: "cfg".into(),
                            field: "initial".into(),
                        },
                        value: MirValue::Local("init_sum".into()),
                    },
                ],
                terminator: MirTerminator::Return(None),
            }],
        }),
        functions: vec![
            // 0: only_owner(cfg)
            MirFunction {
                name: "only_owner".into(),
                is_action: true,
            is_payable: false,
                automated: false,
                automated_interval: None,
                auth_check: Some(MirValue::Owner),
                params: vec![("cfg".into(), MirType::Record("Config".into()), true)],
                ret_ty: MirType::Unit,
                blocks: vec![MirBlock {
                    id: 0,
                    stmts: vec![MirStmt::Emit {
                        event_name: "OwnerOk".into(),
                        args: vec![],
                    }],
                    terminator: MirTerminator::Return(None),
                }],
            },
            // 1: multi_signer_act(cfg) by cfg.guardian
            MirFunction {
                name: "multi_signer_act".into(),
                is_action: true,
            is_payable: false,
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
            // 2: typed_math(cfg, flag, small_u, small_s, a, b) -> u128
            MirFunction {
                name: "typed_math".into(),
                is_action: true,
            is_payable: false,
                automated: false,
                automated_interval: None,
                auth_check: Some(MirValue::Caller),
                params: vec![
                    ("cfg".into(), MirType::Record("Config".into()), true),
                    ("flag".into(), MirType::Bool, false),
                    ("small_u".into(), MirType::Uint(8), false),
                    ("small_s".into(), MirType::Int(8), false),
                    ("a".into(), MirType::Uint(128), false),
                    ("b".into(), MirType::Uint(128), false),
                ],
                ret_ty: MirType::Uint(128),
                blocks: vec![MirBlock {
                    id: 0,
                    stmts: vec![
                        MirStmt::CheckedBinOp {
                            dst: "u_inc".into(),
                            op: MirBinOp::Add,
                            lhs: MirValue::Local("small_u".into()),
                            rhs: MirValue::Int("1".into()),
                            ty: MirType::Uint(8),
                        },
                        MirStmt::CheckedBinOp {
                            dst: "s_div".into(),
                            op: MirBinOp::Div,
                            lhs: MirValue::Local("small_s".into()),
                            rhs: MirValue::Int("-1".into()),
                            ty: MirType::Int(8),
                        },
                        MirStmt::CheckedBinOp {
                            dst: "s_neg".into(),
                            op: MirBinOp::Lt,
                            lhs: MirValue::Local("small_s".into()),
                            rhs: MirValue::Int("0".into()),
                            ty: MirType::Bool,
                        },
                        MirStmt::Require {
                            cond: MirValue::Local("s_neg".into()),
                            reason: None,
                        },
                        MirStmt::CheckedBinOp {
                            dst: "prod".into(),
                            op: MirBinOp::Mul,
                            lhs: MirValue::Local("a".into()),
                            rhs: MirValue::Local("b".into()),
                            ty: MirType::Uint(128),
                        },
                        MirStmt::Assign {
                            target: MirValue::Field {
                                base: "cfg".into(),
                                field: "last_sdiv".into(),
                            },
                            value: MirValue::Local("s_div".into()),
                        },
                    ],
                    terminator: MirTerminator::Return(Some(MirValue::Binary {
                        op: MirBinOp::Div,
                        lhs: Box::new(MirValue::Local("a".into())),
                        rhs: Box::new(MirValue::Local("b".into())),
                    })),
                }],
            },
            // 3: mint_small(vault, amt)
            MirFunction {
                name: "mint_small".into(),
                is_action: true,
            is_payable: false,
                automated: false,
                automated_interval: None,
                auth_check: Some(MirValue::Caller),
                params: vec![
                    ("vault".into(), MirType::Record("SmallVault".into()), true),
                    ("amt".into(), MirType::Uint(64), false),
                ],
                ret_ty: MirType::Unit,
                blocks: vec![MirBlock {
                    id: 0,
                    stmts: vec![MirStmt::Mint {
                        amount: MirValue::Local("amt".into()),
                        to: MirValue::Field {
                            base: "vault".into(),
                            field: "balance".into(),
                        },
                    }],
                    terminator: MirTerminator::Return(None),
                }],
            },
            // 4: auto_tick(sub, iv)
            MirFunction {
                name: "auto_tick".into(),
                is_action: true,
            is_payable: false,
                automated: true,
                automated_interval: Some(MirValue::Int("60".into())),
                auth_check: Some(MirValue::Bool(true)),
                params: vec![("sub".into(), MirType::Record("Sub".into()), true)],
                ret_ty: MirType::Uint(128),
                blocks: vec![MirBlock {
                    id: 0,
                    stmts: vec![MirStmt::Assign {
                        target: MirValue::Field {
                            base: "sub".into(),
                            field: "last_ts".into(),
                        },
                        value: MirValue::Local("timestamp".into()),
                    }],
                    terminator: MirTerminator::Return(Some(MirValue::Local("timestamp".into()))),
                }],
            },
            // 5: destroy_ticket(t)
            MirFunction {
                name: "destroy_ticket".into(),
                is_action: true,
            is_payable: false,
                automated: false,
                automated_interval: None,
                auth_check: Some(MirValue::Caller),
                params: vec![("t".into(), MirType::Record("Ticket".into()), true)],
                ret_ty: MirType::Unit,
                blocks: vec![MirBlock {
                    id: 0,
                    stmts: vec![MirStmt::Destroy {
                        target: MirValue::Local("t".into()),
                    }],
                    terminator: MirTerminator::Return(None),
                }],
            },
            // 6: use_ticket(t) -> u128
            MirFunction {
                name: "use_ticket".into(),
                is_action: false,
            is_payable: false,
                automated: false,
                automated_interval: None,
                auth_check: None,
                params: vec![("t".into(), MirType::Record("Ticket".into()), false)],
                ret_ty: MirType::Uint(128),
                blocks: vec![MirBlock {
                    id: 0,
                    stmts: vec![],
                    terminator: MirTerminator::Return(Some(MirValue::Field {
                        base: "t".into(),
                        field: "id".into(),
                    })),
                }],
            },
            // 7: get_cfg_initial(cfg) -> u128 (readonly view)
            MirFunction {
                name: "get_cfg_initial".into(),
                is_action: false,
            is_payable: false,
                automated: false,
                automated_interval: None,
                auth_check: None,
                params: vec![("cfg".into(), MirType::Record("Config".into()), false)],
                ret_ty: MirType::Uint(128),
                blocks: vec![MirBlock {
                    id: 0,
                    stmts: vec![],
                    terminator: MirTerminator::Return(Some(MirValue::Field {
                        base: "cfg".into(),
                        field: "initial".into(),
                    })),
                }],
            },
        ],
    }
}

#[test]
fn llvm_ir_has_nounwind_self_contained_helpers_and_links_sbf_so() {
    let mir = build_full_parity_mir();
    let ll = emit_llvm_ir_from_mir(&mir);

    // Every `define`d function must have `nounwind`
    for line in ll.lines().filter(|l| l.starts_with("define ")) {
        assert!(line.contains("nounwind"), "missing nounwind on define: {line}");
    }

    // Zero raw compiler-rt libcall instructions or legacy mismatched keys
    assert!(!ll.contains("udiv i128"), "raw udiv i128 must not appear:\n{ll}");
    assert!(!ll.contains("urem i128"), "raw urem i128 must not appear:\n{ll}");
    assert!(!ll.contains("sdiv i128"), "raw sdiv i128 must not appear:\n{ll}");
    assert!(!ll.contains("srem i128"), "raw srem i128 must not appear:\n{ll}");
    assert!(!ll.contains("mul i128"), "raw mul i128 must not appear:\n{ll}");
    assert!(!ll.contains("llvm.umul.with.overflow.i128"));
    assert!(!ll.contains("llvm.smul.with.overflow.i128"));
    assert!(!ll.contains("ZORKOWNS"));
    assert!(!ll.contains("ZORKCALLER"));

    assert!(ll.contains("define internal i128 @zork_udiv_i128("));
    assert!(ll.contains("define internal i128 @zork_urem_i128("));
    assert!(ll.contains("define internal { i128, i1 } @zork_umul_ov_i128("));
    assert!(ll.contains("define internal i128 @zork_sdiv_i128("));
    assert!(ll.contains("define internal i128 @zork_srem_i128("));
    assert!(ll.contains("define internal { i128, i1 } @zork_smul_ov_i128("));
    assert!(ll.contains("define internal i128 @zork_hash_pubkey("));
    assert!(ll.contains("define internal i1 @zork_is_signer_pubkey("));
    assert!(ll.contains("define internal i128 @zork_get_clock_timestamp("));

    let rs = zork_backend_solana::emit_sbf_rust_crate(&mir);
    let tmp = std::env::temp_dir().join(format!("zork_solana_sbf_link_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    let ll_path = tmp.join("full_parity.ll");
    let rs_path = tmp.join("full_parity.rs");
    std::fs::write(&ll_path, &ll).unwrap();
    std::fs::write(&rs_path, &rs).unwrap();

    // Typecheck emitted SBF Rust crate
    let rustc_out = std::process::Command::new("rustc")
        .args(["--edition", "2021", "--crate-type", "lib", "--out-dir"])
        .arg(&tmp)
        .arg(&rs_path)
        .output()
        .expect("rustc must run");
    assert!(
        rustc_out.status.success(),
        "rustc failed on emitted .rs:\n{}",
        String::from_utf8_lossy(&rustc_out.stderr)
    );

    // Validate with LLVM 20 llvm-as if installed
    let llvm_as = std::path::Path::new("/opt/homebrew/opt/llvm@20/bin/llvm-as");
    if llvm_as.exists() {
        let bc_path = tmp.join("full_parity.bc");
        let as_out = std::process::Command::new(llvm_as)
            .arg(&ll_path)
            .arg("-o")
            .arg(&bc_path)
            .output()
            .unwrap();
        assert!(
            as_out.status.success(),
            "llvm-as failed:\n{}",
            String::from_utf8_lossy(&as_out.stderr)
        );
    }

    // Compile and link actual SBF .so using Solana platform-tools llc + ld.lld if installed
    let home = std::env::var("HOME").unwrap_or_default();
    let sbf_bin = std::path::PathBuf::from(&home).join(".cache/solana/v1.57/platform-tools/llvm/bin");
    let llc = sbf_bin.join("llc");
    let lld = sbf_bin.join("ld.lld");
    if llc.exists() && lld.exists() {
        let obj_path = tmp.join("full_parity.o");
        let so_path = tmp.join("full_parity.so");
        let llc_out = std::process::Command::new(&llc)
            .args(["-march=sbf", "-O2", "-filetype=obj"])
            .arg(&ll_path)
            .arg("-o")
            .arg(&obj_path)
            .output()
            .unwrap();
        assert!(
            llc_out.status.success(),
            "llc -march=sbf failed:\n{}",
            String::from_utf8_lossy(&llc_out.stderr)
        );

        let lld_out = std::process::Command::new(&lld)
            .args(["-z", "notext", "-shared", "-Bsymbolic", "-e", "entrypoint"])
            .arg(&obj_path)
            .arg("-o")
            .arg(&so_path)
            .output()
            .unwrap();
        assert!(
            lld_out.status.success(),
            "ld.lld failed:\n{}",
            String::from_utf8_lossy(&lld_out.stderr)
        );

        let llvm_nm = std::path::Path::new("/opt/homebrew/opt/llvm@20/bin/llvm-nm");
        if llvm_nm.exists() {
            let nm_out = std::process::Command::new(llvm_nm)
                .args(["-u"])
                .arg(&so_path)
                .output()
                .unwrap();
            assert!(nm_out.status.success());
            let syms = String::from_utf8_lossy(&nm_out.stdout);
            for line in syms.lines() {
                let sym = line.trim().trim_start_matches("U ").trim();
                assert!(
                    matches!(
                        sym,
                        "abort"
                            | "sol_log_"
                            | "sol_set_return_data"
                            | "sol_get_clock_sysvar"
                            | "sol_invoke_signed_c"
                            | "sol_create_program_address"
                            | "sol_try_find_program_address"
                            | "sol_sha256"
                    ),
                    "unexpected undefined symbol in SBF .so: {sym}\nfull nm:\n{syms}"
                );
            }
        }
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn llvm_ir_native_execution_parity_and_adversarial_errors() {
    let clang = std::path::Path::new("/opt/homebrew/opt/llvm@20/bin/clang");
    if !clang.exists() {
        return;
    }

    let mir = build_full_parity_mir();
    let ll = emit_llvm_ir_from_mir(&mir);

    let tmp = std::env::temp_dir().join(format!("zork_solana_native_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    let ll_path = tmp.join("parity.ll");
    let c_path = tmp.join("harness.c");
    let bin_path = tmp.join("harness");
    std::fs::write(&ll_path, &ll).unwrap();

    let c_harness = r#"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern uint64_t entrypoint(uint8_t *input);

static int64_t g_clock_ts = 1000;
static uint8_t g_ret_data[64];
static uint64_t g_ret_len = 0;

void sol_log_(const uint8_t *ptr, uint64_t len) {
    (void)ptr; (void)len;
}

void sol_set_return_data(const uint8_t *ptr, uint64_t len) {
    g_ret_len = len < 64 ? len : 64;
    if (ptr && g_ret_len > 0) memcpy(g_ret_data, ptr, g_ret_len);
}

uint64_t sol_get_clock_sysvar(uint8_t *buf) {
    memset(buf, 0, 40);
    memcpy(buf + 32, &g_clock_ts, sizeof(int64_t));
    return 0;
}

typedef struct {
    uint8_t is_signer;
    uint8_t is_writable;
    uint8_t key[32];
    uint8_t owner[32];
    uint8_t *data;
    uint64_t data_len;
} AcctSpec;

static __uint128_t ref_hash_pubkey(const uint8_t *ptr) {
    uint64_t lo = 0xcbf29ce484222325ULL;
    uint64_t hi = 0x84222325cbf29ce4ULL;
    for (int i = 0; i < 32; i++) {
        uint64_t b = ptr[i];
        lo ^= b;
        lo *= 0x100000001b3ULL;
        hi ^= b + 0x9e3779b97f4a7c15ULL;
        hi = ((hi << 13) | (hi >> 51)) * 0xbf58476d1ce4e5b9ULL;
    }
    hi ^= (lo >> 17) | (lo << 47);
    hi *= 0x94d049bb133111ebULL;
    return (((__uint128_t)hi << 64) | (__uint128_t)lo) | 1;
}

static size_t build_input(
    uint8_t *buf,
    uint64_t num_accts,
    const AcctSpec *accts,
    const uint8_t *ix,
    uint64_t ix_len,
    const uint8_t *prog_id,
    int force_acct0_dup
) {
    size_t off = 0;
    memcpy(buf + off, &num_accts, 8);
    off += 8;
    for (uint64_t i = 0; i < num_accts; i++) {
        if (i == 0 && force_acct0_dup) {
            buf[off] = 0;
            off += 8;
            continue;
        }
        buf[off + 0] = 0xff;
        buf[off + 1] = accts[i].is_signer;
        buf[off + 2] = accts[i].is_writable;
        buf[off + 3] = 0;
        memset(buf + off + 4, 0, 4);
        memcpy(buf + off + 8, accts[i].key, 32);
        memcpy(buf + off + 40, accts[i].owner, 32);
        memset(buf + off + 72, 0, 8); // lamports
        memcpy(buf + off + 80, &accts[i].data_len, 8);
        off += 88;
        if (accts[i].data_len > 0 && accts[i].data) {
            memcpy(buf + off, accts[i].data, accts[i].data_len);
        } else if (accts[i].data_len > 0) {
            memset(buf + off, 0, accts[i].data_len);
        }
        off += accts[i].data_len;
        memset(buf + off, 0, 10240);
        off += 10240;
        size_t rem = off % 8;
        if (rem != 0) off += 8 - rem;
        memset(buf + off, 0, 8); // rent_epoch
        off += 8;
    }
    memcpy(buf + off, &ix_len, 8);
    off += 8;
    if (ix_len > 0 && ix) {
        memcpy(buf + off, ix, ix_len);
    }
    off += ix_len;
    memcpy(buf + off, prog_id, 32);
    off += 32;
    return off;
}

static void write_u128_arg(uint8_t *ix, int idx, __uint128_t val) {
    memcpy(ix + 1 + idx * 16, &val, 16);
}

static __uint128_t read_ret_u128(void) {
    __uint128_t v = 0;
    memcpy(&v, g_ret_data, 16);
    return v;
}

static uint64_t run_call(
    uint8_t *state_buf,
    uint64_t state_len,
    uint64_t num_accts,
    AcctSpec *accts,
    const uint8_t *ix,
    uint64_t ix_len,
    const uint8_t *prog_id,
    int force_acct0_dup
) {
    static uint8_t input_buf[131072];
    memset(input_buf, 0, sizeof(input_buf));
    accts[0].data = state_buf;
    accts[0].data_len = state_len;
    build_input(input_buf, num_accts, accts, ix, ix_len, prog_id, force_acct0_dup);
    g_ret_len = 0;
    memset(g_ret_data, 0, sizeof(g_ret_data));
    uint64_t rc = entrypoint(input_buf);
    if (state_len > 0) {
        memcpy(state_buf, input_buf + 96, state_len);
    }
    return rc;
}

#define CHECK(cond, msg) do { \
    if (!(cond)) { fprintf(stderr, "FAIL: %s (line %d)\n", msg, __LINE__); return 1; } \
} while(0)

int main(void) {
    uint8_t prog_id[32];
    uint8_t wrong_owner[32];
    uint8_t owner_pk[32];
    uint8_t other_pk[32];
    uint8_t guardian_pk[32];
    for (int i = 0; i < 32; i++) {
        prog_id[i] = (uint8_t)(0xA0 + i);
        wrong_owner[i] = (uint8_t)(0xB0 + i);
        owner_pk[i] = (uint8_t)(0x10 + i);
        other_pk[i] = (uint8_t)(0x20 + i);
        guardian_pk[i] = (uint8_t)(0x30 + i);
    }
    __uint128_t guardian_hash = ref_hash_pubkey(guardian_pk);

    uint8_t state[4096];
    memset(state, 0, sizeof(state));

    AcctSpec accts[3];
    memset(accts, 0, sizeof(accts));
    accts[0].is_signer = 0;
    accts[0].is_writable = 1;
    memcpy(accts[0].key, prog_id, 32);
    memcpy(accts[0].owner, prog_id, 32);

    accts[1].is_signer = 1;
    accts[1].is_writable = 0;
    memcpy(accts[1].key, owner_pk, 32);
    memcpy(accts[1].owner, prog_id, 32);

    accts[2].is_signer = 1;
    accts[2].is_writable = 0;
    memcpy(accts[2].key, guardian_pk, 32);
    memcpy(accts[2].owner, prog_id, 32);

    // 1. Null input -> 1
    CHECK(entrypoint(NULL) == 1, "null input -> 1");

    // 2. Zero accounts -> 2
    uint8_t zero_buf[64] = {0};
    CHECK(entrypoint(zero_buf) == 2, "zero accounts -> 2");

    // 3. Dup account 0 -> 2
    uint8_t ix_ping[1] = {0};
    CHECK(run_call(state, sizeof(state), 2, accts, ix_ping, 1, prog_id, 1) == 2, "dup acct0 -> 2");

    // 4. Empty ix_data -> 3
    CHECK(run_call(state, sizeof(state), 2, accts, ix_ping, 0, prog_id, 0) == 3, "empty ix -> 3");

    // 5. Wrong state account owner -> 8
    memcpy(accts[0].owner, wrong_owner, 32);
    CHECK(run_call(state, sizeof(state), 2, accts, ix_ping, 1, prog_id, 0) == 8, "wrong owner -> 8");
    memcpy(accts[0].owner, prog_id, 32);

    // 6. Uninitialized action call -> 18
    uint8_t ix_act0[1 + 16] = {0};
    write_u128_arg(ix_act0, 0, 1);
    CHECK(run_call(state, sizeof(state), 2, accts, ix_act0, sizeof(ix_act0), prog_id, 0) == 18, "uninitialized -> 18");

    // 7. Init readonly account 0 -> 7 (wire ABI: cfg[16], guardian[32], initial[16])
    uint8_t ix_init[1 + 16 + 32 + 16];
    memset(ix_init, 0, sizeof(ix_init));
    ix_init[0] = 8; // init discriminant
    write_u128_arg(ix_init, 0, 1);
    memcpy(ix_init + 1 + 16, guardian_pk, 32);
    {
        __uint128_t init_v = 5;
        memcpy(ix_init + 1 + 16 + 32, &init_v, 16);
    }
    accts[0].is_writable = 0;
    CHECK(run_call(state, sizeof(state), 2, accts, ix_init, sizeof(ix_init), prog_id, 0) == 7, "readonly init -> 7");
    accts[0].is_writable = 1;

    // 8. Init without signer -> 13
    accts[1].is_signer = 0;
    CHECK(run_call(state, sizeof(state), 2, accts, ix_init, sizeof(ix_init), prog_id, 0) == 13, "init no signer -> 13");
    accts[1].is_signer = 1;

    // 9. Init with zero Address -> 17
    memset(ix_init + 1 + 16, 0, 32);
    CHECK(run_call(state, sizeof(state), 2, accts, ix_init, sizeof(ix_init), prog_id, 0) == 17, "init zero addr -> 17");
    memcpy(ix_init + 1 + 16, guardian_pk, 32);

    // 10. Valid init -> 0, and readonly view get_cfg_initial -> 15
    CHECK(run_call(state, sizeof(state), 2, accts, ix_init, sizeof(ix_init), prog_id, 0) == 0, "valid init -> 0");
    uint8_t ix_view[1 + 16] = {7};
    write_u128_arg(ix_view, 0, 1);
    accts[0].is_writable = 0;
    accts[1].is_signer = 0;
    CHECK(run_call(state, sizeof(state), 1, accts, ix_view, sizeof(ix_view), prog_id, 0) == 0, "readonly view -> 0");
    CHECK(read_ret_u128() == 15, "view initial == 5 + 10");
    accts[0].is_writable = 1;
    accts[1].is_signer = 1;

    // 11. Double init -> 5
    CHECK(run_call(state, sizeof(state), 2, accts, ix_init, sizeof(ix_init), prog_id, 0) == 5, "double init -> 5");

    // 12. Invalid discriminant -> 15
    uint8_t ix_bad_disc[1] = {99};
    CHECK(run_call(state, sizeof(state), 2, accts, ix_bad_disc, 1, prog_id, 0) == 15, "bad disc -> 15");

    // 13. Readonly account 0 on action -> 7
    accts[0].is_writable = 0;
    CHECK(run_call(state, sizeof(state), 2, accts, ix_act0, sizeof(ix_act0), prog_id, 0) == 7, "readonly action -> 7");
    accts[0].is_writable = 1;

    // 14. Owner auth: non-owner -> 13, owner -> 0
    memcpy(accts[1].key, other_pk, 32);
    CHECK(run_call(state, sizeof(state), 2, accts, ix_act0, sizeof(ix_act0), prog_id, 0) == 13, "non-owner -> 13");
    memcpy(accts[1].key, owner_pk, 32);
    CHECK(run_call(state, sizeof(state), 2, accts, ix_act0, sizeof(ix_act0), prog_id, 0) == 0, "owner -> 0");

    // 15. Multi-signer auth: guardian is acct 2 (not acct 1!)
    uint8_t ix_act1[1 + 16] = {1};
    write_u128_arg(ix_act1, 0, 1);
    accts[2].is_signer = 0;
    CHECK(run_call(state, sizeof(state), 3, accts, ix_act1, sizeof(ix_act1), prog_id, 0) == 13, "missing guardian signer -> 13");
    accts[2].is_signer = 1;
    CHECK(run_call(state, sizeof(state), 3, accts, ix_act1, sizeof(ix_act1), prog_id, 0) == 0, "multi-signer guardian -> 0");

    // 16-24. typed_math tests
    uint8_t ix_math[1 + 6 * 16];
    memset(ix_math, 0, sizeof(ix_math));
    ix_math[0] = 2;
    // Truncated ix_data -> 9
    CHECK(run_call(state, sizeof(state), 2, accts, ix_math, 1 + 16, prog_id, 0) == 9, "truncated ix -> 9");
    // Bad Bool (2) -> 9
    write_u128_arg(ix_math, 0, 1);
    write_u128_arg(ix_math, 1, 2);
    write_u128_arg(ix_math, 2, 1);
    write_u128_arg(ix_math, 3, (__uint128_t)(__int128_t)(-5));
    write_u128_arg(ix_math, 4, 10);
    write_u128_arg(ix_math, 5, 2);
    CHECK(run_call(state, sizeof(state), 2, accts, ix_math, sizeof(ix_math), prog_id, 0) == 9, "bad bool -> 9");
    // Bad u8 (256) -> 9
    write_u128_arg(ix_math, 1, 1);
    write_u128_arg(ix_math, 2, 256);
    CHECK(run_call(state, sizeof(state), 2, accts, ix_math, sizeof(ix_math), prog_id, 0) == 9, "bad u8 -> 9");
    // Bad i8 (-129) -> 9
    write_u128_arg(ix_math, 2, 1);
    write_u128_arg(ix_math, 3, (__uint128_t)(__int128_t)(-129));
    CHECK(run_call(state, sizeof(state), 2, accts, ix_math, sizeof(ix_math), prog_id, 0) == 9, "bad i8 -> 9");
    // u8 CheckedBinOp overflow (255 + 1) -> 11
    write_u128_arg(ix_math, 2, 255);
    write_u128_arg(ix_math, 3, (__uint128_t)(__int128_t)(-5));
    CHECK(run_call(state, sizeof(state), 2, accts, ix_math, sizeof(ix_math), prog_id, 0) == 11, "u8 add ov -> 11");
    // i8 CheckedBinOp div overflow (-128 / -1 = 128) -> 11
    write_u128_arg(ix_math, 2, 1);
    write_u128_arg(ix_math, 3, (__uint128_t)(__int128_t)(-128));
    CHECK(run_call(state, sizeof(state), 2, accts, ix_math, sizeof(ix_math), prog_id, 0) == 11, "i8 div ov -> 11");
    // u128 mul overflow -> 11
    write_u128_arg(ix_math, 3, (__uint128_t)(__int128_t)(-5));
    write_u128_arg(ix_math, 4, ((__uint128_t)1 << 100));
    write_u128_arg(ix_math, 5, ((__uint128_t)1 << 40));
    CHECK(run_call(state, sizeof(state), 2, accts, ix_math, sizeof(ix_math), prog_id, 0) == 11, "u128 mul ov -> 11");
    // MirValue::Binary Div by 0 -> 6
    write_u128_arg(ix_math, 4, 100);
    write_u128_arg(ix_math, 5, 0);
    CHECK(run_call(state, sizeof(state), 2, accts, ix_math, sizeof(ix_math), prog_id, 0) == 6, "div0 -> 6");
    // Valid 128-bit div + signed i8 (-5 < 0)
    __uint128_t big_a = ((__uint128_t)0x123456789abcdef0ULL << 64) | 0xfedcba9876543210ULL;
    __uint128_t big_b = 7;
    write_u128_arg(ix_math, 4, big_a);
    write_u128_arg(ix_math, 5, big_b);
    CHECK(run_call(state, sizeof(state), 2, accts, ix_math, sizeof(ix_math), prog_id, 0) == 0, "valid 128-bit math -> 0");
    CHECK(read_ret_u128() == (big_a / big_b), "128-bit udiv result exact");

    // 25. mint_small u64 overflow -> 11
    uint8_t ix_mint[1 + 2 * 16] = {3};
    write_u128_arg(ix_mint, 0, 1);
    write_u128_arg(ix_mint, 1, UINT64_MAX);
    CHECK(run_call(state, sizeof(state), 2, accts, ix_mint, sizeof(ix_mint), prog_id, 0) == 0, "mint u64 max -> 0");
    write_u128_arg(ix_mint, 1, 1);
    CHECK(run_call(state, sizeof(state), 2, accts, ix_mint, sizeof(ix_mint), prog_id, 0) == 11, "mint u64 ov -> 11");

    // 26. automated clock sysvar guard
    uint8_t ix_auto[1 + 16] = {4};
    write_u128_arg(ix_auto, 0, 1);
    g_clock_ts = 1000;
    CHECK(run_call(state, sizeof(state), 2, accts, ix_auto, sizeof(ix_auto), prog_id, 0) == 0, "auto 1st -> 0");
    CHECK(read_ret_u128() == 1000, "timestamp == 1000");
    g_clock_ts = 1059;
    CHECK(run_call(state, sizeof(state), 2, accts, ix_auto, sizeof(ix_auto), prog_id, 0) == 16, "auto early -> 16");
    g_clock_ts = 1060;
    CHECK(run_call(state, sizeof(state), 2, accts, ix_auto, sizeof(ix_auto), prog_id, 0) == 0, "auto elapsed -> 0");

    // 27. Destroy parity + double-destroy + no cross-type collision
    uint8_t ix_dest[1 + 16] = {5};
    write_u128_arg(ix_dest, 0, 1);
    uint8_t ix_use[1 + 16] = {6};
    write_u128_arg(ix_use, 0, 1);
    CHECK(run_call(state, sizeof(state), 2, accts, ix_use, sizeof(ix_use), prog_id, 0) == 0, "use ticket before destroy -> 0");
    CHECK(run_call(state, sizeof(state), 2, accts, ix_dest, sizeof(ix_dest), prog_id, 0) == 0, "destroy ticket -> 0");
    CHECK(run_call(state, sizeof(state), 2, accts, ix_dest, sizeof(ix_dest), prog_id, 0) == 12, "double destroy -> 12");
    CHECK(run_call(state, sizeof(state), 2, accts, ix_use, sizeof(ix_use), prog_id, 0) == 12, "use destroyed -> 12");
    write_u128_arg(ix_use, 0, 2);
    CHECK(run_call(state, sizeof(state), 2, accts, ix_use, sizeof(ix_use), prog_id, 0) == 0, "use other ticket -> 0");
    CHECK(run_call(state, sizeof(state), 2, accts, ix_view, sizeof(ix_view), prog_id, 0) == 0, "Config(1) unaffected by Ticket(1) destroy");

    // 28. KV full: 32-byte buffer (1 slot) -> init sets OWNER_KEY then INIT_KEY -> second kv_set returns 4;
    // 0-byte buffer on kv_get -> aborts (SIGABRT in forked child).
    uint8_t tiny_state[32] = {0};
    CHECK(run_call(tiny_state, 32, 2, accts, ix_init, sizeof(ix_init), prog_id, 0) == 4, "kv_set full -> 4");

    pid_t pid = fork();
    if (pid == 0) {
        uint8_t empty_state[1] = {0};
        run_call(empty_state, 0, 2, accts, ix_init, sizeof(ix_init), prog_id, 0);
        _exit(0);
    }
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid, "waitpid");
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT, "kv_get 0 slots aborts");

    printf("ALL NATIVE PARITY CHECKS PASSED\n");
    return 0;
}
"#;
    std::fs::write(&c_path, c_harness).unwrap();

    let compile_out = std::process::Command::new(clang)
        .args(["-O2", "-Wno-override-module"])
        .arg(&ll_path)
        .arg(&c_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .expect("clang must run");
    assert!(
        compile_out.status.success(),
        "clang native build failed:\n{}",
        String::from_utf8_lossy(&compile_out.stderr)
    );

    let run_out = std::process::Command::new(&bin_path)
        .output()
        .expect("native harness must run");
    assert!(
        run_out.status.success(),
        "native parity harness failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn rust_and_llvm_enforce_min_accounts_parity() {
    let mir = MirModule {
        name: "MultiAcctParity".into(),
        version: 1,
        events: vec![],
        singleton_records: Default::default(),
        record_seeds: Default::default(),
        init: Some(MirFunction {
            name: "init".into(),
            is_action: true,
            is_payable: false,
            automated: false,
            automated_interval: None,
            auth_check: None,
            params: vec![
                ("cfg".into(), MirType::Record("Config".into()), true),
                ("a".into(), MirType::Record("Vault".into()), true),
                ("b".into(), MirType::Record("Vault".into()), true),
            ],
            ret_ty: MirType::Unit,
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![],
                terminator: MirTerminator::Return(None),
            }],
        }),
        functions: vec![MirFunction {
            name: "transfer_three".into(),
            is_action: true,
            is_payable: false,
            automated: false,
            automated_interval: None,
            auth_check: Some(MirValue::Caller),
            params: vec![
                ("cfg".into(), MirType::Record("Config".into()), true),
                ("src".into(), MirType::Record("Vault".into()), true),
                ("dst".into(), MirType::Record("Vault".into()), true),
                ("amt".into(), MirType::Uint(128), false),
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
    let rs = zork_backend_solana::emit_sbf_rust_crate(&mir);

    assert!(ll.contains("icmp sge i64 %num_accounts, 3"));
    assert!(ll.contains("err_accts_0:\n  ret i64 1"));
    assert!(rs.contains("if num_accounts < 3 { return 1; }"));
    assert!(rs.contains("zork_action_0(state_data, state_len, ix_data, ix_len, caller, caller_pk, has_signer, &signers, num_signers, num_accounts, program_id, acct_infos.as_ptr())"));
    assert!(rs.contains("zork_init(state_data, state_len, ix_data, ix_len, caller, caller_pk, has_signer, &signers, num_signers, num_accounts, program_id, acct_infos.as_ptr())"));
}

#[test]
fn cpi_pda_pubkey_and_spl_helpers_emit_cleanly_in_rust_llvm_and_idl() {
    let mut record_seeds = std::collections::BTreeMap::new();
    record_seeds.insert(
        "DaoState".to_string(),
        vec![MirValue::Str("dao_state".to_string())],
    );

    let mir = MirModule {
        name: "CpiDao".to_string(),
        version: 1,
        events: vec![],
        singleton_records: Default::default(),
        record_seeds,
        init: Some(MirFunction {
            name: "init".to_string(),
            is_action: false,
            is_payable: false,
            automated: false,
            automated_interval: None,
            auth_check: None,
            params: vec![("state".to_string(), MirType::Record("DaoState".to_string()), true)],
            ret_ty: MirType::Unit,
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![],
                terminator: MirTerminator::Return(None),
            }],
        }),
        functions: vec![
            MirFunction {
                name: "mint_votes".to_string(),
                is_action: true,
            is_payable: false,
                automated: false,
                automated_interval: None,
                auth_check: Some(MirValue::Owner),
                params: vec![
                    ("state".to_string(), MirType::Record("DaoState".to_string()), true),
                    ("to".to_string(), MirType::Address, false),
                    ("amount".to_string(), MirType::Uint(64), false),
                ],
                ret_ty: MirType::Unit,
                blocks: vec![MirBlock {
                    id: 0,
                    stmts: vec![MirStmt::ExternalCall {
                        target: "voting_token_mint".to_string(),
                        args: vec![
                            MirValue::Int("0".to_string()),
                            MirValue::Local("to".to_string()),
                            MirValue::Local("amount".to_string()),
                        ],
                    }],
                    terminator: MirTerminator::Return(None),
                }],
            },
            MirFunction {
                name: "spl_ops".to_string(),
                is_action: true,
            is_payable: false,
                automated: false,
                automated_interval: None,
                auth_check: Some(MirValue::Owner),
                params: vec![
                    ("state".to_string(), MirType::Record("DaoState".to_string()), true),
                    ("amount".to_string(), MirType::Uint(64), false),
                ],
                ret_ty: MirType::Unit,
                blocks: vec![MirBlock {
                    id: 0,
                    stmts: vec![
                        MirStmt::ExternalCall {
                            target: "system_create_account".to_string(),
                            args: vec![MirValue::Int("1000000".to_string()), MirValue::Int("82".to_string())],
                        },
                        MirStmt::ExternalCall {
                            target: "spl_initialize_mint".to_string(),
                            args: vec![MirValue::Int("6".to_string())],
                        },
                        MirStmt::ExternalCall {
                            target: "spl_mint_to".to_string(),
                            args: vec![MirValue::Local("amount".to_string())],
                        },
                        MirStmt::ExternalCall {
                            target: "spl_transfer".to_string(),
                            args: vec![MirValue::Local("amount".to_string())],
                        },
                        MirStmt::ExternalCall {
                            target: "spl_burn".to_string(),
                            args: vec![MirValue::Local("amount".to_string())],
                        },
                    ],
                    terminator: MirTerminator::Return(None),
                }],
            },
        ],
    };

    // 1. Rust SBF crate checks
    let rs = zork_backend_solana::emit_sbf_rust_crate(&mir);
    assert!(!rs.contains("// external CPI call:"), "Rust CPI stub must be gone");
    assert!(rs.contains("SYSCALL_SOL_INVOKE_SIGNED_C: u64 = 0xa22b_9c85"));
    assert!(rs.contains("SYSCALL_SOL_CREATE_PROGRAM_ADDRESS: u64 = 0x9377_323c"));
    assert!(rs.contains("SYSCALL_SOL_TRY_FIND_PROGRAM_ADDRESS: u64 = 0x4850_4a38"));
    assert!(rs.contains("SYSCALL_SOL_SHA256: u64 = 0x11f4_9d86"));
    assert!(rs.contains("fn kv_get_pubkey("));
    assert!(rs.contains("fn kv_set_pubkey("));
    assert!(rs.contains("fn pubkey_eq("));
    assert!(rs.contains("sol_try_find_program_address_raw("));
    assert!(rs.contains("return 19;"));
    assert!(rs.contains("cpi_invoke_zork("));
    assert!(rs.contains("sol_system_create_account("));
    assert!(rs.contains("sol_spl_initialize_mint("));
    assert!(rs.contains("sol_spl_mint_to("));
    assert!(rs.contains("sol_spl_transfer("));
    assert!(rs.contains("sol_spl_burn("));
    assert!(rs.contains("if num_accounts < 3 {\n        return 1;\n    }"));
    assert!(rs.contains("if prog_info.executable == 0 {\n        return 8;\n    }"));
    assert!(rs.contains("fn sol_invoke_signed_if_pda("));
    assert!(rs.contains("let _group = [SolSignerSeedsC {"));

    // 2. LLVM IR (symbol mode) checks
    let ll = emit_llvm_ir_from_mir(&mir);
    assert!(!ll.contains("; sol_invoke_signed CPI"), "LLVM CPI stub must be gone");
    assert!(ll.contains("@zork_kv_get_pubkey("));
    assert!(ll.contains("@zork_kv_set_pubkey("));
    assert!(ll.contains("@zork_pubkey_eq("));
    assert!(ll.contains("@zork_verify_pda("));
    assert!(ll.contains("@sol_try_find_program_address("));
    assert!(ll.contains("@zork_cpi_invoke_zork("));
    assert!(ll.contains("no_callee:\n  ret i64 1"));
    assert!(ll.contains("not_exec:\n  ret i64 8"));
    assert!(ll.contains("@zork_spl_invoke_if_pda("));
    assert!(ll.contains("@sol_invoke_signed_c("));
    assert!(ll.contains("@zork_system_create_account("));
    assert!(ll.contains("@zork_spl_initialize_mint("));
    assert!(ll.contains("@zork_spl_mint_to("));
    assert!(ll.contains("@zork_spl_transfer("));
    assert!(ll.contains("@zork_spl_burn("));

    // 3. LLVM IR (SBPF v3 direct syscall hash mode) checks
    let ll_v3 = zork_backend_solana::emit_llvm_ir_sbf_v3_from_mir(&mir);
    assert!(ll_v3.contains(&format!("inttoptr (i64 {} to ptr)", 0xa22b_9c85u64)));
    assert!(ll_v3.contains(&format!("inttoptr (i64 {} to ptr)", 0x4850_4a38u64)));
    assert!(!ll_v3.contains("declare i64 @sol_invoke_signed_c"));
    assert!(!ll_v3.contains("declare i64 @sol_try_find_program_address"));

    // 4. IDL JSON checks
    let idl = emit_idl_json_from_mir(&mir);
    assert!(idl.contains(r#""pda":{"seeds":[{"kind":"const","value":"dao_state"}]}"#));
    assert!(idl.contains(r#""cpi":true"#));
}

#[test]
fn emits_multi_pda_and_dynamic_seed_validation_in_rs_and_ll() {
    let mut record_seeds = std::collections::BTreeMap::new();
    record_seeds.insert("GlobalCfg".to_string(), vec![MirValue::Str("cfg".into())]);
    record_seeds.insert("Treasury".to_string(), vec![MirValue::Str("treasury".into())]);
    record_seeds.insert(
        "UserVault".to_string(),
        vec![MirValue::Str("vault".into()), MirValue::Local("authority".into())],
    );

    let mir = MirModule {
        name: "MultiPda".into(),
        version: 1,
        events: vec![],
        singleton_records: Default::default(),
        record_seeds,
        init: None,
        functions: vec![MirFunction {
            name: "deposit".into(),
            is_action: true,
            is_payable: false,
            automated: false,
            automated_interval: None,
            auth_check: Some(MirValue::Bool(true)),
            params: vec![
                ("cfg".into(), MirType::Record("GlobalCfg".into()), false),
                ("vault".into(), MirType::Record("UserVault".into()), true),
                ("authority".into(), MirType::Address, false),
                ("amount".into(), MirType::Uint(128), false),
            ],
            ret_ty: MirType::Unit,
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![],
                terminator: MirTerminator::Return(None),
            }],
        }],
    };

    let rs = zork_backend_solana::emit_sbf_rust_crate(&mir);
    assert!(rs.contains("PDA entity 'GlobalCfg' at account[0]"));
    assert!(rs.contains("PDA entity 'UserVault' at account[1]"));
    assert!(rs.contains("&authority_pk[..]"));
    assert!(rs.contains("acct_infos.add(1)"));
    assert!(rs.contains("Try PDA entity 'GlobalCfg'"));
    assert!(rs.contains("Try PDA entity 'Treasury'"));

    let ll = zork_backend_solana::emit_llvm_ir_sbf_v3_from_mir(&mir);
    assert!(ll.contains("PDA check for 'GlobalCfg' at account[0]"));
    assert!(ll.contains("PDA check for 'UserVault' at account[1]"));
    assert!(ll.contains("getelementptr i8, ptr %acct_infos, i64 56"));
    assert!(ll.contains("@.pda_1_seed_0"));
    assert!(ll.contains("try_pda_1:"));
    // All allocas in @zork_spl_invoke_if_pda must be hoisted into entry: (SBF llc rejects non-entry allocas)
    let f1_alloca = ll.find("%fseeds_1 = alloca").expect("fseeds_1 alloca missing");
    let s1_alloca = ll.find("%sseeds_1 = alloca").expect("sseeds_1 alloca missing");
    let try_pda_1 = ll.find("try_pda_1:").expect("try_pda_1 label missing");
    assert!(
        f1_alloca < try_pda_1 && s1_alloca < try_pda_1,
        "alloca for secondary PDA must be hoisted before try_pda_1:"
    );
    let home = std::env::var("HOME").unwrap_or_default();
    let llc = std::path::PathBuf::from(&home).join(".cache/solana/v1.57/platform-tools/llvm/bin/llc");
    if llc.exists() {
        let tmp = std::env::temp_dir().join("zork_multi_pda_llc_test.ll");
        let obj = std::env::temp_dir().join("zork_multi_pda_llc_test.o");
        std::fs::write(&tmp, &ll).unwrap();
        let out = std::process::Command::new(&llc)
            .args(["-march=sbf", "-mcpu=v3", "-filetype=obj"])
            .arg(&tmp)
            .arg("-o")
            .arg(&obj)
            .output()
            .unwrap();
        let _ = std::fs::remove_file(&tmp);
        let _ = std::fs::remove_file(&obj);
        assert!(
            out.status.success(),
            "SBF llc failed on multi-PDA LLVM IR:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn wave1_parity_pubkey_tag_self_transfer_cpi_bounds_and_create() {
    let mir = MirModule {
        name: "Wave1Parity".into(),
        version: 1,
        events: vec![],
        singleton_records: Default::default(),
        record_seeds: Default::default(),
        init: None,
        functions: vec![MirFunction {
            name: "ops".into(),
            is_action: true,
            is_payable: false,
            automated: false,
            automated_interval: None,
            auth_check: Some(MirValue::Caller),
            params: vec![
                ("a".into(), MirType::Record("Vault".into()), true),
                ("b".into(), MirType::Record("Vault".into()), true),
                ("amt".into(), MirType::Uint(128), false),
            ],
            ret_ty: MirType::Unit,
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![
                    MirStmt::Transfer {
                        amount: MirValue::Local("amt".into()),
                        from: MirValue::Local("a".into()),
                        to: MirValue::Local("b".into()),
                    },
                    MirStmt::Create {
                        type_name: "Item".into(),
                    },
                    MirStmt::ExternalCall {
                        target: "system_create_account".into(),
                        args: vec![
                            MirValue::Local("amt".into()),
                            MirValue::Int("64".into()),
                        ],
                    },
                    MirStmt::ExternalCall {
                        target: "spl_initialize_mint".into(),
                        args: vec![MirValue::Local("amt".into())],
                    },
                    MirStmt::ExternalCall {
                        target: "spl_transfer".into(),
                        args: vec![MirValue::Local("amt".into())],
                    },
                ],
                terminator: MirTerminator::Return(None),
            }],
        }],
    };

    let ll = zork_backend_solana::emit_llvm_ir_from_mir(&mir);
    let rs = zork_backend_solana::emit_sbf_rust_crate(&mir);

    // CRIT-1: .ll and .rs PUBKEY_HI_TAG must match identically (no stale 106834...)
    assert!(!ll.contains("106834162506784402847958178137448727091"));
    let expected_tag = 0x5055_4232_5055_4232_5055_4232_5055_4233u128.to_string();
    assert!(ll.contains(&expected_tag), ".ll must use exact PUBKEY_HI_TAG");
    assert!(rs.contains("const PUBKEY_HI_TAG: u128 = 0x5055_4232_5055_4232_5055_4232_5055_4233;"));

    // HIGH-NEW-2: sol_system_create_account must route non-signer PDAs through sol_invoke_signed_if_pda
    assert!(rs.contains("if new_acct.is_signer == 0 {\n        return sol_invoke_signed_if_pda(&ix, acct_infos, num_accounts, new_acct.key, program_id);"));
    assert!(ll.contains("call i64 @zork_spl_invoke_if_pda(ptr %ix, ptr %acct_infos, i64 %num_accounts, ptr %new_key, ptr %program_id)"));

    // HIGH-4: CPI helpers must range-check u64::MAX / u8::MAX before truncating
    assert!(rs.contains("if _lam > (u64::MAX as u128) { return 11; }"));
    assert!(rs.contains("if _sp > (u64::MAX as u128) { return 11; }"));
    assert!(rs.contains("if _dec > (u8::MAX as u128) { return 11; }"));
    assert!(rs.contains("if _amt > (u64::MAX as u128) { return 11; }"));

    // HIGH-5: Self-transfer balance check must run BEFORE _fk != _tk short-circuit
    let sub_pos = rs.find("let _nfb = match _fb.checked_sub(_amt)").unwrap();
    let ne_pos = rs.find("if _fk != _tk {").unwrap();
    assert!(sub_pos < ne_pos, "Rust self-transfer must check balance before _fk != _tk");
    let ll_fn = &ll[ll.find("define i64 @zork_wave1parity_ops(").unwrap()..];
    let ll_sub_pos = ll_fn.find("llvm.usub.with.overflow.i128(i128 %fbal_").unwrap();
    let ll_same_pos = ll_fn.find("%tr_same_").unwrap();
    assert!(ll_sub_pos < ll_same_pos, "LLVM self-transfer must check balance before same-key branch");

    // MED-2: Create counter must use checked add
    assert!(rs.contains(".checked_add(1) { Some(v) => v, None => return 11 }"));
    assert!(ll.contains("llvm.uadd.with.overflow.i128(i128 %cnt_"));
}

#[test]
#[should_panic(expected = "exceeds u128 range")]
fn crit3_solana_rejects_overflowing_u128_literal() {
    let mir = MirModule {
        name: "OvLit".into(),
        version: 1,
        events: vec![],
        singleton_records: Default::default(),
        record_seeds: Default::default(),
        init: None,
        functions: vec![MirFunction {
            name: "big".into(),
            is_action: false,
            is_payable: false,
            automated: false,
            automated_interval: None,
            auth_check: None,
            params: vec![],
            ret_ty: MirType::Uint(128),
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![],
                terminator: MirTerminator::Return(Some(MirValue::Int(
                    "9999999999999999999999999999999999999999999".into(),
                ))),
            }],
        }],
    };
    let _ = zork_backend_solana::emit_sbf_rust_crate(&mir);
}

#[test]
fn med3_idl_from_mir_and_zir_share_aligned_schema() {
    use zork_ir::{ZirAction, ZirModule, ZirParam};
    let mir = MirModule {
        name: "Idl\"Check".into(),
        version: 2,
        events: vec![],
        singleton_records: Default::default(),
        record_seeds: Default::default(),
        init: None,
        functions: vec![MirFunction {
            name: "deposit".into(),
            is_action: true,
            is_payable: false,
            automated: false,
            automated_interval: None,
            auth_check: None,
            params: vec![
                ("vault".into(), MirType::Record("Vault".into()), true),
                ("amount".into(), MirType::Uint(64), false),
            ],
            ret_ty: MirType::Unit,
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![],
                terminator: MirTerminator::Return(None),
            }],
        }],
    };
    let mir_idl = emit_idl_json_from_mir(&mir);
    assert!(mir_idl.contains(r#""name":"Idl\"Check""#), "MIR IDL must escape JSON names:\n{mir_idl}");
    assert!(mir_idl.contains(r#""metadata":{"name":"Idl\"Check","version":"2","spec":"zork-0.4","discriminant":"u8"}"#));
    assert!(mir_idl.contains(r#""isMut":true,"writable":true,"isSigner":false,"signer":false"#));
    assert!(mir_idl.contains(r#""errors":["#));
    assert!(mir_idl.contains(r#""code":5,"name":"AlreadyInitialized""#));
    assert!(mir_idl.contains(r#""code":6,"name":"DivisionByZero""#));
    assert!(mir_idl.contains(r#""code":7,"name":"AccountNotWritable""#));
    assert!(mir_idl.contains(r#""code":8,"name":"InvalidAccountOwner""#));
    assert!(mir_idl.contains(r#""code":9,"name":"InvalidInstructionData""#));
    assert!(mir_idl.contains(r#""code":10,"name":"ConstraintViolation""#));
    assert!(mir_idl.contains(r#""code":11,"name":"ArithmeticOverflow""#));
    assert!(mir_idl.contains(r#""code":12,"name":"Revert""#));
    assert!(mir_idl.contains(r#""code":13,"name":"Unauthorized""#));
    assert!(mir_idl.contains(r#""code":16,"name":"AutomationCooldown""#));
    assert!(mir_idl.contains(r#""code":17,"name":"ZeroAddress""#));
    assert!(mir_idl.contains(r#""code":18,"name":"NotInitialized""#));
    assert!(mir_idl.contains(r#""code":19,"name":"InvalidPda""#));

    let zir = ZirModule {
        name: "LegacyIdl".into(),
        version: 1,
        entities: vec![],
        resources: vec![],
        events: vec![],
        invariants: vec![],
        init: None,
        actions: vec![ZirAction {
            name: "poke".into(),
            auth: "caller".into(),
            params: vec![
                ZirParam { name: "state".into(), ty: "record State".into(), is_mut: true, is_resource: false },
                ZirParam { name: "amt".into(), ty: "uint64".into(), is_mut: false, is_resource: false },
            ],
            requires: vec![],
            effects: vec![],
            emits: vec![],
        }],
    };
    let zir_idl = zork_backend_solana::emit_idl_json(&zir);
    assert!(zir_idl.contains(r#""target":"sbf-solana-solana""#));
    assert!(zir_idl.contains(r#""metadata":{"name":"LegacyIdl","version":"1","spec":"zork-0.4","discriminant":"u8"}"#));
    assert!(zir_idl.contains(r#""discriminant":0,"automated":false,"cpi":false"#));
    assert!(zir_idl.contains(r#""accounts":[{"name":"state","type":"record State","isMut":true,"writable":true,"isSigner":false,"signer":false}]"#)
        || zir_idl.contains(r#""accounts":[{"name":"state","type":"record State","isMut":true,"writable":true,"isSigner":true,"signer":true}]"#));
    assert!(zir_idl.contains(r#""args":[{"name":"amt","type":"uint64"}]"#));
    assert!(zir_idl.contains(r#""errors":["#));
}

#[test]
fn med7_solana_entrypoints_enforce_max_accounts_16() {
    let mir = MirModule {
        name: "MaxAccts".into(),
        version: 1,
        events: vec![],
        singleton_records: Default::default(),
        record_seeds: Default::default(),
        init: None,
        functions: vec![MirFunction {
            name: "noop".into(),
            is_action: true,
            is_payable: false,
            automated: false,
            automated_interval: None,
            auth_check: None,
            params: vec![],
            ret_ty: MirType::Unit,
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![],
                terminator: MirTerminator::Return(None),
            }],
        }],
    };
    let rs = zork_backend_solana::emit_sbf_rust_crate(&mir);
    assert!(rs.contains("const MAX_ACCOUNTS: usize = 16;"), "MAX_ACCOUNTS must be 16");
    assert!(
        rs.contains("if num_accounts > MAX_ACCOUNTS { return 1; }"),
        "Rust entrypoint must reject num_accounts > MAX_ACCOUNTS"
    );
    assert!(
        rs.contains("if i < MAX_ACCOUNTS && dup_idx < i"),
        "Rust entrypoint must bound dup_idx < i"
    );

    let ll = emit_llvm_ir_from_mir(&mir);
    assert!(ll.contains("%signers = alloca [512 x i8], align 8"));
    assert!(ll.contains("%acct_infos = alloca [896 x i8], align 8"));
    assert!(ll.contains("%within_max_accts = icmp ule i64 %num_accounts, 16"));
    assert!(ll.contains("too_many_accounts:\n  ret i64 1"));
    assert!(ll.contains("%dup_src_ok = icmp ult i64 %dup_idx, %i"));
}

#[test]
fn med8_solana_spl_helpers_check_writable_and_owner_before_cpi() {
    let mir = MirModule {
        name: "SplChecks".into(),
        version: 1,
        events: vec![],
        singleton_records: Default::default(),
        record_seeds: Default::default(),
        init: None,
        functions: vec![MirFunction {
            name: "mint".into(),
            is_action: true,
            is_payable: false,
            automated: false,
            automated_interval: None,
            auth_check: None,
            params: vec![("amt".into(), MirType::Uint(64), false)],
            ret_ty: MirType::Unit,
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![MirStmt::ExternalCall {
                    target: "spl_mint_to".into(),
                    args: vec![MirValue::Local("amt".into())],
                }],
                terminator: MirTerminator::Return(None),
            }],
        }],
    };
    let rs = zork_backend_solana::emit_sbf_rust_crate(&mir);
    assert!(rs.contains("if mint.is_writable == 0 {\n        return 7;\n    }"));
    assert!(rs.contains("if !pubkey_eq(mint.owner, SPL_TOKEN_PROGRAM_ID.as_ptr()) {\n        return 8;\n    }"));
    assert!(rs.contains("if a1.is_writable == 0 || a2.is_writable == 0 {\n        return 7;\n    }"));
    assert!(rs.contains("if !pubkey_eq(a1.owner, SPL_TOKEN_PROGRAM_ID.as_ptr())"));
    assert!(rs.contains("|| !pubkey_eq(a2.owner, SPL_TOKEN_PROGRAM_ID.as_ptr())"));

    let ll = emit_llvm_ir_from_mir(&mir);
    assert!(ll.contains("mint_err_ro:\n  ret i64 7"));
    assert!(ll.contains("mint_err_owner:\n  ret i64 8"));
    assert!(ll.contains("call i1 @zork_pubkey_eq(ptr %mint_own, ptr @.zork_spl_token_id)"));
    assert!(ll.contains("op9_err_ro:\n  ret i64 7"));
    assert!(ll.contains("op9_err_owner:\n  ret i64 8"));
    assert!(ll.contains("call i1 @zork_pubkey_eq(ptr %a1_own, ptr @.zork_spl_token_id)"));
    assert!(ll.contains("call i1 @zork_pubkey_eq(ptr %a2_own, ptr @.zork_spl_token_id)"));
}

#[test]
fn crit2_solana_owner_uses_full_32_byte_pubkey_storage_and_eq() {
    let mir = MirModule {
        name: "OwnerPk32".into(),
        version: 1,
        events: vec![],
        singleton_records: Default::default(),
        record_seeds: Default::default(),
        init: Some(MirFunction {
            name: "init".into(),
            is_action: true,
            is_payable: false,
            automated: false,
            automated_interval: None,
            auth_check: Some(MirValue::Caller),
            params: vec![("s".into(), MirType::Record("State".into()), true)],
            ret_ty: MirType::Unit,
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![],
                terminator: MirTerminator::Return(None),
            }],
        }),
        functions: vec![MirFunction {
            name: "admin_only".into(),
            is_action: true,
            is_payable: false,
            automated: false,
            automated_interval: None,
            auth_check: Some(MirValue::Owner),
            params: vec![("s".into(), MirType::Record("State".into()), true)],
            ret_ty: MirType::Unit,
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![MirStmt::Require {
                    cond: MirValue::Binary {
                        op: MirBinOp::Eq,
                        lhs: Box::new(MirValue::Caller),
                        rhs: Box::new(MirValue::Owner),
                    },
                    reason: Some("not owner".into()),
                }],
                terminator: MirTerminator::Return(None),
            }],
        }],
    };
    let rs = zork_backend_solana::emit_sbf_rust_crate(&mir);
    assert!(rs.contains("caller_pk: *const u8"));
    assert!(rs.contains("kv_set_pubkey(data, data_len, OWNER_KEY, &*(caller_pk as *const [u8; 32]))"));
    assert!(rs.contains("let _owner_pk = kv_get_pubkey(data, data_len, OWNER_KEY);"));
    assert!(rs.contains("pubkey_eq(caller_pk, _owner_pk.as_ptr())"));
    assert!(rs.contains("pubkey_eq(_lpk.as_ptr(), _rpk.as_ptr())"));

    let ll = emit_llvm_ir_from_mir(&mir);
    assert!(ll.contains("%caller_pk_slot = alloca ptr, align 8"));
    assert!(ll.contains("call i64 @zork_kv_set_pubkey(ptr %data, i64 %data_len, i128"));
    assert!(ll.contains("%auth_owner_pk = alloca [32 x i8], align 1"));
    assert!(ll.contains("call void @zork_kv_get_pubkey(ptr %data, i64 %data_len, i128"));
    assert!(ll.contains("call i1 @zork_pubkey_eq(ptr %caller_pk, ptr %auth_owner_pk)"));
    assert!(ll.contains("call i1 @zork_pubkey_eq(ptr %caller_pk, ptr %pk_tmp_b"));
}

#[test]
fn crit4_solana_typed_pda_seed_bytes_and_idl_role() {
    let mut record_seeds = std::collections::BTreeMap::new();
    record_seeds.insert(
        "TypedVault".to_string(),
        vec![
            MirValue::Str("vault".into()),
            MirValue::Local("id64".into()),
            MirValue::Local("tag32".into()),
            MirValue::Local("flag8".into()),
        ],
    );
    let mir = MirModule {
        name: "TypedPda".into(),
        version: 1,
        events: vec![],
        singleton_records: Default::default(),
        record_seeds,
        init: None,
        functions: vec![MirFunction {
            name: "open".into(),
            is_action: true,
            is_payable: false,
            automated: false,
            automated_interval: None,
            auth_check: Some(MirValue::Bool(true)),
            params: vec![
                ("plain".into(), MirType::Record("Plain".into()), false),
                ("vault".into(), MirType::Record("TypedVault".into()), true),
                ("id64".into(), MirType::Uint(64), false),
                ("tag32".into(), MirType::Uint(32), false),
                ("flag8".into(), MirType::Uint(8), false),
            ],
            ret_ty: MirType::Unit,
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![],
                terminator: MirTerminator::Return(None),
            }],
        }],
    };
    let rs = zork_backend_solana::emit_sbf_rust_crate(&mir);
    assert!(rs.contains("PDA entity 'TypedVault' at account[1]"));
    assert!(rs.contains("&_seed_buf_0_1[..8]"), "u64 seed must be 8 bytes in Rust SBF");
    assert!(rs.contains("&_seed_buf_0_2[..4]"), "u32 seed must be 4 bytes in Rust SBF");
    assert!(rs.contains("&_seed_buf_0_3[..1]"), "u8 seed must be 1 byte in Rust SBF");

    let ll = emit_llvm_ir_from_mir(&mir);
    assert!(ll.contains("PDA check for 'TypedVault' at account[1]"));
    assert!(ll.contains("store i64 8, ptr"), "u64 seed must be 8 bytes in LLVM IR");
    assert!(ll.contains("store i64 4, ptr"), "u32 seed must be 4 bytes in LLVM IR");
    assert!(ll.contains("store i64 1, ptr"), "u8 seed must be 1 byte in LLVM IR");

    let idl = zork_backend_solana::emit_idl_json_from_mir(&mir);
    assert!(idl.contains(r#""name":"plain","type":"account<Plain>","role":"account""#));
    assert!(idl.contains(r#""name":"vault","type":"account<TypedVault>","role":"pda""#));
}

#[test]
fn crit4_literal_int_seed_widths_and_crit2_address_wire_abi() {
    let mut record_seeds = std::collections::BTreeMap::new();
    record_seeds.insert(
        "LitVault".to_string(),
        vec![
            MirValue::Int("1u8".into()),
            MirValue::Int("2u16".into()),
            MirValue::Int("3u32".into()),
            MirValue::Int("4u64".into()),
            MirValue::Int("5u128".into()),
            MirValue::Int("42".into()),
            MirValue::Int("340282366920938463463374607431768211455".into()),
        ],
    );
    let mir = MirModule {
        name: "LitSeedAbi".into(),
        version: 1,
        events: vec![],
        singleton_records: Default::default(),
        record_seeds,
        init: Some(MirFunction {
            name: "init".into(),
            is_action: true,
            is_payable: false,
            automated: false,
            automated_interval: None,
            auth_check: None,
            params: vec![
                ("vault".into(), MirType::Record("LitVault".into()), true),
                ("admin".into(), MirType::Address, false),
                ("cap".into(), MirType::Uint(64), false),
            ],
            ret_ty: MirType::Unit,
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![MirStmt::Assign {
                    target: MirValue::Field {
                        base: "vault".into(),
                        field: "admin".into(),
                    },
                    value: MirValue::Local("admin".into()),
                }],
                terminator: MirTerminator::Return(None),
            }],
        }),
        functions: vec![],
    };

    let rs = zork_backend_solana::emit_sbf_rust_crate(&mir);
    // Exact wire ABI size: 1 + 16 (vault) + 32 (admin) + 16 (cap) = 65
    assert!(rs.contains("let min_ix_len: usize = 1 + func") || rs.contains("if ix_len < 65 { return 9; }"));
    assert!(rs.contains("let mut admin_pk: [u8; 32] = read_arg_pubkey(ix_data, ix_len, 17);"));
    assert!(rs.contains("let mut cap: u128 = read_arg_u128_at(ix_data, ix_len, 49);"));
    assert!(rs.contains("pubkey_is_zero(admin_pk.as_ptr())"));
    // Literal seed widths in Rust SBF
    assert!(rs.contains("&[1u8]"));
    assert!(rs.contains("&[2u8, 0u8]"));
    assert!(rs.contains("&[3u8, 0u8, 0u8, 0u8]"));
    assert!(rs.contains("&[4u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]"));
    assert!(rs.contains("&[5u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]"));
    assert!(rs.contains("&[42u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]"));

    let ll = emit_llvm_ir_from_mir(&mir);
    assert!(ll.contains("icmp sge i64 %ix_len, 65"));
    assert!(ll.contains("@zork_copy_pubkey32(ptr %var_pk"));
    assert!(ll.contains("@zork_pubkey_is_zero(ptr %var_pk"));
    assert!(ll.contains("@zork_kv_set_pubkey(ptr %data, i64 %data_len"));
    assert!(ll.contains("private unnamed_addr constant [1 x i8]"));
    assert!(ll.contains("private unnamed_addr constant [2 x i8]"));
    assert!(ll.contains("private unnamed_addr constant [4 x i8]"));
    assert!(ll.contains("private unnamed_addr constant [8 x i8]"));
    assert!(ll.contains("private unnamed_addr constant [16 x i8]"));
}

#[test]
fn assign_zero_to_address_local_zeroes_pk_and_map_key_type_inferred() {
    let mir = MirModule {
        name: "AddrZeroAndMap".into(),
        version: 1,
        events: vec![],
        singleton_records: Default::default(),
        record_seeds: Default::default(),
        init: Some(MirFunction {
            name: "init".into(),
            is_action: true,
            is_payable: false,
            automated: false,
            automated_interval: None,
            auth_check: None,
            params: vec![
                ("reg".into(), MirType::Record("Registry".into()), true),
                ("id".into(), MirType::Uint(64), false),
                ("owner_addr".into(), MirType::Address, false),
            ],
            ret_ty: MirType::Unit,
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![
                    MirStmt::Assign {
                        target: MirValue::Index {
                            base: Box::new(MirValue::Field {
                                base: "reg".into(),
                                field: "slots".into(),
                            }),
                            index: Box::new(MirValue::Local("id".into())),
                        },
                        value: MirValue::Local("owner_addr".into()),
                    },
                    MirStmt::Assign {
                        target: MirValue::Local("owner_addr".into()),
                        value: MirValue::Int("0".into()),
                    },
                ],
                terminator: MirTerminator::Return(None),
            }],
        }),
        functions: vec![MirFunction {
            name: "get_slot".into(),
            is_action: false,
            is_payable: false,
            automated: false,
            automated_interval: None,
            auth_check: None,
            params: vec![
                ("reg".into(), MirType::Record("Registry".into()), true),
                ("id".into(), MirType::Uint(64), false),
            ],
            ret_ty: MirType::Address,
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![],
                terminator: MirTerminator::Return(Some(MirValue::Index {
                    base: Box::new(MirValue::Field {
                        base: "reg".into(),
                        field: "slots".into(),
                    }),
                    index: Box::new(MirValue::Local("id".into())),
                })),
            }],
        }],
    };

    let rs = zork_backend_solana::emit_sbf_rust_crate(&mir);
    assert!(rs.contains("owner_addr_pk = [0u8; 32];"), "Rust SBF must zero *_pk when assigning 0 to Address local");
    assert!(rs.contains("kv_set_pubkey(data, data_len,"), "Rust SBF must store Map<u64, Address> as 32-byte pubkey");
    assert!(rs.contains("set_return_pubkey("), "Rust SBF must return 32-byte pubkey for get_slot");

    let ll = emit_llvm_ir_from_mir(&mir);
    assert!(ll.contains("call void @zork_zero_pubkey32(ptr %var_pk"), "LLVM IR must zero *_pk when assigning 0 to Address local");
    assert!(ll.contains("call i64 @zork_kv_set_pubkey("), "LLVM IR must store Map<u64, Address> as 32-byte pubkey");
    assert!(ll.contains("call void @zork_kv_get_pubkey("), "LLVM IR must load Map<u64, Address> as 32-byte pubkey");
}

#[test]
fn typed_integer_suffixes_end_to_end_solana_seeds_and_expressions() {
    let mut record_seeds = std::collections::BTreeMap::new();
    record_seeds.insert(
        "SuffixedVault".to_string(),
        vec![
            MirValue::Str("vault".into()),
            MirValue::Int("1u8".into()),
            MirValue::Int("2u16".into()),
            MirValue::Int("3u32".into()),
            MirValue::Int("4u64".into()),
            MirValue::Int("5u128".into()),
            MirValue::Int("6u256".into()),
        ],
    );
    let mir = MirModule {
        name: "SuffixSolana".into(),
        version: 1,
        events: vec![],
        singleton_records: Default::default(),
        record_seeds,
        init: Some(MirFunction {
            name: "init".into(),
            is_action: true,
            is_payable: false,
            automated: false,
            automated_interval: None,
            auth_check: None,
            params: vec![("v".into(), MirType::Record("SuffixedVault".into()), true)],
            ret_ty: MirType::Unit,
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![
                    MirStmt::Assign {
                        target: MirValue::Field { base: "v".into(), field: "a".into() },
                        value: MirValue::Int("42u64".into()),
                    },
                    MirStmt::Assign {
                        target: MirValue::Field { base: "v".into(), field: "z".into() },
                        value: MirValue::Int("0u8".into()),
                    },
                    MirStmt::Assign {
                        target: MirValue::Field { base: "v".into(), field: "neg".into() },
                        value: MirValue::Int("-5i32".into()),
                    },
                ],
                terminator: MirTerminator::Return(None),
            }],
        }),
        functions: vec![MirFunction {
            name: "get_tag".into(),
            is_action: false,
            is_payable: false,
            automated: false,
            automated_interval: None,
            auth_check: None,
            params: vec![],
            ret_ty: MirType::Uint(8),
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![],
                terminator: MirTerminator::Return(Some(MirValue::Int("7u8".into()))),
            }],
        }],
    };

    let rs = zork_backend_solana::emit_sbf_rust_crate(&mir);
    assert!(rs.contains("&[1u8]"));
    assert!(rs.contains("&[2u8, 0u8]"));
    assert!(rs.contains("&[3u8, 0u8, 0u8, 0u8]"));
    assert!(rs.contains("&[4u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]"));
    assert!(rs.contains("&[5u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]"));
    let mut expected_6_u256 = vec!["0u8"; 32];
    expected_6_u256[0] = "6u8";
    let expected_6_str = format!("&[{}]", expected_6_u256.join(", "));
    assert!(rs.contains(&expected_6_str), "6u256 must serialize as 32-byte LE:\n{rs}");
    assert!(rs.contains("42u128"));
    assert!(rs.contains("7u128"));

    let ll = emit_llvm_ir_from_mir(&mir);
    assert!(ll.contains("private unnamed_addr constant [1 x i8]"));
    assert!(ll.contains("private unnamed_addr constant [2 x i8]"));
    assert!(ll.contains("private unnamed_addr constant [4 x i8]"));
    assert!(ll.contains("private unnamed_addr constant [8 x i8]"));
    assert!(ll.contains("private unnamed_addr constant [16 x i8]"));
    assert!(ll.contains("private unnamed_addr constant [32 x i8]"));
    assert!(ll.contains("i128 42"));
}

#[test]
fn solana_u256_i256_pda_seeds_beyond_u128_max_serialize_32_bytes_le() {
    let mut record_seeds = std::collections::BTreeMap::new();
    record_seeds.insert(
        "WideSeed".to_string(),
        vec![
            MirValue::Int("0x0100000000000000000000000000000000u256".into()), // 2^128
            MirValue::Int("-1i256".into()), // 32 bytes of 0xff
        ],
    );
    let mir = MirModule {
        name: "WideSeedProg".into(),
        version: 1,
        events: vec![],
        singleton_records: Default::default(),
        record_seeds,
        init: Some(MirFunction {
            name: "init".into(),
            is_action: true,
            is_payable: false,
            automated: false,
            automated_interval: None,
            auth_check: None,
            params: vec![("w".into(), MirType::Record("WideSeed".into()), true)],
            ret_ty: MirType::Unit,
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![],
                terminator: MirTerminator::Return(None),
            }],
        }),
        functions: vec![],
    };

    let rs = zork_backend_solana::emit_sbf_rust_crate(&mir);
    let mut two_pow_128 = vec!["0u8"; 32];
    two_pow_128[16] = "1u8";
    assert!(
        rs.contains(&format!("&[{}]", two_pow_128.join(", "))),
        "2^128 u256 seed must serialize as 32-byte LE with byte 16 = 1:\n{rs}"
    );
    let neg_one = format!("&[{}]", vec!["255u8"; 32].join(", "));
    assert!(
        rs.contains(&neg_one),
        "-1i256 seed must serialize as 32 bytes of 0xff:\n{rs}"
    );
    let ll = emit_llvm_ir_from_mir(&mir);
    assert!(ll.contains("private unnamed_addr constant [32 x i8] c\"\\00\\00\\00\\00\\00\\00\\00\\00\\00\\00\\00\\00\\00\\00\\00\\00\\01"));
    assert!(ll.contains("\\FF\\FF\\FF\\FF\\FF\\FF\\FF\\FF\\FF\\FF\\FF\\FF\\FF\\FF\\FF\\FF\\FF\\FF\\FF\\FF\\FF\\FF\\FF\\FF\\FF\\FF\\FF\\FF\\FF\\FF\\FF\\FF"));
}

#[test]
fn module_type_info_infers_map_string_and_map_bytes_for_borsh_kv() {
    let mir = MirModule {
        name: "MapDynBorsh".into(),
        version: 1,
        events: vec![],
        singleton_records: Default::default(),
        record_seeds: Default::default(),
        init: Some(MirFunction {
            name: "init".into(),
            is_action: true,
            is_payable: false,
            automated: false,
            automated_interval: None,
            auth_check: None,
            params: vec![("s".into(), MirType::Record("Store".into()), true)],
            ret_ty: MirType::Unit,
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![MirStmt::Assign {
                    target: MirValue::Index {
                        base: Box::new(MirValue::Field {
                            base: "s".into(),
                            field: "labels".into(),
                        }),
                        index: Box::new(MirValue::Int("1u64".into())),
                    },
                    value: MirValue::Str("init-one".into()),
                }],
                terminator: MirTerminator::Return(None),
            }],
        }),
        functions: vec![
            MirFunction {
                name: "set_label".into(),
                is_action: true,
                is_payable: false,
                automated: false,
                automated_interval: None,
                auth_check: None,
                params: vec![
                    ("s".into(), MirType::Record("Store".into()), true),
                    ("k".into(), MirType::Uint(64), false),
                    ("val".into(), MirType::String, false),
                ],
                ret_ty: MirType::Unit,
                blocks: vec![MirBlock {
                    id: 0,
                    stmts: vec![MirStmt::Assign {
                        target: MirValue::Index {
                            base: Box::new(MirValue::Field {
                                base: "s".into(),
                                field: "labels".into(),
                            }),
                            index: Box::new(MirValue::Local("k".into())),
                        },
                        value: MirValue::Local("val".into()),
                    }],
                    terminator: MirTerminator::Return(None),
                }],
            },
            MirFunction {
                name: "get_label".into(),
                is_action: false,
                is_payable: false,
                automated: false,
                automated_interval: None,
                auth_check: None,
                params: vec![
                    ("s".into(), MirType::Record("Store".into()), false),
                    ("k".into(), MirType::Uint(64), false),
                ],
                ret_ty: MirType::String,
                blocks: vec![MirBlock {
                    id: 0,
                    stmts: vec![],
                    terminator: MirTerminator::Return(Some(MirValue::Index {
                        base: Box::new(MirValue::Field {
                            base: "s".into(),
                            field: "labels".into(),
                        }),
                        index: Box::new(MirValue::Local("k".into())),
                    })),
                }],
            },
            MirFunction {
                name: "set_blob".into(),
                is_action: true,
                is_payable: false,
                automated: false,
                automated_interval: None,
                auth_check: None,
                params: vec![
                    ("s".into(), MirType::Record("Store".into()), true),
                    ("who".into(), MirType::Address, false),
                    ("data".into(), MirType::Bytes, false),
                ],
                ret_ty: MirType::Unit,
                blocks: vec![MirBlock {
                    id: 0,
                    stmts: vec![MirStmt::Assign {
                        target: MirValue::Index {
                            base: Box::new(MirValue::Field {
                                base: "s".into(),
                                field: "blobs".into(),
                            }),
                            index: Box::new(MirValue::Local("who".into())),
                        },
                        value: MirValue::Local("data".into()),
                    }],
                    terminator: MirTerminator::Return(None),
                }],
            },
            MirFunction {
                name: "get_blob".into(),
                is_action: false,
                is_payable: false,
                automated: false,
                automated_interval: None,
                auth_check: None,
                params: vec![
                    ("s".into(), MirType::Record("Store".into()), false),
                    ("who".into(), MirType::Address, false),
                ],
                ret_ty: MirType::Bytes,
                blocks: vec![MirBlock {
                    id: 0,
                    stmts: vec![],
                    terminator: MirTerminator::Return(Some(MirValue::Index {
                        base: Box::new(MirValue::Field {
                            base: "s".into(),
                            field: "blobs".into(),
                        }),
                        index: Box::new(MirValue::Local("who".into())),
                    })),
                }],
            },
        ],
    };

    let rs = zork_backend_solana::emit_sbf_rust_crate(&mir);
    assert!(rs.contains("kv_set_bytes("), "RS must store Map<_, String/Bytes> via kv_set_bytes");
    assert!(rs.contains("kv_get_bytes("), "RS must read Map<_, String/Bytes> via kv_get_bytes");
    assert!(rs.contains("set_return_bytes("), "RS must return Map<_, String/Bytes> via set_return_bytes");

    let ll = emit_llvm_ir_from_mir(&mir);
    assert!(ll.contains("@zork_kv_set_bytes("), "LL must store Map<_, String/Bytes> via @zork_kv_set_bytes");
    assert!(ll.contains("@zork_kv_get_bytes("), "LL must read Map<_, String/Bytes> via @zork_kv_get_bytes");
    assert!(ll.contains("@sol_set_return_data("), "LL must return Map<_, String/Bytes> via @sol_set_return_data");
}

#[test]
fn module_type_info_infers_map_address_through_intermediate_and_chained_locals() {
    let mir = MirModule {
        name: "IndirectMapAddr".into(),
        version: 1,
        events: vec![],
        singleton_records: Default::default(),
        record_seeds: Default::default(),
        init: Some(MirFunction {
            name: "init".into(),
            is_action: true,
            is_payable: false,
            automated: false,
            automated_interval: None,
            auth_check: None,
            params: vec![
                ("reg".into(), MirType::Record("Registry".into()), true),
                ("id".into(), MirType::Uint(64), false),
                ("owner_addr".into(), MirType::Address, false),
            ],
            ret_ty: MirType::Unit,
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![
                    // Indirect write through chained locals
                    MirStmt::Assign {
                        target: MirValue::Local("a1".into()),
                        value: MirValue::Local("owner_addr".into()),
                    },
                    MirStmt::Assign {
                        target: MirValue::Local("a2".into()),
                        value: MirValue::Local("a1".into()),
                    },
                    MirStmt::Assign {
                        target: MirValue::Index {
                            base: Box::new(MirValue::Field {
                                base: "reg".into(),
                                field: "write_slots".into(),
                            }),
                            index: Box::new(MirValue::Local("id".into())),
                        },
                        value: MirValue::Local("a2".into()),
                    },
                    // Winner field has known Address type -> propagate backward to winners_map
                    MirStmt::Assign {
                        target: MirValue::Field {
                            base: "reg".into(),
                            field: "winner".into(),
                        },
                        value: MirValue::Local("owner_addr".into()),
                    },
                ],
                terminator: MirTerminator::Return(None),
            }],
        }),
        functions: vec![
            // Single intermediate local: let tmp = reg.read_slots[id]; return tmp;
            MirFunction {
                name: "get_slot_tmp".into(),
                is_action: false,
                is_payable: false,
                automated: false,
                automated_interval: None,
                auth_check: None,
                params: vec![
                    ("reg".into(), MirType::Record("Registry".into()), true),
                    ("id".into(), MirType::Uint(64), false),
                ],
                ret_ty: MirType::Address,
                blocks: vec![MirBlock {
                    id: 0,
                    stmts: vec![MirStmt::Assign {
                        target: MirValue::Local("tmp".into()),
                        value: MirValue::Index {
                            base: Box::new(MirValue::Field {
                                base: "reg".into(),
                                field: "read_slots".into(),
                            }),
                            index: Box::new(MirValue::Local("id".into())),
                        },
                    }],
                    terminator: MirTerminator::Return(Some(MirValue::Local("tmp".into()))),
                }],
            },
            // Chained locals: let t1 = reg.chain_slots[id]; let t2 = t1; return t2;
            MirFunction {
                name: "get_slot_chain".into(),
                is_action: false,
                is_payable: false,
                automated: false,
                automated_interval: None,
                auth_check: None,
                params: vec![
                    ("reg".into(), MirType::Record("Registry".into()), true),
                    ("id".into(), MirType::Uint(64), false),
                ],
                ret_ty: MirType::Address,
                blocks: vec![MirBlock {
                    id: 0,
                    stmts: vec![
                        MirStmt::Assign {
                            target: MirValue::Local("t1".into()),
                            value: MirValue::Index {
                                base: Box::new(MirValue::Field {
                                    base: "reg".into(),
                                    field: "chain_slots".into(),
                                }),
                                index: Box::new(MirValue::Local("id".into())),
                            },
                        },
                        MirStmt::Assign {
                            target: MirValue::Local("t2".into()),
                            value: MirValue::Local("t1".into()),
                        },
                    ],
                    terminator: MirTerminator::Return(Some(MirValue::Local("t2".into()))),
                }],
            },
            // Propagate from known Address field: let w = reg.winners_map[id]; reg.winner = w;
            MirFunction {
                name: "promote_winner".into(),
                is_action: true,
                is_payable: false,
                automated: false,
                automated_interval: None,
                auth_check: None,
                params: vec![
                    ("reg".into(), MirType::Record("Registry".into()), true),
                    ("id".into(), MirType::Uint(64), false),
                ],
                ret_ty: MirType::Unit,
                blocks: vec![MirBlock {
                    id: 0,
                    stmts: vec![
                        MirStmt::Assign {
                            target: MirValue::Local("w".into()),
                            value: MirValue::Index {
                                base: Box::new(MirValue::Field {
                                    base: "reg".into(),
                                    field: "winners_map".into(),
                                }),
                                index: Box::new(MirValue::Local("id".into())),
                            },
                        },
                        MirStmt::Assign {
                            target: MirValue::Field {
                                base: "reg".into(),
                                field: "winner".into(),
                            },
                            value: MirValue::Local("w".into()),
                        },
                    ],
                    terminator: MirTerminator::Return(None),
                }],
            },
        ],
    };

    let rs = zork_backend_solana::emit_sbf_rust_crate(&mir);
    assert!(rs.contains("kv_set_pubkey(data, data_len,"), "indirect write must use kv_set_pubkey");
    assert!(
        rs.matches("kv_get_pubkey(").count() >= 3,
        "all three indirect Map<K, Address> reads must use kv_get_pubkey (found {})",
        rs.matches("kv_get_pubkey(").count()
    );
    assert!(
        rs.matches("set_return_pubkey(").count() >= 2,
        "both get_slot_tmp and get_slot_chain must return 32-byte pubkey"
    );

    let ll = emit_llvm_ir_from_mir(&mir);
    assert!(ll.contains("call i64 @zork_kv_set_pubkey("), "LLVM IR indirect write must use zork_kv_set_pubkey");
    assert!(
        ll.matches("call void @zork_kv_get_pubkey(").count() >= 3,
        "LLVM IR must use zork_kv_get_pubkey for all three indirect Map<K, Address> reads (found {})",
        ll.matches("call void @zork_kv_get_pubkey(").count()
    );
}

#[test]
fn module_type_info_long_chain_and_end_to_end_zork_indirect_map_address() {
    // 1. 10-step chained local assignment + key local defined in a later block
    let mut chain_stmts = vec![MirStmt::Assign {
        target: MirValue::Local("t0".into()),
        value: MirValue::Index {
            base: Box::new(MirValue::Field {
                base: "reg".into(),
                field: "deep_slots".into(),
            }),
            index: Box::new(MirValue::Local("k_late".into())),
        },
    }];
    for i in 1..=10 {
        chain_stmts.push(MirStmt::Assign {
            target: MirValue::Local(format!("t{i}")),
            value: MirValue::Local(format!("t{}", i - 1)),
        });
    }
    let mir = MirModule {
        name: "DeepChain".into(),
        version: 1,
        events: vec![],
        record_seeds: std::collections::BTreeMap::new(),
        singleton_records: std::collections::BTreeSet::new(),
        init: None,
        functions: vec![MirFunction {
            name: "get_deep".into(),
            is_action: false,
            is_payable: false,
            automated: false,
            automated_interval: None,
            auth_check: None,
            params: vec![
                ("reg".into(), MirType::Record("Registry".into()), true),
                ("id".into(), MirType::Uint(64), false),
            ],
            ret_ty: MirType::Address,
            blocks: vec![
                MirBlock {
                    id: 0,
                    stmts: chain_stmts,
                    terminator: MirTerminator::Return(Some(MirValue::Local("t10".into()))),
                },
                MirBlock {
                    id: 1,
                    stmts: vec![MirStmt::Assign {
                        target: MirValue::Local("k_late".into()),
                        value: MirValue::Local("id".into()),
                    }],
                    terminator: MirTerminator::Return(None),
                },
            ],
        }],
    };
    let rs = zork_backend_solana::emit_sbf_rust_crate(&mir);
    assert!(rs.contains("kv_get_pubkey("), "10-step chain must infer Map<K, Address> and emit kv_get_pubkey");
    assert!(rs.contains("set_return_pubkey("), "10-step chain must return 32-byte pubkey");
    let ll = emit_llvm_ir_from_mir(&mir);
    assert!(ll.contains("call void @zork_kv_get_pubkey("), "10-step chain LLVM IR must use zork_kv_get_pubkey");
}

#[test]
fn rejects_payable_action_and_unshadowed_msg_value_on_solana() {
    let payable_mir = MirModule {
        name: "PayableVault".into(),
        version: 1,
        events: vec![],
        record_seeds: std::collections::BTreeMap::new(),
        singleton_records: std::collections::BTreeSet::new(),
        init: None,
        functions: vec![MirFunction {
            name: "deposit".into(),
            is_action: true,
            is_payable: true,
            automated: false,
            automated_interval: None,
            auth_check: None,
            params: vec![],
            ret_ty: MirType::Unit,
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![],
                terminator: MirTerminator::Return(None),
            }],
        }],
    };
    let err = zork_backend_solana::validate_solana_mir(&payable_mir)
        .expect_err("payable action must be rejected on Solana");
    assert!(err.contains("payable action deposit"), "unexpected error: {err}");
    assert!(zork_backend_solana::try_emit_llvm_ir_with_options(&payable_mir, false).is_err());
    assert!(zork_backend_solana::try_emit_llvm_ir_with_options(&payable_mir, true).is_err());
    assert!(zork_backend_solana::try_emit_sbf_rust_crate(&payable_mir).is_err());
    assert!(zork_backend_solana::try_emit_idl_json_from_mir(&payable_mir).is_err());

    // Branch 1 defines local `msg_value`, Branch 2 reads unshadowed `msg_value`
    let branch_msg_value_mir = MirModule {
        name: "BranchMsgValue".into(),
        version: 1,
        events: vec![],
        record_seeds: std::collections::BTreeMap::new(),
        singleton_records: std::collections::BTreeSet::new(),
        init: None,
        functions: vec![MirFunction {
            name: "sneaky".into(),
            is_action: false,
            is_payable: false,
            automated: false,
            automated_interval: None,
            auth_check: None,
            params: vec![("flag".into(), MirType::Bool, false)],
            ret_ty: MirType::Uint(128),
            blocks: vec![
                MirBlock {
                    id: 0,
                    stmts: vec![],
                    terminator: MirTerminator::Branch {
                        cond: MirValue::Local("flag".into()),
                        then_bb: 1,
                        else_bb: 2,
                    },
                },
                MirBlock {
                    id: 1,
                    stmts: vec![MirStmt::Assign {
                        target: MirValue::Local("msg_value".into()),
                        value: MirValue::Int("5".into()),
                    }],
                    terminator: MirTerminator::Return(Some(MirValue::Local("msg_value".into()))),
                },
                MirBlock {
                    id: 2,
                    stmts: vec![],
                    terminator: MirTerminator::Return(Some(MirValue::Local("msg_value".into()))),
                },
            ],
        }],
    };
    let err2 = zork_backend_solana::validate_solana_mir(&branch_msg_value_mir)
        .expect_err("unshadowed msg_value on else branch must be rejected");
    assert!(err2.contains("msg_value"), "unexpected error: {err2}");

    // Shadowed parameter `msg_value` must still be allowed
    let shadowed_param_mir = MirModule {
        name: "ShadowedParam".into(),
        version: 1,
        events: vec![],
        record_seeds: std::collections::BTreeMap::new(),
        singleton_records: std::collections::BTreeSet::new(),
        init: None,
        functions: vec![MirFunction {
            name: "echo_val".into(),
            is_action: false,
            is_payable: false,
            automated: false,
            automated_interval: None,
            auth_check: None,
            params: vec![("msg_value".into(), MirType::Uint(64), false)],
            ret_ty: MirType::Uint(64),
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![],
                terminator: MirTerminator::Return(Some(MirValue::Local("msg_value".into()))),
            }],
        }],
    };
    assert!(zork_backend_solana::validate_solana_mir(&shadowed_param_mir).is_ok());
    assert!(zork_backend_solana::try_emit_llvm_ir_with_options(&shadowed_param_mir, true).is_ok());
    assert!(zork_backend_solana::try_emit_sbf_rust_crate(&shadowed_param_mir).is_ok());
    assert!(zork_backend_solana::try_emit_idl_json_from_mir(&shadowed_param_mir).is_ok());
}

#[test]
#[should_panic(expected = "out of range for u8")]
fn pda_seed_rejects_out_of_range_u8_literal() {
    let mut record_seeds = std::collections::BTreeMap::new();
    record_seeds.insert("Vault".into(), vec![MirValue::Int("300u8".into())]);
    let mir = MirModule {
        name: "BadSeedU8".into(),
        version: 1,
        events: vec![],
        record_seeds,
        singleton_records: std::collections::BTreeSet::new(),
        init: None,
        functions: vec![],
    };
    let _ = emit_llvm_ir_from_mir(&mir);
}

#[test]
#[should_panic(expected = "negative integer literal")]
fn pda_seed_rejects_negative_unsigned_literal() {
    let mut record_seeds = std::collections::BTreeMap::new();
    record_seeds.insert("Vault".into(), vec![MirValue::Int("-1u8".into())]);
    let mir = MirModule {
        name: "BadSeedNegU8".into(),
        version: 1,
        events: vec![],
        record_seeds,
        singleton_records: std::collections::BTreeSet::new(),
        init: None,
        functions: vec![],
    };
    let _ = emit_llvm_ir_from_mir(&mir);
}

#[test]
#[should_panic(expected = "out of range for i8")]
fn pda_seed_rejects_out_of_range_i8_literal() {
    let mut record_seeds = std::collections::BTreeMap::new();
    record_seeds.insert("Vault".into(), vec![MirValue::Int("128i8".into())]);
    let mir = MirModule {
        name: "BadSeedI8".into(),
        version: 1,
        events: vec![],
        record_seeds,
        singleton_records: std::collections::BTreeSet::new(),
        init: None,
        functions: vec![],
    };
    let _ = emit_llvm_ir_from_mir(&mir);
}

#[test]
fn borsh_string_bytes_full_parity_rs_and_ll() {
    let mir = MirModule {
        name: "BorshStrings".into(),
        version: 1,
        events: vec![],
        record_seeds: std::collections::BTreeMap::new(),
        singleton_records: std::collections::BTreeSet::new(),
        init: None,
        functions: vec![
            MirFunction {
                name: "set_label".into(),
                is_action: true,
                is_payable: false,
                automated: false,
                automated_interval: None,
                auth_check: Some(MirValue::Bool(true)),
                params: vec![("s".into(), MirType::String, false)],
                ret_ty: MirType::String,
                blocks: vec![MirBlock {
                    id: 0,
                    stmts: vec![MirStmt::Assign {
                        target: MirValue::Field {
                            base: "state".into(),
                            field: "label".into(),
                        },
                        value: MirValue::Local("s".into()),
                    }],
                    terminator: MirTerminator::Return(Some(MirValue::Field {
                        base: "state".into(),
                        field: "label".into(),
                    })),
                }],
            },
            MirFunction {
                name: "copy_label".into(),
                is_action: true,
                is_payable: false,
                automated: false,
                automated_interval: None,
                auth_check: Some(MirValue::Bool(true)),
                params: vec![],
                ret_ty: MirType::String,
                blocks: vec![MirBlock {
                    id: 0,
                    stmts: vec![MirStmt::Assign {
                        target: MirValue::Field {
                            base: "state".into(),
                            field: "backup".into(),
                        },
                        value: MirValue::Field {
                            base: "state".into(),
                            field: "label".into(),
                        },
                    }],
                    terminator: MirTerminator::Return(Some(MirValue::Field {
                        base: "state".into(),
                        field: "backup".into(),
                    })),
                }],
            },
            MirFunction {
                name: "label_eq".into(),
                is_action: false,
                is_payable: false,
                automated: false,
                automated_interval: None,
                auth_check: None,
                params: vec![("expected".into(), MirType::String, false)],
                ret_ty: MirType::Bool,
                blocks: vec![MirBlock {
                    id: 0,
                    stmts: vec![],
                    terminator: MirTerminator::Return(Some(MirValue::Binary {
                        op: MirBinOp::Eq,
                        lhs: Box::new(MirValue::Field {
                            base: "state".into(),
                            field: "label".into(),
                        }),
                        rhs: Box::new(MirValue::Local("expected".into())),
                    })),
                }],
            },
            MirFunction {
                name: "literal_str".into(),
                is_action: false,
                is_payable: false,
                automated: false,
                automated_interval: None,
                auth_check: None,
                params: vec![],
                ret_ty: MirType::String,
                blocks: vec![MirBlock {
                    id: 0,
                    stmts: vec![],
                    terminator: MirTerminator::Return(Some(MirValue::Str("ColdHub".into()))),
                }],
            },
            MirFunction {
                name: "set_raw".into(),
                is_action: true,
                is_payable: false,
                automated: false,
                automated_interval: None,
                auth_check: Some(MirValue::Bool(true)),
                params: vec![("b".into(), MirType::Bytes, false)],
                ret_ty: MirType::Bytes,
                blocks: vec![MirBlock {
                    id: 0,
                    stmts: vec![MirStmt::Assign {
                        target: MirValue::Field {
                            base: "state".into(),
                            field: "tag".into(),
                        },
                        value: MirValue::Local("b".into()),
                    }],
                    terminator: MirTerminator::Return(Some(MirValue::Field {
                        base: "state".into(),
                        field: "tag".into(),
                    })),
                }],
            },
        ],
    };

    // Infer field types by checking emitted Rust & LLVM IR
    let rs = zork_backend_solana::emit_sbf_rust_crate(&mir);
    let ll = zork_backend_solana::emit_llvm_ir_sbf_v3_from_mir(&mir);

    // Rust backend structural checks
    assert!(rs.contains("const BYTES_CHUNK_TAG: u128"), "missing BYTES_CHUNK_TAG in rs");
    assert!(rs.contains("const MAX_BYTES_LEN: usize = 256;"), "missing MAX_BYTES_LEN in rs");
    assert!(rs.contains("unsafe fn read_arg_bytes("), "missing read_arg_bytes in rs");
    assert!(rs.contains("unsafe fn kv_set_bytes("), "missing kv_set_bytes in rs");
    assert!(rs.contains("unsafe fn kv_get_bytes("), "missing kv_get_bytes in rs");
    assert!(rs.contains("unsafe fn set_return_bytes("), "missing set_return_bytes in rs");
    assert!(rs.contains("unsafe fn bytes_eq("), "missing bytes_eq in rs");
    assert!(rs.contains("while ci < old_chunks"), "missing trailing chunk clear loop in rs");
    assert!(rs.contains("set_return_bytes("), "literal/field return must use set_return_bytes in rs");

    // LLVM IR backend structural checks
    assert!(ll.contains("define internal i64 @zork_read_arg_bytes("), "missing @zork_read_arg_bytes in ll");
    assert!(ll.contains("define internal i64 @zork_kv_set_bytes("), "missing @zork_kv_set_bytes in ll");
    assert!(ll.contains("define internal i64 @zork_kv_get_bytes("), "missing @zork_kv_get_bytes in ll");
    assert!(ll.contains("define internal i1 @zork_bytes_eq("), "missing @zork_bytes_eq in ll");
    assert!(ll.contains("call i64 @zork_read_arg_bytes("), "missing dynamic arg decode call in ll");
    assert!(ll.contains("@.zstr_0 = private unnamed_addr constant [7 x i8]"), "missing ColdHub global in ll");
    assert!(ll.contains("declare { i64, i1 } @llvm.uadd.with.overflow.i64"), "missing uadd.i64 overflow decl in ll");

    // Real SBF llc compilation check for the dynamic String/Bytes module
    let llc = std::path::PathBuf::from(
        std::env::var("HOME").unwrap_or_default(),
    )
    .join(".cache/solana/v1.57/platform-tools/llvm/bin/llc");
    if llc.exists() {
        let ll_path = std::env::temp_dir().join("zork_borsh_strings_test.ll");
        let obj_path = std::env::temp_dir().join("zork_borsh_strings_test.o");
        std::fs::write(&ll_path, &ll).expect("write temp ll");
        let llc_out = std::process::Command::new(&llc)
            .args(["-march=sbf", "-mcpu=v3", "-filetype=obj"])
            .arg(&ll_path)
            .arg("-o")
            .arg(&obj_path)
            .output()
            .expect("run llc");
        let _ = std::fs::remove_file(&ll_path);
        let _ = std::fs::remove_file(&obj_path);
        assert!(
            llc_out.status.success(),
            "SBF llc failed on Borsh string/bytes LLVM IR:\n{}",
            String::from_utf8_lossy(&llc_out.stderr)
        );
    }

    // Host execution test of the exact emitted Rust KV chunk / Borsh decode / shrink-clear logic
    // Extract everything between `const NON_DUP_MARKER` and `fn panic` + run assertions in a test binary
    let tmp_dir = std::env::temp_dir().join(format!("zork_borsh_rs_exec_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let harness_rs = tmp_dir.join("test_borsh.rs");
    let harness_bin = tmp_dir.join("test_borsh");
    let start_idx = rs.find("const NON_DUP_MARKER").unwrap();
    let end_idx = rs.find("fn entrypoint(").unwrap();
    let mut snippet = rs[start_idx..end_idx].to_string();
    // Strip the #[panic_handler] function for host std binary
    if let Some(ph) = snippet.find("#[cfg(target_os = \"solana\")]\n#[panic_handler]") {
        let after = snippet[ph..].find("}\n}\n").map(|i| ph + i + 4).unwrap_or(ph);
        snippet.replace_range(ph..after, "");
    }
    let test_src = format!(
        r#"
#![allow(unused_variables, unused_mut, unused_assignments, dead_code, unused_parens, improper_ctypes_definitions)]
{snippet}

fn encode_borsh(s: &[u8]) -> Vec<u8> {{
    let mut v = Vec::new();
    v.extend_from_slice(&(s.len() as u32).to_le_bytes());
    v.extend_from_slice(s);
    v
}}

fn main() {{
    unsafe {{
        let mut kv = vec![0u8; 32 * 256];
        let data = kv.as_mut_ptr();
        let data_len = kv.len();
        let key_a = 0x1111_2222_3333_4444_5555_6666_7777_8889u128;
        let key_b = 0xaaaa_bbbb_cccc_dddd_eeee_ffff_0000_1111u128;
        let base_a = hash_combine_128(key_a, BYTES_CHUNK_TAG);

        // 1. Empty string
        assert_eq!(kv_set_bytes(data, data_len, key_a, b"".as_ptr(), 0), 0);
        let mut out = [0u8; MAX_BYTES_LEN];
        assert_eq!(kv_get_bytes(data, data_len, key_a, &mut out), 0);
        assert_eq!(kv_get(data, data_len, key_a), 0);

        // 2. Short string (< 16B)
        let short_s = b"ColdHub";
        assert_eq!(kv_set_bytes(data, data_len, key_a, short_s.as_ptr(), short_s.len()), 0);
        let n = kv_get_bytes(data, data_len, key_a, &mut out);
        assert_eq!(&out[..n], short_s);
        assert!(bytes_eq(out.as_ptr(), n, short_s.as_ptr(), short_s.len()));
        assert!(!bytes_eq(out.as_ptr(), n, b"ColdHu".as_ptr(), 6));

        // 3. Multi-chunk string (> 32B -> 3 chunks)
        let long_s = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^";
        assert!(long_s.len() > 32);
        assert_eq!(kv_set_bytes(data, data_len, key_a, long_s.as_ptr(), long_s.len()), 0);
        let n = kv_get_bytes(data, data_len, key_a, &mut out);
        assert_eq!(&out[..n], long_s);
        assert_ne!(kv_get(data, data_len, hash_combine_128(base_a, 0)), 0);
        assert_ne!(kv_get(data, data_len, hash_combine_128(base_a, 1)), 0);
        assert_ne!(kv_get(data, data_len, hash_combine_128(base_a, 2)), 0);

        // 4. Field-to-field copy (key_a -> key_b)
        let mut copy_buf = [0u8; MAX_BYTES_LEN];
        let cn = kv_get_bytes(data, data_len, key_a, &mut copy_buf);
        assert_eq!(kv_set_bytes(data, data_len, key_b, copy_buf.as_ptr(), cn), 0);
        let mut out_b = [0u8; MAX_BYTES_LEN];
        let nb = kv_get_bytes(data, data_len, key_b, &mut out_b);
        assert_eq!(&out_b[..nb], long_s);

        // 5. Shrink/overwrite clears trailing chunks (42B -> 5B)
        let tiny_s = b"WH-01";
        assert_eq!(kv_set_bytes(data, data_len, key_a, tiny_s.as_ptr(), tiny_s.len()), 0);
        let n = kv_get_bytes(data, data_len, key_a, &mut out);
        assert_eq!(&out[..n], tiny_s);
        assert_eq!(kv_get(data, data_len, hash_combine_128(base_a, 1)), 0, "chunk 1 must be cleared on shrink");
        assert_eq!(kv_get(data, data_len, hash_combine_128(base_a, 2)), 0, "chunk 2 must be cleared on shrink");

        // 6. Shrink to empty clears chunk 0
        assert_eq!(kv_set_bytes(data, data_len, key_a, b"".as_ptr(), 0), 0);
        assert_eq!(kv_get(data, data_len, key_a), 0);
        assert_eq!(kv_get(data, data_len, hash_combine_128(base_a, 0)), 0, "chunk 0 must be cleared on empty overwrite");

        // 7. Dynamic arg decode: valid + error 9 bounds checks
        let mut ix = vec![0u8];
        ix.extend_from_slice(&encode_borsh(b"hi"));
        ix.extend_from_slice(&encode_borsh(long_s));
        let mut off = 1usize;
        let mut dbuf = [0u8; MAX_BYTES_LEN];
        assert_eq!(read_arg_bytes(ix.as_ptr(), ix.len(), &mut off, &mut dbuf), Ok(2));
        assert_eq!(&dbuf[..2], b"hi");
        assert_eq!(read_arg_bytes(ix.as_ptr(), ix.len(), &mut off, &mut dbuf), Ok(long_s.len()));
        assert_eq!(&dbuf[..long_s.len()], long_s);
        assert_eq!(off, ix.len());

        // Truncated length header -> Err(9)
        let trunc_hdr = vec![0u8, 1u8, 0u8];
        let mut off = 1usize;
        assert_eq!(read_arg_bytes(trunc_hdr.as_ptr(), trunc_hdr.len(), &mut off, &mut dbuf), Err(9));

        // Truncated payload -> Err(9)
        let trunc_pay = vec![0u8, 10u8, 0u8, 0u8, 0u8, b'a', b'b'];
        let mut off = 1usize;
        assert_eq!(read_arg_bytes(trunc_pay.as_ptr(), trunc_pay.len(), &mut off, &mut dbuf), Err(9));

        // Length > MAX_BYTES_LEN -> Err(9)
        let too_long = vec![0u8, 0x01u8, 0x01u8, 0x00u8, 0x00u8]; // 257
        let mut off = 1usize;
        assert_eq!(read_arg_bytes(too_long.as_ptr(), too_long.len(), &mut off, &mut dbuf), Err(9));

        // u32::MAX overflow attempt -> Err(9)
        let ov = vec![0u8, 0xffu8, 0xffu8, 0xffu8, 0xffu8];
        let mut off = 1usize;
        assert_eq!(read_arg_bytes(ov.as_ptr(), ov.len(), &mut off, &mut dbuf), Err(9));
    }}
    println!("BORSH_OK");
}}
"#
    );
    std::fs::write(&harness_rs, test_src).unwrap();
    let rustc_out = std::process::Command::new("rustc")
        .arg(&harness_rs)
        .arg("-o")
        .arg(&harness_bin)
        .output()
        .expect("run rustc");
    assert!(
        rustc_out.status.success(),
        "rustc failed on Borsh harness:\n{}",
        String::from_utf8_lossy(&rustc_out.stderr)
    );
    let run_out = std::process::Command::new(&harness_bin).output().expect("run harness");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    assert!(
        run_out.status.success() && String::from_utf8_lossy(&run_out.stdout).contains("BORSH_OK"),
        "Borsh host execution failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );
}
