use zork_backend_evm::emit_yul_from_mir;
use zork_ir::mir::*;

#[test]
fn emits_strict_yul_from_mir() {
    let mir = MirModule {
        name: "Vault".into(),
        version: 1,
        events: vec![],
        singleton_records: Default::default(),
        record_seeds: Default::default(),
        init: None,
        functions: vec![MirFunction {
            name: "withdraw".into(),
            is_action: true,
            automated: false,
            automated_interval: None,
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

#[test]
fn assembles_direct_evm_bytecode_with_push0_no_solc() {
    use zork_backend_evm::asm::{assemble_mir_to_evm, Op, assemble};
    let mir = MirModule {
        name: "Ping".into(),
        version: 2,
        events: vec![],
        singleton_records: Default::default(),
        record_seeds: Default::default(),
        init: None,
        functions: vec![MirFunction {
            name: "ping".into(),
            is_action: true,
            automated: false,
            automated_interval: None,
            auth_check: Some(MirValue::Bool(true)),
            params: vec![],
            ret_ty: MirType::Unit,
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![],
                terminator: MirTerminator::Return(None),
            }],
        }],
    };
    let bytecode = assemble_mir_to_evm(&mir);
    assert!(!bytecode.is_empty());
    // Must contain Shanghai PUSH0 (0x5f) and REVERT (0xfd)
    assert!(bytecode.contains(&0x5f));
    assert!(bytecode.contains(&0xfd));
    // Verify Cancun opcodes assemble cleanly
    let cancun = assemble(&[Op::Push0, Op::TStore, Op::Push0, Op::TLoad, Op::MCopy]);
    assert_eq!(cancun, vec![0x5f, 0x5d, 0x5f, 0x5c, 0x5e]);

    // Verify Cancun/Osaka transient-storage guard emits TLOAD (0x5c) and TSTORE (0x5d)
    let t_bytecode = zork_backend_evm::asm::assemble_mir_to_evm_with_options(&mir, true);
    assert!(t_bytecode.contains(&0x5c));
    assert!(t_bytecode.contains(&0x5d));

    // Verify Osaka EIP-7939 CLZ (0x1e) opcode encoding & version enum
    assert_eq!(assemble(&[Op::Clz]), vec![0x1e]);
    assert!(zork_backend_evm::asm::EvmVersion::Osaka.uses_transient_guard());
    assert!(!zork_backend_evm::asm::EvmVersion::Shanghai.uses_transient_guard());
}

#[test]
fn emits_keccak_keyed_record_and_nested_dict_slots() {
    use zork_backend_evm::abi::abi_type_name;
    use zork_backend_evm::asm::assemble_mir_to_evm;

    assert_eq!(
        abi_type_name(&MirType::Map {
            key: Box::new(MirType::Address),
            value: Box::new(MirType::Uint(128)),
        }),
        "bytes32"
    );

    let mir = MirModule {
        name: "Ledger".into(),
        version: 1,
        events: vec![],
        singleton_records: Default::default(),
        record_seeds: Default::default(),
        init: Some(MirFunction {
            name: "init".into(),
            is_action: false,
            automated: false,
            automated_interval: None,
            auth_check: None,
            params: vec![("state".into(), MirType::Record("State".into()), true)],
            ret_ty: MirType::Unit,
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![MirStmt::Assign {
                    target: MirValue::Field { base: "state".into(), field: "threshold".into() },
                    value: MirValue::Int("2".into()),
                }],
                terminator: MirTerminator::Return(None),
            }],
        }),
        functions: vec![MirFunction {
            name: "approve".into(),
            is_action: true,
            automated: false,
            automated_interval: None,
            auth_check: Some(MirValue::Caller),
            params: vec![
                ("state".into(), MirType::Record("State".into()), true),
                ("owner".into(), MirType::Address, false),
                ("spender".into(), MirType::Address, false),
                ("amount".into(), MirType::Uint(128), false),
            ],
            ret_ty: MirType::Unit,
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![MirStmt::Assign {
                    target: MirValue::Index {
                        base: Box::new(MirValue::Index {
                            base: Box::new(MirValue::Field { base: "state".into(), field: "allowances".into() }),
                            index: Box::new(MirValue::Local("owner".into())),
                        }),
                        index: Box::new(MirValue::Local("spender".into())),
                    },
                    value: MirValue::Local("amount".into()),
                }],
                terminator: MirTerminator::Return(None),
            }],
        }],
    };

    let yul = emit_yul_from_mir(&mir);
    assert!(yul.contains("function initMapSlot("));
    assert!(yul.contains("function mapSlot("));
    assert!(yul.contains("keccak256("));
    assert!(yul.contains("mapSlot(arg_spender, mapSlot(arg_owner, mapSlot(arg_state,"));

    let bytecode = assemble_mir_to_evm(&mir);
    assert!(bytecode.contains(&0x20), "native bytecode must emit KECCAK256 (0x20)");
}

#[test]
fn hashes_string_dict_keys_distinctly_and_encodes_large_ints_and_hex() {
    use zork_backend_evm::abi::keccak256;
    use zork_backend_evm::asm::assemble_mir_to_evm;

    let alpha_hash = keccak256(b"alpha");
    let beta_hash = keccak256(b"beta");
    let alpha_hex = format!("0x{}", alpha_hash.iter().map(|b| format!("{b:02x}")).collect::<String>());
    let beta_hex = format!("0x{}", beta_hash.iter().map(|b| format!("{b:02x}")).collect::<String>());
    assert_ne!(alpha_hex, beta_hex);

    let mir = MirModule {
        name: "StrDict".into(),
        version: 1,
        events: vec![],
        singleton_records: Default::default(),
        record_seeds: Default::default(),
        init: Some(MirFunction {
            name: "init".into(),
            is_action: false,
            automated: false,
            automated_interval: None,
            auth_check: None,
            params: vec![("state".into(), MirType::Record("State".into()), true)],
            ret_ty: MirType::Unit,
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![
                    MirStmt::Assign {
                        target: MirValue::Index {
                            base: Box::new(MirValue::Field { base: "state".into(), field: "labels".into() }),
                            index: Box::new(MirValue::Str("alpha".into())),
                        },
                        value: MirValue::Int("1000000000000000000000".into()), // 1e21 > u64::MAX
                    },
                    MirStmt::Assign {
                        target: MirValue::Index {
                            base: Box::new(MirValue::Field { base: "state".into(), field: "labels".into() }),
                            index: Box::new(MirValue::Str("beta".into())),
                        },
                        value: MirValue::Int("0xdeadbeef".into()),
                    },
                ],
                terminator: MirTerminator::Return(None),
            }],
        }),
        functions: vec![],
    };

    let yul = emit_yul_from_mir(&mir);
    assert!(yul.contains(&alpha_hex), "Yul must hash string key 'alpha' with keccak256");
    assert!(yul.contains(&beta_hex), "Yul must hash string key 'beta' with keccak256");

    let bytecode = assemble_mir_to_evm(&mir);
    assert!(
        bytecode.windows(32).any(|w| w == alpha_hash),
        "native bytecode must embed keccak256('alpha')"
    );
    assert!(
        bytecode.windows(32).any(|w| w == beta_hash),
        "native bytecode must embed keccak256('beta')"
    );
    assert!(
        bytecode.windows(4).any(|w| w == [0xde, 0xad, 0xbe, 0xef]),
        "native bytecode must encode hex literal 0xdeadbeef"
    );
    // 1000000000000000000000 = 0x3635c9adc5dea00000 (9 bytes)
    let expected_1e21 = [0x36u8, 0x35, 0xc9, 0xad, 0xc5, 0xde, 0xa0, 0x00, 0x00];
    assert!(
        bytecode.windows(expected_1e21.len()).any(|w| w == expected_1e21),
        "native bytecode must encode decimal literal > u64::MAX (1e21)"
    );
}

#[test]
fn emits_full_abi_entries_keccak_event_topic_and_staticcall_safe_view() {
    use zork_backend_evm::abi::event_topic;

    let mir = MirModule {
        name: "ViewAbi".into(),
        version: 1,
        events: vec![],
        singleton_records: Default::default(),
        record_seeds: Default::default(),
        init: None,
        functions: vec![
            MirFunction {
                name: "ping".into(),
                is_action: true,
                automated: false,
                automated_interval: None,
                auth_check: Some(MirValue::Bool(true)),
                params: vec![],
                ret_ty: MirType::Unit,
                blocks: vec![MirBlock {
                    id: 0,
                    stmts: vec![MirStmt::Emit {
                        event_name: "Pinged".into(),
                        args: vec![MirValue::Int("1".into())],
                    }],
                    terminator: MirTerminator::Return(None),
                }],
            },
            MirFunction {
                name: "get_val".into(),
                is_action: false,
                automated: false,
                automated_interval: None,
                auth_check: None,
                params: vec![],
                ret_ty: MirType::Uint(256),
                blocks: vec![MirBlock {
                    id: 0,
                    stmts: vec![],
                    terminator: MirTerminator::Return(Some(MirValue::Int("42".into()))),
                }],
            },
        ],
    };

    let yul = emit_yul_from_mir(&mir);
    let topic = event_topic("Pinged");
    let topic_hex = format!("0x{}", topic.iter().map(|b| format!("{b:02x}")).collect::<String>());
    assert!(yul.contains(&topic_hex), "Yul log1 must emit full 32-byte keccak256 topic");

    let abi = zork_backend_evm::emit_abi_json_from_mir(&mir);
    assert!(abi.contains("\"stateMutability\":\"nonpayable\""));
    assert!(abi.contains("\"stateMutability\":\"view\""));
    assert!(abi.contains("\"outputs\":[{\"name\":\"\",\"type\":\"uint256\"}]"));
    assert!(abi.contains("\"type\":\"event\",\"name\":\"Pinged\""));

    // View-only contract must not emit SSTORE (0x55) or TSTORE (0x5d) in runtime dispatch
    let view_only = MirModule {
        name: "PureView".into(),
        version: 1,
        events: vec![],
        singleton_records: Default::default(),
        record_seeds: Default::default(),
        init: Some(MirFunction {
            name: "init".into(),
            is_action: false,
            automated: false,
            automated_interval: None,
            auth_check: None,
            params: vec![],
            ret_ty: MirType::Unit,
            blocks: vec![],
        }),
        functions: vec![MirFunction {
            name: "answer".into(),
            is_action: false,
            automated: false,
            automated_interval: None,
            auth_check: None,
            params: vec![],
            ret_ty: MirType::Uint(64),
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![],
                terminator: MirTerminator::Return(Some(MirValue::Int("42".into()))),
            }],
        }],
    };
    let view_yul = emit_yul_from_mir(&view_only);
    let rt_start = view_yul.find("object \"runtime\"").unwrap();
    let rt_yul = &view_yul[rt_start..];
    let case_pos = rt_yul.find("case 0x").expect("view case missing");
    assert!(
        !rt_yul[case_pos..].contains("enterGuard()"),
        "view case must not call enterGuard()"
    );
    let view_bc = zork_backend_evm::asm::assemble_mir_to_evm_with_options(&view_only, true);
    assert!(!view_bc.contains(&0x5d), "view-only Cancun bytecode must not emit TSTORE");
}

#[test]
fn view_with_local_let_and_binop_is_staticcall_safe_in_yul_and_native() {
    let view_mod = MirModule {
        name: "CalcView".into(),
        version: 1,
        events: vec![],
        singleton_records: Default::default(),
        record_seeds: Default::default(),
        init: None,
        functions: vec![MirFunction {
            name: "sum_plus_one".into(),
            is_action: false,
            automated: false,
            automated_interval: None,
            auth_check: None,
            params: vec![
                ("a".into(), MirType::Uint(128), false),
                ("b".into(), MirType::Uint(128), false),
            ],
            ret_ty: MirType::Uint(128),
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![
                    MirStmt::Assign {
                        target: MirValue::Local("tmp".into()),
                        value: MirValue::Local("a".into()),
                    },
                    MirStmt::CheckedBinOp {
                        dst: "total".into(),
                        op: zork_ir::mir::MirBinOp::Add,
                        lhs: MirValue::Local("tmp".into()),
                        rhs: MirValue::Local("b".into()),
                        ty: MirType::Uint(128),
                    },
                ],
                terminator: MirTerminator::Return(Some(MirValue::Local("total".into()))),
            }],
        }],
    };

    let yul = emit_yul_from_mir(&view_mod);
    let case_pos = yul.find("case 0x").expect("view case missing");
    let case_body = &yul[case_pos..];
    assert!(
        case_body.contains("let arg_tmp := arg_a"),
        "Yul view must bind local via `let`, not sstore:\n{case_body}"
    );
    assert!(
        case_body.contains("let arg_total := safeAdd(arg_tmp, arg_b)"),
        "Yul view must bind CheckedBinOp via `let`:\n{case_body}"
    );
    assert!(
        !case_body.contains("sstore("),
        "Yul view must NEVER emit sstore():\n{case_body}"
    );

    let bc = zork_backend_evm::asm::assemble_mir_to_evm_with_options(&view_mod, false);
    // Skip initcode (which saves deployer caller() to slot 1) and scan ONLY runtime bytecode.
    // Initcode ends with `PUSH2 runtime_start; PUSH0; CODECOPY; PUSH2 rt_len; PUSH0; RETURN; JUMPDEST; PUSH0; PUSH0; REVERT`.
    let rt_start = bc
        .iter()
        .position(|&b| b == 0xfd)
        .expect("init_revert REVERT missing")
        + 1;
    let rt = &bc[rt_start..];
    assert!(!rt.is_empty(), "runtime bytecode must be non-empty");
    let mut has_sstore = false;
    let mut has_tstore = false;
    let mut i = 0;
    while i < rt.len() {
        let op = rt[i];
        if op == 0x55 {
            has_sstore = true;
        } else if op == 0x5d {
            has_tstore = true;
        }
        if (0x60..=0x7f).contains(&op) {
            i += 1 + (op - 0x5f) as usize;
        } else {
            i += 1;
        }
    }
    assert!(!has_sstore, "runtime EVM bytecode for view-only contract with let+binop must NOT execute SSTORE (0x55)");
    assert!(!has_tstore, "runtime EVM bytecode for view-only contract with let+binop must NOT execute TSTORE (0x5d)");
}

#[test]
fn canonical_event_topic_and_abi_match_declared_signature() {
    use zork_backend_evm::abi::{event_signature, event_topic};

    let mir = MirModule {
        name: "TokenEvents".into(),
        version: 1,
        events: vec![
            MirEvent {
                name: "Transfer".into(),
                params: vec![
                    ("from".into(), MirType::Address),
                    ("to".into(), MirType::Address),
                    ("value".into(), MirType::Uint(256)),
                ],
                indexed: vec![],
            },
            MirEvent {
                name: "Approval".into(),
                params: vec![
                    ("owner".into(), MirType::Address),
                    ("spender".into(), MirType::Address),
                    ("amount".into(), MirType::Amount { bits: 256, decimals: 18 }),
                ],
                indexed: vec![],
            },
        ],
        singleton_records: Default::default(),
        record_seeds: Default::default(),
        init: None,
        functions: vec![MirFunction {
            name: "send".into(),
            is_action: true,
            automated: false,
            automated_interval: None,
            auth_check: Some(MirValue::Bool(true)),
            params: vec![
                ("to".into(), MirType::Address, false),
                ("value".into(), MirType::Uint(256), false),
            ],
            ret_ty: MirType::Unit,
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![MirStmt::Emit {
                    event_name: "Transfer".into(),
                    args: vec![
                        MirValue::Caller,
                        MirValue::Local("to".into()),
                        MirValue::Local("value".into()),
                    ],
                }],
                terminator: MirTerminator::Return(None),
            }],
        }],
    };

    assert_eq!(
        event_signature("Transfer", &mir),
        "Transfer(address,address,uint256)"
    );
    assert_eq!(
        event_signature("Approval", &mir),
        "Approval(address,address,uint256)"
    );

    // Well-known Ethereum ERC-20 Transfer(address,address,uint256) topic0
    let transfer_topic = event_topic(&event_signature("Transfer", &mir));
    let transfer_hex = format!(
        "0x{}",
        transfer_topic
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    assert_eq!(
        transfer_hex,
        "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
    );

    let yul = emit_yul_from_mir(&mir);
    assert!(
        yul.contains(&format!("log1(0x80, 96, {transfer_hex})")),
        "Yul must emit canonical Transfer topic0 with 3 ABI-encoded non-indexed args:\n{yul}"
    );

    let bc = zork_backend_evm::asm::assemble_mir_to_evm(&mir);
    assert!(
        bc.windows(32).any(|w| w == transfer_topic),
        "Native EVM bytecode must embed canonical Transfer topic0"
    );

    let abi = zork_backend_evm::emit_abi_json_from_mir(&mir);
    assert!(
        abi.contains(
            r#"{"type":"event","name":"Transfer","inputs":[{"name":"from","type":"address","indexed":false},{"name":"to","type":"address","indexed":false},{"name":"value","type":"uint256","indexed":false}],"anonymous":false}"#
        ),
        "ABI must emit exact declared Transfer event params:\n{abi}"
    );
    assert!(
        abi.contains(
            r#"{"type":"event","name":"Approval","inputs":[{"name":"owner","type":"address","indexed":false},{"name":"spender","type":"address","indexed":false},{"name":"amount","type":"uint256","indexed":false}],"anonymous":false}"#
        ),
        "ABI must also emit declared Approval event even if not emitted in an action:\n{abi}"
    );
    assert!(
        !abi.contains("arg0"),
        "ABI must not contain arg0 placeholders for declared events:\n{abi}"
    );
}

#[test]
fn emits_indexed_topics_and_abi_encoded_data_in_yul_and_native() {
    let mir = MirModule {
        name: "IndexedEv".into(),
        version: 1,
        events: vec![MirEvent {
            name: "Transfer".into(),
            params: vec![
                ("from".into(), MirType::Address),
                ("to".into(), MirType::Address),
                ("value".into(), MirType::Uint(256)),
            ],
            indexed: vec![true, true, false],
        }],
        singleton_records: Default::default(),
        record_seeds: Default::default(),
        init: None,
        functions: vec![MirFunction {
            name: "send".into(),
            is_action: true,
            automated: false,
            automated_interval: None,
            auth_check: Some(MirValue::Bool(true)),
            params: vec![
                ("to".into(), MirType::Address, false),
                ("value".into(), MirType::Uint(256), false),
            ],
            ret_ty: MirType::Unit,
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![MirStmt::Emit {
                    event_name: "Transfer".into(),
                    args: vec![
                        MirValue::Caller,
                        MirValue::Local("to".into()),
                        MirValue::Local("value".into()),
                    ],
                }],
                terminator: MirTerminator::Return(None),
            }],
        }],
    };

    let yul = emit_yul_from_mir(&mir);
    assert!(yul.contains("mstore(0x80, _ev_d0)"), "non-indexed arg must be stored at 0x80:\n{yul}");
    assert!(yul.contains("log3(0x80, 32,"), "2 indexed + topic0 must emit log3 with 32-byte data:\n{yul}");

    let abi = zork_backend_evm::emit_abi_json_from_mir(&mir);
    assert!(abi.contains(r#"{"name":"from","type":"address","indexed":true}"#));
    assert!(abi.contains(r#"{"name":"to","type":"address","indexed":true}"#));
    assert!(abi.contains(r#"{"name":"value","type":"uint256","indexed":false}"#));

    let bc = zork_backend_evm::asm::assemble_mir_to_evm(&mir);
    assert!(bc.contains(&0xa3), "native bytecode must emit LOG3 (0xa3) for 2 indexed params");
}

#[test]
fn dynamic_string_bytes_event_abi_head_tail_encoding() {
    use zork_ir::mir::{MirBlock, MirEvent, MirFunction, MirModule, MirStmt, MirTerminator, MirType, MirValue};

    let long_msg = "abcdefghijklmnopqrstuvwxyz0123456789"; // 36 bytes -> 2 padded data words
    let mir = MirModule {
        name: "DynEvents".into(),
        version: 1,
        events: vec![MirEvent {
            name: "MemoLogged".into(),
            params: vec![
                ("tag".into(), MirType::String),     // indexed -> keccak256 topic
                ("memo".into(), MirType::String),    // dynamic head offset 96 -> len 5 + 1 word (64B)
                ("amount".into(), MirType::Uint(128)), // static word at head offset 32
                ("payload".into(), MirType::Bytes),  // dynamic head offset 160 -> len 36 + 2 words (96B)
            ],
            indexed: vec![true, false, false, false],
        }],
        singleton_records: Default::default(),
        record_seeds: Default::default(),
        init: None,
        functions: vec![MirFunction {
            name: "log_memo".into(),
            is_action: true,
            automated: false,
            automated_interval: None,
            auth_check: None,
            params: vec![("amount".into(), MirType::Uint(128), false)],
            ret_ty: MirType::Unit,
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![MirStmt::Emit {
                    event_name: "MemoLogged".into(),
                    args: vec![
                        MirValue::Str("audit".into()),
                        MirValue::Str("hello".into()),
                        MirValue::Local("amount".into()),
                        MirValue::Str(long_msg.into()),
                    ],
                }],
                terminator: MirTerminator::Return(None),
            }],
        }],
    };

    let yul = emit_yul_from_mir(&mir);
    // Head: 3 words (96 bytes): [96, amount, 160]
    assert!(yul.contains("mstore(0x80, 96)"), "memo head offset must be 96:\n{yul}");
    assert!(yul.contains("mstore(0xa0, _ev_d1)"), "amount must sit in head word 1:\n{yul}");
    assert!(yul.contains("mstore(0xc0, 160)"), "payload head offset must be 160:\n{yul}");
    // Tail 1 (memo = "hello"): abs 0x80+96 = 0xe0, len = 5, word = "hello" right-padded
    assert!(yul.contains("mstore(0xe0, 5)"), "memo tail length must be 5:\n{yul}");
    assert!(
        yul.contains("mstore(0x100, 0x68656c6c6f000000000000000000000000000000000000000000000000000000)"),
        "memo tail word must be right-padded UTF-8:\n{yul}"
    );
    // Tail 2 (payload = 36 bytes): abs 0x80+160 = 0x120, len = 36, 2 words
    assert!(yul.contains("mstore(0x120, 36)"), "payload tail length must be 36:\n{yul}");
    // Total data length: 96 (head) + 64 (memo) + 96 (payload) = 256 bytes, 1 indexed topic + topic0 => log2
    assert!(yul.contains("log2(0x80, 256,"), "log2 must emit 256-byte dynamic ABI payload:\n{yul}");

    // Indexed string topic must be keccak256("audit")
    let audit_hash = zork_backend_evm::abi::keccak256(b"audit");
    let mut audit_hex = String::from("0x");
    for b in audit_hash {
        audit_hex.push_str(&format!("{b:02x}"));
    }
    assert!(yul.contains(&audit_hex), "indexed String topic must use keccak256:\n{yul}");

    // Native bytecode must assemble and emit LOG2 (0xa2)
    let bc = zork_backend_evm::asm::assemble_mir_to_evm(&mir);
    assert!(bc.contains(&0xa2), "native bytecode must emit LOG2 (0xa2)");
    // Check helper for empty string/bytes
    let (empty_len, empty_words) = zork_backend_evm::abi::abi_encode_dynamic_words(b"");
    assert_eq!(empty_len, 0);
    assert!(empty_words.is_empty());
}

#[test]
fn owner_auth_uses_reserved_slot_1_and_scopes_resource_ops_in_yul() {
    let mir = MirModule {
        name: "OwnerAndOps".into(),
        version: 1,
        events: vec![],
        singleton_records: Default::default(),
        record_seeds: Default::default(),
        init: Some(MirFunction {
            name: "init".into(),
            is_action: false,
            automated: false,
            automated_interval: None,
            auth_check: None,
            params: vec![("cfg".into(), MirType::Record("Cfg".into()), true)],
            ret_ty: MirType::Unit,
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![MirStmt::Assign {
                    target: MirValue::Field { base: "cfg".into(), field: "x".into() },
                    value: MirValue::Int("42".into()),
                }],
                terminator: MirTerminator::Return(None),
            }],
        }),
        functions: vec![
            MirFunction {
                name: "owner_only".into(),
                is_action: true,
                automated: false,
                automated_interval: None,
                auth_check: Some(MirValue::Owner),
                params: vec![],
                ret_ty: MirType::Unit,
                blocks: vec![MirBlock {
                    id: 0,
                    stmts: vec![],
                    terminator: MirTerminator::Return(None),
                }],
            },
            MirFunction {
                name: "multi_ops".into(),
                is_action: true,
                automated: false,
                automated_interval: None,
                auth_check: Some(MirValue::Bool(true)),
                params: vec![
                    ("src".into(), MirType::Record("Vault".into()), true),
                    ("dst".into(), MirType::Record("Vault".into()), true),
                    ("amount".into(), MirType::Amount { bits: 128, decimals: 6 }, false),
                ],
                ret_ty: MirType::Unit,
                blocks: vec![MirBlock {
                    id: 0,
                    stmts: vec![
                        MirStmt::Mint { amount: MirValue::Local("amount".into()), to: MirValue::Local("src".into()) },
                        MirStmt::Burn { amount: MirValue::Local("amount".into()), from: MirValue::Local("src".into()) },
                        MirStmt::Transfer {
                            amount: MirValue::Local("amount".into()),
                            from: MirValue::Local("src".into()),
                            to: MirValue::Local("dst".into()),
                        },
                        MirStmt::CheckedBinOp {
                            dst: "p".into(),
                            op: MirBinOp::Mul,
                            lhs: MirValue::Local("amount".into()),
                            rhs: MirValue::Int("2".into()),
                            ty: MirType::Uint(128),
                        },
                    ],
                    terminator: MirTerminator::Return(None),
                }],
            },
        ],
    };

    let layout = zork_backend_evm::abi::StorageLayout::from_mir(&mir);
    assert!(
        layout.slots.values().all(|&s| s >= 2),
        "StorageLayout must never collide with guard slot 0 or owner slot 1: {:?}",
        layout.slots
    );

    let yul = emit_yul_from_mir(&mir);
    assert!(yul.contains("sstore(1, caller())"), "init must record deployer in OWNER_SLOT (1):\n{yul}");
    assert!(
        yul.contains("if iszero(eq(caller(), sload(1)))"),
        "by owner must compare caller() against sload(1), not caller():\n{yul}"
    );
    assert!(
        yul.contains("if shr(128, arg_p) { revert(0, 0) }"),
        "u128 Mul must emit bit-width overflow guard:\n{yul}"
    );
    // Mint/Burn/Transfer must each be wrapped in `{ ... }` blocks so solc accepts them
    assert_eq!(yul.matches("let _from_slot :=").count(), 2);
    assert_eq!(yul.matches("let _to_slot :=").count(), 2);

    // Native bytecode must also assemble cleanly
    let bc = zork_backend_evm::asm::assemble_mir_to_evm(&mir);
    assert!(!bc.is_empty());
}

#[test]
fn singleton_entities_omit_bytes32_params_and_use_direct_storage_slots() {
    let mut singletons = std::collections::BTreeSet::new();
    singletons.insert("CoreConfig".into());
    singletons.insert("CoreLedger".into());

    let mir = MirModule {
        name: "Erc20Singleton".into(),
        version: 1,
        events: vec![],
        singleton_records: singletons,
        record_seeds: Default::default(),
        init: Some(MirFunction {
            name: "init".into(),
            is_action: false,
            automated: false,
            automated_interval: None,
            auth_check: None,
            params: vec![
                ("cfg".into(), MirType::Record("CoreConfig".into()), true),
                ("admin".into(), MirType::Address, false),
            ],
            ret_ty: MirType::Unit,
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![
                    MirStmt::Assign {
                        target: MirValue::Field { base: "cfg".into(), field: "admin".into() },
                        value: MirValue::Local("admin".into()),
                    },
                    MirStmt::Assign {
                        target: MirValue::Field { base: "CoreConfig".into(), field: "total_supply".into() },
                        value: MirValue::Int("0".into()),
                    },
                ],
                terminator: MirTerminator::Return(None),
            }],
        }),
        functions: vec![
            MirFunction {
                name: "mint".into(),
                is_action: true,
                automated: false,
                automated_interval: None,
                auth_check: Some(MirValue::Field { base: "cfg".into(), field: "admin".into() }),
                params: vec![
                    ("cfg".into(), MirType::Record("CoreConfig".into()), true),
                    ("ledger".into(), MirType::Record("CoreLedger".into()), true),
                    ("recipient".into(), MirType::Address, false),
                    ("amount".into(), MirType::Amount { bits: 128, decimals: 6 }, false),
                ],
                ret_ty: MirType::Unit,
                blocks: vec![MirBlock {
                    id: 0,
                    stmts: vec![
                        MirStmt::CheckedBinOp {
                            dst: "t0".into(),
                            op: MirBinOp::Add,
                            lhs: MirValue::Field { base: "cfg".into(), field: "total_supply".into() },
                            rhs: MirValue::Local("amount".into()),
                            ty: MirType::Uint(128),
                        },
                        MirStmt::Assign {
                            target: MirValue::Field { base: "cfg".into(), field: "total_supply".into() },
                            value: MirValue::Local("t0".into()),
                        },
                        MirStmt::Assign {
                            target: MirValue::Index {
                                base: Box::new(MirValue::Field { base: "ledger".into(), field: "balances".into() }),
                                index: Box::new(MirValue::Local("recipient".into())),
                            },
                            value: MirValue::Local("amount".into()),
                        },
                    ],
                    terminator: MirTerminator::Return(None),
                }],
            },
            MirFunction {
                name: "balance_of".into(),
                is_action: false,
                automated: false,
                automated_interval: None,
                auth_check: None,
                params: vec![
                    ("ledger".into(), MirType::Record("CoreLedger".into()), false),
                    ("account".into(), MirType::Address, false),
                ],
                ret_ty: MirType::Amount { bits: 128, decimals: 6 },
                blocks: vec![MirBlock {
                    id: 0,
                    stmts: vec![],
                    terminator: MirTerminator::Return(Some(MirValue::Index {
                        base: Box::new(MirValue::Field { base: "ledger".into(), field: "balances".into() }),
                        index: Box::new(MirValue::Local("account".into())),
                    })),
                }],
            },
        ],
    };

    let abi = zork_backend_evm::emit_abi_json_from_mir(&mir);
    assert!(!abi.contains("bytes32"), "ABI must omit singleton bytes32 params:\n{abi}");
    assert!(abi.contains(r#"{"name":"admin","type":"address"}"#));
    assert!(abi.contains(r#"{"name":"recipient","type":"address"}"#));
    assert!(abi.contains(r#"{"name":"amount","type":"uint128"}"#));
    assert!(abi.contains(r#"{"name":"account","type":"address"}"#));

    let yul = emit_yul_from_mir(&mir);
    let mint_sel = zork_backend_evm::abi::function_selector("mint(address,uint128)");
    let bal_sel = zork_backend_evm::abi::function_selector("balance_of(address)");
    assert!(yul.contains(&format!("case 0x{mint_sel:08x} {{ // mint(address,uint128)")), "\n{yul}");
    assert!(yul.contains(&format!("case 0x{bal_sel:08x} {{ // balance_of(address)")), "\n{yul}");
    assert!(yul.contains("codecopy(0, sub(codesize(), 32), 32)"), "constructor takes only 1 arg (32B):\n{yul}");
    assert!(yul.contains("if lt(calldatasize(), 68)"), "mint takes 2 args (4+64=68B):\n{yul}");
    assert!(yul.contains("if lt(calldatasize(), 36)"), "balance_of takes 1 arg (4+32=36B):\n{yul}");
    assert!(yul.contains("sstore(2, arg_admin)"), "singleton scalar field stores directly at base_slot:\n{yul}");
    assert!(yul.contains("sstore(3, 0)"), "default init for singleton scalar field stores directly at base_slot:\n{yul}");
    assert!(yul.contains("sload(mapSlot(arg_account, 5))"), "singleton dict hashes directly against base_slot:\n{yul}");
    assert!(yul.contains("sstore(mapSlot(arg_recipient, 5), arg_amount)"), "singleton dict writes directly against base_slot:\n{yul}");
    assert!(!yul.contains("initMapSlot(0,"), "singleton default init must not add mapSlot(0, ...) indirection:\n{yul}");

    // Native bytecode must embed the exact clean 4-byte selectors
    let bc = zork_backend_evm::asm::assemble_mir_to_evm(&mir);
    assert!(bc.windows(4).any(|w| w == mint_sel.to_be_bytes()));
    assert!(bc.windows(4).any(|w| w == bal_sel.to_be_bytes()));
}

#[test]
fn singleton_destroy_automated_and_local_val_never_reference_undeclared_arg() {
    let mut singletons = std::collections::BTreeSet::new();
    singletons.insert("Config".into());

    let mir = MirModule {
        name: "SingletonEdge".into(),
        version: 1,
        events: vec![MirEvent {
            name: "Touched".into(),
            params: vec![("id".into(), MirType::Uint(256))],
            indexed: vec![false],
        }],
        singleton_records: singletons,
        record_seeds: Default::default(),
        init: None,
        functions: vec![
            MirFunction {
                name: "tick".into(),
                is_action: true,
                automated: true,
                automated_interval: Some(MirValue::Field {
                    base: "cfg".into(),
                    field: "interval".into(),
                }),
                auth_check: Some(MirValue::Bool(true)),
                params: vec![("cfg".into(), MirType::Record("Config".into()), true)],
                ret_ty: MirType::Unit,
                blocks: vec![MirBlock {
                    id: 0,
                    stmts: vec![MirStmt::Emit {
                        event_name: "Touched".into(),
                        args: vec![MirValue::Local("cfg".into())],
                    }],
                    terminator: MirTerminator::Return(None),
                }],
            },
            MirFunction {
                name: "nuke".into(),
                is_action: true,
                automated: false,
                automated_interval: None,
                auth_check: Some(MirValue::Field {
                    base: "cfg".into(),
                    field: "admin".into(),
                }),
                params: vec![("cfg".into(), MirType::Record("Config".into()), true)],
                ret_ty: MirType::Unit,
                blocks: vec![MirBlock {
                    id: 0,
                    stmts: vec![MirStmt::Destroy {
                        target: MirValue::Local("cfg".into()),
                    }],
                    terminator: MirTerminator::Return(None),
                }],
            },
        ],
    };

    let yul = emit_yul_from_mir(&mir);
    assert!(
        !yul.contains("arg_cfg"),
        "Yul must never reference undeclared arg_cfg for singleton entity:\n{yul}"
    );
    assert!(
        yul.contains("let _last_run_slot := "),
        "automated guard must emit _last_run_slot:\n{yul}"
    );
    assert!(
        !yul.contains("mapSlot(arg_cfg"),
        "destroy/automated on singleton must not hash arg_cfg:\n{yul}"
    );
    let destroy_slot = {
        let mut layout = zork_backend_evm::abi::StorageLayout::from_mir(&mir);
        layout.slot_of_field("__destroyed", "Config")
    };
    assert!(
        yul.contains(&format!("let _d_slot := {destroy_slot}")),
        "destroy on singleton must use direct base_slot {destroy_slot}:\n{yul}"
    );

    let bc = zork_backend_evm::asm::assemble_mir_to_evm(&mir);
    let tick_sel = zork_backend_evm::abi::function_selector("tick()");
    let nuke_sel = zork_backend_evm::abi::function_selector("nuke()");
    assert!(bc.windows(4).any(|w| w == tick_sel.to_be_bytes()));
    assert!(bc.windows(4).any(|w| w == nuke_sel.to_be_bytes()));
}

#[test]
fn dynamic_string_return_abi_encoding_yul_and_native() {
    let long_str = "A very long Zork token name exceeding thirty-two bytes!";
    let mir = MirModule {
        name: "DynRet".into(),
        version: 1,
        events: vec![],
        singleton_records: Default::default(),
        record_seeds: Default::default(),
        init: None,
        functions: vec![
            MirFunction {
                name: "name".into(),
                is_action: false,
                automated: false,
                automated_interval: None,
                auth_check: None,
                params: vec![],
                ret_ty: MirType::String,
                blocks: vec![MirBlock {
                    id: 0,
                    stmts: vec![],
                    terminator: MirTerminator::Return(Some(MirValue::Str("Zork Token".into()))),
                }],
            },
            MirFunction {
                name: "empty".into(),
                is_action: false,
                automated: false,
                automated_interval: None,
                auth_check: None,
                params: vec![],
                ret_ty: MirType::String,
                blocks: vec![MirBlock {
                    id: 0,
                    stmts: vec![],
                    terminator: MirTerminator::Return(Some(MirValue::Str("".into()))),
                }],
            },
            MirFunction {
                name: "longName".into(),
                is_action: false,
                automated: false,
                automated_interval: None,
                auth_check: None,
                params: vec![],
                ret_ty: MirType::String,
                blocks: vec![MirBlock {
                    id: 0,
                    stmts: vec![],
                    terminator: MirTerminator::Return(Some(MirValue::Str(long_str.into()))),
                }],
            },
            MirFunction {
                name: "checkedName".into(),
                is_action: true,
                automated: false,
                automated_interval: None,
                auth_check: Some(MirValue::Bool(true)),
                params: vec![],
                ret_ty: MirType::String,
                blocks: vec![
                    MirBlock {
                        id: 0,
                        stmts: vec![],
                        terminator: MirTerminator::Branch {
                            cond: MirValue::Bool(true),
                            then_bb: 1,
                            else_bb: 2,
                        },
                    },
                    MirBlock {
                        id: 1,
                        stmts: vec![],
                        terminator: MirTerminator::Return(Some(MirValue::Str("OK".into()))),
                    },
                    MirBlock {
                        id: 2,
                        stmts: vec![],
                        terminator: MirTerminator::Revert("bad".into()),
                    },
                ],
            },
        ],
    };

    let yul = emit_yul_from_mir(&mir);
    // Short string: "Zork Token" (10 bytes)
    assert!(
        yul.contains("mstore(0, 0x20)\n        mstore(32, 10)\n        mstore(64, 0x5a6f726b20546f6b656e00000000000000000000000000000000000000000000)\n        return(0, 96)"),
        "short string return must be ABI-encoded:\n{yul}"
    );
    // Empty string: 0 bytes, return(0, 64)
    assert!(
        yul.contains("mstore(0, 0x20)\n        mstore(32, 0)\n        return(0, 64)"),
        "empty string return must be ABI-encoded with length 0 and 64 bytes:\n{yul}"
    );
    // Multi-word string (>32 bytes): 55 bytes -> 2 words -> return(0, 128)
    assert_eq!(long_str.len(), 55);
    assert!(
        yul.contains("mstore(32, 55)") && yul.contains("mstore(96, ") && yul.contains("return(0, 128)"),
        "multi-word string return must write 2 words and return 128 bytes:\n{yul}"
    );
    // CFG action returning string must call exitGuard() and ABI-encode
    assert!(
        yul.contains("exitGuard()\n            mstore(0, 0x20)\n            mstore(32, 2)\n            mstore(64, 0x4f4b000000000000000000000000000000000000000000000000000000000000)\n            return(0, 96)"),
        "CFG action string return must call exitGuard and ABI-encode:\n{yul}"
    );

    // Native bytecode embeds "Zork Token" raw bytes and "OK" raw bytes, not keccak hashes
    let bc = zork_backend_evm::asm::assemble_mir_to_evm(&mir);
    assert!(
        bc.windows(10).any(|w| w == b"Zork Token"),
        "native bytecode must embed raw UTF-8 bytes for string return"
    );
    assert!(
        bc.windows(2).any(|w| w == b"OK"),
        "native bytecode must embed raw UTF-8 bytes for CFG string return"
    );
    assert!(
        bc.windows(long_str.len().min(32)).any(|w| w == &long_str.as_bytes()[..32]),
        "native bytecode must embed first word of multi-word string return"
    );
}

#[test]
fn non_literal_dynamic_return_evaluates_before_writing_abi_header() {
    let mir = MirModule {
        name: "DynLabel".into(),
        version: 1,
        events: vec![],
        singleton_records: ["Cfg".to_string()].into_iter().collect(),
        record_seeds: Default::default(),
        init: None,
        functions: vec![MirFunction {
            name: "label".into(),
            is_action: false,
            automated: false,
            automated_interval: None,
            auth_check: None,
            params: vec![
                ("cfg".into(), MirType::Record("Cfg".into()), false),
                ("key".into(), MirType::Address, false),
            ],
            ret_ty: MirType::String,
            blocks: vec![MirBlock {
                id: 0,
                stmts: vec![],
                terminator: MirTerminator::Return(Some(MirValue::Index {
                    base: Box::new(MirValue::Field {
                        base: "cfg".into(),
                        field: "labels".into(),
                    }),
                    index: Box::new(MirValue::Local("key".into())),
                })),
            }],
        }],
    };

    let yul = emit_yul_from_mir(&mir);
    let m64 = yul.find("mstore(64, sload(mapSlot(").expect("must emit mapSlot into mstore(64, ...)");
    let m0 = yul[m64..].find("mstore(0, 0x20)").expect("must write mstore(0, 0x20) after mstore(64, ...)");
    let m32 = yul[m64..].find("mstore(32, 32)").expect("must write mstore(32, 32) after mstore(64, ...)");
    assert!(m0 < m32, "expected offset 0 header before offset 32 length");

    // Native bytecode must emit `PUSH1 0x40; MSTORE` (60 40 52) after `KECCAK256` (20)
    // and before `PUSH1 0x20; PUSH0; MSTORE` (60 20 5f 52).
    let bc = zork_backend_evm::asm::assemble_mir_to_evm(&mir);
    let pos_m64 = bc
        .windows(3)
        .position(|w| w == [0x60, 0x40, 0x52])
        .expect("native bytecode must store value at offset 64");
    let pos_keccak = bc[..pos_m64]
        .iter()
        .rposition(|&b| b == 0x20)
        .expect("map lookup must compute keccak256 before storing at offset 64");
    assert!(pos_keccak < pos_m64);
    let pos_m0 = bc[pos_m64..]
        .windows(4)
        .position(|w| w == [0x60, 0x20, 0x5f, 0x52])
        .expect("native bytecode must write 0x20 header at offset 0 after offset 64");
    assert!(pos_m0 > 0);
}
