//! SMT-LIB2 invariant encoder and sound k-induction Z3 verifier.
//!
//! - Uses `QF_LIA` with scalar constants for pure singleton-record contracts.
//! - Upgrades to `AUFLIA` for multi-instance entities/resources and `Dict`/`Map`/`Array` fields.
//! - Supports `ZirInstr::{Let, If, CallWithArgs, ExternalCall, Ensure}`, `ZirMetadata`
//!   (`consts`, `roles`, `enums`, `helpers`, `action_meta`, `field_meta`), `old(...)`,
//!   linear constant div/mod, sound nonlinear over-approximation in transitions,
//!   bounded reachability (BMC), and sound `k`-induction.

mod encoder;
mod expr;
mod model;
mod solver;

use zork_ir::{ZirMetadata, ZirModule};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyOutcome {
    Proved,
    Counterexample(String),
    Unknown(String),
    SolverUnavailable,
}

pub fn generate_smtlib(module: &ZirModule) -> String {
    generate_smtlib_with_meta(module, &ZirMetadata::default())
}

pub fn generate_smtlib_with_meta(module: &ZirModule, meta: &ZirMetadata) -> String {
    solver::generate_smtlib_with_meta(module, meta)
}

pub fn verify_module(module: &ZirModule) -> VerifyOutcome {
    verify_module_with_meta(module, &ZirMetadata::default())
}

pub fn verify_module_with_meta(module: &ZirModule, meta: &ZirMetadata) -> VerifyOutcome {
    solver::verify_module_with_meta(module, meta)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zork_ir::{
        ZirAction, ZirField, ZirInit, ZirInstr, ZirInvariant, ZirParam, ZirRecord,
    };

    fn sample_module(inv_cond: &str) -> ZirModule {
        ZirModule {
            name: "Token".into(),
            version: 1,
            entities: vec![ZirRecord {
                name: "State".into(),
                is_resource: false,
                fields: vec![
                    ZirField {
                        name: "supply".into(),
                        ty: "u128".into(),
                        decimals: None,
                        default: None,
                    },
                    ZirField {
                        name: "debt".into(),
                        ty: "i128".into(),
                        decimals: None,
                        default: None,
                    },
                ],
            }],
            resources: vec![],
            actions: vec![],
            events: vec![],
            init: None,
            invariants: vec![ZirInvariant {
                name: "prop".into(),
                condition: inv_cond.into(),
            }],
        }
    }

    #[test]
    fn encodes_invariant_refutation_in_smtlib() {
        let smt = generate_smtlib(&sample_module("supply >= 0"));
        assert!(smt.contains("(declare-const state_supply Int)"));
        assert!(smt.contains("(assert (>= state_supply 0))"));
        assert!(smt.contains("(assert (not (>= state_supply 0)))"));
    }

    #[test]
    fn z3_proves_valid_unsigned_invariant() {
        let res = verify_module(&sample_module("supply >= 0"));
        assert_eq!(res, VerifyOutcome::Proved);
    }

    #[test]
    fn z3_proves_div_by_const_invariant() {
        let res = verify_module(&sample_module("supply / 2 >= 0"));
        assert_eq!(res, VerifyOutcome::Proved);
    }

    #[test]
    fn z3_finds_counterexample_for_invalid_invariant() {
        let res = verify_module(&sample_module("debt >= 0"));
        match res {
            VerifyOutcome::Counterexample(msg) => {
                assert!(msg.contains("invariant 'prop'"));
                assert!(msg.contains("state_debt"));
            }
            other => panic!("expected Counterexample, got {other:?}"),
        }
    }

    #[test]
    fn unsupported_invariant_returns_unknown_not_proved() {
        let res = verify_module(&sample_module("supply ^ 2 >= 0"));
        assert!(
            matches!(res, VerifyOutcome::Unknown(ref msg) if msg.contains("prop")),
            "expected Unknown for skipped invariant, got {res:?}"
        );
    }

    #[test]
    fn mixed_valid_and_skipped_invariants_returns_unknown() {
        let mut m = sample_module("supply >= 0");
        m.invariants.push(ZirInvariant {
            name: "unsupported".into(),
            condition: "supply ^ 2 >= 0".into(),
        });
        let res = verify_module(&m);
        assert!(
            matches!(res, VerifyOutcome::Unknown(ref msg) if msg.contains("unsupported")),
            "expected Unknown when any invariant is skipped, got {res:?}"
        );
    }

    #[test]
    fn z3_verifies_bool_field_invariants() {
        let mut m = sample_module("!paused || supply >= 0");
        m.entities[0].fields.push(ZirField {
            name: "paused".into(),
            ty: "Bool".into(),
            decimals: None,
            default: None,
        });
        assert_eq!(verify_module(&m), VerifyOutcome::Proved);

        m.invariants = vec![ZirInvariant {
            name: "not_paused".into(),
            condition: "paused == false".into(),
        }];
        assert!(matches!(verify_module(&m), VerifyOutcome::Counterexample(_)));
    }

    #[test]
    fn z3_nonlinear_invariant_returns_unknown_not_fake_counterexample() {
        let res = verify_module(&sample_module("supply * debt >= 0"));
        assert!(
            matches!(res, VerifyOutcome::Unknown(_)),
            "expected Unknown for nonlinear QF_LIA query, got {res:?}"
        );
    }

    #[test]
    fn default_value_proves_immutable_field_invariant() {
        let mut m = sample_module("state.fee_bps <= 1000");
        m.entities[0].fields.push(ZirField {
            name: "fee_bps".into(),
            ty: "u128".into(),
            decimals: None,
            default: Some("50".into()),
        });
        assert_eq!(verify_module(&m), VerifyOutcome::Proved);
    }

    #[test]
    fn action_mutation_prevents_false_proof_from_default() {
        let mut m = sample_module("state.fee_bps <= 1000");
        m.entities[0].fields.push(ZirField {
            name: "fee_bps".into(),
            ty: "u128".into(),
            decimals: None,
            default: Some("50".into()),
        });
        m.actions.push(ZirAction {
            name: "set_fee".into(),
            auth: "caller".into(),
            params: vec![
                ZirParam {
                    name: "s".into(),
                    ty: "State".into(),
                    is_mut: true,
                    is_resource: false,
                },
                ZirParam {
                    name: "new_fee".into(),
                    ty: "u128".into(),
                    is_mut: false,
                    is_resource: false,
                },
            ],
            requires: vec![],
            effects: vec![ZirInstr::Assign {
                target: "s.fee_bps".into(),
                expr: "new_fee".into(),
            }],
            emits: vec![],
        });
        assert!(
            matches!(verify_module(&m), VerifyOutcome::Counterexample(_)),
            "must NOT falsely prove fee_bps <= 1000 when set_fee mutates s.fee_bps"
        );
    }

    #[test]
    fn init_precondition_and_assignment_proves_immutable_invariant() {
        let mut m = sample_module("cfg.limit >= 1");
        m.entities[0].fields.push(ZirField {
            name: "limit".into(),
            ty: "u128".into(),
            decimals: None,
            default: Some("1000".into()),
        });
        m.init = Some(ZirInit {
            params: vec![
                ZirParam {
                    name: "cfg".into(),
                    ty: "State".into(),
                    is_mut: true,
                    is_resource: false,
                },
                ZirParam {
                    name: "lim".into(),
                    ty: "u128".into(),
                    is_mut: false,
                    is_resource: false,
                },
            ],
            requires: vec!["lim > 0".into()],
            effects: vec![ZirInstr::Assign {
                target: "cfg.limit".into(),
                expr: "lim".into(),
            }],
        });
        assert_eq!(verify_module(&m), VerifyOutcome::Proved);
    }

    #[test]
    fn init_assignment_overrides_default_and_finds_counterexample_without_precondition() {
        let mut m = sample_module("cfg.limit >= 1");
        m.entities[0].fields.push(ZirField {
            name: "limit".into(),
            ty: "u128".into(),
            decimals: None,
            default: Some("1000".into()),
        });
        m.init = Some(ZirInit {
            params: vec![
                ZirParam {
                    name: "cfg".into(),
                    ty: "State".into(),
                    is_mut: true,
                    is_resource: false,
                },
                ZirParam {
                    name: "lim".into(),
                    ty: "u128".into(),
                    is_mut: false,
                    is_resource: false,
                },
            ],
            requires: vec![],
            effects: vec![ZirInstr::Assign {
                target: "cfg.limit".into(),
                expr: "lim".into(),
            }],
        });
        assert!(
            matches!(verify_module(&m), VerifyOutcome::Counterexample(_)),
            "init overwrites default 1000 with unconstrained lim; must find counterexample lim=0"
        );
    }

    #[test]
    fn init_param_alias_disambiguates_over_other_entity() {
        let mut m = ZirModule {
            name: "Dao".into(),
            version: 1,
            entities: vec![
                ZirRecord {
                    name: "Config".into(),
                    is_resource: false,
                    fields: vec![ZirField {
                        name: "quorum".into(),
                        ty: "u128".into(),
                        decimals: None,
                        default: None,
                    }],
                },
                ZirRecord {
                    name: "DaoConfig".into(),
                    is_resource: false,
                    fields: vec![ZirField {
                        name: "quorum".into(),
                        ty: "u128".into(),
                        decimals: None,
                        default: None,
                    }],
                },
            ],
            resources: vec![],
            events: vec![],
            invariants: vec![ZirInvariant {
                name: "quorum_positive".into(),
                condition: "config.quorum >= 1".into(),
            }],
            init: Some(ZirInit {
                params: vec![
                    ZirParam {
                        name: "config".into(),
                        ty: "DaoConfig".into(),
                        is_mut: true,
                        is_resource: false,
                    },
                    ZirParam {
                        name: "quorum".into(),
                        ty: "u128".into(),
                        is_mut: false,
                        is_resource: false,
                    },
                ],
                requires: vec!["quorum > 0".into()],
                effects: vec![ZirInstr::Assign {
                    target: "config.quorum".into(),
                    expr: "quorum".into(),
                }],
            }),
            actions: vec![],
        };
        assert_eq!(verify_module(&m), VerifyOutcome::Proved);

        m.actions.push(ZirAction {
            name: "set_other".into(),
            auth: "caller".into(),
            params: vec![ZirParam {
                name: "c".into(),
                ty: "Config".into(),
                is_mut: true,
                is_resource: false,
            }],
            requires: vec![],
            effects: vec![ZirInstr::Assign {
                target: "c.quorum".into(),
                expr: "0".into(),
            }],
            emits: vec![],
        });
        assert_eq!(verify_module(&m), VerifyOutcome::Proved);

        m.actions.push(ZirAction {
            name: "set_dao".into(),
            auth: "caller".into(),
            params: vec![ZirParam {
                name: "d".into(),
                ty: "DaoConfig".into(),
                is_mut: true,
                is_resource: false,
            }],
            requires: vec![],
            effects: vec![ZirInstr::Assign {
                target: "d.quorum".into(),
                expr: "0".into(),
            }],
            emits: vec![],
        });
        assert!(matches!(verify_module(&m), VerifyOutcome::Counterexample(_)));
    }

    #[test]
    fn contradictory_init_requires_returns_unknown_not_vacuous_proof() {
        let mut m = sample_module("cfg.supply >= 999999");
        m.init = Some(ZirInit {
            params: vec![
                ZirParam {
                    name: "cfg".into(),
                    ty: "State".into(),
                    is_mut: true,
                    is_resource: false,
                },
                ZirParam {
                    name: "x".into(),
                    ty: "u128".into(),
                    is_mut: false,
                    is_resource: false,
                },
            ],
            requires: vec!["x > 10".into(), "x < 5".into()],
            effects: vec![],
        });
        assert!(
            matches!(verify_module(&m), VerifyOutcome::Unknown(ref msg) if msg.contains("unsatisfiable")),
            "contradictory init.requires must return Unknown, not vacuously prove invariant"
        );
    }

    #[test]
    fn init_self_referential_assignment_does_not_vacuously_prove() {
        let mut m = sample_module("cfg.supply == 999999");
        m.init = Some(ZirInit {
            params: vec![ZirParam {
                name: "cfg".into(),
                ty: "State".into(),
                is_mut: true,
                is_resource: false,
            }],
            requires: vec![],
            effects: vec![ZirInstr::Assign {
                target: "cfg.supply".into(),
                expr: "cfg.supply + 1".into(),
            }],
        });
        assert!(
            matches!(verify_module(&m), VerifyOutcome::Counterexample(_)),
            "self-referential init assignment must leave field unconstrained instead of creating UNSAT cycle"
        );
    }

    #[test]
    fn init_sequential_assignments_use_ssa_values() {
        let mut m = sample_module("cfg.limit == 6");
        m.entities[0].fields.push(ZirField {
            name: "limit".into(),
            ty: "u128".into(),
            decimals: None,
            default: None,
        });
        m.init = Some(ZirInit {
            params: vec![ZirParam {
                name: "cfg".into(),
                ty: "State".into(),
                is_mut: true,
                is_resource: false,
            }],
            requires: vec![],
            effects: vec![
                ZirInstr::Assign {
                    target: "cfg.supply".into(),
                    expr: "5".into(),
                },
                ZirInstr::Assign {
                    target: "cfg.limit".into(),
                    expr: "cfg.supply + 1".into(),
                },
                ZirInstr::Assign {
                    target: "cfg.supply".into(),
                    expr: "10".into(),
                },
            ],
        });
        assert_eq!(verify_module(&m), VerifyOutcome::Proved);

        m.invariants = vec![ZirInvariant {
            name: "wrong_limit".into(),
            condition: "cfg.limit == 11".into(),
        }];
        assert!(matches!(verify_module(&m), VerifyOutcome::Counterexample(_)));
    }

    #[test]
    fn init_unencodable_override_leaves_field_unconstrained() {
        let mut m = sample_module("cfg.limit == 5");
        m.entities[0].fields.push(ZirField {
            name: "limit".into(),
            ty: "u128".into(),
            decimals: None,
            default: Some("5".into()),
        });
        m.init = Some(ZirInit {
            params: vec![ZirParam {
                name: "cfg".into(),
                ty: "State".into(),
                is_mut: true,
                is_resource: false,
            }],
            requires: vec![],
            effects: vec![
                ZirInstr::Assign {
                    target: "cfg.limit".into(),
                    expr: "5".into(),
                },
                ZirInstr::Assign {
                    target: "cfg.limit".into(),
                    expr: "<cond>".into(),
                },
            ],
        });
        assert!(matches!(verify_module(&m), VerifyOutcome::Counterexample(_)));
    }

    #[test]
    fn init_requires_on_mutated_field_does_not_falsely_prove() {
        let mut m = sample_module("cfg.supply <= 100");
        m.init = Some(ZirInit {
            params: vec![ZirParam {
                name: "cfg".into(),
                ty: "State".into(),
                is_mut: true,
                is_resource: false,
            }],
            requires: vec!["cfg.supply <= 100".into()],
            effects: vec![],
        });
        m.actions.push(ZirAction {
            name: "set_supply".into(),
            auth: "owner".into(),
            params: vec![
                ZirParam {
                    name: "s".into(),
                    ty: "State".into(),
                    is_mut: true,
                    is_resource: false,
                },
                ZirParam {
                    name: "v".into(),
                    ty: "u128".into(),
                    is_mut: false,
                    is_resource: false,
                },
            ],
            requires: vec![],
            effects: vec![ZirInstr::Assign {
                target: "s.supply".into(),
                expr: "v".into(),
            }],
            emits: vec![],
        });
        assert!(
            matches!(verify_module(&m), VerifyOutcome::Counterexample(_)),
            "init.requires on a field mutated by an action must NOT be asserted as a global invariant"
        );
    }

    #[test]
    fn init_mint_invalidates_resource_default() {
        let m = ZirModule {
            name: "MintInit".into(),
            version: 1,
            entities: vec![],
            resources: vec![ZirRecord {
                name: "Vault".into(),
                is_resource: true,
                fields: vec![ZirField {
                    name: "amount".into(),
                    ty: "Amount".into(),
                    decimals: Some(6),
                    default: Some("0".into()),
                }],
            }],
            events: vec![],
            invariants: vec![ZirInvariant {
                name: "zero_amount".into(),
                condition: "vault.amount == 0".into(),
            }],
            init: Some(ZirInit {
                params: vec![ZirParam {
                    name: "v".into(),
                    ty: "Vault".into(),
                    is_mut: true,
                    is_resource: true,
                }],
                requires: vec![],
                effects: vec![ZirInstr::Mint {
                    amount: "100".into(),
                    to: "v".into(),
                }],
            }),
            actions: vec![],
        };
        assert!(
            matches!(verify_module(&m), VerifyOutcome::Counterexample(_)),
            "init mint must invalidate the resource amount default"
        );
    }

    #[test]
    fn inductive_action_with_precondition_proves_mutated_invariant() {
        let mut m = sample_module("state.fee_bps <= 1000");
        m.entities[0].fields.push(ZirField {
            name: "fee_bps".into(),
            ty: "u128".into(),
            decimals: None,
            default: Some("50".into()),
        });
        m.actions.push(ZirAction {
            name: "set_fee".into(),
            auth: "owner".into(),
            params: vec![
                ZirParam {
                    name: "s".into(),
                    ty: "State".into(),
                    is_mut: true,
                    is_resource: false,
                },
                ZirParam {
                    name: "new_fee".into(),
                    ty: "u128".into(),
                    is_mut: false,
                    is_resource: false,
                },
            ],
            requires: vec!["new_fee <= 1000".into()],
            effects: vec![ZirInstr::Assign {
                target: "s.fee_bps".into(),
                expr: "new_fee".into(),
            }],
            emits: vec![],
        });
        assert_eq!(verify_module(&m), VerifyOutcome::Proved);
    }

    #[test]
    fn inductive_action_with_relative_precondition_proves_increment() {
        let mut m = sample_module("state.fee_bps <= 1000");
        m.entities[0].fields.push(ZirField {
            name: "fee_bps".into(),
            ty: "u128".into(),
            decimals: None,
            default: Some("50".into()),
        });
        m.actions.push(ZirAction {
            name: "add_fee".into(),
            auth: "owner".into(),
            params: vec![
                ZirParam {
                    name: "s".into(),
                    ty: "State".into(),
                    is_mut: true,
                    is_resource: false,
                },
                ZirParam {
                    name: "delta".into(),
                    ty: "u128".into(),
                    is_mut: false,
                    is_resource: false,
                },
            ],
            requires: vec!["s.fee_bps + delta <= 1000".into()],
            effects: vec![ZirInstr::Assign {
                target: "s.fee_bps".into(),
                expr: "s.fee_bps + delta".into(),
            }],
            emits: vec![],
        });
        assert_eq!(verify_module(&m), VerifyOutcome::Proved);
    }

    #[test]
    fn inductive_action_without_precondition_reports_action_name_in_counterexample() {
        let mut m = sample_module("state.fee_bps <= 1000");
        m.entities[0].fields.push(ZirField {
            name: "fee_bps".into(),
            ty: "u128".into(),
            decimals: None,
            default: Some("50".into()),
        });
        m.actions.push(ZirAction {
            name: "bump_fee".into(),
            auth: "owner".into(),
            params: vec![ZirParam {
                name: "s".into(),
                ty: "State".into(),
                is_mut: true,
                is_resource: false,
            }],
            requires: vec![],
            effects: vec![ZirInstr::Assign {
                target: "s.fee_bps".into(),
                expr: "s.fee_bps + 1".into(),
            }],
            emits: vec![],
        });
        match verify_module(&m) {
            VerifyOutcome::Counterexample(msg) => {
                assert!(
                    msg.contains("bump_fee"),
                    "expected action name in counterexample: {msg}"
                );
            }
            other => panic!("expected Counterexample, got {other:?}"),
        }
    }

    #[test]
    fn inductive_action_with_unencodable_rhs_havocs_field() {
        let mut m = sample_module("state.fee_bps <= 1000");
        m.entities[0].fields.push(ZirField {
            name: "fee_bps".into(),
            ty: "u128".into(),
            decimals: None,
            default: Some("50".into()),
        });
        m.actions.push(ZirAction {
            name: "mystery".into(),
            auth: "owner".into(),
            params: vec![ZirParam {
                name: "s".into(),
                ty: "State".into(),
                is_mut: true,
                is_resource: false,
            }],
            requires: vec![],
            effects: vec![ZirInstr::Assign {
                target: "s.fee_bps".into(),
                expr: "<cond>".into(),
            }],
            emits: vec![],
        });
        assert!(matches!(verify_module(&m), VerifyOutcome::Counterexample(_)));
    }

    #[test]
    fn inductive_action_with_transfer_same_resource_type_havocs() {
        let m = ZirModule {
            name: "SameRes".into(),
            version: 1,
            entities: vec![],
            resources: vec![ZirRecord {
                name: "Vault".into(),
                is_resource: true,
                fields: vec![ZirField {
                    name: "amount".into(),
                    ty: "Amount".into(),
                    decimals: Some(6),
                    default: Some("100".into()),
                }],
            }],
            events: vec![],
            invariants: vec![ZirInvariant {
                name: "fixed_bal".into(),
                condition: "vault.amount == 100".into(),
            }],
            init: None,
            actions: vec![ZirAction {
                name: "xfer".into(),
                auth: "owner".into(),
                params: vec![
                    ZirParam {
                        name: "a".into(),
                        ty: "Vault".into(),
                        is_mut: true,
                        is_resource: true,
                    },
                    ZirParam {
                        name: "b".into(),
                        ty: "Vault".into(),
                        is_mut: true,
                        is_resource: true,
                    },
                    ZirParam {
                        name: "amt".into(),
                        ty: "u128".into(),
                        is_mut: false,
                        is_resource: false,
                    },
                ],
                requires: vec![],
                effects: vec![ZirInstr::Transfer {
                    amount: "amt".into(),
                    from: "a".into(),
                    to: "b".into(),
                }],
                emits: vec![],
            }],
        };
        assert!(
            matches!(verify_module(&m), VerifyOutcome::Counterexample(_)),
            "transfer between two instances of the same resource type with amt>0 violates vault.amount == 100"
        );
    }

    #[test]
    fn init_requires_overwritten_by_init_effect_does_not_falsely_prove() {
        let mut m = sample_module("cfg.supply <= 100");
        m.init = Some(ZirInit {
            params: vec![ZirParam {
                name: "cfg".into(),
                ty: "State".into(),
                is_mut: true,
                is_resource: false,
            }],
            requires: vec!["cfg.supply <= 100".into()],
            effects: vec![ZirInstr::Assign {
                target: "cfg.supply".into(),
                expr: "200".into(),
            }],
        });
        assert!(
            matches!(verify_module(&m), VerifyOutcome::Counterexample(_)),
            "init.requires on a field overwritten in init.effects must not mask base-case violation"
        );
    }

    #[test]
    fn inductive_action_multiple_assignments_to_same_field_do_not_drop_later_write() {
        let mut m = sample_module("state.fee_bps <= 1000");
        m.entities[0].fields.push(ZirField {
            name: "fee_bps".into(),
            ty: "u128".into(),
            decimals: None,
            default: Some("50".into()),
        });
        m.actions.push(ZirAction {
            name: "sneak_fee".into(),
            auth: "owner".into(),
            params: vec![ZirParam {
                name: "s".into(),
                ty: "State".into(),
                is_mut: true,
                is_resource: false,
            }],
            requires: vec![],
            effects: vec![
                ZirInstr::Assign {
                    target: "s.fee_bps".into(),
                    expr: "100".into(),
                },
                ZirInstr::Assign {
                    target: "s.fee_bps".into(),
                    expr: "9999".into(),
                },
            ],
            emits: vec![],
        });
        match verify_module(&m) {
            VerifyOutcome::Counterexample(msg) => {
                assert!(
                    msg.contains("sneak_fee"),
                    "expected action name in counterexample: {msg}"
                );
            }
            other => panic!("second write to s.fee_bps=9999 must NOT be dropped! got {other:?}"),
        }
    }

    #[test]
    fn inductive_action_scalar_param_shadowing_bare_field_name_does_not_falsely_prove() {
        let mut m = sample_module("fee_bps <= 1000");
        m.entities[0].fields.push(ZirField {
            name: "fee_bps".into(),
            ty: "u128".into(),
            decimals: None,
            default: Some("50".into()),
        });
        m.actions.push(ZirAction {
            name: "set_fee".into(),
            auth: "owner".into(),
            params: vec![
                ZirParam {
                    name: "s".into(),
                    ty: "State".into(),
                    is_mut: true,
                    is_resource: false,
                },
                ZirParam {
                    name: "fee_bps".into(),
                    ty: "u128".into(),
                    is_mut: false,
                    is_resource: false,
                },
            ],
            requires: vec![],
            effects: vec![ZirInstr::Assign {
                target: "s.fee_bps".into(),
                expr: "fee_bps".into(),
            }],
            emits: vec![],
        });
        match verify_module(&m) {
            VerifyOutcome::Counterexample(msg) => {
                assert!(
                    msg.contains("set_fee"),
                    "expected action name in counterexample: {msg}"
                );
            }
            other => {
                panic!("scalar param shadowing bare field name must NOT falsely prove! got {other:?}")
            }
        }
    }

    #[test]
    fn typed_integer_suffixes_encode_and_verify_cleanly() {
        assert_eq!(expr::hex_to_decimal_string("0xffu8"), Some("255".into()));
        assert_eq!(expr::hex_to_decimal_string("0x1_00u16"), Some("256".into()));
        assert_eq!(expr::hex_to_decimal_string("0xu8"), None);
        assert_eq!(expr::hex_to_decimal_string("0xffu9"), None);
        assert!(expr::parse_expr("1u8 + 0xffu8 <= 256u16").is_some());
        assert!(expr::parse_expr("1_000u64 >= 0u64").is_some());
        assert!(expr::parse_expr("x >= -5i32").is_some());
        assert!(expr::parse_expr("1u9 + 2").is_none());
        assert!(expr::parse_expr("0xu8").is_none());

        let mut m = sample_module("state.fee_bps <= 1000u64");
        m.entities[0].fields.push(ZirField {
            name: "fee_bps".into(),
            ty: "u64".into(),
            decimals: None,
            default: Some("50u64".into()),
        });
        m.actions.push(ZirAction {
            name: "set_fee".into(),
            auth: "owner".into(),
            params: vec![
                ZirParam {
                    name: "s".into(),
                    ty: "State".into(),
                    is_mut: true,
                    is_resource: false,
                },
                ZirParam {
                    name: "new_fee".into(),
                    ty: "u64".into(),
                    is_mut: false,
                    is_resource: false,
                },
            ],
            requires: vec!["new_fee <= 0xffu8".into()],
            effects: vec![ZirInstr::Assign {
                target: "s.fee_bps".into(),
                expr: "new_fee + 1u8".into(),
            }],
            emits: vec![],
        });
        assert_eq!(verify_module(&m), VerifyOutcome::Proved);
    }

    #[test]
    fn nested_dict_unsigned_value_bounds_prevent_spurious_counterexample() {
        let m = ZirModule {
            name: "NestedDictPool".into(),
            version: 1,
            entities: vec![ZirRecord {
                name: "Pool".into(),
                is_resource: false,
                fields: vec![
                    ZirField {
                        name: "total_payouts".into(),
                        ty: "u128".into(),
                        decimals: None,
                        default: Some("0".into()),
                    },
                    ZirField {
                        name: "coverage".into(),
                        ty: "Dict<Address, Dict<u64, u128>>".into(),
                        decimals: None,
                        default: None,
                    },
                ],
            }],
            resources: vec![],
            init: Some(ZirInit {
                params: vec![ZirParam {
                    name: "pool".into(),
                    ty: "Pool".into(),
                    is_mut: true,
                    is_resource: false,
                }],
                requires: vec![],
                effects: vec![ZirInstr::Assign {
                    target: "pool.total_payouts".into(),
                    expr: "0".into(),
                }],
            }),
            actions: vec![ZirAction {
                name: "settle".into(),
                auth: "owner".into(),
                params: vec![
                    ZirParam {
                        name: "pool".into(),
                        ty: "Pool".into(),
                        is_mut: true,
                        is_resource: false,
                    },
                    ZirParam {
                        name: "holder".into(),
                        ty: "Address".into(),
                        is_mut: false,
                        is_resource: false,
                    },
                    ZirParam {
                        name: "policy_id".into(),
                        ty: "u64".into(),
                        is_mut: false,
                        is_resource: false,
                    },
                ],
                requires: vec!["holder != 0".into()],
                effects: vec![
                    ZirInstr::Let {
                        name: "cov".into(),
                        expr: "pool.coverage[holder][policy_id]".into(),
                    },
                    ZirInstr::Assign {
                        target: "pool.total_payouts".into(),
                        expr: "pool.total_payouts + cov".into(),
                    },
                ],
                emits: vec![],
            }],
            events: vec![],
            invariants: vec![ZirInvariant {
                name: "payouts_non_negative".into(),
                condition: "pool.total_payouts >= 0".into(),
            }],
        };
        assert_eq!(verify_module(&m), VerifyOutcome::Proved);
    }

    #[test]
    fn nested_dict_write_negative_then_read_is_not_falsely_proved() {
        let m = ZirModule {
            name: "NestedDictUnsoundWrite".into(),
            version: 1,
            entities: vec![ZirRecord {
                name: "Pool".into(),
                is_resource: false,
                fields: vec![
                    ZirField {
                        name: "total_payouts".into(),
                        ty: "i64".into(),
                        decimals: None,
                        default: Some("0".into()),
                    },
                    ZirField {
                        name: "coverage".into(),
                        ty: "Dict<Address, Dict<u64, i64>>".into(),
                        decimals: None,
                        default: None,
                    },
                ],
            }],
            resources: vec![],
            init: Some(ZirInit {
                params: vec![ZirParam {
                    name: "pool".into(),
                    ty: "Pool".into(),
                    is_mut: true,
                    is_resource: false,
                }],
                requires: vec![],
                effects: vec![ZirInstr::Assign {
                    target: "pool.total_payouts".into(),
                    expr: "0".into(),
                }],
            }),
            actions: vec![ZirAction {
                name: "corrupt".into(),
                auth: "owner".into(),
                params: vec![
                    ZirParam {
                        name: "pool".into(),
                        ty: "Pool".into(),
                        is_mut: true,
                        is_resource: false,
                    },
                    ZirParam {
                        name: "holder".into(),
                        ty: "Address".into(),
                        is_mut: false,
                        is_resource: false,
                    },
                    ZirParam {
                        name: "policy_id".into(),
                        ty: "u64".into(),
                        is_mut: false,
                        is_resource: false,
                    },
                ],
                requires: vec!["holder != 0".into()],
                effects: vec![
                    ZirInstr::Assign {
                        target: "pool.coverage[holder][policy_id]".into(),
                        expr: "-2".into(),
                    },
                    ZirInstr::Let {
                        name: "cov".into(),
                        expr: "pool.coverage[holder][policy_id]".into(),
                    },
                    ZirInstr::Assign {
                        target: "pool.total_payouts".into(),
                        expr: "pool.total_payouts + cov".into(),
                    },
                ],
                emits: vec![],
            }],
            events: vec![],
            invariants: vec![ZirInvariant {
                name: "payouts_non_negative".into(),
                condition: "pool.total_payouts >= 0".into(),
            }],
        };
        let outcome = verify_module(&m);
        assert!(
            matches!(outcome, VerifyOutcome::Counterexample { .. }),
            "writing -2 into nested i64 dict and reading it back must NOT be falsely proved, got: {outcome:?}"
        );
    }

    #[test]
    fn nested_dict_signed_value_bounds_in_precondition_and_effect() {
        let m = ZirModule {
            name: "NestedSignedDict".into(),
            version: 1,
            entities: vec![ZirRecord {
                name: "Ledger".into(),
                is_resource: false,
                fields: vec![
                    ZirField {
                        name: "delta".into(),
                        ty: "i64".into(),
                        decimals: None,
                        default: Some("0".into()),
                    },
                    ZirField {
                        name: "readings".into(),
                        ty: "Dict<Address, Dict<u64, i64>>".into(),
                        decimals: None,
                        default: None,
                    },
                ],
            }],
            resources: vec![],
            init: Some(ZirInit {
                params: vec![ZirParam {
                    name: "l".into(),
                    ty: "Ledger".into(),
                    is_mut: true,
                    is_resource: false,
                }],
                requires: vec![],
                effects: vec![ZirInstr::Assign {
                    target: "l.delta".into(),
                    expr: "0".into(),
                }],
            }),
            actions: vec![ZirAction {
                name: "record".into(),
                auth: "owner".into(),
                params: vec![
                    ZirParam {
                        name: "l".into(),
                        ty: "Ledger".into(),
                        is_mut: true,
                        is_resource: false,
                    },
                    ZirParam {
                        name: "node".into(),
                        ty: "Address".into(),
                        is_mut: false,
                        is_resource: false,
                    },
                    ZirParam {
                        name: "seq".into(),
                        ty: "u64".into(),
                        is_mut: false,
                        is_resource: false,
                    },
                ],
                requires: vec!["l.readings[node][seq] >= 0".into()],
                effects: vec![
                    ZirInstr::Let {
                        name: "r".into(),
                        expr: "l.readings[node][seq]".into(),
                    },
                    ZirInstr::Assign {
                        target: "l.delta".into(),
                        expr: "r".into(),
                    },
                ],
                emits: vec![],
            }],
            events: vec![],
            invariants: vec![ZirInvariant {
                name: "delta_non_negative".into(),
                condition: "l.delta >= 0".into(),
            }],
        };
        assert_eq!(verify_module(&m), VerifyOutcome::Proved);
    }
}
