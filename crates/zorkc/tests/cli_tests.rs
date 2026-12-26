use std::fs;
use std::process::Command;

#[test]
fn target_all_prevalidates_solana_before_writing_evm_artifacts() {
    let tmp = std::env::temp_dir().join(format!("zorkc_target_all_atomic_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let src_path = tmp.join("payable_vault.zork");
    let out_dir = tmp.join("out");
    let src = r#"contract PayableVault
  version 1

  singleton entity Vault
    last_val: u256 = 0

  payable action deposit(v: mut Vault)
    by anyone
    does
      v.last_val = msg_value
"#;
    fs::write(&src_path, src).unwrap();

    let bin = env!("CARGO_BIN_EXE_zorkc");
    let all_out = Command::new(bin)
        .args([
            "build",
            src_path.to_str().unwrap(),
            "--target",
            "all",
            "-o",
            out_dir.to_str().unwrap(),
        ])
        .output()
        .expect("zorkc build --target all should execute");
    assert!(
        !all_out.status.success(),
        "expected --target all to reject payable contract on Solana"
    );
    assert!(
        !out_dir.exists(),
        "expected no output dir or EVM artifacts when --target all fails Solana validation"
    );

    let evm_out = Command::new(bin)
        .args([
            "build",
            src_path.to_str().unwrap(),
            "--target",
            "evm",
            "-o",
            out_dir.to_str().unwrap(),
        ])
        .output()
        .expect("zorkc build --target evm should execute");
    assert!(
        evm_out.status.success(),
        "expected --target evm to succeed for payable contract: {}",
        String::from_utf8_lossy(&evm_out.stderr)
    );
    assert!(out_dir.join("payablevault.bin").is_file());
    assert!(out_dir.join("payablevault.yul").is_file());
    assert!(out_dir.join("payablevault.abi.json").is_file());

    let _ = fs::remove_dir_all(&tmp);
}
