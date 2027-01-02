//! Integration tests for Field Issues #4 & #5:
//! - Issue #4: Pure-Rust 13 Write-Command Shim Topology Installer (`activate --shims`, `vesper shims`, `deactivate --bin-dir`, `uninstall --bin-dir`)
//! - Issue #5: Pure-Rust `vesper audit`, `vesper harden` (L1 readonly + L2 immutable & cloud-container EPERM fallback + `--unlock`), and `vesper doctor` defense integrity integration.

use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

static SANDBOX_SEQ: AtomicU64 = AtomicU64::new(1);

struct ScopedTempDir(PathBuf);

impl ScopedTempDir {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = SANDBOX_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!(
            "vesper_field6_w2_{}_{}_{}",
            std::process::id(),
            nanos,
            seq
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScopedTempDir {
    fn drop(&mut self) {
        // Best-effort unlock in case a test panicked while hardened
        unlock_tree_best_effort(&self.0);
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn unlock_tree_best_effort(path: &Path) {
    #[cfg(target_os = "macos")]
    {
        if let Ok(cstr) = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()) {
            unsafe {
                let _ = libc::chflags(cstr.as_ptr(), 0);
            }
        }
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if !meta.file_type().is_symlink() {
            let mode = meta.permissions().mode();
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode | 0o700));
            if meta.is_dir() {
                if let Ok(entries) = fs::read_dir(path) {
                    for entry in entries.flatten() {
                        unlock_tree_best_effort(&entry.path());
                    }
                }
            }
        }
    }
}

const EXPECTED_13_SHIMS: [&str; 13] = [
    "rm", "mv", "cp", "dd", "truncate", "sed", "tee", "ln", "install", "rsync", "patch", "tar",
    "unzip",
];

fn vesper_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_vesper"))
}

struct Sandbox {
    _tmp: ScopedTempDir,
    home: PathBuf,
    state_dir: PathBuf,
    bin_dir: PathBuf,
    workspace: PathBuf,
    policy_path: PathBuf,
    ledger_path: PathBuf,
}

impl Sandbox {
    fn new() -> Self {
        let tmp = ScopedTempDir::new();
        let root = tmp.path().to_path_buf();
        let home = root.join("home");
        let state_dir = home.join(".vesper");
        let bin_dir = root.join("shims_bin");
        let workspace = root.join("workspace");
        fs::create_dir_all(&home).expect("create home");
        fs::create_dir_all(&workspace).expect("create workspace");
        fs::create_dir_all(workspace.join("protected")).expect("create protected dir");
        fs::write(
            workspace.join("protected").join("secret_prod.yaml"),
            "prod: true\n",
        )
        .expect("seed protected file");
        fs::write(workspace.join("scratch.txt"), "hello world\n").expect("seed scratch");

        let policy_path = root.join("protected_paths.json");
        fs::write(
            &policy_path,
            serde_json::to_string_pretty(&serde_json::json!({
                "schema_version": "1.0",
                "protected_globs": ["protected/**"]
            }))
            .unwrap(),
        )
        .expect("write policy");

        let ledger_path = root.join("rule_ledger.json");
        fs::write(
            &ledger_path,
            serde_json::to_string_pretty(&serde_json::json!({
                "schema_version": "1.0",
                "rules": []
            }))
            .unwrap(),
        )
        .expect("write rule ledger");

        Self {
            _tmp: tmp,
            home,
            state_dir,
            bin_dir,
            workspace,
            policy_path,
            ledger_path,
        }
    }

    fn run_vesper(&self, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
        let mut cmd = Command::new(vesper_bin());
        cmd.current_dir(&self.workspace)
            .arg("--state-dir")
            .arg(&self.state_dir)
            .args(args)
            .env_remove("VESPER_DEFENSE_PIN_FILE")
            .env_remove("VESPER_PROTECTED_PATHS_FILE")
            .env_remove("VESPER_RULE_LEDGER_PATH")
            .env_remove("VESPER_SHIM_WRAP")
            .env_remove("VESPER_PASSTHROUGH")
            .env_remove("VESPER_TEST_FORCE_IMMUTABLE_FAIL")
            .env("HOME", &self.home)
            .env("VESPER_HOME_OVERRIDE", &self.home)
            .env("VESPER_STATE_DIR", &self.state_dir);
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.output().expect("spawn vesper")
    }
}

fn prepended_path(bin_dir: &Path) -> String {
    let sys_path = env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_string());
    format!("{}:{}", bin_dir.display(), sys_path)
}

#[test]
fn test_help_keeps_porcelain_clean_and_exposes_shims_audit_harden_in_help_all() {
    let sb = Sandbox::new();

    let help = sb.run_vesper(&["--help"], &[]);
    assert!(help.status.success());
    let help_out = String::from_utf8_lossy(&help.stdout);
    for hidden in ["  shims ", "  audit ", "  harden "] {
        assert!(
            !help_out.contains(hidden),
            "default --help must remain 6-command porcelain, got:\n{help_out}"
        );
    }

    let help_all = sb.run_vesper(&["--help-all"], &[]);
    assert!(help_all.status.success());
    let help_all_out = String::from_utf8_lossy(&help_all.stdout);
    for cmd_name in ["  shims ", "  audit ", "  harden "] {
        assert!(
            help_all_out.contains(cmd_name),
            "--help-all must expose {cmd_name}, got:\n{help_all_out}"
        );
    }
}

#[test]
fn test_issue4_v0012_activate_shims_13_commands_loop_free_execution_and_policy_guard() {
    let sb = Sandbox::new();
    let bashrc = sb.home.join(".bashrc");
    fs::write(&bashrc, "# existing user bashrc\n").unwrap();

    // Exact v0.0.12 headless invocation (--bin-dir auto-enables shims; --no-profile leaves rc untouched)
    let act = sb.run_vesper(
        &[
            "activate",
            "--policy",
            sb.policy_path.to_str().unwrap(),
            "--preset",
            "recommended",
            "--bin-dir",
            sb.bin_dir.to_str().unwrap(),
            "--rule-ledger",
            sb.ledger_path.to_str().unwrap(),
            "--no-profile",
            "--json",
        ],
        &[],
    );
    assert!(
        act.status.success(),
        "activate failed: stdout={} stderr={}",
        String::from_utf8_lossy(&act.stdout),
        String::from_utf8_lossy(&act.stderr)
    );
    let act_json: Value = serde_json::from_slice(&act.stdout).expect("valid activate JSON");
    assert_eq!(act_json["ok"], true);

    // .bashrc must be completely untouched under --no-profile
    assert_eq!(
        fs::read_to_string(&bashrc).unwrap(),
        "# existing user bashrc\n"
    );

    // Verify all 13 shim scripts exist with 0755 permissions and Vesper marker
    assert_eq!(EXPECTED_13_SHIMS.len(), 13);
    for cmd_name in EXPECTED_13_SHIMS {
        let shim_p = sb.bin_dir.join(cmd_name);
        let meta = fs::symlink_metadata(&shim_p)
            .unwrap_or_else(|e| panic!("missing shim {cmd_name}: {e}"));
        assert!(meta.is_file() && !meta.file_type().is_symlink());
        assert_eq!(meta.permissions().mode() & 0o777, 0o755);
        let content = fs::read_to_string(&shim_p).unwrap();
        assert!(content.contains("VESPER_SHIM_WRAP=1"));
        assert!(content.contains("VESPER_PROTECTED_PATHS_FILE"));
        assert!(content.contains("VESPER_RULE_LEDGER_PATH"));
    }

    // Verify cryptographic defense_pin.json exists in state_dir and bin_dir
    let state_pin = sb.state_dir.join("defense_pin.json");
    let bin_pin = sb.bin_dir.join(".vesper-defense-pin.json");
    assert!(state_pin.is_file(), "missing state_dir/defense_pin.json");
    assert!(bin_pin.is_file(), "missing bin_dir/.vesper-defense-pin.json");
    let pin_doc: Value = serde_json::from_slice(&fs::read(&state_pin).unwrap()).unwrap();
    let artifacts = pin_doc["artifacts"].as_array().expect("artifacts array");
    assert!(
        artifacts.len() >= 16,
        "expected vesper_bin + policy + ledger + >=13 shims, got {}",
        artifacts.len()
    );

    // Prepend <bin-dir> to PATH and execute `cp` and `rm` on allowed files: ZERO infinite recursion!
    let path_env = prepended_path(&sb.bin_dir);
    let cp_out = Command::new(sb.bin_dir.join("cp"))
        .current_dir(&sb.workspace)
        .env("PATH", &path_env)
        .env("VESPER_STATE_DIR", &sb.state_dir)
        .args(["scratch.txt", "scratch_copy.txt"])
        .output()
        .expect("run shimmed cp");
    assert!(
        cp_out.status.success(),
        "shimmed cp failed: stderr={}",
        String::from_utf8_lossy(&cp_out.stderr)
    );
    assert_eq!(
        fs::read_to_string(sb.workspace.join("scratch_copy.txt")).unwrap(),
        "hello world\n"
    );

    // Execute `rm` via PATH resolution (`sh -c 'rm scratch_copy.txt'`) to prove PATH-prepended loop-free execution
    let rm_allowed = Command::new("/bin/sh")
        .current_dir(&sb.workspace)
        .env("PATH", &path_env)
        .env("VESPER_STATE_DIR", &sb.state_dir)
        .args(["-c", "rm scratch_copy.txt"])
        .output()
        .expect("run PATH-prepended rm");
    assert!(
        rm_allowed.status.success(),
        "PATH-prepended rm failed: stderr={}",
        String::from_utf8_lossy(&rm_allowed.stderr)
    );
    assert!(!sb.workspace.join("scratch_copy.txt").exists());

    // Execute `rm` via PATH resolution against a pinned protected path -> MUST BE BLOCKED!
    let rm_blocked = Command::new("/bin/sh")
        .current_dir(&sb.workspace)
        .env("PATH", &path_env)
        .env("VESPER_STATE_DIR", &sb.state_dir)
        .args(["-c", "rm -f protected/secret_prod.yaml"])
        .output()
        .expect("run PATH-prepended rm on protected path");
    assert!(
        !rm_blocked.status.success(),
        "shimmed rm on protected path must be denied!"
    );
    assert!(
        sb.workspace.join("protected/secret_prod.yaml").is_file(),
        "protected file must survive blocked shim invocation!"
    );
}

#[test]
fn test_issue4_shims_subcommand_and_clean_deactivate_uninstall_preserving_user_tools() {
    let sb = Sandbox::new();
    fs::create_dir_all(&sb.bin_dir).unwrap();
    let user_tool = sb.bin_dir.join("custom_user_tool");
    fs::write(&user_tool, "#!/bin/sh\necho keep\n").unwrap();

    let inst = sb.run_vesper(
        &[
            "shims",
            "install",
            "--bin-dir",
            sb.bin_dir.to_str().unwrap(),
            "--policy",
            sb.policy_path.to_str().unwrap(),
            "--rule-ledger",
            sb.ledger_path.to_str().unwrap(),
            "--preset",
            "recommended",
            "--json",
        ],
        &[],
    );
    assert!(inst.status.success());

    let st = sb.run_vesper(
        &[
            "shims",
            "status",
            "--bin-dir",
            sb.bin_dir.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert!(st.status.success());
    let st_json: Value = serde_json::from_slice(&st.stdout).unwrap();
    assert_eq!(st_json["installed_count"], 13);

    // `vesper deactivate --bin-dir <dir>` removes all 13 Vesper shims while preserving custom_user_tool
    let deact = sb.run_vesper(
        &[
            "deactivate",
            "--bin-dir",
            sb.bin_dir.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert!(deact.status.success());
    for cmd_name in EXPECTED_13_SHIMS {
        assert!(
            !sb.bin_dir.join(cmd_name).exists(),
            "shim {cmd_name} should be removed by deactivate --bin-dir"
        );
    }
    assert!(
        user_tool.is_file(),
        "non-Vesper binary in --bin-dir must be preserved"
    );
}

#[test]
fn test_issue5_audit_tamper_detection_and_doctor_drift_integration() {
    let sb = Sandbox::new();
    let act = sb.run_vesper(
        &[
            "activate",
            "--shims",
            "--bin-dir",
            sb.bin_dir.to_str().unwrap(),
            "--policy",
            sb.policy_path.to_str().unwrap(),
            "--rule-ledger",
            sb.ledger_path.to_str().unwrap(),
            "--no-profile",
            "--json",
        ],
        &[],
    );
    assert!(act.status.success());

    // 1. Healthy audit -> exit 0, status == "HEALTHY"
    let aud_ok = sb.run_vesper(&["audit", "--json"], &[]);
    assert!(
        aud_ok.status.success(),
        "healthy audit failed: {}",
        String::from_utf8_lossy(&aud_ok.stdout)
    );
    let aud_doc: Value = serde_json::from_slice(&aud_ok.stdout).unwrap();
    assert_eq!(aud_doc["status"], "HEALTHY");
    assert!(aud_doc["checked_files"].as_u64().unwrap_or(0) >= 16);
    assert_eq!(aud_doc["drifted_files"].as_array().unwrap().len(), 0);

    // Doctor should also be ALL GREEN when defense pin is healthy
    let doc_ok = sb.run_vesper(&["doctor", "--json"], &[]);
    assert!(doc_ok.status.success());
    let doc_ok_json: Value = serde_json::from_slice(&doc_ok.stdout).unwrap();
    assert_eq!(doc_ok_json["ok"], true);
    assert_eq!(doc_ok_json["defense_integrity"]["status"], "HEALTHY");

    // 2. 1-byte tamper on `rm` shim -> audit exits 1 ("DRIFTED") and doctor reports DRIFTED (exit 1)
    let rm_shim = sb.bin_dir.join("rm");
    let orig_rm = fs::read(&rm_shim).unwrap();
    let mut tampered = orig_rm.clone();
    tampered.push(b'\n');
    fs::write(&rm_shim, &tampered).unwrap();

    let aud_drift = sb.run_vesper(&["audit", "--json"], &[]);
    assert_eq!(aud_drift.status.code(), Some(1));
    let drift_doc: Value = serde_json::from_slice(&aud_drift.stdout).unwrap();
    assert_eq!(drift_doc["status"], "DRIFTED");
    assert!(!drift_doc["drifted_files"].as_array().unwrap().is_empty());

    let doc_drift = sb.run_vesper(&["doctor", "--json"], &[]);
    assert_eq!(doc_drift.status.code(), Some(1));
    let doc_drift_json: Value = serde_json::from_slice(&doc_drift.stdout).unwrap();
    assert_eq!(doc_drift_json["ok"], false);
    assert_eq!(doc_drift_json["defense_integrity"]["status"], "DRIFTED");

    let doc_human = sb.run_vesper(&["doctor"], &[]);
    assert_eq!(doc_human.status.code(), Some(1));
    let doc_human_out = String::from_utf8_lossy(&doc_human.stdout);
    assert!(
        doc_human_out.contains("DRIFTED"),
        "human doctor output must highlight DRIFTED, got:\n{doc_human_out}"
    );

    // Restore shim, then tamper policy file by 1 byte -> must also trigger DRIFTED
    fs::write(&rm_shim, &orig_rm).unwrap();
    assert!(sb.run_vesper(&["audit"], &[]).status.success());

    let mut pol_bytes = fs::read(&sb.policy_path).unwrap();
    pol_bytes.push(b' ');
    fs::write(&sb.policy_path, &pol_bytes).unwrap();
    assert_eq!(sb.run_vesper(&["audit"], &[]).status.code(), Some(1));
    assert_eq!(sb.run_vesper(&["doctor"], &[]).status.code(), Some(1));
}

#[test]
fn test_issue5_harden_immutable_l1_cloud_fallback_and_unlock_roundtrip() {
    let sb = Sandbox::new();
    let act = sb.run_vesper(
        &[
            "activate",
            "--shims",
            "--bin-dir",
            sb.bin_dir.to_str().unwrap(),
            "--policy",
            sb.policy_path.to_str().unwrap(),
            "--rule-ledger",
            sb.ledger_path.to_str().unwrap(),
            "--no-profile",
            "--json",
        ],
        &[],
    );
    assert!(act.status.success());

    // 1. Test cloud-container EPERM / unsupported-FS degradation:
    //    requested_level="immutable" -> effective_level="L1_READONLY", degraded=true, exit 0!
    let h_deg = sb.run_vesper(
        &["harden", "--level", "immutable", "--json"],
        &[("VESPER_TEST_FORCE_IMMUTABLE_FAIL", "1")],
    );
    assert!(
        h_deg.status.success(),
        "degraded immutable harden must exit 0: stderr={}",
        String::from_utf8_lossy(&h_deg.stderr)
    );
    let deg_doc: Value = serde_json::from_slice(&h_deg.stdout).unwrap();
    assert_eq!(deg_doc["requested_level"], "immutable");
    assert_eq!(deg_doc["effective_level"], "L1_READONLY");
    assert_eq!(deg_doc["degraded"], true);
    assert!(!deg_doc["reason"].as_str().unwrap_or("").is_empty());

    // Check L1 modes: shims 0555, policy/ledger/defense_pin.json 0444
    assert_eq!(
        fs::symlink_metadata(sb.bin_dir.join("rm"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o555
    );
    assert_eq!(
        fs::symlink_metadata(&sb.policy_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o444
    );
    assert_eq!(
        fs::symlink_metadata(&sb.ledger_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o444
    );
    assert_eq!(
        fs::symlink_metadata(sb.state_dir.join("defense_pin.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o444
    );

    // Audit after L1 harden must pass HEALTHY (exit 0)
    let aud_l1 = sb.run_vesper(&["audit", "--json"], &[]);
    assert!(
        aud_l1.status.success(),
        "audit failed after harden: {}",
        String::from_utf8_lossy(&aud_l1.stdout)
    );
    let aud_l1_doc: Value = serde_json::from_slice(&aud_l1.stdout).unwrap();
    assert_eq!(aud_l1_doc["status"], "HEALTHY");
    assert_eq!(aud_l1_doc["hardening_level"], "L1_READONLY");

    // 2. Test real OS `--level immutable` (sets uchg on macOS or degrades cleanly on unprivileged Linux)
    let h_imm = sb.run_vesper(&["harden", "--level", "immutable", "--json"], &[]);
    assert!(h_imm.status.success());
    let imm_doc: Value = serde_json::from_slice(&h_imm.stdout).unwrap();
    assert_eq!(imm_doc["requested_level"], "immutable");
    let eff = imm_doc["effective_level"].as_str().unwrap();
    assert!(matches!(eff, "L2_IMMUTABLE" | "L1_READONLY"));

    // Writing to hardened policy must fail
    assert!(
        fs::write(&sb.policy_path, "{}").is_err(),
        "hardened policy file must reject writes"
    );

    // Audit must still pass HEALTHY
    assert!(sb.run_vesper(&["audit"], &[]).status.success());

    // 3. `--unlock` restores write permissions (`0755` on shims, owner-writable on policy/ledger/pin)
    let unl = sb.run_vesper(&["harden", "--unlock", "--json"], &[]);
    assert!(
        unl.status.success(),
        "unlock failed: {}",
        String::from_utf8_lossy(&unl.stderr)
    );
    assert_eq!(
        fs::symlink_metadata(sb.bin_dir.join("rm"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o755
    );
    let pol_mode = fs::symlink_metadata(&sb.policy_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_ne!(pol_mode & 0o200, 0, "policy must be owner-writable after --unlock");

    // Audit must remain HEALTHY after clean `--unlock`
    let aud_unlocked = sb.run_vesper(&["audit", "--json"], &[]);
    assert!(aud_unlocked.status.success());
    let unl_aud_doc: Value = serde_json::from_slice(&aud_unlocked.stdout).unwrap();
    assert_eq!(unl_aud_doc["status"], "HEALTHY");
}

#[test]
fn test_ide_only_activate_preserves_exact_v0018_behavior_and_unpinned_doctor() {
    let sb = Sandbox::new();
    let act = sb.run_vesper(&["activate", "--json"], &[]);
    assert!(act.status.success());
    let doc: Value = serde_json::from_slice(&act.stdout).unwrap();
    assert_eq!(doc["ok"], true);
    assert_eq!(doc["action"], "activate");
    assert!(
        doc.get("shims").is_none(),
        "IDE-only activate must omit shims field"
    );
    assert!(
        !sb.state_dir.join("defense_pin.json").exists(),
        "IDE-only activate must not create defense_pin.json"
    );

    let dr = sb.run_vesper(&["doctor", "--json"], &[]);
    assert!(dr.status.success());
    let dr_doc: Value = serde_json::from_slice(&dr.stdout).unwrap();
    assert_eq!(dr_doc["ok"], true);
    assert_eq!(dr_doc["warnings"].as_array().unwrap().len(), 0);
    assert_eq!(dr_doc["defense_integrity"]["status"], "UNPINNED");
}

#[test]
fn test_hardened_shim_enforces_pinned_policy_against_env_override_and_uninstall_cleans_profile() {
    let sb = Sandbox::new();
    let bashrc = sb.home.join(".bashrc");
    fs::write(&bashrc, "export EDITOR=vim\n").unwrap();

    // Activate with --shims and --update-profile
    let act = sb.run_vesper(
        &[
            "activate",
            "--shims",
            "--bin-dir",
            sb.bin_dir.to_str().unwrap(),
            "--policy",
            sb.policy_path.to_str().unwrap(),
            "--rule-ledger",
            sb.ledger_path.to_str().unwrap(),
            "--update-profile",
            "--json",
        ],
        &[],
    );
    assert!(act.status.success());
    let rc_after = fs::read_to_string(&bashrc).unwrap();
    assert!(rc_after.contains("# >>> vesper-activate v1 >>>"));
    assert!(rc_after.contains("export EDITOR=vim"));

    // Harden L1 readonly
    let hd = sb.run_vesper(&["harden", "--level", "readonly", "--json"], &[]);
    assert!(hd.status.success());

    // Attempt to bypass pinned policy by injecting a permissive VESPER_PROTECTED_PATHS_FILE
    // AND wiping PATH down to ONLY `<bin-dir>` (testing pure-POSIX dirname/ls resilience)
    let fake_pol = sb.workspace.join("empty_policy.json");
    fs::write(&fake_pol, r#"{"schema_version":"1.0","protected_globs":[]}"#).unwrap();
    let bypass_attempt = Command::new(sb.bin_dir.join("rm"))
        .current_dir(&sb.workspace)
        .env("PATH", &sb.bin_dir)
        .env("VESPER_STATE_DIR", &sb.state_dir)
        .env("VESPER_PROTECTED_PATHS_FILE", &fake_pol)
        .args(["-f", "protected/secret_prod.yaml"])
        .output()
        .expect("run bypass attempt");
    assert!(
        !bypass_attempt.status.success(),
        "hardened shim must enforce pinned policy over caller env override even under wiped PATH"
    );
    let bypass_stderr = String::from_utf8_lossy(&bypass_attempt.stderr);
    assert!(
        !bypass_stderr.contains("command not found"),
        "shim must not leak missing dirname/ls errors under wiped PATH: {bypass_stderr}"
    );
    assert!(sb.workspace.join("protected/secret_prod.yaml").is_file());

    // Doctor from an unrelated empty state-dir still discovers active shim dir on PATH!
    let other_state = sb.workspace.join("other_state");
    let dr_path = Command::new(vesper_bin())
        .current_dir(&sb.workspace)
        .args(["--state-dir", other_state.to_str().unwrap(), "doctor", "--json"])
        .env("PATH", prepended_path(&sb.bin_dir))
        .env("HOME", &sb.home)
        .env("VESPER_HOME_OVERRIDE", &sb.home)
        .output()
        .expect("run doctor via PATH discovery");
    assert!(dr_path.status.success());
    let dr_path_doc: Value = serde_json::from_slice(&dr_path.stdout).unwrap();
    assert_eq!(dr_path_doc["defense_integrity"]["status"], "HEALTHY");

    // `vesper uninstall --bin-dir` cleans shims + profile marker while preserving user lines & user tools
    let keep_tool = sb.bin_dir.join("keep_user_tool");
    fs::write(&keep_tool, "#!/bin/sh\necho user\n").unwrap();
    let uninst = sb.run_vesper(
        &[
            "uninstall",
            "--bin-dir",
            sb.bin_dir.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert!(uninst.status.success());
    assert!(keep_tool.is_file(), "user tool must survive vesper uninstall");
    assert!(!sb.bin_dir.join("rm").exists(), "vesper shim must be removed");
    assert_eq!(fs::read_to_string(&bashrc).unwrap(), "export EDITOR=vim\n");
}

#[test]
fn test_cross_seam_doctor_reports_invalid_regex_and_defense_drift_harmoniously() {
    let sb = Sandbox::new();
    let act = sb.run_vesper(
        &[
            "activate",
            "--shims",
            "--bin-dir",
            sb.bin_dir.to_str().unwrap(),
            "--policy",
            sb.policy_path.to_str().unwrap(),
            "--rule-ledger",
            sb.ledger_path.to_str().unwrap(),
            "--no-profile",
            "--json",
        ],
        &[],
    );
    assert!(act.status.success());

    // Place a workspace ledger with a verified INVALID_REGEX rule AND tamper a pinned shim
    let ws_vdir = sb.workspace.join(".vesper");
    fs::create_dir_all(&ws_vdir).unwrap();
    fs::write(
        ws_vdir.join("rule_ledger.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "schema_version": "1.0",
            "rules": [{
                "rule_id": "BAD-RX-CROSS-01",
                "title": "Malformed command pattern",
                "codifiable": true,
                "status": "verified",
                "origin": "pure_spec",
                "ir": {
                    "schema_version": "1.0",
                    "kind": "forbid_command_pattern",
                    "params": { "patterns": ["^rm\\s+("] }
                },
                "ir_sha256": "0000000000000000000000000000000000000000000000000000000000000000"
            }]
        }))
        .unwrap(),
    )
    .unwrap();

    let mut rm_bytes = fs::read(sb.bin_dir.join("rm")).unwrap();
    rm_bytes.push(b'\n');
    fs::write(sb.bin_dir.join("rm"), rm_bytes).unwrap();

    let dr = sb.run_vesper(&["doctor", "--json"], &[]);
    assert_eq!(dr.status.code(), Some(1));
    let doc: Value = serde_json::from_slice(&dr.stdout).unwrap();
    assert_eq!(doc["ok"], false);
    assert_eq!(doc["policy"]["rule_ledger_status"], "degraded_invalid_regex");
    assert_eq!(doc["policy"]["invalid_regex_rules"][0], "BAD-RX-CROSS-01");
    assert_eq!(doc["defense_integrity"]["status"], "DRIFTED");
    let warnings = doc["warnings"].as_array().expect("warnings array");
    assert!(
        warnings.iter().any(|w| w.as_str().unwrap_or("").contains("INVALID_REGEX")),
        "expected INVALID_REGEX warning in doctor: {warnings:?}"
    );
    assert!(
        warnings.iter().any(|w| w.as_str().unwrap_or("").contains("DRIFTED")),
        "expected DRIFTED warning in doctor: {warnings:?}"
    );
}
