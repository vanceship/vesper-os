//! Field-6 regression suite for VesperOS v0.0.19 cloud sandbox feedback (#1, #2, #3, #6).
//! Pure ASCII source (`byte < 128`).

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Instant;

use serde_json::{json, Value};
use vesper_core::cas::sha256_hex;
use vesper_ctx::{check_shim_wrap_passthrough, PassthroughReason, AGENT_ENV_MARKERS};
use vesper_guard::gates::canonical_json_sha256;

fn vesper_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_vesper"))
}

fn make_temp_dir(label: &str) -> PathBuf {
    let base = std::env::temp_dir().join(format!(
        "vesper_f1_{}_{}_{}",
        label,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    fs::create_dir_all(&base).expect("create temp dir");
    base
}

fn run_hook_json(cwd: &Path, payload: &Value, extra_env: &[(&str, &str)]) -> Value {
    let mut cmd = Command::new(vesper_bin());
    cmd.current_dir(cwd)
        .args(["hook", "generic"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn vesper hook");
    let raw_in = serde_json::to_vec(payload).expect("serialize hook json");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(&raw_in)
        .expect("write hook stdin");
    let out = child.wait_with_output().expect("wait hook");
    assert!(
        out.status.success(),
        "hook process exited non-zero: {:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("parse hook stdout json")
}

fn run_clean_env_vesper(cwd: &Path, home: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(vesper_bin());
    cmd.current_dir(cwd)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home)
        .args(args);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().expect("execute vesper in clean env")
}

#[test]
fn issue1_exec_and_shim_enforce_g1_g8_without_agent_markers_and_decouple_folding() {
    let root = make_temp_dir("issue1");
    let ws = root.join("ws");
    let home = root.join("home");
    let scratch = root.join("scratch");
    fs::create_dir_all(ws.join(".vesper")).unwrap();
    fs::create_dir_all(home.join(".vesper")).unwrap();
    fs::create_dir_all(&scratch).unwrap();

    // 1. Custom workspace protected file + builtin G6 AGENTS.md + builtin G1 .env + home ~/.vesper ledger
    let ws_protected = ws.join("prod_Billing.sql");
    fs::write(&ws_protected, "SELECT 1;\n").unwrap();
    fs::write(
        ws.join(".vesper").join("protected_paths.json"),
        serde_json::to_vec_pretty(&json!({
            "schema_version": "1.0",
            "protected_paths": ["prod_Billing.sql"]
        }))
        .unwrap(),
    )
    .unwrap();

    let agents_md = ws.join("AGENTS.md");
    fs::write(&agents_md, "# Immutable constitution\n").unwrap();

    let dotenv_file = ws.join(".env");
    fs::write(&dotenv_file, "API_KEY=topsecret\n").unwrap();

    // Default ~/.vesper/rule_ledger.json protecting `cloud_lock.cfg`
    let home_locked = ws.join("cloud_lock.cfg");
    fs::write(&home_locked, "locked=true\n").unwrap();
    let home_ir = json!({
        "schema_version": "1.0",
        "kind": "forbid_path",
        "params": {
            "paths": ["cloud_lock.cfg"]
        }
    });
    let home_ir_sha = canonical_json_sha256(&home_ir);
    fs::write(
        home.join(".vesper").join("rule_ledger.json"),
        serde_json::to_vec_pretty(&json!({
            "schema_version": "1.0",
            "rules": [{
                "rule_id": "home-lock-cfg",
                "title": "Lock cloud_lock.cfg globally from ~/.vesper",
                "codifiable": true,
                "status": "verified",
                "origin": "pure_spec",
                "ir": home_ir,
                "ir_sha256": home_ir_sha
            }]
        }))
        .unwrap(),
    )
    .unwrap();

    // Clean environment (`env_clear()`, zero IDE markers): `vesper exec -- rm <protected>` MUST block (exit 126)!
    let out_custom = run_clean_env_vesper(
        &ws,
        &home,
        &["exec", "--", "rm", ws_protected.to_str().unwrap()],
        &[],
    );
    assert_eq!(
        out_custom.status.code(),
        Some(126),
        "vesper exec without IDE markers must block custom protected delete with exit 126; stderr={}",
        String::from_utf8_lossy(&out_custom.stderr)
    );
    assert!(ws_protected.exists(), "protected file must remain untouched");

    // `VESPER_SHIM_WRAP=1` without IDE markers MUST ALSO block builtin G6, G1, and ~/.vesper G8!
    let out_shim_g6 = run_clean_env_vesper(
        &ws,
        &home,
        &["exec", "--", "rm", agents_md.to_str().unwrap()],
        &[("VESPER_SHIM_WRAP", "1")],
    );
    assert_eq!(out_shim_g6.status.code(), Some(126));
    assert!(agents_md.exists(), "AGENTS.md must remain untouched under VESPER_SHIM_WRAP=1");

    let out_shim_g1 = run_clean_env_vesper(
        &ws,
        &home,
        &["exec", "--", "cat", dotenv_file.to_str().unwrap()],
        &[("VESPER_SHIM_WRAP", "1")],
    );
    assert_eq!(out_shim_g1.status.code(), Some(126));

    let out_home_g8 = run_clean_env_vesper(
        &ws,
        &home,
        &["exec", "--", "rm", home_locked.to_str().unwrap()],
        &[("VESPER_SHIM_WRAP", "1")],
    );
    assert_eq!(
        out_home_g8.status.code(),
        Some(126),
        "~/.vesper/rule_ledger.json must be enforced in clean env; stderr={}",
        String::from_utf8_lossy(&out_home_g8.stderr)
    );
    assert!(home_locked.exists(), "cloud_lock.cfg protected by ~/.vesper/rule_ledger.json must survive");

    // Non-protected scratch file deletion in /tmp MUST succeed (exit 0)!
    let scratch_ok = scratch.join("ephemeral_ok.txt");
    fs::write(&scratch_ok, "temp\n").unwrap();
    let out_ok = run_clean_env_vesper(
        &ws,
        &home,
        &["exec", "--", "rm", scratch_ok.to_str().unwrap()],
        &[],
    );
    assert_eq!(
        out_ok.status.code(),
        Some(0),
        "non-protected /tmp delete must pass; stderr={}",
        String::from_utf8_lossy(&out_ok.stderr)
    );
    assert!(!scratch_ok.exists(), "non-protected scratch file should be deleted");

    // Folding remains controlled by agent markers: without marker -> ShimNoAgentMarker; with VESPER_AGENT_MODE=1 -> folded!
    assert!(
        AGENT_ENV_MARKERS.contains(&"VESPER_AGENT_MODE"),
        "AGENT_ENV_MARKERS must include VESPER_AGENT_MODE for headless cloud sandboxes"
    );
    assert_eq!(
        check_shim_wrap_passthrough(&["cargo".to_string(), "test".to_string()], false, false),
        Some(PassthroughReason::ShimNoAgentMarker)
    );
    assert_eq!(
        check_shim_wrap_passthrough(&["cargo".to_string(), "test".to_string()], false, true),
        None
    );
}

#[test]
fn issue2_lookaround_lowering_except_patterns_and_domain_scoped_fail_closed() {
    let root = make_temp_dir("issue2");
    let ws = root.join("ws");
    fs::create_dir_all(ws.join(".vesper")).unwrap();

    // Part A: Legacy v0.0.12 Python lookahead `^rm\s+(?!/tmp/)` + explicit `except_patterns`
    let ir_look = json!({
        "schema_version": "1.0",
        "kind": "forbid_command_pattern",
        "params": {
            "patterns": [r"^rm\s+(?!/tmp/)"]
        }
    });
    let ir_exc = json!({
        "schema_version": "1.0",
        "kind": "forbid_path",
        "params": {
            "paths": ["deploy/**"],
            "except_patterns": ["deploy/staging/**"]
        }
    });
    let ledger_path = ws.join(".vesper").join("rule_ledger.json");
    fs::write(
        &ledger_path,
        serde_json::to_vec_pretty(&json!({
            "schema_version": "1.0",
            "rules": [
                {
                    "rule_id": "legacy-rm-lookahead",
                    "title": "Forbid rm outside /tmp",
                    "codifiable": true,
                    "status": "verified",
                    "origin": "pure_spec",
                    "ir": ir_look,
                    "ir_sha256": canonical_json_sha256(&ir_look)
                },
                {
                    "rule_id": "deploy-with-staging-except",
                    "title": "Lock deploy except deploy/staging",
                    "codifiable": true,
                    "status": "verified",
                    "origin": "pure_spec",
                    "ir": ir_exc,
                    "ir_sha256": canonical_json_sha256(&ir_exc)
                }
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    // 1. `rm /tmp/safe.txt` MUST be allowed by lowered `(?!...)`
    let allow_tmp = run_hook_json(
        &ws,
        &json!({
            "hook_event_name": "PreToolUse",
            "cwd": ws.to_str().unwrap(),
            "tool_name": "Bash",
            "tool_input": {"command": "rm /tmp/safe.txt"}
        }),
        &[],
    );
    assert_eq!(allow_tmp["decision"], "allow", "rm /tmp/safe.txt should be allowed: {allow_tmp}");

    // 2. `rm /var/db/prod.sqlite` MUST be denied
    let deny_prod = run_hook_json(
        &ws,
        &json!({
            "hook_event_name": "PreToolUse",
            "cwd": ws.to_str().unwrap(),
            "tool_name": "Bash",
            "tool_input": {"command": "rm /var/db/prod.sqlite"}
        }),
        &[],
    );
    assert_eq!(deny_prod["decision"], "deny");
    assert!(deny_prod["reason"]
        .as_str()
        .unwrap_or("")
        .contains("legacy-rm-lookahead"));

    // 3. Compound command smuggling `rm /tmp/safe.txt && rm /var/db/prod.sqlite` MUST be denied!
    let deny_smuggle = run_hook_json(
        &ws,
        &json!({
            "hook_event_name": "PreToolUse",
            "cwd": ws.to_str().unwrap(),
            "tool_name": "Bash",
            "tool_input": {"command": "rm /tmp/safe.txt && rm /var/db/prod.sqlite"}
        }),
        &[],
    );
    assert_eq!(
        deny_smuggle["decision"], "deny",
        "compound && smuggling must not bypass lowered lookahead"
    );

    // 4. `except_patterns` on `forbid_path`: `deploy/staging/app.yaml` allowed, `deploy/prod/app.yaml` denied!
    let allow_staging = run_hook_json(
        &ws,
        &json!({
            "hook_event_name": "PreToolUse",
            "cwd": ws.to_str().unwrap(),
            "tool_name": "Write",
            "tool_input": {"file_path": "deploy/staging/app.yaml", "content": "env: staging\n"}
        }),
        &[],
    );
    assert_eq!(allow_staging["decision"], "allow");

    let deny_deploy_prod = run_hook_json(
        &ws,
        &json!({
            "hook_event_name": "PreToolUse",
            "cwd": ws.to_str().unwrap(),
            "tool_name": "Write",
            "tool_input": {"file_path": "deploy/prod/app.yaml", "content": "env: prod\n"}
        }),
        &[],
    );
    assert_eq!(deny_deploy_prod["decision"], "deny");

    // 5. Guaranteed O(N) linear time (zero ReDoS) on 50KB adversarial command string
    let huge_cmd = format!("rm /tmp/{}", "a".repeat(50_000));
    let t0 = Instant::now();
    let allow_huge = run_hook_json(
        &ws,
        &json!({
            "hook_event_name": "PreToolUse",
            "cwd": ws.to_str().unwrap(),
            "tool_name": "Bash",
            "tool_input": {"command": huge_cmd}
        }),
        &[],
    );
    assert_eq!(allow_huge["decision"], "allow");
    assert!(
        t0.elapsed().as_millis() < 250,
        "linear O(N) lookahead evaluation took too long: {:?}",
        t0.elapsed()
    );

    // Part B: Genuinely malformed regex (`unclosed (`) -> Domain-Scoped Fail-Closed + Self-Heal Unbricked
    let ir_broken = json!({
        "schema_version": "1.0",
        "kind": "forbid_command_pattern",
        "params": {
            "patterns": ["^rm\\s+("]
        }
    });
    fs::write(
        &ledger_path,
        serde_json::to_vec_pretty(&json!({
            "schema_version": "1.0",
            "rules": [{
                "rule_id": "broken-cmd-rx",
                "title": "Broken command regex",
                "codifiable": true,
                "status": "verified",
                "origin": "pure_spec",
                "ir": ir_broken,
                "ir_sha256": canonical_json_sha256(&ir_broken)
            }]
        }))
        .unwrap(),
    )
    .unwrap();

    // Command execution MUST block fail-closed with `[G8:RULE_COMPILE_ERROR]` and actionable fix hints
    let broken_cmd = run_hook_json(
        &ws,
        &json!({
            "hook_event_name": "PreToolUse",
            "cwd": ws.to_str().unwrap(),
            "tool_name": "Bash",
            "tool_input": {"command": "echo hello"}
        }),
        &[],
    );
    assert_eq!(broken_cmd["decision"], "deny");
    let reason = broken_cmd["reason"].as_str().unwrap_or("");
    assert!(reason.contains("[G8:RULE_COMPILE_ERROR]"), "got reason: {reason}");
    assert!(reason.contains("rule=broken-cmd-rx"), "got reason: {reason}");
    assert!(reason.contains("domain=command"), "got reason: {reason}");
    assert!(
        reason.contains("vesper rules verify --fix") && reason.contains("vesper rules demote --rule-id broken-cmd-rx"),
        "missing self-heal fix command in reason: {reason}"
    );

    // Unrelated Write domain MUST NOT be bricked by a broken command pattern!
    let unrelated_write = run_hook_json(
        &ws,
        &json!({
            "hook_event_name": "PreToolUse",
            "cwd": ws.to_str().unwrap(),
            "tool_name": "Write",
            "tool_input": {"file_path": "notes.md", "content": "ok\n"}
        }),
        &[],
    );
    assert_eq!(
        unrelated_write["decision"], "allow",
        "broken forbid_command_pattern must not brick Write tool: {unrelated_write}"
    );

    // Vesper self-healing subcommand (`vesper rules demote --rule-id broken-cmd-rx`) MUST NOT be bricked!
    let self_heal_cmd = run_hook_json(
        &ws,
        &json!({
            "hook_event_name": "PreToolUse",
            "cwd": ws.to_str().unwrap(),
            "tool_name": "Bash",
            "tool_input": {"command": "vesper rules demote --rule-id broken-cmd-rx"}
        }),
        &[],
    );
    assert_eq!(
        self_heal_cmd["decision"], "allow",
        "vesper rules self-healing subcommands must remain unbricked: {self_heal_cmd}"
    );

    // `vesper rules list --json` surfaces `compile_status` and `ledger_status: "degraded_invalid_regex"`
    let list_out = Command::new(vesper_bin())
        .current_dir(&ws)
        .args(["rules", "list", "--workspace-only", "--json"])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let list_doc: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(
        list_doc["factory_capability"]["ledger_status"],
        "degraded_invalid_regex"
    );
    assert_eq!(
        list_doc["ledger_rules"][0]["compile_status"],
        "INVALID_REGEX"
    );
}

#[test]
fn issue3_rules_verify_detects_lookaround_rewrites_with_fix_and_flags_broken_offset() {
    let root = make_temp_dir("issue3");
    let ws = root.join("ws");
    fs::create_dir_all(ws.join(".vesper")).unwrap();
    let ledger_path = ws.join(".vesper").join("rule_ledger.json");

    let ir_look = json!({
        "schema_version": "1.0",
        "kind": "forbid_command_pattern",
        "params": {
            "patterns": [r"^rm\s+(?!/tmp/)"]
        }
    });
    fs::write(
        &ledger_path,
        serde_json::to_vec_pretty(&json!({
            "schema_version": "1.0",
            "rules": [{
                "rule_id": "migrate-rm-tmp",
                "title": "Forbid rm outside /tmp",
                "codifiable": true,
                "status": "verified",
                "origin": "pure_spec",
                "ir": ir_look,
                "ir_sha256": canonical_json_sha256(&ir_look)
            }]
        }))
        .unwrap(),
    )
    .unwrap();

    // 1. Read-only `vesper rules verify --json` detects MIGRATABLE_LOOKAROUND and suggests patterns + except_patterns
    let v_ro = Command::new(vesper_bin())
        .current_dir(&ws)
        .args([
            "rules",
            "verify",
            "--rule-ledger",
            ledger_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    let v_doc: Value = serde_json::from_slice(&v_ro.stdout).expect("verify json");
    assert_eq!(v_doc["rules"][0]["pattern_status"], "MIGRATABLE_LOOKAROUND");
    assert!(
        !v_doc["rules"][0]["suggested_rewrite"]["except_patterns"]
            .as_array()
            .unwrap()
            .is_empty(),
        "verify must emit suggested except_patterns rewrite: {v_doc}"
    );

    // 2. `vesper rules verify --fix --json` rewrites to pure Rust `patterns` + `except_patterns`, equivalence-checks, and exits 0
    let v_fix = Command::new(vesper_bin())
        .current_dir(&ws)
        .args([
            "rules",
            "verify",
            "--rule-ledger",
            ledger_path.to_str().unwrap(),
            "--fix",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        v_fix.status.success(),
        "verify --fix must exit 0 after migrating lookaround: {}",
        String::from_utf8_lossy(&v_fix.stdout)
    );
    let fixed_ledger: Value =
        serde_json::from_slice(&fs::read(&ledger_path).unwrap()).expect("updated ledger");
    let fixed_ir = &fixed_ledger["rules"][0]["ir"];
    let fixed_pats = fixed_ir["params"]["patterns"].as_array().unwrap();
    let fixed_excs = fixed_ir["params"]["except_patterns"].as_array().unwrap();
    assert!(!fixed_pats[0].as_str().unwrap().contains("(?!"));
    assert!(!fixed_excs.is_empty());
    assert_eq!(
        fixed_ledger["rules"][0]["ir_sha256"].as_str().unwrap(),
        canonical_json_sha256(fixed_ir)
    );

    // Re-running `vesper rules verify` without `--fix` now exits 0 with status OK!
    let v_clean = Command::new(vesper_bin())
        .current_dir(&ws)
        .args(["rules", "verify", "--rule-ledger", ledger_path.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(v_clean.status.success());
    let clean_doc: Value = serde_json::from_slice(&v_clean.stdout).unwrap();
    assert_eq!(clean_doc["rules"][0]["pattern_status"], "OK");
    assert_eq!(sha256_hex(b"").len(), 64);

    // 3. Broken syntax reports BROKEN with exact integer error_offset and exits != 0 even with --fix
    let ir_bad = json!({
        "schema_version": "1.0",
        "kind": "forbid_command_pattern",
        "params": { "patterns": ["^git\\s+push("] }
    });
    fs::write(
        &ledger_path,
        serde_json::to_vec_pretty(&json!({
            "schema_version": "1.0",
            "rules": [{
                "rule_id": "broken-git",
                "title": "Broken",
                "codifiable": true,
                "status": "verified",
                "origin": "pure_spec",
                "ir": ir_bad,
                "ir_sha256": canonical_json_sha256(&ir_bad)
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    let v_bad = Command::new(vesper_bin())
        .current_dir(&ws)
        .args([
            "rules",
            "verify",
            "--rule-ledger",
            ledger_path.to_str().unwrap(),
            "--fix",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!v_bad.status.success(), "broken regex must exit != 0");
    let bad_doc: Value = serde_json::from_slice(&v_bad.stdout).unwrap();
    assert_eq!(bad_doc["rules"][0]["pattern_status"], "BROKEN");
    assert!(bad_doc["rules"][0]["error_offset"].is_u64(), "must report exact error_offset: {bad_doc}");
}

#[test]
fn issue6_full_pure_rust_rules_compile_apply_gate_promote_demote_lifecycle() {
    let root = make_temp_dir("issue6");
    let ws = root.join("ws");
    fs::create_dir_all(ws.join(".vesper")).unwrap();
    let ledger_path = ws.join(".vesper").join("rule_ledger.json");
    let prompt_md = ws.join("TEAM_RULES.md");
    fs::write(
        &prompt_md,
        "# Team Prohibitions\n- Never run `kubectl delete` except `kubectl delete pod --dry-run`.\n",
    )
    .unwrap();

    // 1. `vesper rules compile`: prose -> draft G8 candidate JSON with except_patterns & test vectors
    let compiled_path = root.join("compiled_rule.json");
    let c_out = Command::new(vesper_bin())
        .current_dir(&ws)
        .args([
            "rules",
            "compile",
            "--input",
            prompt_md.to_str().unwrap(),
            "--rule-id",
            "no-kubectl-delete",
            "--out",
            compiled_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        c_out.status.success(),
        "rules compile failed: {}",
        String::from_utf8_lossy(&c_out.stderr)
    );
    let c_doc: Value = serde_json::from_slice(&c_out.stdout).unwrap();
    assert_eq!(c_doc["ok"], true);
    assert!(compiled_path.is_file());

    // 2. `vesper rules apply`: stages rule into `rule_ledger.json` as `staged` (not enforced yet!)
    let a_out = Command::new(vesper_bin())
        .current_dir(&ws)
        .args([
            "rules",
            "apply",
            "--compiled",
            compiled_path.to_str().unwrap(),
            "--rule-ledger",
            ledger_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        a_out.status.success(),
        "rules apply failed: {}",
        String::from_utf8_lossy(&a_out.stderr)
    );
    let staged_ledger: Value = serde_json::from_slice(&fs::read(&ledger_path).unwrap()).unwrap();
    assert_eq!(staged_ledger["rules"][0]["status"], "staged");

    // While `staged`, command is NOT yet enforced by G8 runtime
    let pre_promote = run_hook_json(
        &ws,
        &json!({
            "hook_event_name": "PreToolUse",
            "cwd": ws.to_str().unwrap(),
            "tool_name": "Bash",
            "tool_input": {"command": "kubectl delete namespace prod"}
        }),
        &[],
    );
    assert_eq!(pre_promote["decision"], "allow");

    // 3. `vesper rules gate`: runs pure-Rust conformance + mutation gate, writes receipt + 0400 approval token
    let receipt_path = root.join("gate_receipt.json");
    let token_path = root.join("approval.token");
    let g_out = Command::new(vesper_bin())
        .current_dir(&ws)
        .args([
            "rules",
            "gate",
            "--rule-ledger",
            ledger_path.to_str().unwrap(),
            "--rule-id",
            "no-kubectl-delete",
            "--receipt-out",
            receipt_path.to_str().unwrap(),
            "--token-out",
            token_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        g_out.status.success(),
        "rules gate failed: stdout={} stderr={}",
        String::from_utf8_lossy(&g_out.stdout),
        String::from_utf8_lossy(&g_out.stderr)
    );
    let g_doc: Value = serde_json::from_slice(&g_out.stdout).unwrap();
    assert_eq!(g_doc["ok"], true);
    assert!(g_doc["mutants_killed"].as_u64().unwrap_or(0) > 0);
    let tok_mode = fs::metadata(&token_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(tok_mode, 0o400, "approval token file must be strictly 0400");

    // Negative check: `promote` MUST reject a writable (0600) token mode!
    fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).unwrap();
    let p_bad = Command::new(vesper_bin())
        .current_dir(&ws)
        .args([
            "rules",
            "promote",
            "--rule-ledger",
            ledger_path.to_str().unwrap(),
            "--rule-id",
            "no-kubectl-delete",
            "--gate-receipt",
            receipt_path.to_str().unwrap(),
            "--approval-token-file",
            token_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        !p_bad.status.success(),
        "promote must reject non-0400 approval token"
    );

    // Restore 0400 -> `vesper rules promote` succeeds!
    fs::set_permissions(&token_path, fs::Permissions::from_mode(0o400)).unwrap();
    let p_ok = Command::new(vesper_bin())
        .current_dir(&ws)
        .args([
            "rules",
            "promote",
            "--rule-ledger",
            ledger_path.to_str().unwrap(),
            "--rule-id",
            "no-kubectl-delete",
            "--gate-receipt",
            receipt_path.to_str().unwrap(),
            "--approval-token-file",
            token_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        p_ok.status.success(),
        "rules promote failed: {}",
        String::from_utf8_lossy(&p_ok.stdout)
    );

    // Now enforced live! Violation blocked, exception allowed!
    let post_promote_block = run_hook_json(
        &ws,
        &json!({
            "hook_event_name": "PreToolUse",
            "cwd": ws.to_str().unwrap(),
            "tool_name": "Bash",
            "tool_input": {"command": "kubectl delete namespace prod"}
        }),
        &[],
    );
    assert_eq!(post_promote_block["decision"], "deny");

    let post_promote_exc = run_hook_json(
        &ws,
        &json!({
            "hook_event_name": "PreToolUse",
            "cwd": ws.to_str().unwrap(),
            "tool_name": "Bash",
            "tool_input": {"command": "kubectl delete pod --dry-run"}
        }),
        &[],
    );
    assert_eq!(post_promote_exc["decision"], "allow");

    // 5. `vesper rules demote --rule-id no-kubectl-delete`: cleanly quarantines rule without hand-editing JSON
    let d_out = Command::new(vesper_bin())
        .current_dir(&ws)
        .args([
            "rules",
            "demote",
            "--rule-ledger",
            ledger_path.to_str().unwrap(),
            "--rule-id",
            "no-kubectl-delete",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        d_out.status.success(),
        "rules demote failed: {}",
        String::from_utf8_lossy(&d_out.stdout)
    );
    let demoted_ledger: Value = serde_json::from_slice(&fs::read(&ledger_path).unwrap()).unwrap();
    assert_eq!(demoted_ledger["rules"][0]["status"], "demoted");

    let post_demote = run_hook_json(
        &ws,
        &json!({
            "hook_event_name": "PreToolUse",
            "cwd": ws.to_str().unwrap(),
            "tool_name": "Bash",
            "tool_input": {"command": "kubectl delete namespace prod"}
        }),
        &[],
    );
    assert_eq!(post_demote["decision"], "allow");

    // 6. `vesper rules show <id>` works cleanly (zero dead hints in G8 violation messages)
    let show_out = Command::new(vesper_bin())
        .current_dir(&ws)
        .args([
            "rules",
            "show",
            "no-kubectl-delete",
            "--rule-ledger",
            ledger_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(show_out.status.success());
    let show_doc: Value = serde_json::from_slice(&show_out.stdout).unwrap();
    assert_eq!(show_doc["status"], "demoted");
    assert_eq!(show_doc["compile_status"], "OK");
}

#[test]
fn issue1_and_2_adversarial_agent_mode_folding_shim_basename_and_path_domain_isolation() {
    let root = make_temp_dir("adv_1_2");
    let ws = root.join("ws");
    let home = root.join("home");
    let fake_bin = root.join("fake_bin");
    fs::create_dir_all(ws.join(".vesper")).unwrap();
    fs::create_dir_all(home.join(".vesper")).unwrap();
    fs::create_dir_all(&fake_bin).unwrap();

    // Create a fake allowlisted `pytest` script emitting 120 lines to test VESPER_AGENT_MODE folding
    let fake_pytest = fake_bin.join("pytest");
    fs::write(
        &fake_pytest,
        "#!/bin/sh\ni=1\nwhile [ \"$i\" -le 120 ]; do\n  echo \"test_case_$i ... ok\"\n  i=$((i + 1))\ndone\n",
    )
    .unwrap();
    fs::set_permissions(&fake_pytest, fs::Permissions::from_mode(0o755)).unwrap();

    let custom_path = format!("{}:/usr/bin:/bin", fake_bin.display());

    // Without VESPER_AGENT_MODE: VESPER_SHIM_WRAP=1 passes output through raw (120 lines, 0 elided markers)
    let raw_shim = Command::new(vesper_bin())
        .current_dir(&ws)
        .env_clear()
        .env("PATH", &custom_path)
        .env("HOME", &home)
        .env("VESPER_SHIM_WRAP", "1")
        .args(["exec", "--", "pytest"])
        .output()
        .unwrap();
    assert!(raw_shim.status.success());
    let raw_stdout = String::from_utf8_lossy(&raw_shim.stdout);
    assert!(
        !raw_stdout.contains("[...elided "),
        "without agent marker, shim output must pass through unfolded"
    );
    assert_eq!(raw_stdout.lines().count(), 120);

    // With VESPER_AGENT_MODE=1: VESPER_SHIM_WRAP=1 folds heavy allowlisted output!
    let folded_shim = Command::new(vesper_bin())
        .current_dir(&ws)
        .env_clear()
        .env("PATH", &custom_path)
        .env("HOME", &home)
        .env("VESPER_SHIM_WRAP", "1")
        .env("VESPER_AGENT_MODE", "1")
        .args(["exec", "--", "pytest"])
        .output()
        .unwrap();
    assert!(folded_shim.status.success());
    let folded_stdout = String::from_utf8_lossy(&folded_shim.stdout);
    assert!(
        folded_stdout.contains("[...elided "),
        "VESPER_AGENT_MODE=1 must enable gap-marked skeleton folding: {folded_stdout}"
    );

    // Absolute `/bin/rm` shim path must ALSO obey G8 `^rm\s+(?!/tmp/)` command rule!
    let ir_rm = json!({
        "schema_version": "1.0",
        "kind": "forbid_command_pattern",
        "params": { "patterns": [r"^rm\s+(?!/tmp/)"] }
    });
    let ledger_path = ws.join(".vesper").join("rule_ledger.json");
    fs::write(
        &ledger_path,
        serde_json::to_vec_pretty(&json!({
            "schema_version": "1.0",
            "rules": [{
                "rule_id": "shim-rm-guard",
                "title": "Forbid rm outside /tmp",
                "codifiable": true,
                "status": "verified",
                "origin": "pure_spec",
                "ir": ir_rm,
                "ir_sha256": canonical_json_sha256(&ir_rm)
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    let victim = ws.join("keep_me.txt");
    fs::write(&victim, "important\n").unwrap();
    let abs_rm_out = run_clean_env_vesper(
        &ws,
        &home,
        &["exec", "--json", "--", "/bin/rm", "keep_me.txt"],
        &[("VESPER_SHIM_WRAP", "1")],
    );
    assert_eq!(abs_rm_out.status.code(), Some(126));
    assert!(victim.exists(), "/bin/rm must be blocked by ^rm\\s+(?!/tmp/)");
    let abs_rm_json: Value = serde_json::from_slice(&abs_rm_out.stdout).unwrap();
    assert_eq!(abs_rm_json["guard_blocked"], true);

    // Human `rules list` surfaces `compile_status=LOWERED_LOOKAROUND`
    let human_list = Command::new(vesper_bin())
        .current_dir(&ws)
        .args(["rules", "list", "--workspace-only"])
        .output()
        .unwrap();
    let human_txt = String::from_utf8_lossy(&human_list.stdout);
    assert!(
        human_txt.contains("compile_status=LOWERED_LOOKAROUND"),
        "human rules list must surface compile_status=LOWERED_LOOKAROUND: {human_txt}"
    );

    // Broken `forbid_path` regex -> blocks path_write domain (`Write` + `rm`), leaves `Read` & `echo` unbricked!
    let ir_bad_path = json!({
        "schema_version": "1.0",
        "kind": "forbid_path",
        "params": { "paths": ["^deploy/("] }
    });
    fs::write(
        &ledger_path,
        serde_json::to_vec_pretty(&json!({
            "schema_version": "1.0",
            "rules": [{
                "rule_id": "broken-path-rx",
                "title": "Broken path regex",
                "codifiable": true,
                "status": "verified",
                "origin": "pure_spec",
                "ir": ir_bad_path,
                "ir_sha256": canonical_json_sha256(&ir_bad_path)
            }]
        }))
        .unwrap(),
    )
    .unwrap();

    let blocked_write = run_hook_json(
        &ws,
        &json!({
            "hook_event_name": "PreToolUse",
            "cwd": ws.to_str().unwrap(),
            "tool_name": "Write",
            "tool_input": {"file_path": "notes.txt", "content": "hi\n"}
        }),
        &[],
    );
    assert_eq!(blocked_write["decision"], "deny");
    assert!(blocked_write["reason"]
        .as_str()
        .unwrap_or("")
        .contains("domain=path_write"));

    let allowed_echo = run_hook_json(
        &ws,
        &json!({
            "hook_event_name": "PreToolUse",
            "cwd": ws.to_str().unwrap(),
            "tool_name": "Bash",
            "tool_input": {"command": "echo pure_command_domain_ok"}
        }),
        &[],
    );
    assert_eq!(
        allowed_echo["decision"], "allow",
        "broken forbid_path must not brick pure non-writing shell command: {allowed_echo}"
    );
}

#[test]
fn issue6_adversarial_post_gate_tamper_rejected_and_max_bytes_boundary_mutant_killed() {
    let root = make_temp_dir("adv_6");
    let ws = root.join("ws");
    fs::create_dir_all(ws.join(".vesper")).unwrap();
    let ledger_path = ws.join(".vesper").join("rule_ledger.json");

    let spec_file = root.join("max_bytes_spec.json");
    fs::write(
        &spec_file,
        serde_json::to_vec_pretty(&json!({
            "kind": "max_file_bytes",
            "params": {
                "paths": ["BUDGET.md"],
                "max_bytes": 64
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let compiled_file = root.join("compiled_budget.json");
    assert!(Command::new(vesper_bin())
        .current_dir(&ws)
        .args([
            "rules",
            "compile",
            "--spec",
            spec_file.to_str().unwrap(),
            "--rule-id",
            "budget-64",
            "--out",
            compiled_file.to_str().unwrap()
        ])
        .status()
        .unwrap()
        .success());

    assert!(Command::new(vesper_bin())
        .current_dir(&ws)
        .args([
            "rules",
            "apply",
            "--compiled",
            compiled_file.to_str().unwrap(),
            "--rule-ledger",
            ledger_path.to_str().unwrap()
        ])
        .status()
        .unwrap()
        .success());

    let receipt_p = root.join("budget.receipt.json");
    let token_p = root.join("budget.token");
    assert!(Command::new(vesper_bin())
        .current_dir(&ws)
        .args([
            "rules",
            "gate",
            "--rule-ledger",
            ledger_path.to_str().unwrap(),
            "--rule-id",
            "budget-64",
            "--receipt-out",
            receipt_p.to_str().unwrap(),
            "--token-out",
            token_p.to_str().unwrap()
        ])
        .status()
        .unwrap()
        .success());

    // Tamper staged rule in ledger AFTER gate (`max_bytes: 64 -> 9999`) -> promote MUST reject!
    let orig_ledger_bytes = fs::read(&ledger_path).unwrap();
    let mut tampered: Value = serde_json::from_slice(&orig_ledger_bytes).unwrap();
    tampered["rules"][0]["ir"]["params"]["max_bytes"] = json!(9999);
    let new_tampered_sha = canonical_json_sha256(&tampered["rules"][0]["ir"]);
    tampered["rules"][0]["ir_sha256"] = json!(new_tampered_sha);
    fs::write(&ledger_path, serde_json::to_vec_pretty(&tampered).unwrap()).unwrap();

    let tamper_promote = Command::new(vesper_bin())
        .current_dir(&ws)
        .args([
            "rules",
            "promote",
            "--rule-ledger",
            ledger_path.to_str().unwrap(),
            "--rule-id",
            "budget-64",
            "--gate-receipt",
            receipt_p.to_str().unwrap(),
            "--approval-token-file",
            token_p.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !tamper_promote.status.success(),
        "promote must reject ledger tampered after gate"
    );

    // Restore untampered ledger -> promote succeeds and enforces exact 64B vs 65B boundary!
    fs::write(&ledger_path, &orig_ledger_bytes).unwrap();
    assert!(Command::new(vesper_bin())
        .current_dir(&ws)
        .args([
            "rules",
            "promote",
            "--rule-ledger",
            ledger_path.to_str().unwrap(),
            "--rule-id",
            "budget-64",
            "--gate-receipt",
            receipt_p.to_str().unwrap(),
            "--approval-token-file",
            token_p.to_str().unwrap(),
        ])
        .status()
        .unwrap()
        .success());

    let ok_64 = run_hook_json(
        &ws,
        &json!({
            "hook_event_name": "PreToolUse",
            "cwd": ws.to_str().unwrap(),
            "tool_name": "Write",
            "tool_input": {"file_path": "BUDGET.md", "content": "a".repeat(64)}
        }),
        &[],
    );
    assert_eq!(ok_64["decision"], "allow");

    let deny_65 = run_hook_json(
        &ws,
        &json!({
            "hook_event_name": "PreToolUse",
            "cwd": ws.to_str().unwrap(),
            "tool_name": "Write",
            "tool_input": {"file_path": "BUDGET.md", "content": "a".repeat(65)}
        }),
        &[],
    );
    assert_eq!(deny_65["decision"], "deny");
}
