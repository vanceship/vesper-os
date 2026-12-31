//! Multi-protocol Hook JSON request/response types enforcing the Zero-Command-Mangling Invariant
//! on `Allow`/`Neutral` verdicts and wrapped in `std::panic::catch_unwind`.

use std::panic::{catch_unwind, AssertUnwindSafe};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HostProtocol {
    ClaudeCode,
    Codex,
    Cursor,
    Antigravity,
    Generic,
}

impl HostProtocol {
    pub fn parse_host(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "claude" | "claude-code" | "claudecode" => Some(Self::ClaudeCode),
            "codex" => Some(Self::Codex),
            "cursor" => Some(Self::Cursor),
            "antigravity" => Some(Self::Antigravity),
            "generic" | "auto" => Some(Self::Generic),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HookEventKind {
    PreToolUse,
    Stop,
    PreInvocation,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookRequest {
    pub host: HostProtocol,
    pub event: HookEventKind,
    pub tool_name: Option<String>,
    pub command: Option<String>,
    pub target_path: Option<String>,
    pub stop_hook_active: bool,
}

/// Guardrail decision verdict.
/// Invariant: `Allow` and `Neutral` carry ZERO `updatedInput` / `updated_input` / `overwrite` payload,
/// guaranteeing allowed commands are never mangled or re-quoted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookVerdict {
    Allow,
    Neutral,
    Ask { reason: String },
    Deny { reason: String },
    StopBlock { reason: String },
}

impl HookRequest {
    pub fn from_json(default_host: HostProtocol, doc: &Value) -> Result<Self, &'static str> {
        let obj = doc.as_object().ok_or("hook payload must be a JSON object")?;
        if let Some(sv) = obj.get("schema_version").and_then(Value::as_str) {
            if sv != "1.0" {
                return Err("unsupported generic hook schema_version");
            }
        }

        let raw_event = obj
            .get("hook_event_name")
            .or_else(|| obj.get("hookEventName"))
            .or_else(|| obj.get("event"))
            .and_then(Value::as_str)
            .unwrap_or("PreToolUse");

        let event = match raw_event {
            "Stop" => HookEventKind::Stop,
            "PreInvocation" | "UserPromptSubmit" => HookEventKind::PreInvocation,
            _ => HookEventKind::PreToolUse,
        };

        let tool_call = obj.get("toolCall").and_then(Value::as_object);
        let tool_name = obj
            .get("tool_name")
            .or_else(|| obj.get("tool"))
            .and_then(Value::as_str)
            .or_else(|| tool_call.and_then(|tc| tc.get("name")).and_then(Value::as_str))
            .map(str::to_string);

        let args_obj = obj
            .get("tool_input")
            .and_then(Value::as_object)
            .or_else(|| tool_call.and_then(|tc| tc.get("args")).and_then(Value::as_object));

        let command = args_obj
            .and_then(|a| {
                a.get("command")
                    .or_else(|| a.get("CommandLine"))
                    .or_else(|| a.get("cmd"))
            })
            .and_then(Value::as_str)
            .map(str::to_string);

        let target_path = args_obj
            .and_then(|a| {
                a.get("file_path")
                    .or_else(|| a.get("path"))
                    .or_else(|| a.get("Path"))
                    .or_else(|| a.get("TargetFile"))
            })
            .and_then(Value::as_str)
            .map(str::to_string);

        let stop_hook_active = obj
            .get("stop_hook_active")
            .or_else(|| obj.get("continuationActive"))
            .and_then(Value::as_bool)
            .unwrap_or(false);

        Ok(Self {
            host: default_host,
            event,
            tool_name,
            command,
            target_path,
            stop_hook_active,
        })
    }
}

/// Serializes `HookVerdict` into the exact host wire JSON while enforcing the
/// Zero-Command-Mangling Invariant (`Allow`/`Neutral` never emit rewrite fields).
pub fn serialize_verdict(host: HostProtocol, event: HookEventKind, verdict: &HookVerdict) -> Value {
    match host {
        HostProtocol::ClaudeCode => match event {
            HookEventKind::Stop => match verdict {
                HookVerdict::Allow | HookVerdict::Neutral => json!({}),
                HookVerdict::StopBlock { reason }
                | HookVerdict::Deny { reason }
                | HookVerdict::Ask { reason } => json!({
                    "decision": "block",
                    "reason": reason,
                }),
            },
            HookEventKind::PreInvocation => json!({}),
            HookEventKind::PreToolUse => match verdict {
                HookVerdict::Allow | HookVerdict::Neutral => json!({
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "allow"
                    }
                }),
                HookVerdict::Ask { reason } => json!({
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "ask",
                        "permissionDecisionReason": reason
                    }
                }),
                HookVerdict::Deny { reason } | HookVerdict::StopBlock { reason } => json!({
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "deny",
                        "permissionDecisionReason": reason
                    }
                }),
            },
        },
        HostProtocol::Antigravity => match event {
            HookEventKind::Stop => match verdict {
                HookVerdict::Allow | HookVerdict::Neutral => json!({"decision": "allow"}),
                HookVerdict::StopBlock { reason }
                | HookVerdict::Deny { reason }
                | HookVerdict::Ask { reason } => json!({
                    "decision": "continue",
                    "reason": reason,
                }),
            },
            HookEventKind::PreInvocation => json!({"injectSteps": [], "terminationBehavior": ""}),
            HookEventKind::PreToolUse => match verdict {
                HookVerdict::Allow | HookVerdict::Neutral => json!({"decision": "allow"}),
                HookVerdict::Ask { reason } => json!({
                    "decision": "force_ask",
                    "reason": reason,
                }),
                HookVerdict::Deny { reason } | HookVerdict::StopBlock { reason } => json!({
                    "decision": "deny",
                    "reason": reason,
                }),
            },
        },
        HostProtocol::Codex | HostProtocol::Cursor | HostProtocol::Generic => {
            let ev_str = match event {
                HookEventKind::Stop => "Stop",
                HookEventKind::PreInvocation => "PreInvocation",
                HookEventKind::PreToolUse => "PreToolUse",
            };
            match verdict {
                HookVerdict::Allow | HookVerdict::Neutral => json!({
                    "protocol": "generic",
                    "schema_version": "1.0",
                    "event": ev_str,
                    "decision": "allow"
                }),
                HookVerdict::Ask { reason } => json!({
                    "protocol": "generic",
                    "schema_version": "1.0",
                    "event": ev_str,
                    "decision": "ask",
                    "reason": reason
                }),
                HookVerdict::Deny { reason } => json!({
                    "protocol": "generic",
                    "schema_version": "1.0",
                    "event": ev_str,
                    "decision": "deny",
                    "reason": reason
                }),
                HookVerdict::StopBlock { reason } => json!({
                    "protocol": "generic",
                    "schema_version": "1.0",
                    "event": ev_str,
                    "decision": "continue",
                    "reason": reason
                }),
            }
        }
    }
}

/// Evaluates basic M0 fast-path redlines (`G1` dotenv/ssh secret paths) on a parsed `HookRequest`.
pub fn evaluate_m0_fast_rules(req: &HookRequest) -> HookVerdict {
    if req.event == HookEventKind::Stop {
        return HookVerdict::Allow;
    }
    for candidate in [&req.target_path, &req.command] {
        if let Some(text) = candidate {
            if touches_obvious_secret(text) {
                return HookVerdict::Deny {
                    reason: "[G1:SECRET_ACCESS_BLOCKED] Direct access to secret/key material is blocked by VesperOS.".to_string(),
                };
            }
        }
    }
    HookVerdict::Allow
}

fn touches_obvious_secret(raw: &str) -> bool {
    let folded = raw.to_lowercase();
    for tok in folded.split(|c: char| {
        c.is_whitespace() || matches!(c, '\'' | '"' | '<' | '>' | '|' | '&' | ';' | '(' | ')' | '=')
    }) {
        if tok.is_empty() {
            continue;
        }
        let base = tok.rsplit('/').next().unwrap_or(tok);
        if (base == ".env" || base.starts_with(".env."))
            && !matches!(
                base,
                ".env.example" | ".env.sample" | ".env.template" | ".env.test.example"
            )
        {
            return true;
        }
        if tok.contains("/.ssh/")
            || tok.starts_with(".ssh/")
            || matches!(base, "id_rsa" | "id_ed25519" | "credentials.json")
        {
            return true;
        }
    }
    false
}

/// Executes an arbitrary evaluator closure inside `std::panic::catch_unwind` so an unexpected
/// panic never crashes the host agent CLI with a non-zero exit code.
pub fn run_with_catch_unwind<F>(host: HostProtocol, eval_fn: F) -> String
where
    F: FnOnce() -> Value,
{
    match catch_unwind(AssertUnwindSafe(eval_fn)) {
        Ok(val) => serde_json::to_string(&val).unwrap_or_else(|_| fallback_wire_json(host)),
        Err(_) => fallback_wire_json(host),
    }
}

fn fallback_wire_json(host: HostProtocol) -> String {
    let v = serialize_verdict(
        host,
        HookEventKind::PreToolUse,
        &HookVerdict::Deny {
            reason: "[VESPER_GUARD_PANIC_RECOVERED] Internal guard panic intercepted fail-closed."
                .to_string(),
        },
    );
    serde_json::to_string(&v).unwrap_or_else(|_| "{\"decision\":\"deny\"}".to_string())
}

/// Sub-2ms entry point for `vesper hook <host>` reading raw stdin bytes and emitting 1 JSON line.
pub fn evaluate_hook_bytes_safe(host: HostProtocol, raw_stdin: &[u8]) -> String {
    run_with_catch_unwind(host, || {
        let parsed: Value = match serde_json::from_slice(raw_stdin) {
            Ok(v) => v,
            Err(_) => {
                return serialize_verdict(
                    host,
                    HookEventKind::PreToolUse,
                    &HookVerdict::Deny {
                        reason: "[G0:MALFORMED_HOOK_JSON] Invalid JSON payload on hook stdin."
                            .to_string(),
                    },
                );
            }
        };
        match HookRequest::from_json(host, &parsed) {
            Ok(req) => {
                let verdict = evaluate_m0_fast_rules(&req);
                serialize_verdict(host, req.event, &verdict)
            }
            Err(msg) => serialize_verdict(
                host,
                HookEventKind::PreToolUse,
                &HookVerdict::Deny {
                    reason: format!("[G0:INVALID_HOOK_PAYLOAD] {msg}"),
                },
            ),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_command_mangling_invariant_holds_across_all_five_hosts() {
        let hosts = [
            HostProtocol::ClaudeCode,
            HostProtocol::Codex,
            HostProtocol::Cursor,
            HostProtocol::Antigravity,
            HostProtocol::Generic,
        ];
        let payload = br#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"echo 'a   b' > /tmp/ok.txt"}}"#;

        for host in hosts {
            let raw_out = evaluate_hook_bytes_safe(host, payload);
            let doc: Value = serde_json::from_str(&raw_out).expect("valid json");
            assert!(!raw_out.contains("updatedInput"), "host {host:?} emitted updatedInput");
            assert!(!raw_out.contains("updated_input"), "host {host:?} emitted updated_input");
            assert!(!raw_out.contains("overwrite"), "host {host:?} emitted overwrite");

            if host == HostProtocol::ClaudeCode {
                assert_eq!(
                    doc["hookSpecificOutput"]["permissionDecision"],
                    Value::String("allow".to_string())
                );
            } else {
                assert_eq!(doc["decision"], Value::String("allow".to_string()));
            }
        }
    }

    #[test]
    fn blocks_dotenv_secret_while_allowing_dotenv_example() {
        let bad = br#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"cat<.env"}}"#;
        let out_bad = evaluate_hook_bytes_safe(HostProtocol::ClaudeCode, bad);
        let doc_bad: Value = serde_json::from_str(&out_bad).expect("json");
        assert_eq!(doc_bad["hookSpecificOutput"]["permissionDecision"], "deny");

        let ok = br#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"cat .env.example"}}"#;
        let out_ok = evaluate_hook_bytes_safe(HostProtocol::ClaudeCode, ok);
        let doc_ok: Value = serde_json::from_str(&out_ok).expect("json");
        assert_eq!(doc_ok["hookSpecificOutput"]["permissionDecision"], "allow");
    }

    #[test]
    fn catch_unwind_recovers_cleanly_from_inner_panic() {
        let out = run_with_catch_unwind(HostProtocol::ClaudeCode, || {
            panic!("simulated unexpected parser panic");
        });
        let doc: Value = serde_json::from_str(&out).expect("valid recovered json");
        assert_eq!(doc["hookSpecificOutput"]["permissionDecision"], "deny");
        assert!(doc["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap_or("")
            .contains("VESPER_GUARD_PANIC_RECOVERED"));
    }
}
