//! Multi-protocol Hook JSON request/response types and deterministic G1-G8 inspection engine
//! enforcing the Zero-Command-Mangling Invariant on `Allow`/`Neutral` verdicts and wrapped in
//! `std::panic::catch_unwind`.

pub mod gates;
pub mod shell_ast;
pub mod unicode_norm;

use std::panic::{catch_unwind, AssertUnwindSafe};

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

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
    pub command_key: Option<String>,
    pub command: Option<String>,
    pub target_path: Option<String>,
    pub path_values: Vec<String>,
    pub content: Option<String>,
    pub model_param: Option<(String, String)>,
    pub original_tool_input: Option<Map<String, Value>>,
    pub cwd: Option<String>,
    pub run_mode: Option<String>,
    pub unattended: Option<bool>,
    pub actor_role: Option<String>,
    pub protected_paths_file: Option<String>,
    pub stop_hook_active: bool,
    pub assistant_message: Option<String>,
    pub termination_reason: Option<String>,
    pub execution_num: Option<i64>,
}

/// Guardrail decision verdict.
/// Invariant: `Allow` and `Neutral` carry ZERO `updatedInput` / `updated_input` / `overwrite` payload,
/// guaranteeing allowed commands are never mangled or re-quoted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookVerdict {
    Allow,
    Neutral,
    AllowWithRewrite {
        reason: String,
        overwrite: Map<String, Value>,
    },
    Ask {
        reason: String,
    },
    Deny {
        reason: String,
    },
    StopBlock {
        reason: String,
    },
}

fn hook_field<'a>(obj: &'a Map<String, Value>, names: &[&str]) -> Option<&'a Value> {
    names.iter().find_map(|name| obj.get(*name))
}

fn hook_string<'a>(
    obj: &'a Map<String, Value>,
    names: &[&str],
) -> Result<Option<&'a str>, &'static str> {
    hook_field(obj, names)
        .map(|value| value.as_str().ok_or("expected string hook field"))
        .transpose()
}

fn hook_string_with_key<'a>(
    obj: &'a Map<String, Value>,
    names: &[&str],
) -> Result<Option<(String, &'a str)>, &'static str> {
    for name in names {
        if let Some(val) = obj.get(*name) {
            if val.is_null() {
                continue;
            }
            let s = val.as_str().ok_or("expected string hook field")?;
            return Ok(Some(((*name).to_string(), s)));
        }
    }
    Ok(None)
}

fn hook_object<'a>(
    obj: &'a Map<String, Value>,
    name: &str,
) -> Result<Option<&'a Map<String, Value>>, &'static str> {
    obj.get(name)
        .filter(|v| !v.is_null())
        .map(|value| value.as_object().ok_or("expected object hook field"))
        .transpose()
}

fn hook_bool(obj: &Map<String, Value>, names: &[&str]) -> Result<Option<bool>, &'static str> {
    for name in names {
        if let Some(val) = obj.get(*name) {
            if val.is_null() {
                continue;
            }
            return Ok(Some(val.as_bool().ok_or("expected boolean hook field")?));
        }
    }
    Ok(None)
}

impl HookRequest {
    pub fn from_json(default_host: HostProtocol, doc: &Value) -> Result<Self, &'static str> {
        let obj = doc.as_object().ok_or("hook payload must be a JSON object")?;
        if hook_string(obj, &["schema_version"])?.is_some_and(|version| version != "1.0") {
            return Err("unsupported generic hook schema_version");
        }

        let event = match hook_string(obj, &["hook_event_name", "hookEventName", "event"])? {
            Some("PreToolUse") => HookEventKind::PreToolUse,
            Some("Stop") => HookEventKind::Stop,
            Some("PreInvocation" | "UserPromptSubmit") => HookEventKind::PreInvocation,
            Some(_) => return Err("unsupported hook event"),
            None => {
                if obj.contains_key("stop_hook_active")
                    || obj.contains_key("last_assistant_message")
                    || obj.contains_key("lastAssistantMessage")
                    || obj.contains_key("assistant_message")
                    || obj.contains_key("terminationReason")
                {
                    HookEventKind::Stop
                } else if obj.contains_key("invocationNum")
                    || obj.contains_key("last_tool_name")
                    || obj.contains_key("last_tool")
                {
                    HookEventKind::PreInvocation
                } else {
                    HookEventKind::PreToolUse
                }
            }
        };

        let tool_call = hook_object(obj, "toolCall")?;
        let nested_name = tool_call
            .map(|call| hook_string(call, &["name"]))
            .transpose()?
            .flatten();
        let tool_name = hook_string(obj, &["tool_name", "tool"])?.or(nested_name);
        let nested_args = tool_call
            .map(|call| hook_object(call, "args"))
            .transpose()?
            .flatten();
        let args = hook_object(obj, "tool_input")?.or(nested_args);

        let mut command_key = None;
        let mut command = None;
        let mut target_path = None;
        let mut path_values = Vec::new();
        let mut content = None;
        let mut model_param = None;

        if let Some(a) = args {
            if let Some((ck, cv)) = hook_string_with_key(a, &["command", "CommandLine", "cmd"])? {
                command_key = Some(ck);
                command = Some(cv.to_owned());
            }
            for pk in [
                "file_path",
                "path",
                "Path",
                "TargetFile",
                "AbsolutePath",
                "SearchPath",
                "SearchDirectory",
            ] {
                if let Some(val) = a.get(pk) {
                    if !val.is_null() {
                        let s = val.as_str().ok_or("expected string hook field")?;
                        if target_path.is_none() {
                            target_path = Some(s.to_owned());
                        }
                        if !path_values.iter().any(|x| x == s) {
                            path_values.push(s.to_owned());
                        }
                    }
                }
            }
            for ck in ["content", "Content", "new_content", "Replacement", "new_string"] {
                if let Some(val) = a.get(ck) {
                    if !val.is_null() {
                        if let Some(s) = val.as_str() {
                            content = Some(s.to_owned());
                            break;
                        }
                    }
                }
            }
            if let Some((mk, mv)) = hook_string_with_key(a, &["Model", "model"])? {
                model_param = Some((mk, mv.to_owned()));
            }
        }

        let cwd = hook_string(obj, &["cwd"])?.map(str::to_owned);
        let run_mode = hook_string(obj, &["run_mode", "runMode"])?.map(str::to_owned);
        let unattended = hook_bool(obj, &["unattended"])?;
        let actor_role = hook_string(obj, &["actor_role", "actorRole", "role"])?.map(str::to_owned);
        let protected_paths_file =
            hook_string(obj, &["protectedPathsFile", "protected_paths_file"])?.map(str::to_owned);

        let stop_hook_active = hook_bool(obj, &["stop_hook_active", "continuationActive", "continuation_active"])?
            .unwrap_or(false);
        let assistant_message = hook_string(
            obj,
            &[
                "last_assistant_message",
                "lastAssistantMessage",
                "assistant_message",
                "assistantResponse",
                "responseText",
            ],
        )?
        .map(str::to_owned);
        let termination_reason =
            hook_string(obj, &["terminationReason", "termination_reason"])?.map(str::to_owned);
        let execution_num = hook_field(obj, &["executionNum", "execution_num"]).and_then(Value::as_i64);

        Ok(Self {
            host: default_host,
            event,
            tool_name: tool_name.map(str::to_owned),
            command_key,
            command,
            target_path,
            path_values,
            content,
            model_param,
            original_tool_input: args.cloned(),
            cwd,
            run_mode,
            unattended,
            actor_role,
            protected_paths_file,
            stop_hook_active,
            assistant_message,
            termination_reason,
            execution_num,
        })
    }
}

/// Serializes `HookVerdict` into the exact host wire JSON while enforcing the
/// Zero-Command-Mangling Invariant (`Allow`/`Neutral` never emit rewrite fields).
pub fn serialize_verdict(host: HostProtocol, event: HookEventKind, verdict: &HookVerdict) -> Value {
    serialize_verdict_with_input(host, event, verdict, None)
}

pub fn serialize_verdict_with_input(
    host: HostProtocol,
    event: HookEventKind,
    verdict: &HookVerdict,
    original_tool_input: Option<&Map<String, Value>>,
) -> Value {
    match host {
        HostProtocol::ClaudeCode => match event {
            HookEventKind::Stop => match verdict {
                HookVerdict::Allow | HookVerdict::Neutral | HookVerdict::AllowWithRewrite { .. } => {
                    json!({})
                }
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
                HookVerdict::AllowWithRewrite { reason, overwrite } => {
                    let mut upd = original_tool_input.cloned().unwrap_or_default();
                    for (k, v) in overwrite {
                        let mapped_k = if k == "CommandLine" { "command" } else { k.as_str() };
                        upd.insert(mapped_k.to_string(), v.clone());
                    }
                    json!({
                        "hookSpecificOutput": {
                            "hookEventName": "PreToolUse",
                            "permissionDecision": "allow",
                            "permissionDecisionReason": reason,
                            "updatedInput": upd
                        }
                    })
                }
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
                HookVerdict::Allow | HookVerdict::Neutral | HookVerdict::AllowWithRewrite { .. } => {
                    json!({"decision": "allow"})
                }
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
                HookVerdict::AllowWithRewrite { reason, overwrite } => json!({
                    "decision": "allow",
                    "reason": reason,
                    "overwrite": overwrite,
                }),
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
                HookVerdict::AllowWithRewrite { reason, overwrite } => {
                    let mut upd = original_tool_input.cloned().unwrap_or_default();
                    for (k, v) in overwrite {
                        let mapped_k = if k == "CommandLine" { "command" } else { k.as_str() };
                        upd.insert(mapped_k.to_string(), v.clone());
                    }
                    json!({
                        "protocol": "generic",
                        "schema_version": "1.0",
                        "event": ev_str,
                        "decision": "allow",
                        "reason": reason,
                        "updated_input": upd
                    })
                }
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

/// Evaluates full deterministic G1-G8 outbound inspection and Stop hook semantics.
pub fn evaluate_g1_g8_rules(req: &HookRequest) -> HookVerdict {
    gates::evaluate_request(req)
}

/// Backwards-compatible alias forwarding to full G1-G8 deterministic evaluation.
pub fn evaluate_m0_fast_rules(req: &HookRequest) -> HookVerdict {
    gates::evaluate_request(req)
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

/// Fast entry point for `vesper hook <host>` reading raw stdin bytes and emitting 1 JSON line.
pub fn evaluate_hook_bytes_safe(host: HostProtocol, raw_stdin: &[u8]) -> String {
    match catch_unwind(AssertUnwindSafe(|| -> String {
        let parsed: Value = match serde_json::from_slice(raw_stdin) {
            Ok(v) => v,
            Err(_) => {
                let v = serialize_verdict(
                    host,
                    HookEventKind::PreToolUse,
                    &HookVerdict::Deny {
                        reason: "[G0:MALFORMED_HOOK_JSON] Invalid JSON payload on hook stdin."
                            .to_string(),
                    },
                );
                return serde_json::to_string(&v).unwrap_or_else(|_| fallback_wire_json(host));
            }
        };
        match HookRequest::from_json(host, &parsed) {
            Ok(req) => {
                let verdict = evaluate_g1_g8_rules(&req);
                if matches!(verdict, HookVerdict::Allow | HookVerdict::Neutral) {
                    return fast_static_allow_json(host, req.event).to_string();
                }
                let v = serialize_verdict_with_input(
                    host,
                    req.event,
                    &verdict,
                    req.original_tool_input.as_ref(),
                );
                serde_json::to_string(&v).unwrap_or_else(|_| fallback_wire_json(host))
            }
            Err(msg) => {
                let v = serialize_verdict(
                    host,
                    HookEventKind::PreToolUse,
                    &HookVerdict::Deny {
                        reason: format!("[G0:INVALID_HOOK_PAYLOAD] {msg}"),
                    },
                );
                serde_json::to_string(&v).unwrap_or_else(|_| fallback_wire_json(host))
            }
        }
    })) {
        Ok(s) => s,
        Err(_) => fallback_wire_json(host),
    }
}

fn fast_static_allow_json(host: HostProtocol, event: HookEventKind) -> &'static str {
    match (host, event) {
        (HostProtocol::ClaudeCode, HookEventKind::PreToolUse) => {
            "{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"allow\"}}"
        }
        (HostProtocol::ClaudeCode, HookEventKind::Stop | HookEventKind::PreInvocation) => "{}",
        (HostProtocol::Antigravity, HookEventKind::PreInvocation) => {
            "{\"injectSteps\":[],\"terminationBehavior\":\"\"}"
        }
        (HostProtocol::Antigravity, _) => "{\"decision\":\"allow\"}",
        (_, HookEventKind::PreToolUse) => {
            "{\"decision\":\"allow\",\"event\":\"PreToolUse\",\"protocol\":\"generic\",\"schema_version\":\"1.0\"}"
        }
        (_, HookEventKind::Stop) => {
            "{\"decision\":\"allow\",\"event\":\"Stop\",\"protocol\":\"generic\",\"schema_version\":\"1.0\"}"
        }
        (_, HookEventKind::PreInvocation) => {
            "{\"decision\":\"allow\",\"event\":\"PreInvocation\",\"protocol\":\"generic\",\"schema_version\":\"1.0\"}"
        }
    }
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
