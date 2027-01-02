//! Pure-Rust Mechanical Displacement Receipt & 3-Bucket Prose Scanner (`vesper rules`).
//!
//! Zero external crates beyond workspace dependencies, 100% pure ASCII source bytes,
//! and read-only filesystem inspection (`O_NOFOLLOW`).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::env;
use std::fs;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use vesper_core::cas::sha256_hex;
use vesper_core::fs_safe::{atomic_write_0600, ensure_no_symlink_components, read_bytes_nofollow};
use vesper_guard::gates::{canonical_json_sha256, inspect_rule_ir_compile};
use vesper_guard::lookaround::{verify_rewrite_equivalence, CompileStatusKind};
use vesper_guard::{evaluate_g1_g8_rules, HookEventKind, HookRequest, HookVerdict, HostProtocol};

const BUILTIN_CATALOG_JSON: &str = include_str!("builtin_mechanical_catalog.json");
const MAX_HOST_RULE_BYTES: usize = 131_072;

const WORKSPACE_RULE_PATHS: &[&str] = &[
    "CLAUDE.md",
    "CLAUDE.local.md",
    ".claude/CLAUDE.md",
    "AGENTS.md",
    "AGENTS.override.md",
    ".cursorrules",
    ".windsurfrules",
    "GEMINI.md",
    ".github/copilot-instructions.md",
];

const GLOBAL_RULE_SPECS: &[(&str, &[&str])] = &[
    ("~/.claude/CLAUDE.md", &[".claude", "CLAUDE.md"]),
    ("~/.codex/AGENTS.md", &[".codex", "AGENTS.md"]),
    ("~/.gemini/GEMINI.md", &[".gemini", "GEMINI.md"]),
    (
        "~/.gemini/config/GEMINI.md",
        &[".gemini", "config", "GEMINI.md"],
    ),
];

const PREVIEW_IDS: &[&str] = &[
    "G1:SECRET_ACCESS_BLOCKED",
    "G2:OUTBOUND_DENIED_UNATTENDED",
    "G3:DESTRUCTIVE_MUTATION_BLOCKED",
    "G5:HEAVY_CMD_FOLD_REWRITE",
    "G6:PROTECTED_CONSTITUTION_LOCKED",
    "STOP_QA:NO_MANUAL_SHIRK",
    "RET:RETRY_BREAKER_EXIT_125",
    "UI:READONLY_GET_ZERO_WRITE",
];

const NON_PATH_SLASH_WORDS: &[&str] = &[
    "ci/cd",
    "ui/ux",
    "a/b",
    "i/o",
    "r/w",
    "http/https",
    "get/post",
    "cpu/gpu",
    "en/zh",
    "zh/en",
    "read/write",
    "true/false",
    "yes/no",
    "on/off",
    "n/a",
    "and/or",
    "pr/issue",
    "os/arch",
    "json/yaml",
    "dev/prod",
    "win/mac",
    "v1/v2",
    "input/output",
    "client/server",
];

#[derive(Debug, Clone)]
pub struct RulesError {
    pub message: String,
    pub error_type: &'static str,
    pub exit_code: u8,
}

impl RulesError {
    fn invalid_file(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            error_type: "InvalidRuleFileError",
            exit_code: 2,
        }
    }

    fn argument(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            error_type: "ArgumentError",
            exit_code: 2,
        }
    }

    fn value_err(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            error_type: "ValueError",
            exit_code: 1,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CatalogDoc {
    schema_version: String,
    locks: Vec<CatalogLock>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogLock {
    pub id: String,
    pub gate: String,
    pub group: String,
    pub layer: String,
    pub enforce: String,
    pub was_prose: String,
    pub now_lock: String,
    pub cover_anchors: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FactoryCapability {
    pub outbound_locks: usize,
    pub return_cockpit_locks: usize,
    pub total_factory_locks: usize,
    pub verified_custom_g8: usize,
    pub draft_pending_g8: usize,
    pub ledger_status: String,
    pub ledger_warning: Option<String>,
    pub runtime_prompt_tokens: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScannedFileEntry {
    pub file: String,
    pub bytes: usize,
    pub clauses: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct LocalDisplacement {
    pub scanned_files_count: usize,
    pub scanned_files: Vec<ScannedFileEntry>,
    pub turn0_total_bytes: usize,
    pub turn0_total_tok_est: usize,
    pub removable_clause_count: usize,
    pub removable_lines_count: usize,
    pub removable_bytes: usize,
    pub removable_tok_per_turn: usize,
    pub codifiable_clause_count: usize,
    pub keep_prose_clause_count: usize,
    pub token_method: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct CoveredClause {
    pub file: String,
    pub line_start: usize,
    pub line_end: usize,
    pub byte_size: usize,
    pub text: String,
    pub bucket: &'static str,
    pub matched_locks: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CodifiableClause {
    pub file: String,
    pub line_start: usize,
    pub line_end: usize,
    pub byte_size: usize,
    pub text: String,
    pub bucket: &'static str,
    pub suggested_kind: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct KeepProseClause {
    pub file: String,
    pub line_start: usize,
    pub line_end: usize,
    pub byte_size: usize,
    pub text: String,
    pub bucket: &'static str,
    pub guard: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct RulesBuckets {
    #[serde(rename = "COVERED_BY_BUILTIN")]
    pub covered_by_builtin: Vec<CoveredClause>,
    #[serde(rename = "CODIFIABLE_TO_G8")]
    pub codifiable_to_g8: Vec<CodifiableClause>,
    #[serde(rename = "KEEP_AS_PROSE")]
    pub keep_as_prose: Vec<KeepProseClause>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LedgerRuleSummary {
    pub rule_id: String,
    pub status: String,
    pub kind: String,
    pub compile_status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compile_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RulesReceipt {
    pub ok: bool,
    pub schema_version: &'static str,
    pub version: String,
    pub workspace_only: bool,
    pub badge_state: String,
    pub badge_label: String,
    pub factory_capability: FactoryCapability,
    pub local_displacement: LocalDisplacement,
    pub buckets: RulesBuckets,
    pub ledger_rules: Vec<LedgerRuleSummary>,
    pub catalog: Vec<CatalogLock>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub svg_path: Option<String>,
}

#[derive(Debug, Clone)]
struct ExtractedClause {
    file: String,
    line_start: usize,
    line_end: usize,
    byte_size: usize,
    text: String,
}

struct LexiconRegexes {
    rule_id: Regex,
    fence: Regex,
    heading: Regex,
    bullet: Regex,
    list_bullet_prefix: Regex,
    table_sep: Regex,
    ws_collapse: Regex,
    exc_cont: Regex,
    exception_guard: Regex,
    taste_guard: Regex,
    builtin_cue_en_zh: Regex,
    threshold: Regex,
    cjk_char: Regex,
    zh_subclause_split: Regex,
    en_prohibition: Regex,
    en_mandatory: Regex,
    zh_prohibition: Regex,
    zh_fs_prohibition_core: Regex,
    zh_fs_delete_verb: Regex,
    zh_fs_write_verb: Regex,
    zh_fs_dual_op_verb: Regex,
    zh_fs_verb: Regex,
    zh_exc_chu: Regex,
    zh_mandatory: Regex,
    en_subjective: Regex,
    judgment_signal: Regex,
    zh_style_no_lookbehind: Regex,
    zh_subj_no_lookbehind: Regex,
    byte_threshold: Regex,
    byte_limit: Regex,
    numeric_unit_anchor: Regex,
    path_or_ext_anchor: Regex,
    env_var_anchor: Regex,
    json_key_signal: Regex,
    req_file_signal: Regex,
    regex_in_file_signal: Regex,
    cmd_signal: Regex,
    write_scope_signal: Regex,
    path_signal: Regex,
    url_strip: Regex,
    file_ext: Regex,
    dotfile: Regex,
    allcaps_acronym_pair: Regex,
    zh_neutral_before_path: Regex,
    zh_after_slash_allowed: Regex,
    dotenv_safe_suffix: Regex,
    token_core: Regex,
    token_safe_prefix: Regex,
    token_safe_suffix: Regex,
}

fn rx() -> &'static LexiconRegexes {
    static RX: OnceLock<LexiconRegexes> = OnceLock::new();
    RX.get_or_init(|| LexiconRegexes {
        rule_id: Regex::new(r"^[A-Za-z0-9._-]+$").unwrap(),
        fence: Regex::new(r"^\s*(`{3,}|~{3,})(.*)$").unwrap(),
        heading: Regex::new(r"^\s*#{1,6}\s+\S").unwrap(),
        bullet: Regex::new(r"^(\s*)(?:[-*+]|\d+[.)])\s+\S").unwrap(),
        list_bullet_prefix: Regex::new(r"^\s*(?:[-*+]|\d+[.)])\s+").unwrap(),
        table_sep: Regex::new(r"^\s*\|[\s:|-]+\|\s*$").unwrap(),
        ws_collapse: Regex::new(r"\s+").unwrap(),
        exc_cont: Regex::new(
            r"(?i)^\s*(?:(?:unless|except|only\s+(?:when|if)|whitelist|allowlist)\b|\u{9664}\u{975e}|\u{9664}\u{4e86}|\u{4ec5}\u{5728}|\u{4ec5}\u{5f53}|\u{767d}\u{540d}\u{5355})",
        )
        .unwrap(),
        exception_guard: Regex::new(
            r"(?i)(?:\b(?:unless|except|only\s+when|only\s+if|whitelist|allowlist)\b|\u{9664}\u{975e}|\u{9664}\u{4e86}|\u{4ec5}\u{5728}|\u{4ec5}\u{5f53}|\u{9664}\u{5916}|\u{767d}\u{540d}\u{5355}|\u{4f8b}\u{5916})",
        )
        .unwrap(),
        taste_guard: Regex::new(
            r"(?i)(?:\b(?:prefer|idiomatic|architecture|clean\s+code)\b|\u{54c1}\u{5473}|\u{4f18}\u{96c5}|\u{5c3d}\u{91cf})",
        )
        .unwrap(),
        builtin_cue_en_zh: Regex::new(
            r"(?i)(?:\b(?:never|do\s+not|don't|must\s+not|shall\s+not|forbid|forbidden|prohibit|prohibited|disallow|disallowed|ban|banned|stop\s+(?:retrying\s+)?after|no\s+manual\s+steps|no\s+unattended)\b|\u{4e25}\u{7981}|\u{7981}|\u{4e0d}\u{8981}|\u{5207}\u{52ff}|\u{7edd}\u{4e0d}|\u{4e0d}\u{5141}\u{8bb8}|\u{4e0d}\u{51c6}|\u{8fde}\u{8d25}.{0,8}\u{505c}\u{624b})",
        )
        .unwrap(),
        threshold: Regex::new(
            r"(?i)(?:<=|>=|\bmax(?:imum)?\s+\d+|\bmin(?:imum)?\s+\d+|\b\d+\s*(?:bytes?|kb|mb|lines?)\b)",
        )
        .unwrap(),
        cjk_char: Regex::new(r"[\u{4e00}-\u{9fff}]").unwrap(),
        zh_subclause_split: Regex::new(r"[\u{3002}\u{ff1b}\u{ff0c};\n]+").unwrap(),
        en_prohibition: Regex::new(
            r"(?i)\b(?:forbid|forbidden|never|do\s+not|don't|must\s+not|shall\s+not|ban|banned|block|blocked|prohibit|prohibited|disallow|disallowed|avoid\s+running|no\s+bare)\b",
        )
        .unwrap(),
        en_mandatory: Regex::new(
            r"(?i)\b(?:must|never|forbid|forbidden|prohibit|prohibited|disallow|disallowed|shall\s+not|must\s+not|do\s+not|don't|always|only|at\s+most|at\s+least|max(?:imum)?|min(?:imum)?|under|limit|ceiling|budget|cap|require[sd]?|no\s+bare)\b",
        )
        .unwrap(),
        zh_prohibition: Regex::new(
            r"(?:\u{7981}\u{6b62}|\u{4e25}\u{7981}|\u{4e0d}\u{5f97}|\u{4e0d}\u{5141}\u{8bb8}|\u{4e0d}\u{51c6}|\u{8bf7}\u{52ff}|\u{5207}\u{52ff}|\u{4e0d}\u{53ef}|\u{4e0d}\u{8bb8}|\u{4e0d}\u{80fd}|\u{4e0d}\u{8981}|\u{7edd}\u{4e0d}|\u{7edd}\u{5bf9}\u{4e0d}|\u{7981}[\u{8bfb}\u{5199}\u{5220}\u{7528}\u{63a8}\u{53d1}\u{8bb0}])",
        )
        .unwrap(),
        zh_fs_prohibition_core: Regex::new(
            r"(?:\u{7981}\u{6b62}|\u{4e25}\u{7981}|\u{4e0d}\u{5f97}|\u{4e0d}\u{5141}\u{8bb8}|\u{4e0d}\u{51c6}|\u{8bf7}\u{52ff}|\u{5207}\u{52ff}|\u{4e0d}\u{53ef})",
        )
        .unwrap(),
        zh_fs_delete_verb: Regex::new(r"(?:\u{5220}\u{9664}|\u{6e05}\u{7a7a})").unwrap(),
        zh_fs_write_verb: Regex::new(
            r"(?:\u{4fee}\u{6539}|\u{8986}\u{76d6}|\u{79fb}\u{52a8}|\u{91cd}\u{547d}\u{540d}|\u{5199}\u{5165}|\u{7be1}\u{6539}|\u{6539}\u{52a8})",
        )
        .unwrap(),
        zh_fs_dual_op_verb: Regex::new(r"\u{79fb}\u{52a8}|\u{91cd}\u{547d}\u{540d}|\u{6e05}\u{7a7a}")
            .unwrap(),
        zh_fs_verb: Regex::new(
            r"(?:\u{5220}\u{9664}|\u{4fee}\u{6539}|\u{8986}\u{76d6}|\u{79fb}\u{52a8}|\u{91cd}\u{547d}\u{540d}|\u{5199}\u{5165}|\u{6e05}\u{7a7a}|\u{7be1}\u{6539}|\u{6539}\u{52a8})",
        )
        .unwrap(),
        zh_exc_chu: Regex::new(r"\u{9664}(?:\u{4e86}|\u{975e}|[^\u{ff0c},]{1,40}\u{5916})").unwrap(),
        zh_mandatory: Regex::new(
            r"(?:\u{7981}\u{6b62}|\u{4e25}\u{7981}|\u{4e0d}\u{5f97}|\u{4e0d}\u{5141}\u{8bb8}|\u{4e0d}\u{51c6}|\u{8bf7}\u{52ff}|\u{5207}\u{52ff}|\u{4e0d}\u{53ef}|\u{4e0d}\u{8bb8}|\u{4e0d}\u{80fd}|\u{4e0d}\u{8981}|\u{7edd}\u{4e0d}|\u{7edd}\u{5bf9}\u{4e0d}|\u{7981}[\u{8bfb}\u{5199}\u{5220}\u{7528}\u{63a8}\u{53d1}\u{8bb0}]|\u{5fc5}\u{987b}|\u{52a1}\u{5fc5}|\u{5f3a}\u{5236}|\u{4e00}\u{5f8b}|\u{59cb}\u{7ec8}|\u{4ec5}\u{9650}|\u{53ea}\u{80fd}|\u{4ec5}\u{5141}\u{8bb8}|\u{53ea}\u{5141}\u{8bb8}|\u{6700}\u{591a}|\u{4e0d}\u{8d85}\u{8fc7}|\u{4e0a}\u{9650}|\u{81f3}\u{5c11}|\u{4e0d}\u{5c11}\u{4e8e})",
        )
        .unwrap(),
        en_subjective: Regex::new(
            r"(?i)\b(?:tone|concise|conciseness|plain\s+language|style|taste|visual\s+taste|editorial|strategy|strategic|anti-sycophancy|sycophancy|business\s+judgment|human\s+judgment|architectural\s+judgment|friendly|polite|empathy|clear\s+and\s+direct|keep\s+summaries\s+short|voice|persona|readability|storytelling|persuasive|thoughtful|nuance|prefer|consider|appropriate|reasonable|flexible)\b",
        )
        .unwrap(),
        judgment_signal: Regex::new(
            r"(?i)\b(?:tone|concise|conciseness|plain\s+language|style|taste|visual\s+taste|editorial|strategy|strategic|anti-sycophancy|sycophancy|business\s+judgment|human\s+judgment|architectural\s+judgment|friendly|polite|empathy|clear\s+and\s+direct|keep\s+summaries\s+short|voice|persona|readability|storytelling|persuasive|thoughtful|nuance)\b",
        )
        .unwrap(),
        zh_style_no_lookbehind: Regex::new(
            r"(?:\u{98ce}\u{683c}|\u{683c}\u{5f0f}|\u{6ce8}\u{91ca}|\u{7b80}\u{6d01}|\u{53ef}\u{8bfb}|\u{96be}\u{61c2}|\u{96be}\u{4ee5}\u{7406}\u{89e3}|\u{4f18}\u{96c5}|\u{903b}\u{8f91}|\u{6392}\u{7248}|\u{7f29}\u{8fdb}|\u{5197}\u{957f}|\u{57fa}\u{8c03}|\u{590d}\u{6742}|\u{5570}\u{55e6}|\u{6666}\u{6da9})",
        )
        .unwrap(),
        zh_subj_no_lookbehind: Regex::new(
            r"(?:\u{5927}\u{767d}\u{8bdd}|\u{7b80}\u{6d01}|\u{7b80}\u{660e}|\u{4f18}\u{96c5}|\u{8bed}\u{6c14}|\u{98ce}\u{683c}|\u{683c}\u{5f0f}|\u{6ce8}\u{91ca}|\u{53ef}\u{8bfb}|\u{96be}\u{61c2}|\u{96be}\u{4ee5}\u{7406}\u{89e3}|\u{903b}\u{8f91}|\u{53e3}\u{543b}|\u{6587}\u{98ce}|\u{9632}\u{987a}\u{4ece}|\u{53cd}\u{987a}\u{4ece}|\u{5c3d}\u{91cf}|\u{4f18}\u{5148}|\u{9002}\u{5f53}|\u{5408}\u{7406}|\u{5efa}\u{8bae}|\u{7075}\u{6d3b}|\u{914c}\u{60c5}|\u{6e05}\u{6670}|\u{76f4}\u{89c2}|\u{6613}\u{61c2}|\u{5ba1}\u{7f8e})",
        )
        .unwrap(),
        byte_threshold: Regex::new(
            r"(?i)(?:<=?|under|max(?:imum)?|at\s+most|ceiling|limit|budget|cap|\u{4e0d}\u{8d85}\u{8fc7}|\u{6700}\u{591a}|\u{4e0a}\u{9650}|\u{9650}\u{5236})[^\n]{0,24}?(\d+(?:,\d{3})*)\s*(bytes?|b\b|kb|kib|mb|mib|\u{5b57}\u{8282})|(\d+(?:,\d{3})*)\s*(bytes?|kb|kib|mb|mib|\u{5b57}\u{8282})\s*(?:limit|ceiling|max(?:imum)?|budget|cap|\u{4ee5}\u{5185}|\u{4e0a}\u{9650})",
        )
        .unwrap(),
        byte_limit: Regex::new(
            r"(?i)(?:<=?|under|max(?:imum)?|at\s+most|ceiling|limit|budget|cap)[^\n]{0,30}?(\d+(?:,\d{3})*)\s*(bytes?|b\b|kb|kib|mb|mib)|(\d+(?:,\d{3})*)\s*(bytes?|kb|kib|mb|mib)\s*(?:limit|ceiling|max(?:imum)?|budget|cap)",
        )
        .unwrap(),
        numeric_unit_anchor: Regex::new(
            r"(?i)\b\d+(?:,\d{3})*\s*(?:bytes?|kb|kib|mb|mib|ms|s|sec|seconds?|lines?|files?|%|\u{5b57}\u{8282}|\u{884c}|\u{6761}|\u{79d2})\b",
        )
        .unwrap(),
        path_or_ext_anchor: Regex::new(
            r"(?:\.env(?:\.[A-Za-z0-9_.-]+)?|\.ssh\b|id_(?:rsa|ed25519)\b|[A-Za-z0-9_.-]+/[A-Za-z0-9_.*-]*|\*\.[A-Za-z0-9]+|\b[A-Za-z0-9_.-]+\.(?:md|json|py|toml|ya?ml|txt|sh|key|pem|env|log|sqlite|db|duckdb)\b|\b(?:LICENSE|README\.md|CHANGELOG\.md|AGENTS\.md|CLAUDE\.md|SOUL\.md)\b)",
        )
        .unwrap(),
        env_var_anchor: Regex::new(r"\b[A-Z][A-Z0-9]{1,}_[A-Z0-9_]+\b").unwrap(),
        json_key_signal: Regex::new(
            r"(?i)(?:\b(?:json|schema|manifest|config)\b[^\n]{0,60}(?:\b(?:key|keys|field|fields|property|properties)\b|\u{5b57}\u{6bb5}|\u{952e})|\b(?:require|must\s+(?:have|contain|include))\b[^\n]{0,40}\bjson\s+(?:key|keys|field|fields)\b)",
        )
        .unwrap(),
        req_file_signal: Regex::new(
            r"(?i)(?:\b(?:must\s+exist|require[sd]?\s+file|always\s+include\s+file|keep\s+[^\n]{0,30}\s+present|file\s+must\s+be\s+present)\b|(?:\u{5fc5}\u{987b}\u{5b58}\u{5728}|\u{5fc5}\u{987b}\u{5305}\u{542b}\u{6587}\u{4ef6}|\u{4e0d}\u{53ef}\u{7f3a}\u{5931}))",
        )
        .unwrap(),
        regex_in_file_signal: Regex::new(
            r"(?i)(?:\b(?:must\s+not\s+contain|never\s+(?:contain|include|write|commit)|forbid[^\n]{0,30}\b(?:marker|token|regex|pattern|string|secret|cjk|todo)|no\s+(?:bare\s+)?todo|ban\s+[^\n]{0,30}\b(?:pattern|regex|string))\b|(?:(?:\u{4e0d}\u{5f97}|\u{7981}\u{6b62}|\u{4e25}\u{7981})[^\n]{0,12}(?:\u{5305}\u{542b}|\u{51fa}\u{73b0}|\u{5b58}\u{5728}|\u{63d0}\u{4ea4})))",
        )
        .unwrap(),
        cmd_signal: Regex::new(
            r"(?i)(?:\b(?:rm\s+-rf|rm\s+-[A-Za-z]*r|git\s+push|git\s+reset\s+--hard|curl\s+[^\n]*\|\s*(?:sh|bash)|wget\s+[^\n]*\|\s*(?:sh|bash)|sudo\b|chmod\s+-R|mkfs\b|dd\s+if=|shell\s+command|command\s+pattern|cli\s+flag)\b|(?:\u{8fd0}\u{884c}|\u{6267}\u{884c}|\u{8c03}\u{7528})[^\n]{0,8}`[^`]+`)",
        )
        .unwrap(),
        write_scope_signal: Regex::new(
            r"(?i)(?:\b(?:must\s+be\s+written\s+to|write\s+only\s+to|written\s+to\s+`[^`]+`\s+only)\b|(?:\u{5fc5}\u{987b}\u{5199}\u{5165}|\u{4ec5}\u{5141}\u{8bb8}\u{5199}\u{5165}|\u{53ea}\u{80fd}\u{5199}\u{5165}|\u{5fc5}\u{987b}\u{8f93}\u{51fa}\u{5230}))",
        )
        .unwrap(),
        path_signal: Regex::new(
            r"(?i)(?:\.env\b|\.ssh\b|id_rsa|id_ed25519|\*\.[A-Za-z0-9]+|[A-Za-z0-9_.-]+/[A-Za-z0-9_.*-]+|\b(?:read-only|lock\s+path|protected\s+path|do\s+not\s+(?:edit|touch|modify|read|write))\b)",
        )
        .unwrap(),
        url_strip: Regex::new(
            r"(?i)\b(?:https?|ftp|file|ssh|git)://[^\s\x60'\x22<>)\]},;\u{3000}-\u{303f}\u{ff00}-\u{ffef}\u{4e00}-\u{9fff}]+",
        )
        .unwrap(),
        file_ext: Regex::new(r"^[A-Za-z0-9._~/*-]*[A-Za-z0-9_-]\.[A-Za-z][A-Za-z0-9]{0,7}$")
            .unwrap(),
        dotfile: Regex::new(r"^\.[A-Za-z][A-Za-z0-9._-]{1,}$").unwrap(),
        allcaps_acronym_pair: Regex::new(r"^[A-Z0-9]{1,5}/[A-Z0-9]{1,5}(?:/[A-Z0-9]{1,5})*$")
            .unwrap(),
        zh_neutral_before_path: Regex::new(
            r"(?:\u{76ee}\u{5f55}|\u{6587}\u{4ef6}\u{5939}|\u{6587}\u{4ef6}|\u{8def}\u{5f84}|\u{4f4d}\u{4e8e}|\u{4efb}\u{4f55}|\u{6240}\u{6709}|[\u{5728}\u{5bf9}\u{628a}\u{5c06}\u{548c}\u{6216}\u{4e0e}\u{53ca}\u{5230}\u{4e86}\u{7684}])+",
        )
        .unwrap(),
        zh_after_slash_allowed: Regex::new(
            r"^(?:\u{76ee}\u{5f55}|\u{6587}\u{4ef6}|\u{8def}\u{5f84}|\u{5220}\u{9664}|\u{4fee}\u{6539}|\u{8986}\u{76d6}|\u{79fb}\u{52a8}|\u{91cd}\u{547d}\u{540d}|\u{5199}\u{5165}|\u{6e05}\u{7a7a}|\u{7be1}\u{6539}|\u{6539}\u{52a8}|[\u{4e0b}\u{91cc}\u{4e2d}\u{5185}\u{4e0a}\u{7684}\u{8fd9}\u{53ca}\u{548c}\u{6216}\u{4e0e}\u{7b49}\u{4ee5}\u{88ab}\u{7981}\u{4e25}\u{4e0d}\u{8bf7}\u{5207}\u{4e00}\u{4efb}\u{6240}])",
        )
        .unwrap(),
        dotenv_safe_suffix: Regex::new(r"(?i)^[A-Za-z0-9_.-]*(?:example|sample|template)\b")
            .unwrap(),
        token_core: Regex::new(
            r"(?i)\b(?:auth[_\s-]*|api[_\s-]*|access[_\s-]*|bearer[_\s-]*|secret[_\s-]*)?tokens?\b",
        )
        .unwrap(),
        token_safe_prefix: Regex::new(r"(?i)(?:prompt\s|context\s|output\s|0-)$").unwrap(),
        token_safe_suffix: Regex::new(
            r"(?i)^\s*(?:budget|limit|window|count|ceiling|savings?|saved|per\b|est)",
        )
        .unwrap(),
    })
}

fn is_ascii_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_unicode_word_char(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

fn resolve_home_dir() -> Option<PathBuf> {
    env::var_os("VESPER_HOME_OVERRIDE")
        .filter(|v| !v.is_empty())
        .or_else(|| env::var_os("HOME").filter(|v| !v.is_empty()))
        .map(PathBuf::from)
}

fn expand_tilde(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if s == "~" {
        if let Some(h) = resolve_home_dir() {
            return h;
        }
    } else if let Some(rest) = s.strip_prefix("~/") {
        if let Some(h) = resolve_home_dir() {
            return h.join(rest);
        }
    }
    path.to_path_buf()
}

fn load_builtin_catalog() -> Vec<CatalogLock> {
    let doc: CatalogDoc =
        serde_json::from_str(BUILTIN_CATALOG_JSON).expect("valid builtin_mechanical_catalog.json");
    assert_eq!(doc.schema_version, "1.0");
    doc.locks
}

enum CompiledAnchor {
    DotEnvSecret,
    SecretToken,
    PlainRegex(Regex),
    BoundedAscii {
        re: Regex,
        left_word: bool,
        right_word: bool,
    },
}

impl CompiledAnchor {
    fn is_match(&self, text: &str) -> bool {
        let r = rx();
        match self {
            Self::DotEnvSecret => {
                let bytes = text.as_bytes();
                if bytes.len() < 4 {
                    return false;
                }
                for idx in 0..=(bytes.len() - 4) {
                    if bytes[idx] == b'.'
                        && bytes[idx + 1].eq_ignore_ascii_case(&b'e')
                        && bytes[idx + 2].eq_ignore_ascii_case(&b'n')
                        && bytes[idx + 3].eq_ignore_ascii_case(&b'v')
                    {
                        if idx > 0 && is_ascii_word(bytes[idx - 1]) {
                            continue;
                        }
                        let tail = &text[(idx + 4)..];
                        if !r.dotenv_safe_suffix.is_match(tail) {
                            return true;
                        }
                    }
                }
                false
            }
            Self::SecretToken => {
                for m in r.token_core.find_iter(text) {
                    let prefix = &text[..m.start()];
                    let suffix = &text[m.end()..];
                    if !r.token_safe_prefix.is_match(prefix)
                        && !r.token_safe_suffix.is_match(suffix)
                    {
                        return true;
                    }
                }
                false
            }
            Self::PlainRegex(re) => re.is_match(text),
            Self::BoundedAscii {
                re,
                left_word,
                right_word,
            } => {
                let bytes = text.as_bytes();
                for m in re.find_iter(text) {
                    if *left_word && m.start() > 0 && is_ascii_word(bytes[m.start() - 1]) {
                        continue;
                    }
                    if *right_word && m.end() < bytes.len() && is_ascii_word(bytes[m.end()]) {
                        continue;
                    }
                    return true;
                }
                false
            }
        }
    }
}

fn compile_anchor_patterns(catalog: &[CatalogLock]) -> Vec<(String, Vec<CompiledAnchor>)> {
    let mut out = Vec::with_capacity(catalog.len());
    for lock in catalog {
        let mut pats = Vec::new();
        for a in &lock.cover_anchors {
            if let Some(raw_re) = a.strip_prefix("re:") {
                if raw_re.contains(r"\.env(?!") {
                    pats.push(CompiledAnchor::DotEnvSecret);
                } else if raw_re.contains("tokens?") && raw_re.contains("(?<!") {
                    pats.push(CompiledAnchor::SecretToken);
                } else {
                    let pat = format!("(?i){raw_re}");
                    if let Ok(re) = Regex::new(&pat) {
                        pats.push(CompiledAnchor::PlainRegex(re));
                    }
                }
            } else if !a.is_ascii() {
                let pat = format!("(?i){}", regex::escape(a));
                if let Ok(re) = Regex::new(&pat) {
                    pats.push(CompiledAnchor::PlainRegex(re));
                }
            } else {
                let tokens: Vec<String> = a.split_whitespace().map(regex::escape).collect();
                if tokens.is_empty() {
                    continue;
                }
                let pat = format!("(?i){}", tokens.join(r"\s+"));
                let bytes = a.as_bytes();
                let left_word = is_ascii_word(bytes[0]);
                let right_word = is_ascii_word(bytes[bytes.len() - 1]);
                if let Ok(re) = Regex::new(&pat) {
                    pats.push(CompiledAnchor::BoundedAscii {
                        re,
                        left_word,
                        right_word,
                    });
                }
            }
        }
        if !pats.is_empty() {
            out.push((lock.id.clone(), pats));
        }
    }
    out
}

#[derive(Debug, Clone)]
struct InlineLiteralSpan {
    start: usize,
    end: usize,
    is_backtick: bool,
    inner: String,
}

fn find_inline_literals(text: &str) -> Vec<InlineLiteralSpan> {
    let mut spans = Vec::new();
    let mut idx = 0usize;
    let bytes = text.as_bytes();
    while idx < text.len() {
        let ch = text[idx..].chars().next().unwrap();
        let ch_len = ch.len_utf8();
        if ch == '`' {
            if let Some(rel_end) = text[(idx + 1)..].find('`') {
                if rel_end > 0 {
                    let end = idx + 1 + rel_end + 1;
                    spans.push(InlineLiteralSpan {
                        start: idx,
                        end,
                        is_backtick: true,
                        inner: text[(idx + 1)..(end - 1)].to_string(),
                    });
                    idx = end;
                    continue;
                }
            }
        } else if ch == '"' {
            let mut j = idx + 1;
            let mut closed = None;
            while j < bytes.len() {
                if bytes[j] == b'\\' {
                    if j + 1 < bytes.len() {
                        let next_ch = text[(j + 1)..].chars().next().unwrap();
                        j += 1 + next_ch.len_utf8();
                        continue;
                    }
                    break;
                }
                if bytes[j] == b'"' {
                    closed = Some(j + 1);
                    break;
                }
                let c = text[j..].chars().next().unwrap();
                j += c.len_utf8();
            }
            if let Some(end) = closed {
                spans.push(InlineLiteralSpan {
                    start: idx,
                    end,
                    is_backtick: false,
                    inner: text[(idx + 1)..(end - 1)].to_string(),
                });
                idx = end;
                continue;
            }
        } else if ch == '\'' {
            let prev_is_word = idx > 0
                && text[..idx]
                    .chars()
                    .next_back()
                    .is_some_and(is_unicode_word_char);
            if !prev_is_word {
                let mut j = idx + 1;
                let mut closed = None;
                while j < bytes.len() {
                    if bytes[j] == b'\\' {
                        if j + 1 < bytes.len() {
                            let next_ch = text[(j + 1)..].chars().next().unwrap();
                            j += 1 + next_ch.len_utf8();
                            continue;
                        }
                        break;
                    }
                    if bytes[j] == b'\'' {
                        closed = Some(j + 1);
                        break;
                    }
                    let c = text[j..].chars().next().unwrap();
                    j += c.len_utf8();
                }
                if let Some(end) = closed {
                    let next_is_word = end < text.len()
                        && text[end..]
                            .chars()
                            .next()
                            .is_some_and(is_unicode_word_char);
                    if !next_is_word {
                        spans.push(InlineLiteralSpan {
                            start: idx,
                            end,
                            is_backtick: false,
                            inner: text[(idx + 1)..(end - 1)].to_string(),
                        });
                        idx = end;
                        continue;
                    }
                }
            }
        } else if ch == '\u{201c}' {
            let body_start = idx + ch_len;
            if let Some(rel_end) = text[body_start..].find('\u{201d}') {
                if rel_end > 0 {
                    let close_len = '\u{201d}'.len_utf8();
                    let end = body_start + rel_end + close_len;
                    spans.push(InlineLiteralSpan {
                        start: idx,
                        end,
                        is_backtick: false,
                        inner: text[body_start..(body_start + rel_end)].to_string(),
                    });
                    idx = end;
                    continue;
                }
            }
        } else if ch == '\u{2018}' {
            let body_start = idx + ch_len;
            if let Some(rel_end) = text[body_start..].find('\u{2019}') {
                if rel_end > 0 {
                    let close_len = '\u{2019}'.len_utf8();
                    let end = body_start + rel_end + close_len;
                    spans.push(InlineLiteralSpan {
                        start: idx,
                        end,
                        is_backtick: false,
                        inner: text[body_start..(body_start + rel_end)].to_string(),
                    });
                    idx = end;
                    continue;
                }
            }
        }
        idx += ch_len;
    }
    spans
}

fn without_inline_literals(text: &str) -> String {
    let spans = find_inline_literals(text);
    if spans.is_empty() {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for sp in spans {
        if sp.start > cursor {
            out.push_str(&text[cursor..sp.start]);
        }
        let char_count = text[sp.start..sp.end].chars().count();
        for _ in 0..char_count {
            out.push(' ');
        }
        cursor = sp.end;
    }
    if cursor < text.len() {
        out.push_str(&text[cursor..]);
    }
    out
}

fn has_non_rename_mingming(text: &str) -> bool {
    let target = "\u{547d}\u{540d}";
    let mut offset = 0usize;
    while let Some(pos) = text[offset..].find(target) {
        let abs = offset + pos;
        if !text[..abs].ends_with('\u{91cd}') {
            return true;
        }
        offset = abs + target.len();
    }
    false
}

fn has_zh_style_qualifier(text: &str) -> bool {
    rx().zh_style_no_lookbehind.is_match(text) || has_non_rename_mingming(text)
}

fn has_zh_subjective(text: &str) -> bool {
    rx().zh_subj_no_lookbehind.is_match(text) || has_non_rename_mingming(text)
}

fn has_subjective_cue(text: &str) -> bool {
    rx().en_subjective.is_match(text) || has_zh_subjective(text) || has_zh_style_qualifier(text)
}

fn matches_builtin_cue(text: &str) -> bool {
    if rx().builtin_cue_en_zh.is_match(text) {
        return true;
    }
    let bude = "\u{4e0d}\u{5f97}";
    let mut offset = 0usize;
    while let Some(pos) = text[offset..].find(bude) {
        let abs = offset + pos;
        let after = abs + bude.len();
        if !text[after..].starts_with('\u{4e0d}') {
            return true;
        }
        offset = after;
    }
    false
}

fn has_prohibition_cue(text: &str) -> bool {
    rx().en_prohibition.is_match(text) || rx().zh_prohibition.is_match(text)
}

fn has_mandatory_cue(text: &str) -> bool {
    rx().en_mandatory.is_match(text) || rx().zh_mandatory.is_match(text)
}

fn split_clauses(text: &str) -> Vec<String> {
    if text.trim().is_empty() {
        return Vec::new();
    }
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    let mut clauses = Vec::new();
    for raw_line in normalized.lines() {
        let stripped_bullet = rx().list_bullet_prefix.replace(raw_line, "");
        let line = stripped_bullet.trim();
        if line.is_empty() {
            continue;
        }
        let spans = find_inline_literals(line);
        let literal_ends: HashMap<usize, usize> =
            spans.into_iter().map(|s| (s.start, s.end)).collect();
        let mut buf = String::new();
        let mut i = 0usize;
        let n = line.len();
        while i < n {
            if let Some(&end) = literal_ends.get(&i) {
                buf.push_str(&line[i..end]);
                i = end;
                continue;
            }
            let ch = line[i..].chars().next().unwrap();
            buf.push(ch);
            i += ch.len_utf8();
            let is_cjk_sep = matches!(ch, '\u{3002}' | '\u{ff1b}' | '\u{ff01}' | '\u{ff1f}');
            let is_ascii_end = matches!(ch, '.' | '!' | '?')
                && (i == n || line[i..].chars().next().is_some_and(char::is_whitespace));
            if is_cjk_sep || ch == ';' || is_ascii_end {
                let piece = buf.trim().to_string();
                if !piece.is_empty() {
                    clauses.push(piece);
                }
                buf.clear();
            }
        }
        let rem = buf.trim().to_string();
        if !rem.is_empty() {
            clauses.push(rem);
        }
    }
    clauses
}

fn clean_path_candidate(raw: &str) -> &str {
    let mut tok = raw.trim();
    while let Some(ch) = tok.chars().next() {
        if ",;:!?()[]{}<>'\"".contains(ch) {
            tok = &tok[ch.len_utf8()..];
        } else {
            break;
        }
    }
    while let Some(ch) = tok.chars().next_back() {
        if ".,;:!?()[]{}<>'\"".contains(ch) {
            tok = &tok[..(tok.len() - ch.len_utf8())];
        } else {
            break;
        }
    }
    tok
}

fn is_valid_path_token(raw: &str) -> bool {
    let tok = clean_path_candidate(raw);
    if tok.chars().count() < 2 {
        return false;
    }
    let low = tok.to_ascii_lowercase();
    if low.starts_with("http://")
        || low.starts_with("https://")
        || low.starts_with("ftp://")
        || low.starts_with("//")
    {
        return false;
    }
    if !tok.chars().any(char::is_alphanumeric) {
        return false;
    }
    if NON_PATH_SLASH_WORDS.contains(&low.as_str()) {
        return false;
    }
    if tok.contains('/') {
        if !tok.starts_with('.')
            && !tok.starts_with('/')
            && !tok.starts_with('~')
            && !tok.ends_with('/')
            && !tok.contains('.')
            && !tok.contains('*')
            && rx().allcaps_acronym_pair.is_match(tok)
        {
            return false;
        }
        if tok
            .split('/')
            .filter(|s| !s.is_empty())
            .all(|seg| seg.chars().all(|c| c.is_ascii_digit()))
        {
            return false;
        }
        return true;
    }
    if rx().file_ext.is_match(tok) || rx().dotfile.is_match(tok) {
        return true;
    }
    false
}

fn is_script_left_boundary(ch: char) -> bool {
    ch.is_whitespace()
        || matches!(
            ch,
            '`' | '\'' | '"' | '(' | '[' | '{' | '<' | ',' | ';' | ':' | '!' | '?'
        )
        || ('\u{2010}'..='\u{203a}').contains(&ch)
        || ('\u{3000}'..='\u{303f}').contains(&ch)
        || ('\u{ff00}'..='\u{ffef}').contains(&ch)
        || ('\u{4e00}'..='\u{9fff}').contains(&ch)
}

fn is_script_right_boundary(ch: char) -> bool {
    ch.is_whitespace()
        || matches!(
            ch,
            '`' | '\'' | '"' | ')' | ']' | '}' | '>' | ',' | ';' | ':' | '!' | '?'
        )
        || ('\u{2010}'..='\u{203a}').contains(&ch)
        || ('\u{3000}'..='\u{303f}').contains(&ch)
        || ('\u{ff00}'..='\u{ffef}').contains(&ch)
        || ('\u{4e00}'..='\u{9fff}').contains(&ch)
}

fn is_path_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'/' | b'*' | b'-')
}

fn extract_script_boundary_paths(text: &str) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    let scrubbed = rx().url_strip.replace_all(text, " ");
    let s = scrubbed.as_ref();
    let bytes = s.as_bytes();
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if is_path_token_char(bytes[i]) {
            let start = i;
            while i < bytes.len() && is_path_token_char(bytes[i]) {
                i += 1;
            }
            let left_ok = start == 0
                || s[..start]
                    .chars()
                    .next_back()
                    .is_some_and(is_script_left_boundary);
            let right_ok = i == bytes.len()
                || s[i..]
                    .chars()
                    .next()
                    .is_some_and(is_script_right_boundary);
            if left_ok && right_ok {
                let cand = clean_path_candidate(&s[start..i]);
                if !cand.is_empty() && !seen.contains(cand) && is_valid_path_token(cand) {
                    seen.insert(cand.to_string());
                    found.push(cand.to_string());
                }
            }
        } else {
            let ch = s[i..].chars().next().unwrap();
            i += ch.len_utf8();
        }
    }
    found
}

fn extract_cli_flags(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let left_ok = i == 0
            || text[..i]
                .chars()
                .next_back()
                .is_some_and(char::is_whitespace);
        if left_ok && bytes[i] == b'-' {
            let mut j = i + 1;
            if j < bytes.len() && bytes[j] == b'-' {
                j += 1;
            }
            if j < bytes.len() && bytes[j].is_ascii_alphabetic() {
                j += 1;
                while j < bytes.len()
                    && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_' || bytes[j] == b'-')
                {
                    j += 1;
                }
                let right_ok = j == bytes.len()
                    || text[j..].chars().next().is_some_and(|ch| {
                        ch.is_whitespace()
                            || matches!(
                                ch,
                                '`' | '\'' | '"' | ',' | '.' | ';' | ':' | '\u{3002}' | '\u{ff1b}'
                            )
                    });
                if right_ok {
                    out.push(text[i..j].to_string());
                    i = j;
                    continue;
                }
            }
        }
        let ch = text[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    out
}

#[derive(Default)]
struct HardAnchors {
    backticks: Vec<String>,
    quoted: Vec<String>,
    paths: Vec<String>,
    numeric_units: Vec<String>,
    cli_flags: Vec<String>,
    env_vars: Vec<String>,
}

impl HardAnchors {
    fn has_any(&self) -> bool {
        !self.backticks.is_empty()
            || !self.quoted.is_empty()
            || !self.paths.is_empty()
            || !self.numeric_units.is_empty()
            || !self.cli_flags.is_empty()
            || !self.env_vars.is_empty()
    }
}

fn extract_hard_anchors(text: &str) -> HardAnchors {
    let literals = find_inline_literals(text);
    let mut backticks = Vec::new();
    let mut quoted = Vec::new();
    for sp in &literals {
        let trimmed = sp.inner.trim();
        if !trimmed.is_empty() {
            if sp.is_backtick {
                backticks.push(trimmed.to_string());
            } else {
                quoted.push(sp.inner.clone());
            }
        }
    }
    let mut paths = extract_script_boundary_paths(text);
    let mut seen_paths: HashSet<String> = paths.iter().cloned().collect();
    for m in rx().path_or_ext_anchor.find_iter(text) {
        let p = m.as_str();
        if is_valid_path_token(p) && seen_paths.insert(p.to_string()) {
            paths.push(p.to_string());
        }
    }
    let numeric_units = rx()
        .numeric_unit_anchor
        .find_iter(text)
        .map(|m| m.as_str().trim().to_string())
        .collect();
    let cli_flags = extract_cli_flags(text);
    let env_vars = rx()
        .env_var_anchor
        .find_iter(text)
        .map(|m| m.as_str().trim().to_string())
        .collect();
    HardAnchors {
        backticks,
        quoted,
        paths,
        numeric_units,
        cli_flags,
        env_vars,
    }
}

fn has_zh_fs_prohibition(text: &str) -> bool {
    for m in rx().zh_fs_prohibition_core.find_iter(text) {
        if !text[m.end()..].starts_with('\u{4e0d}') {
            return true;
        }
    }
    false
}

fn has_zh_exception(text: &str) -> bool {
    for m in rx().zh_exc_chu.find_iter(text) {
        let prev = text[..m.start()].chars().next_back();
        if !matches!(
            prev,
            Some('\u{5220}' | '\u{6e05}' | '\u{79fb}' | '\u{6392}')
        ) {
            return true;
        }
    }
    for kw in ["\u{5141}\u{8bb8}", "\u{53ef}\u{4ee5}"] {
        let mut offset = 0usize;
        while let Some(pos) = text[offset..].find(kw) {
            let abs = offset + pos;
            if !text[..abs].ends_with('\u{4e0d}') {
                return true;
            }
            offset = abs + kw.len();
        }
    }
    false
}

fn has_truncated_mixed_path(prose: &str) -> bool {
    for (idx, ch) in prose.char_indices() {
        if ch == '/' {
            let after = &prose[(idx + 1)..];
            if let Some(next_ch) = after.chars().next() {
                if ('\u{4e00}'..='\u{9fff}').contains(&next_ch)
                    && !rx().zh_after_slash_allowed.is_match(after)
                {
                    return true;
                }
            }
        }
    }
    let mut i = 0usize;
    while i < prose.len() {
        let ch = prose[i..].chars().next().unwrap();
        if ('\u{4e00}'..='\u{9fff}').contains(&ch) {
            let run_start = i;
            i += ch.len_utf8();
            while i < prose.len() {
                let c2 = prose[i..].chars().next().unwrap();
                if ('\u{4e00}'..='\u{9fff}').contains(&c2) {
                    i += c2.len_utf8();
                } else {
                    break;
                }
            }
            let bytes = prose.as_bytes();
            let followed_by_path_head = i + 1 < bytes.len()
                && (bytes[i] == b'/' || bytes[i] == b'.')
                && (bytes[i + 1].is_ascii_alphanumeric()
                    || bytes[i + 1] == b'_'
                    || bytes[i + 1] == b'*');
            if followed_by_path_head {
                let run = &prose[run_start..i];
                let mut max_end = 0usize;
                for m in rx().zh_fs_prohibition_core.find_iter(run) {
                    if !run[m.end()..].starts_with('\u{4e0d}') && m.end() > max_end {
                        max_end = m.end();
                    }
                }
                for m in rx().zh_fs_verb.find_iter(run) {
                    if m.end() > max_end {
                        max_end = m.end();
                    }
                }
                let rem = rx().zh_neutral_before_path.replace_all(&run[max_end..], "");
                if !rem.is_empty() {
                    return true;
                }
            }
        } else {
            i += ch.len_utf8();
        }
    }
    false
}

fn classify_zh_fs_prohibition(text: &str) -> bool {
    if text.is_empty() || !rx().cjk_char.is_match(text) {
        return false;
    }
    for sub in rx().zh_subclause_split.split(text) {
        let sub_clean = sub.trim();
        if sub_clean.is_empty() {
            continue;
        }
        let prose_sub = without_inline_literals(sub_clean);
        if has_zh_style_qualifier(&prose_sub)
            || has_zh_subjective(&prose_sub)
            || rx().en_subjective.is_match(&prose_sub)
        {
            continue;
        }
        if !has_zh_fs_prohibition(&prose_sub) || has_zh_exception(&prose_sub) {
            continue;
        }
        let has_dual = rx().zh_fs_dual_op_verb.is_match(&prose_sub);
        let has_del = has_dual || rx().zh_fs_delete_verb.is_match(&prose_sub);
        let has_wr = has_dual || rx().zh_fs_write_verb.is_match(&prose_sub);
        if !(has_del || has_wr) || has_truncated_mixed_path(&prose_sub) {
            continue;
        }
        let mut has_path = !extract_script_boundary_paths(&prose_sub).is_empty();
        if !has_path {
            for sp in find_inline_literals(sub_clean) {
                let body = sp.inner.trim();
                let non_ascii_or_special = rx().cjk_char.is_match(body)
                    || body.bytes().any(|b| !is_path_token_char(b));
                if non_ascii_or_special {
                    if !body.chars().any(char::is_whitespace)
                        && !body.contains("://")
                        && (body.contains('/') || rx().file_ext.is_match(body))
                    {
                        has_path = true;
                        break;
                    }
                } else if !extract_script_boundary_paths(body).is_empty() {
                    has_path = true;
                    break;
                }
            }
        }
        if has_path {
            return true;
        }
    }
    false
}

fn extract_byte_limit(text: &str) -> u64 {
    let caps = rx()
        .byte_threshold
        .captures(text)
        .or_else(|| rx().byte_limit.captures(text));
    let Some(c) = caps else {
        return 4096;
    };
    let num_str = c
        .get(1)
        .or_else(|| c.get(3))
        .map(|m| m.as_str())
        .unwrap_or("4096");
    let unit = c
        .get(2)
        .or_else(|| c.get(4))
        .map(|m| m.as_str().to_ascii_lowercase())
        .unwrap_or_else(|| "b".to_string());
    let val: u64 = num_str.replace(',', "").parse().unwrap_or(4096);
    match unit.as_str() {
        "kb" | "kib" => val.saturating_mul(1024),
        "mb" | "mib" => val.saturating_mul(1024 * 1024),
        _ => val,
    }
}

fn classify_codifiable_kind(text: &str) -> Option<&'static str> {
    let anchors = extract_hard_anchors(text);
    let prose = without_inline_literals(text);
    let has_subjective = has_subjective_cue(&prose) || rx().judgment_signal.is_match(&prose);
    let has_prohibition = has_prohibition_cue(&prose);
    let has_mandatory = has_mandatory_cue(&prose) || has_prohibition;
    let has_anchor = anchors.has_any();

    if has_mandatory && has_anchor {
        let prose_low = prose.to_ascii_lowercase();
        if rx().byte_threshold.is_match(&prose)
            || (rx().byte_limit.is_match(&prose)
                && ["byte", "kb", "mb", "size", "budget", "ceiling", "limit"]
                    .iter()
                    .any(|w| prose_low.contains(w)))
        {
            if extract_byte_limit(&prose) > 0 {
                return Some("max_file_bytes");
            }
        }
        if rx().json_key_signal.is_match(&prose) {
            return Some("require_json_keys");
        }
        if rx().req_file_signal.is_match(text) {
            return Some("require_file_exists");
        }
        if has_prohibition
            && (rx().cmd_signal.is_match(text)
                || anchors
                    .backticks
                    .iter()
                    .any(|bt| bt.contains(' ') || bt.contains('|')))
        {
            let has_cmd_cand = anchors.backticks.iter().any(|bt| {
                bt.contains(' ')
                    || bt.contains('-')
                    || bt.contains('|')
                    || bt == "sudo"
                    || bt == "mkfs"
            }) || rx().cmd_signal.is_match(text);
            if has_cmd_cand {
                return Some("forbid_command_pattern");
            }
        }
        if has_prohibition && rx().regex_in_file_signal.is_match(text) {
            return Some("forbid_regex_in_files");
        }
        if rx().cjk_char.is_match(&prose) {
            if classify_zh_fs_prohibition(text) {
                return Some("forbid_path");
            }
        } else if has_prohibition
            && !has_subjective
            && (rx().path_signal.is_match(text)
                || anchors.backticks.iter().any(|bt| {
                    (bt.contains('/') || bt.contains('.') || bt.contains('*')) && !bt.contains(' ')
                })
                || !anchors.paths.is_empty())
        {
            return Some("forbid_path");
        }
        if !has_subjective
            && (rx().write_scope_signal.is_match(text)
                || anchors.backticks.iter().any(|bt| bt.ends_with('/')))
        {
            let has_path_cand = anchors
                .backticks
                .iter()
                .any(|bt| (bt.contains('/') || bt.contains('.')) && !bt.contains(' '))
                || !anchors.paths.is_empty();
            if has_path_cand {
                return Some("require_file_exists");
            }
        }
    }

    if (has_mandatory_cue(&prose) || matches_builtin_cue(&prose))
        && (has_anchor || rx().threshold.is_match(text))
    {
        return Some("forbid_command_pattern");
    }
    None
}

fn read_regular_utf8_nofollow(
    base: &Path,
    rel_parts: &[&str],
    max_bytes: usize,
) -> Option<(Vec<u8>, (u64, u64))> {
    let mut cur = base.to_path_buf();
    for part in rel_parts {
        cur = cur.join(part);
        let meta = fs::symlink_metadata(&cur).ok()?;
        if meta.file_type().is_symlink() {
            return None;
        }
    }
    open_and_read_utf8_nofollow(&cur, max_bytes)
}

fn open_and_read_utf8_nofollow(target: &Path, max_bytes: usize) -> Option<(Vec<u8>, (u64, u64))> {
    use std::io::Read;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(target)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > max_bytes as u64 {
        return None;
    }
    let mut buf = Vec::new();
    file.take((max_bytes + 1) as u64).read_to_end(&mut buf).ok()?;
    if buf.len() > max_bytes || buf.contains(&0) || std::str::from_utf8(&buf).is_err() {
        return None;
    }
    Some((buf, (meta.dev(), meta.ino())))
}

#[derive(Debug)]
struct LedgerInfo {
    ledger_status: String,
    verified_custom_g8: usize,
    draft_pending_g8: usize,
    warning: Option<String>,
    ledger_rules: Vec<LedgerRuleSummary>,
}

fn is_valid_codifiable_rule_status(st: &str) -> bool {
    matches!(
        st,
        "pending"
            | "staged"
            | "candidate"
            | "verified"
            | "drifted"
            | "rejected"
            | "demoted"
            | "disabled"
    )
}

fn resolve_optional_ledger(
    workspace: &Path,
    explicit_ledger: Option<&Path>,
    workspace_only: bool,
) -> LedgerInfo {
    let inv = |w: String| LedgerInfo {
        ledger_status: "invalid".to_string(),
        verified_custom_g8: 0,
        draft_pending_g8: 0,
        warning: Some(w),
        ledger_rules: Vec::new(),
    };

    let cands: Vec<PathBuf> = if let Some(exp) = explicit_ledger {
        vec![expand_tilde(exp)]
    } else {
        let mut v = vec![
            workspace.join(".vesper").join("rule_ledger.json"),
            workspace.join("rule_ledger.json"),
        ];
        if !workspace_only {
            let xdg = env::var("XDG_CONFIG_HOME").unwrap_or_default();
            let cfg_opt = if !xdg.trim().is_empty() {
                Some(expand_tilde(Path::new(xdg.trim())))
            } else {
                resolve_home_dir().map(|h| h.join(".config"))
            };
            if let Some(cfg) = cfg_opt {
                v.push(cfg.join("vesper").join("rule_ledger.json"));
            }
            if let Some(home) = resolve_home_dir() {
                v.push(home.join(".vesper").join("rule_ledger.json"));
            }
        }
        v
    };

    for cand in cands {
        let meta = match fs::symlink_metadata(&cand) {
            Ok(m) => m,
            Err(_) => {
                if explicit_ledger.is_some() {
                    return inv("Explicit --ledger file not found or unreadable.".to_string());
                }
                continue;
            }
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return inv("Ledger path must be a regular non-symlink file.".to_string());
        }
        let Some((raw, _)) = open_and_read_utf8_nofollow(&cand, MAX_HOST_RULE_BYTES * 4) else {
            return inv("Ledger file unreadable or exceeds size cap.".to_string());
        };
        let parsed: Result<Value, _> = serde_json::from_slice(&raw);
        let Ok(doc) = parsed else {
            return inv("Invalid rule_ledger.json ignored (malformed JSON).".to_string());
        };
        let rules_opt = doc
            .as_object()
            .filter(|o| o.get("schema_version").and_then(Value::as_str) == Some("1.0"))
            .and_then(|o| o.get("rules"))
            .and_then(Value::as_array);
        let Some(rules) = rules_opt else {
            return inv(
                "Invalid rule_ledger.json ignored (missing schema_version 1.0 or rules array)."
                    .to_string(),
            );
        };
        let mut verified = 0usize;
        let mut draft = 0usize;
        let mut summaries = Vec::with_capacity(rules.len());
        let mut broken_verified_ids: Vec<String> = Vec::new();
        for item in rules {
            let Some(obj) = item.as_object() else {
                return inv(
                    "Invalid rule_ledger.json ignored (invalid rule entry in ledger).".to_string(),
                );
            };
            let rid = obj.get("rule_id").and_then(Value::as_str).unwrap_or("");
            let Some(codifiable) = obj.get("codifiable").and_then(Value::as_bool) else {
                return inv(
                    "Invalid rule_ledger.json ignored (invalid rule entry in ledger).".to_string(),
                );
            };
            if rid.is_empty() || !rx().rule_id.is_match(rid) {
                return inv(
                    "Invalid rule_ledger.json ignored (invalid rule entry in ledger).".to_string(),
                );
            }
            if codifiable {
                let Some(st) = obj.get("status").and_then(Value::as_str) else {
                    return inv(
                        "Invalid rule_ledger.json ignored (invalid codifiable rule status)."
                            .to_string(),
                    );
                };
                if !is_valid_codifiable_rule_status(st) {
                    return inv(
                        "Invalid rule_ledger.json ignored (invalid codifiable rule status)."
                            .to_string(),
                    );
                }
                if st == "verified" {
                    verified += 1;
                } else if matches!(st, "pending" | "staged" | "candidate") {
                    draft += 1;
                }

                let spec_holder = obj.get("ir").or_else(|| obj.get("rule_spec"));
                let (kind_str, comp_status, comp_err) = if let Some(ir_obj) =
                    spec_holder.and_then(Value::as_object)
                {
                    let k = ir_obj
                        .get("kind")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown");
                    if let Some(p_obj) = ir_obj.get("params").and_then(Value::as_object) {
                        let insp = inspect_rule_ir_compile(k, p_obj);
                        (
                            k.to_string(),
                            insp.status.as_list_str().to_string(),
                            insp.error.map(|e| format!("{} (offset {})", e.reason, e.offset)),
                        )
                    } else {
                        (
                            k.to_string(),
                            "INVALID_REGEX".to_string(),
                            Some("missing params object".to_string()),
                        )
                    }
                } else {
                    ("custom_g8".to_string(), "OK".to_string(), None)
                };

                if st == "verified" && comp_status == "INVALID_REGEX" {
                    broken_verified_ids.push(rid.to_string());
                }
                summaries.push(LedgerRuleSummary {
                    rule_id: rid.to_string(),
                    status: st.to_string(),
                    kind: kind_str,
                    compile_status: comp_status,
                    compile_error: comp_err,
                });
            } else {
                summaries.push(LedgerRuleSummary {
                    rule_id: rid.to_string(),
                    status: "prose".to_string(),
                    kind: "judgment".to_string(),
                    compile_status: "OK".to_string(),
                    compile_error: None,
                });
            }
        }

        let (eff_status, eff_warn) = if !broken_verified_ids.is_empty() {
            (
                "degraded_invalid_regex".to_string(),
                Some(format!(
                    "Verified G8 rule(s) have INVALID_REGEX ({}); run 'vesper rules verify --fix' or 'vesper rules demote --rule-id {}'.",
                    broken_verified_ids.join(", "),
                    broken_verified_ids[0]
                )),
            )
        } else {
            ("ok".to_string(), None)
        };

        return LedgerInfo {
            ledger_status: eff_status,
            verified_custom_g8: verified,
            draft_pending_g8: draft,
            warning: eff_warn,
            ledger_rules: summaries,
        };
    }

    LedgerInfo {
        ledger_status: "absent".to_string(),
        verified_custom_g8: 0,
        draft_pending_g8: 0,
        warning: None,
        ledger_rules: Vec::new(),
    }
}

fn split_lines_keepends(raw: &[u8]) -> Vec<&[u8]> {
    if raw.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] == b'\n' {
            out.push(&raw[start..=i]);
            start = i + 1;
            i += 1;
        } else if raw[i] == b'\r' {
            if i + 1 < raw.len() && raw[i + 1] == b'\n' {
                out.push(&raw[start..=(i + 1)]);
                start = i + 2;
                i += 2;
            } else {
                out.push(&raw[start..=i]);
                start = i + 1;
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    if start < raw.len() {
        out.push(&raw[start..]);
    }
    out
}

fn extract_file_clauses(
    label: &str,
    raw: &[u8],
) -> (Vec<ExtractedClause>, HashMap<usize, usize>) {
    let raw_lines = split_lines_keepends(raw);
    let mut line_bytes = HashMap::with_capacity(raw_lines.len());
    let mut lines = Vec::with_capacity(raw_lines.len());
    for (idx, b) in raw_lines.iter().enumerate() {
        line_bytes.insert(idx + 1, b.len());
        let s = std::str::from_utf8(b)
            .unwrap_or("")
            .trim_end_matches(&['\r', '\n'][..]);
        lines.push(s);
    }

    let mut clauses = Vec::new();
    let mut fence = String::new();
    let mut i = 0usize;
    let n = lines.len();
    let r = rx();

    while i < n {
        let ln = lines[i];
        let stripped = ln.trim();
        if let Some(caps) = r.fence.captures(ln) {
            let mk = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            let suf = caps.get(2).map(|m| m.as_str()).unwrap_or("");
            if !fence.is_empty()
                && mk.as_bytes().first() == fence.as_bytes().first()
                && mk.len() >= fence.len()
                && suf.trim().is_empty()
            {
                fence.clear();
            } else if fence.is_empty() && (mk.starts_with('~') || !suf.contains('`')) {
                fence = mk.to_string();
            }
            i += 1;
            continue;
        }
        if !fence.is_empty()
            || stripped.is_empty()
            || stripped.starts_with("<!--")
            || stripped == "---"
            || stripped == "***"
            || r.heading.is_match(stripped)
            || r.table_sep.is_match(stripped)
        {
            i += 1;
            continue;
        }

        let start = i;
        let mut j = i + 1;
        if let Some(bcaps) = r.bullet.captures(ln) {
            let base_ind = bcaps.get(1).map(|m| m.as_str().len()).unwrap_or(0);
            while j < n {
                let nj = lines[j];
                let njs = nj.trim();
                let ind = nj.len() - nj.trim_start_matches(&[' ', '\t'][..]).len();
                if !njs.is_empty()
                    && !r.fence.is_match(nj)
                    && !r.heading.is_match(njs)
                    && !r.bullet.is_match(nj)
                    && ind > base_ind
                {
                    j += 1;
                } else {
                    break;
                }
            }
        } else {
            while j < n {
                let nj = lines[j];
                let njs = nj.trim();
                if !njs.is_empty()
                    && !r.fence.is_match(nj)
                    && !r.heading.is_match(njs)
                    && !r.bullet.is_match(nj)
                    && r.exc_cont.is_match(nj)
                {
                    j += 1;
                } else {
                    break;
                }
            }
        }

        let joined = lines[start..j]
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        let cleaned = r.ws_collapse.replace_all(&joined, " ").trim().to_string();
        if cleaned.chars().count() >= 3 {
            let byte_size: usize = ((start + 1)..=j)
                .map(|k| *line_bytes.get(&k).unwrap_or(&0))
                .sum();
            clauses.push(ExtractedClause {
                file: label.to_string(),
                line_start: start + 1,
                line_end: j,
                byte_size,
                text: cleaned,
            });
        }
        i = j;
    }

    (clauses, line_bytes)
}

struct ScannedProse {
    files: Vec<ScannedFileEntry>,
    clauses: Vec<ExtractedClause>,
    line_bytes: HashMap<(String, usize), usize>,
    turn0_total_bytes: usize,
}

fn normalize_explicit_file_label(raw_arg: &Path, resolved_cand: &Path, ws_abs: &Path) -> String {
    if !raw_arg.is_absolute() {
        let mut parts = Vec::new();
        let mut clean_rel = true;
        for comp in raw_arg.components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(s) => parts.push(s.to_string_lossy().to_string()),
                _ => {
                    clean_rel = false;
                    break;
                }
            }
        }
        if clean_rel && !parts.is_empty() {
            return parts.join("/");
        }
    }
    if let Ok(rel) = resolved_cand.strip_prefix(ws_abs) {
        let rel_str = rel
            .components()
            .filter_map(|c| match c {
                Component::Normal(s) => Some(s.to_string_lossy().to_string()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("/");
        if !rel_str.is_empty() {
            return rel_str;
        }
    }
    resolved_cand
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "RULE.md".to_string())
}

fn scan_explicit_files(
    workspace: &Path,
    explicit_files: &[PathBuf],
) -> Result<ScannedProse, RulesError> {
    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let ws_expanded = expand_tilde(workspace);
    let ws_abs = if ws_expanded.is_absolute() {
        ws_expanded
    } else {
        cwd.join(ws_expanded)
    };

    let mut seen_inodes = HashSet::new();
    let mut files = Vec::new();
    let mut all_clauses = Vec::new();
    let mut line_map = HashMap::new();
    let mut total_b = 0usize;

    for raw_p in explicit_files {
        let expanded = expand_tilde(raw_p);
        let cand = if expanded.is_absolute() {
            expanded
        } else {
            ws_abs.join(&expanded)
        };
        if let Err(err) = ensure_no_symlink_components(&cand) {
            return Err(RulesError::invalid_file(format!(
                "Refusing symlink or unsafe rule file '{}': {err}",
                raw_p.display()
            )));
        }
        let meta = fs::symlink_metadata(&cand).map_err(|_| {
            RulesError::invalid_file(format!("Rule file not found: {}", raw_p.display()))
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(RulesError::invalid_file(format!(
                "Rule file must be a regular non-symlink file: {}",
                raw_p.display()
            )));
        }
        let Some((raw, inode)) = open_and_read_utf8_nofollow(&cand, MAX_HOST_RULE_BYTES) else {
            return Err(RulesError::invalid_file(format!(
                "Rule file exceeds {MAX_HOST_RULE_BYTES} bytes or is not valid UTF-8 text: {}",
                raw_p.display()
            )));
        };
        if !seen_inodes.insert(inode) {
            continue;
        }
        let label = normalize_explicit_file_label(raw_p, &cand, &ws_abs);
        total_b += raw.len();
        let (f_clauses, f_lbytes) = extract_file_clauses(&label, &raw);
        files.push(ScannedFileEntry {
            file: label.clone(),
            bytes: raw.len(),
            clauses: f_clauses.len(),
        });
        all_clauses.extend(f_clauses);
        for (lno, bsz) in f_lbytes {
            line_map.insert((label.clone(), lno), bsz);
        }
    }

    Ok(ScannedProse {
        files,
        clauses: all_clauses,
        line_bytes: line_map,
        turn0_total_bytes: total_b,
    })
}

fn scan_host_prose_rules(workspace: &Path, workspace_only: bool) -> ScannedProse {
    let ws = expand_tilde(workspace);
    let Ok(ws_meta) = fs::symlink_metadata(&ws) else {
        return ScannedProse {
            files: Vec::new(),
            clauses: Vec::new(),
            line_bytes: HashMap::new(),
            turn0_total_bytes: 0,
        };
    };
    if ws_meta.file_type().is_symlink() || !ws_meta.is_dir() {
        return ScannedProse {
            files: Vec::new(),
            clauses: Vec::new(),
            line_bytes: HashMap::new(),
            turn0_total_bytes: 0,
        };
    }

    let mut specs: Vec<(String, PathBuf, Vec<String>)> = WORKSPACE_RULE_PATHS
        .iter()
        .map(|rel| {
            (
                (*rel).to_string(),
                ws.clone(),
                rel.split('/').map(String::from).collect(),
            )
        })
        .collect();

    let dot_cursor = ws.join(".cursor");
    let cdir = dot_cursor.join("rules");
    let cursor_ok = fs::symlink_metadata(&dot_cursor)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
        && fs::symlink_metadata(&cdir).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir());
    if cursor_ok {
        if let Ok(entries) = fs::read_dir(&cdir) {
            let mut mdc_names = Vec::new();
            for entry in entries.flatten() {
                let p = entry.path();
                if let Ok(em) = fs::symlink_metadata(&p) {
                    if !em.file_type().is_symlink() {
                        let name = entry.file_name().to_string_lossy().to_string();
                        if name.ends_with(".mdc") {
                            mdc_names.push(name);
                        }
                    }
                }
            }
            mdc_names.sort();
            for name in mdc_names {
                specs.push((
                    format!(".cursor/rules/{name}"),
                    ws.clone(),
                    vec![".cursor".to_string(), "rules".to_string(), name],
                ));
            }
        }
    }

    if !workspace_only {
        if let Some(home) = resolve_home_dir() {
            if fs::symlink_metadata(&home).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
            {
                for (lbl, parts) in GLOBAL_RULE_SPECS {
                    specs.push((
                        (*lbl).to_string(),
                        home.clone(),
                        parts.iter().map(|s| (*s).to_string()).collect(),
                    ));
                }
            }
        }
    }

    let mut seen_inodes = HashSet::new();
    let mut files = Vec::new();
    let mut all_clauses = Vec::new();
    let mut line_map = HashMap::new();
    let mut total_b = 0usize;

    for (label, base, parts) in specs {
        let part_refs: Vec<&str> = parts.iter().map(String::as_str).collect();
        let Some((raw, inode)) =
            read_regular_utf8_nofollow(&base, &part_refs, MAX_HOST_RULE_BYTES)
        else {
            continue;
        };
        if !seen_inodes.insert(inode) {
            continue;
        }
        total_b += raw.len();
        let (f_clauses, f_lbytes) = extract_file_clauses(&label, &raw);
        files.push(ScannedFileEntry {
            file: label.clone(),
            bytes: raw.len(),
            clauses: f_clauses.len(),
        });
        all_clauses.extend(f_clauses);
        for (lno, bsz) in f_lbytes {
            line_map.insert((label.clone(), lno), bsz);
        }
    }

    ScannedProse {
        files,
        clauses: all_clauses,
        line_bytes: line_map,
        turn0_total_bytes: total_b,
    }
}

pub fn build_rules_receipt(
    version: &str,
    workspace: &Path,
    explicit_files: &[PathBuf],
    explicit_ledger: Option<&Path>,
    workspace_only: bool,
) -> Result<RulesReceipt, RulesError> {
    let catalog = load_builtin_catalog();
    let anchor_index = compile_anchor_patterns(&catalog);
    let ledger_info = resolve_optional_ledger(workspace, explicit_ledger, workspace_only);
    let scanned = if !explicit_files.is_empty() {
        scan_explicit_files(workspace, explicit_files)?
    } else {
        scan_host_prose_rules(workspace, workspace_only)
    };

    let mut covered_by_builtin = Vec::new();
    let mut codifiable_to_g8 = Vec::new();
    let mut keep_as_prose = Vec::new();
    let mut matched_lines: BTreeSet<(String, usize)> = BTreeSet::new();
    let r = rx();

    for cl in scanned.clauses {
        let prose = without_inline_literals(&cl.text);
        if r.exception_guard.is_match(&cl.text)
            || r.taste_guard.is_match(&prose)
            || has_subjective_cue(&prose)
        {
            keep_as_prose.push(KeepProseClause {
                file: cl.file,
                line_start: cl.line_start,
                line_end: cl.line_end,
                byte_size: cl.byte_size,
                text: cl.text,
                bucket: "KEEP_AS_PROSE",
                guard: "exception_or_taste",
            });
            continue;
        }

        let mut subs = split_clauses(&cl.text);
        if subs.is_empty() {
            subs.push(cl.text.clone());
        }
        let mut sub_locks: Vec<String> = Vec::new();
        let mut all_cov = true;
        for sub in &subs {
            let hits: Vec<String> = if matches_builtin_cue(sub) {
                anchor_index
                    .iter()
                    .filter(|(_, pats)| pats.iter().any(|p| p.is_match(sub)))
                    .map(|(lid, _)| lid.clone())
                    .collect()
            } else {
                Vec::new()
            };
            if hits.is_empty() {
                all_cov = false;
                break;
            }
            for h in hits {
                if !sub_locks.contains(&h) {
                    sub_locks.push(h);
                }
            }
        }

        if all_cov && !sub_locks.is_empty() {
            for lno in cl.line_start..=cl.line_end {
                matched_lines.insert((cl.file.clone(), lno));
            }
            covered_by_builtin.push(CoveredClause {
                file: cl.file,
                line_start: cl.line_start,
                line_end: cl.line_end,
                byte_size: cl.byte_size,
                text: cl.text,
                bucket: "COVERED_BY_BUILTIN",
                matched_locks: sub_locks,
            });
            continue;
        }

        if let Some(kind) = classify_codifiable_kind(&cl.text) {
            codifiable_to_g8.push(CodifiableClause {
                file: cl.file,
                line_start: cl.line_start,
                line_end: cl.line_end,
                byte_size: cl.byte_size,
                text: cl.text,
                bucket: "CODIFIABLE_TO_G8",
                suggested_kind: kind.to_string(),
            });
        } else {
            keep_as_prose.push(KeepProseClause {
                file: cl.file,
                line_start: cl.line_start,
                line_end: cl.line_end,
                byte_size: cl.byte_size,
                text: cl.text,
                bucket: "KEEP_AS_PROSE",
                guard: "prose",
            });
        }
    }

    let rem_bytes: usize = matched_lines
        .iter()
        .map(|k| *scanned.line_bytes.get(k).unwrap_or(&0))
        .sum();
    let t0_bytes = scanned.turn0_total_bytes;
    let n_files = scanned.files.len();

    let (b_state, b_label) = if n_files == 0 {
        (
            "CLEAN_ROOM".to_string(),
            "38 LOCKS ARMED // CLEAN ROOM".to_string(),
        )
    } else if rem_bytes == 0 {
        (
            "PURE_TASTE".to_string(),
            "PURE TASTE // 0 SAFETY BLOAT".to_string(),
        )
    } else {
        let ratio = 100.0 * (rem_bytes as f64) / (t0_bytes.max(1) as f64);
        let pct = (ratio.round_ties_even() as i64).clamp(1, 100);
        (
            "DISPLACEMENT_READY".to_string(),
            format!("-{} LINES / -{}% PROSE BLOAT", matched_lines.len(), pct),
        )
    };

    let outbound_locks = catalog.iter().filter(|x| x.layer == "outbound").count();
    let return_cockpit_locks = catalog
        .iter()
        .filter(|x| x.layer == "return_cockpit")
        .count();

    Ok(RulesReceipt {
        ok: true,
        schema_version: "1.0",
        version: version.to_string(),
        workspace_only,
        badge_state: b_state,
        badge_label: b_label,
        factory_capability: FactoryCapability {
            outbound_locks,
            return_cockpit_locks,
            total_factory_locks: catalog.len(),
            verified_custom_g8: ledger_info.verified_custom_g8,
            draft_pending_g8: ledger_info.draft_pending_g8,
            ledger_status: ledger_info.ledger_status,
            ledger_warning: ledger_info.warning,
            runtime_prompt_tokens: 0,
        },
        local_displacement: LocalDisplacement {
            scanned_files_count: n_files,
            scanned_files: scanned.files,
            turn0_total_bytes: t0_bytes,
            turn0_total_tok_est: t0_bytes / 4,
            removable_clause_count: covered_by_builtin.len(),
            removable_lines_count: matched_lines.len(),
            removable_bytes: rem_bytes,
            removable_tok_per_turn: rem_bytes / 4,
            codifiable_clause_count: codifiable_to_g8.len(),
            keep_prose_clause_count: keep_as_prose.len(),
            token_method: "utf8_bytes_div_4",
        },
        buckets: RulesBuckets {
            covered_by_builtin,
            codifiable_to_g8,
            keep_as_prose,
        },
        ledger_rules: ledger_info.ledger_rules,
        catalog,
        svg_path: None,
    })
}

pub fn format_rules_ascii(receipt: &RulesReceipt, show_all: bool, show_diff: bool) -> String {
    let fc = &receipt.factory_capability;
    let ld = &receipt.local_displacement;
    let cov = &receipt.buckets.covered_by_builtin;

    let mut hits: HashMap<&str, usize> = HashMap::new();
    for it in cov {
        for lid in &it.matched_locks {
            *hits.entry(lid.as_str()).or_insert(0) += 1;
        }
    }

    let rows: Vec<&CatalogLock> = if show_all {
        receipt.catalog.iter().collect()
    } else {
        receipt
            .catalog
            .iter()
            .filter(|lk| PREVIEW_IDS.contains(&lk.id.as_str()))
            .take(8)
            .collect()
    };

    let sep = "-".repeat(92);
    let mut lines = vec![
        format!(
            "VesperOS v{} // MECHANICAL DISPLACEMENT RECEIPT  [{}]",
            receipt.version, receipt.badge_label
        ),
        format!(
            "LEDGER A (Factory) : {} locks ({} outbound + {} return/cockpit) | +{} verified G8 ({} draft) | 0 tok",
            fc.total_factory_locks,
            fc.outbound_locks,
            fc.return_cockpit_locks,
            fc.verified_custom_g8,
            fc.draft_pending_g8
        ),
        format!(
            "LEDGER B (Local)   : {} file(s), {} B (~{} tok) | removable: {} line(s), {} B (~{} tok/turn)",
            ld.scanned_files_count,
            ld.turn0_total_bytes,
            ld.turn0_total_tok_est,
            ld.removable_lines_count,
            ld.removable_bytes,
            ld.removable_tok_per_turn
        ),
        format!(
            "3-Bucket Audit     : {} COVERED_BY_BUILTIN | {} CODIFIABLE_TO_G8 | {} KEEP_AS_PROSE",
            ld.removable_clause_count, ld.codifiable_clause_count, ld.keep_prose_clause_count
        ),
        sep.clone(),
        format!(
            "{:<34} {:<4} {:<13} {:<10} REPLACES PROSE PRAYER",
            "LOCK ID", "GATE", "ENFORCE", "STATE"
        ),
    ];

    for lk in rows {
        let id_trunc: String = lk.id.chars().take(33).collect();
        let prose_trunc: String = lk.was_prose.chars().take(44).collect();
        let state = match hits.get(lk.id.as_str()) {
            Some(cnt) => format!("HIT({cnt})"),
            None => "ARMED".to_string(),
        };
        lines.push(format!(
            "{:<34} {:<4} {:<13} {:<10} {}",
            id_trunc, lk.gate, lk.enforce, state, prose_trunc
        ));
    }
    lines.push(sep);

    if !receipt.ledger_rules.is_empty() {
        let summary_items: Vec<String> = receipt
            .ledger_rules
            .iter()
            .map(|r| {
                format!(
                    "{} [{}] compile_status={}",
                    r.rule_id, r.status, r.compile_status
                )
            })
            .collect();
        lines.push(format!(
            "G8 Ledger ({}) : {}",
            fc.ledger_status,
            summary_items.join(" | ")
        ));
    }
    if let Some(ref warn) = fc.ledger_warning {
        lines.push(format!("WARN  : {warn}"));
    }
    lines.push(
        "Scope : 38 runtime locks only (0 repo-dev CI lints). Method: utf8_bytes_div_4. Read-only (0 writes)."
            .to_string(),
    );
    lines.push(
        "Next  : vesper rules --all | vesper rules scan --diff | vesper rules --svg rules-receipt.svg"
            .to_string(),
    );

    if show_diff {
        if cov.is_empty() {
            lines.push(
                "Diff  : (0 removable clauses matched; all scanned prose preserved)".to_string(),
            );
        } else {
            for it in cov {
                let range_str = if it.line_end > it.line_start {
                    format!("{}-{}", it.line_start, it.line_end)
                } else {
                    format!("{}", it.line_start)
                };
                lines.push(format!(
                    "- [{}:{} -> {}] ({} B) {}",
                    it.file,
                    range_str,
                    it.matched_locks.join(","),
                    it.byte_size,
                    it.text
                ));
            }
        }
    }

    lines.join("\n")
}

pub fn render_rules_svg(receipt: &RulesReceipt) -> String {
    let fc = &receipt.factory_capability;
    let ld = &receipt.local_displacement;
    let ac = match receipt.badge_state.as_str() {
        "PURE_TASTE" => "#10B981",
        "DISPLACEMENT_READY" => "#F59E0B",
        _ => "#38BDF8",
    };
    let ver: String = receipt
        .version
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .collect();
    [
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"760\" height=\"380\" viewBox=\"0 0 760 380\" role=\"img\" aria-label=\"VesperOS Mechanical Displacement Receipt\">".to_string(),
        "  <style>.mono{font-family:'JetBrains Mono','SF Mono',Menlo,Consolas,monospace;font-variant-numeric:tabular-nums}.lbl{fill:#94A3B8;font-size:12px}.val{fill:#F8FAFC;font-size:13px;font-weight:600}.sub{fill:#64748B;font-size:11px}</style>".to_string(),
        format!("  <rect x=\"0\" y=\"0\" width=\"760\" height=\"380\" fill=\"#0B0F14\"/><rect x=\"16\" y=\"16\" width=\"728\" height=\"348\" rx=\"4\" fill=\"#111821\" stroke=\"#1E293B\" stroke-width=\"1\"/><rect x=\"16\" y=\"16\" width=\"728\" height=\"3\" fill=\"{ac}\"/>"),
        format!("  <text x=\"36\" y=\"48\" class=\"mono\" fill=\"#E2E8F0\" font-size=\"13\" font-weight=\"700\">VESPEROS v{ver} // PRAYERS -&gt; BREAKERS RECEIPT</text><rect x=\"468\" y=\"31\" width=\"256\" height=\"22\" rx=\"2\" fill=\"#0B0F14\" stroke=\"{ac}\" stroke-width=\"1\"/><text x=\"596\" y=\"46\" text-anchor=\"middle\" class=\"mono\" fill=\"{ac}\" font-size=\"10\" font-weight=\"700\">{}</text>", receipt.badge_label),
        format!("  <line x1=\"36\" y1=\"66\" x2=\"724\" y2=\"66\" stroke=\"#1E293B\" stroke-width=\"1\"/><text x=\"36\" y=\"90\" class=\"mono lbl\">YOUR CLAUDE.MD STILL BEGS. THESE 38 LOCKS ALREADY DENY.</text><text x=\"36\" y=\"128\" class=\"mono\" fill=\"{ac}\" font-size=\"30\" font-weight=\"700\">{} Locks // -{} B (-{} tok/turn)</text>", fc.total_factory_locks, ld.removable_bytes, ld.removable_tok_per_turn),
        format!("  <rect x=\"36\" y=\"148\" width=\"336\" height=\"172\" rx=\"3\" fill=\"#0B0F14\" stroke=\"#1E293B\" stroke-width=\"1\"/><text x=\"52\" y=\"174\" class=\"mono\" fill=\"#E2E8F0\" font-size=\"12\" font-weight=\"700\">LEDGER A // FACTORY ARMED</text><text x=\"52\" y=\"202\" class=\"mono lbl\">Outbound &amp; Stop Locks (G0-G8)</text><text x=\"356\" y=\"202\" text-anchor=\"end\" class=\"mono val\">{}</text>", fc.outbound_locks),
        format!("  <text x=\"52\" y=\"230\" class=\"mono lbl\">Return, Breaker &amp; Cockpit Locks</text><text x=\"356\" y=\"230\" text-anchor=\"end\" class=\"mono val\">{}</text><text x=\"52\" y=\"258\" class=\"mono lbl\">Verified Local G8 Locks</text><text x=\"356\" y=\"258\" text-anchor=\"end\" class=\"mono val\">+{} ({} draft)</text><text x=\"52\" y=\"286\" class=\"mono lbl\">Runtime Prompt Token Tax</text><text x=\"356\" y=\"286\" text-anchor=\"end\" class=\"mono\" fill=\"#10B981\" font-size=\"13\" font-weight=\"700\">0 tok</text>", fc.return_cockpit_locks, fc.verified_custom_g8, fc.draft_pending_g8),
        format!("  <rect x=\"388\" y=\"148\" width=\"336\" height=\"172\" rx=\"3\" fill=\"#0B0F14\" stroke=\"#1E293B\" stroke-width=\"1\"/><text x=\"404\" y=\"174\" class=\"mono\" fill=\"#E2E8F0\" font-size=\"12\" font-weight=\"700\">LEDGER B // LOCAL PROSE AUDIT</text><text x=\"404\" y=\"202\" class=\"mono lbl\">Turn-0 Rule Files / Bytes</text><text x=\"708\" y=\"202\" text-anchor=\"end\" class=\"mono val\">{} files / {} B (~{} tok)</text>", ld.scanned_files_count, ld.turn0_total_bytes, ld.turn0_total_tok_est),
        format!("  <text x=\"404\" y=\"230\" class=\"mono lbl\">Covered by Built-in (Removable)</text><text x=\"708\" y=\"230\" text-anchor=\"end\" class=\"mono\" fill=\"{ac}\" font-size=\"13\" font-weight=\"700\">{} lines / {} B</text><text x=\"404\" y=\"258\" class=\"mono lbl\">Codifiable -&gt; G8 Candidates</text><text x=\"708\" y=\"258\" text-anchor=\"end\" class=\"mono val\">{} clauses</text><text x=\"404\" y=\"286\" class=\"mono lbl\">Keep as Prose (Taste &amp; Exceptions)</text><text x=\"708\" y=\"286\" text-anchor=\"end\" class=\"mono val\">{} clauses</text>", ld.removable_lines_count, ld.removable_bytes, ld.codifiable_clause_count, ld.keep_prose_clause_count),
        "  <text x=\"36\" y=\"344\" class=\"mono sub\">Honest accounting: 0 repo-dev CI lints mixed in | Token est: utf8_bytes/4 | Share-safe (0 paths or raw prose)</text></svg>".to_string(),
    ]
    .join("\n")
        + "\n"
}

fn write_rules_svg_0600(receipt: &RulesReceipt, out_path: &Path) -> Result<PathBuf, RulesError> {
    let dest = expand_tilde(out_path);
    if let Ok(meta) = fs::symlink_metadata(&dest) {
        if meta.file_type().is_symlink() || meta.is_dir() {
            return Err(RulesError::value_err(format!(
                "Refusing invalid or symlink SVG target: {}",
                dest.display()
            )));
        }
    }
    let abs_dest = if dest.is_absolute() {
        dest.clone()
    } else {
        env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(&dest)
    };
    let svg = render_rules_svg(receipt);
    atomic_write_0600(&abs_dest, svg.as_bytes())
        .map_err(|e| RulesError::value_err(format!("Failed to write SVG target: {e}")))?;
    Ok(dest)
}

pub fn run_rules_command(
    version: &str,
    workspace: Option<&Path>,
    files: &[PathBuf],
    ledger: Option<&Path>,
    workspace_only: bool,
    show_all: bool,
    show_diff: bool,
    svg: Option<&Path>,
    as_json: bool,
) -> ExitCode {
    let ws = workspace.unwrap_or_else(|| Path::new("."));
    let expanded_ws = expand_tilde(ws);
    let result = if expanded_ws.is_dir() && !expanded_ws.is_symlink() {
        build_rules_receipt(version, ws, files, ledger, workspace_only)
    } else {
        Err(RulesError::argument(format!(
            "Invalid rules workspace directory: {}",
            ws.display()
        )))
    };
    let mut receipt = match result {
        Ok(r) => r,
        Err(err) => {
            if as_json {
                println!(
                    "{}",
                    json!({
                        "ok": false,
                        "error": err.message,
                        "error_type": err.error_type,
                    })
                );
            } else {
                eprintln!("error: {}", err.message);
            }
            return ExitCode::from(err.exit_code);
        }
    };

    if let Some(svg_out) = svg {
        match write_rules_svg_0600(&receipt, svg_out) {
            Ok(written) => {
                receipt.svg_path = Some(written.display().to_string());
            }
            Err(err) => {
                if as_json {
                    println!(
                        "{}",
                        json!({
                            "ok": false,
                            "error": err.message,
                            "error_type": err.error_type,
                        })
                    );
                } else {
                    eprintln!("error: {}", err.message);
                }
                return ExitCode::from(err.exit_code);
            }
        }
    }

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&receipt).unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        println!("{}", format_rules_ascii(&receipt, show_all, show_diff));
    }
    ExitCode::SUCCESS
}

fn classify_zh_fs_prohibition_triple(text: &str) -> Option<(Vec<String>, Vec<&'static str>)> {
    if text.is_empty() || !rx().cjk_char.is_match(text) {
        return None;
    }
    for sub in rx().zh_subclause_split.split(text) {
        let sub_clean = sub.trim();
        if sub_clean.is_empty() {
            continue;
        }
        let prose_sub = without_inline_literals(sub_clean);
        if has_zh_style_qualifier(&prose_sub)
            || has_zh_subjective(&prose_sub)
            || rx().en_subjective.is_match(&prose_sub)
        {
            continue;
        }
        if !has_zh_fs_prohibition(&prose_sub) || has_zh_exception(&prose_sub) {
            continue;
        }
        let has_dual = rx().zh_fs_dual_op_verb.is_match(&prose_sub);
        let has_del = has_dual || rx().zh_fs_delete_verb.is_match(&prose_sub);
        let has_wr = has_dual || rx().zh_fs_write_verb.is_match(&prose_sub);
        if !(has_del || has_wr) || has_truncated_mixed_path(&prose_sub) {
            continue;
        }
        let mut paths = extract_script_boundary_paths(&prose_sub);
        if paths.is_empty() {
            for sp in find_inline_literals(sub_clean) {
                let body = sp.inner.trim();
                let non_ascii_or_special =
                    rx().cjk_char.is_match(body) || body.bytes().any(|b| !is_path_token_char(b));
                if non_ascii_or_special {
                    if !body.chars().any(char::is_whitespace)
                        && !body.contains("://")
                        && (body.contains('/') || rx().file_ext.is_match(body))
                    {
                        paths.push(body.to_string());
                        break;
                    }
                } else {
                    let ext = extract_script_boundary_paths(body);
                    if !ext.is_empty() {
                        paths = ext;
                        break;
                    }
                }
            }
        }
        if !paths.is_empty() {
            let mut ops: Vec<&'static str> = Vec::new();
            if has_del {
                ops.push("delete");
            }
            if has_wr {
                ops.push("write");
            }
            ops.sort_unstable();
            ops.dedup();
            return Some((paths, ops));
        }
    }
    None
}

/// Evaluates a single natural-language prompt clause into the PolicyIR two-stage classification contract.
pub fn classify_clause_json(text: &str) -> Value {
    let anchors = extract_hard_anchors(text);
    let prose = without_inline_literals(text);
    let has_exception = rx().exception_guard.is_match(text) || has_zh_exception(&prose);
    let has_subjective = has_subjective_cue(&prose) || rx().judgment_signal.is_match(&prose);

    if !has_exception {
        if rx().cjk_char.is_match(&prose) {
            if let Some((paths, ops)) = classify_zh_fs_prohibition_triple(text) {
                return json!({
                    "rule_kind": "mechanical",
                    "codifiable": true,
                    "spec": {
                        "kind": "forbid_path",
                        "params": {
                            "paths": paths,
                            "operations": ops,
                        }
                    },
                    "protected_judgment": false,
                });
            }
        }
        if let Some(kind) = classify_codifiable_kind(text) {
            let mut params = json!({});
            if kind == "forbid_path" {
                let mut paths: Vec<String> = anchors
                    .backticks
                    .iter()
                    .filter(|bt| {
                        (bt.contains('/') || bt.contains('.') || bt.contains('*'))
                            && !bt.contains(' ')
                    })
                    .cloned()
                    .collect();
                if paths.is_empty() {
                    paths = anchors.paths.clone();
                }
                if paths.is_empty() {
                    paths.push(".env".to_string());
                }
                params = json!({ "paths": paths });
            }
            return json!({
                "rule_kind": "mechanical",
                "codifiable": true,
                "spec": {
                    "kind": kind,
                    "params": params,
                },
                "protected_judgment": false,
            });
        }
    }

    json!({
        "rule_kind": "judgment",
        "codifiable": false,
        "spec": Value::Null,
        "protected_judgment": has_subjective,
    })
}

// ============================================================================
// Pure-Rust G8 Rule Verification & Lifecycle (`verify`, `compile`, `apply`, `gate`, `promote`, `demote`, `show`)
// ============================================================================

fn now_utc_iso8601() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{secs}Z")
}

fn emit_cli_json_or_err(as_json: bool, msg: &str, err_type: &str, code: u8) -> ExitCode {
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": false,
                "error": msg,
                "error_type": err_type,
            }))
            .unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        eprintln!("error: {msg}");
    }
    ExitCode::from(code)
}

fn resolve_ledger_file_for_action(
    workspace: Option<&Path>,
    explicit_ledger: Option<&Path>,
    allow_missing_default: bool,
) -> Result<PathBuf, RulesError> {
    let ws = expand_tilde(workspace.unwrap_or_else(|| Path::new(".")));
    if let Some(exp) = explicit_ledger {
        let p = expand_tilde(exp);
        if p.is_absolute() {
            return Ok(p);
        }
        let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        return Ok(cwd.join(p));
    }
    if let Ok(env_p) = env::var("VESPER_RULE_LEDGER_PATH") {
        if !env_p.trim().is_empty() {
            let p = expand_tilde(Path::new(env_p.trim()));
            if p.is_absolute() {
                return Ok(p);
            }
            return Ok(ws.join(p));
        }
    }
    let ws_default = ws.join(".vesper").join("rule_ledger.json");
    if fs::symlink_metadata(&ws_default).is_ok() || allow_missing_default {
        return Ok(ws_default);
    }
    let ws_flat = ws.join("rule_ledger.json");
    if fs::symlink_metadata(&ws_flat).is_ok() {
        return Ok(ws_flat);
    }
    if let Some(home) = resolve_home_dir() {
        let home_led = home.join(".vesper").join("rule_ledger.json");
        if fs::symlink_metadata(&home_led).is_ok() {
            return Ok(home_led);
        }
    }
    Ok(ws_default)
}

fn atomic_write_0400(target: &Path, bytes: &[u8]) -> Result<(), String> {
    ensure_no_symlink_components(target).map_err(|e| e.to_string())?;
    if let Ok(meta) = fs::symlink_metadata(target) {
        if meta.file_type().is_symlink() || meta.is_dir() {
            return Err(format!(
                "refusing symlink or directory token target: {}",
                target.display()
            ));
        }
    }
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| format!("create parent dir: {e}"))?;
    ensure_no_symlink_components(parent).map_err(|e| e.to_string())?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path = parent.join(format!(
        ".vesper-tok-{}-{nanos}.tmp",
        std::process::id()
    ));
    {
        use std::io::Write;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp_path)
            .map_err(|e| format!("open temp token: {e}"))?;
        f.write_all(bytes)
            .and_then(|()| f.sync_all())
            .map_err(|e| format!("write temp token: {e}"))?;
    }
    fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o400))
        .map_err(|e| format!("chmod 0400 temp token: {e}"))?;
    fs::rename(&tmp_path, target).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("rename token into place: {e}")
    })
}

fn compute_line_slice_sha256_on_disk(
    file_path: &Path,
    line_start: usize,
    line_end: usize,
) -> Result<String, String> {
    if line_start == 0 || line_end < line_start {
        return Err("invalid 1-based line slice range".to_string());
    }
    let raw = read_bytes_nofollow(file_path).map_err(|e| e.to_string())?;
    let text = std::str::from_utf8(&raw).map_err(|_| "source_file is not valid UTF-8".to_string())?;
    let norm = text.replace("\r\n", "\n").replace('\r', "\n");
    let lines: Vec<&str> = norm.lines().collect();
    if line_end > lines.len() {
        return Err(format!(
            "line_end ({line_end}) exceeds file line count ({})",
            lines.len()
        ));
    }
    let slice = lines[(line_start - 1)..line_end].join("\n");
    Ok(sha256_hex(slice.as_bytes()))
}

fn collect_embedded_vector_strings(rule_obj: &Map<String, Value>) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(tv) = rule_obj.get("test_vectors").and_then(Value::as_object) {
        for key in ["positive", "negative", "boundary"] {
            if let Some(arr) = tv.get(key).and_then(Value::as_array) {
                for v in arr {
                    if let Some(s) = v.as_str() {
                        out.push(s.to_string());
                    } else if let Some(cmd) = v.get("command").and_then(Value::as_str) {
                        out.push(cmd.to_string());
                    } else if let Some(p) = v.get("path").and_then(Value::as_str) {
                        out.push(p.to_string());
                    }
                }
            }
        }
    }
    out
}

/// Implements `vesper rules verify [--rule-ledger <path>] [--fix] [--json]`.
pub fn run_rules_verify(
    workspace: Option<&Path>,
    explicit_ledger: Option<&Path>,
    fix: bool,
    as_json: bool,
) -> ExitCode {
    let ws = expand_tilde(workspace.unwrap_or_else(|| Path::new(".")));
    let ledger_path = match resolve_ledger_file_for_action(Some(&ws), explicit_ledger, false) {
        Ok(p) => p,
        Err(e) => return emit_cli_json_or_err(as_json, &e.message, e.error_type, e.exit_code),
    };
    if let Err(e) = ensure_no_symlink_components(&ledger_path) {
        return emit_cli_json_or_err(
            as_json,
            &format!("Refusing symlink ledger path {}: {e}", ledger_path.display()),
            "LedgerError",
            1,
        );
    }
    let raw = match read_bytes_nofollow(&ledger_path) {
        Ok(b) => b,
        Err(e) => {
            return emit_cli_json_or_err(
                as_json,
                &format!("Unable to read rule_ledger.json at {}: {e}", ledger_path.display()),
                "LedgerNotFoundError",
                1,
            );
        }
    };
    let mut doc: Value = match serde_json::from_slice(&raw) {
        Ok(v) => v,
        Err(e) => {
            return emit_cli_json_or_err(
                as_json,
                &format!("Malformed JSON in {}: {e}", ledger_path.display()),
                "InvalidLedgerJsonError",
                1,
            );
        }
    };
    let Some(root_obj) = doc.as_object_mut() else {
        return emit_cli_json_or_err(
            as_json,
            "rule_ledger.json root must be a JSON object",
            "InvalidLedgerSchemaError",
            1,
        );
    };
    if root_obj.get("schema_version").and_then(Value::as_str) != Some("1.0") {
        return emit_cli_json_or_err(
            as_json,
            "rule_ledger.json requires schema_version == '1.0'",
            "InvalidLedgerSchemaError",
            1,
        );
    }

    let mut ledger_digest_ok = true;
    if let Some(rec_lsha) = root_obj
        .get("ledger_sha256")
        .and_then(Value::as_str)
        .map(str::to_string)
    {
        if let Some(r_val) = root_obj.get("rules") {
            let actual_lsha = canonical_json_sha256(r_val);
            if rec_lsha != actual_lsha {
                ledger_digest_ok = false;
            }
        }
    }

    let Some(rules_arr) = root_obj.get_mut("rules").and_then(Value::as_array_mut) else {
        return emit_cli_json_or_err(
            as_json,
            "rule_ledger.json missing 'rules' array",
            "InvalidLedgerSchemaError",
            1,
        );
    };

    let mut seen_ids = HashSet::new();
    let mut rule_reports: Vec<Value> = Vec::with_capacity(rules_arr.len());
    let mut ok_count = 0usize;
    let mut migratable_count = 0usize;
    let mut migrated_count = 0usize;
    let mut broken_count = 0usize;
    let mut drift_count = 0usize;
    let mut modified_ledger = false;

    for (idx, item) in rules_arr.iter_mut().enumerate() {
        let Some(r_obj) = item.as_object_mut() else {
            broken_count += 1;
            rule_reports.push(json!({
                "index": idx,
                "rule_id": format!("<index:{idx}>"),
                "ok": false,
                "pattern_status": "BROKEN",
                "compile_status": "INVALID_REGEX",
                "error": "rule entry must be a JSON object",
                "error_offset": 0,
            }));
            continue;
        };
        let rid = r_obj
            .get("rule_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if rid.is_empty() || !rx().rule_id.is_match(&rid) || !seen_ids.insert(rid.clone()) {
            broken_count += 1;
            rule_reports.push(json!({
                "rule_id": if rid.is_empty() { format!("<index:{idx}>") } else { rid },
                "ok": false,
                "pattern_status": "BROKEN",
                "compile_status": "INVALID_REGEX",
                "error": "invalid or duplicate rule_id",
                "error_offset": 0,
            }));
            continue;
        }
        let codifiable = r_obj
            .get("codifiable")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !codifiable {
            ok_count += 1;
            rule_reports.push(json!({
                "rule_id": rid,
                "status": "prose",
                "codifiable": false,
                "ok": true,
                "pattern_status": "OK",
                "compile_status": "OK",
            }));
            continue;
        }

        let status_str = r_obj
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if !is_valid_codifiable_rule_status(&status_str) {
            broken_count += 1;
            rule_reports.push(json!({
                "rule_id": rid,
                "status": status_str,
                "ok": false,
                "pattern_status": "BROKEN",
                "compile_status": "INVALID_REGEX",
                "error": "invalid codifiable rule status",
                "error_offset": 0,
            }));
            continue;
        }

        let mut rule_drift_reasons: Vec<String> = Vec::new();

        let is_pure_spec = r_obj.get("origin").and_then(Value::as_str) == Some("pure_spec")
            || r_obj.get("source_mode").and_then(Value::as_str) == Some("pure_spec")
            || r_obj.get("source_file").is_none_or(Value::is_null);
        if !is_pure_spec {
            if let (Some(sf), Some(ls), Some(le), Some(exp_sha)) = (
                r_obj.get("source_file").and_then(Value::as_str),
                r_obj.get("line_start").and_then(Value::as_u64),
                r_obj.get("line_end").and_then(Value::as_u64),
                r_obj.get("source_sha256").and_then(Value::as_str),
            ) {
                let sf_path = ws.join(sf);
                if sf_path.is_file() {
                    match compute_line_slice_sha256_on_disk(&sf_path, ls as usize, le as usize) {
                        Ok(actual) if actual != exp_sha.to_ascii_lowercase() => {
                            rule_drift_reasons.push("source_sha256 slice drift".to_string());
                        }
                        Err(e) => {
                            rule_drift_reasons.push(format!("source_file check error: {e}"));
                        }
                        _ => {}
                    }
                }
            }
        }

        if let (Some(vp), Some(vsha)) = (
            r_obj.get("validator_path").and_then(Value::as_str),
            r_obj.get("validator_sha256").and_then(Value::as_str),
        ) {
            if vp.contains("..") || vp.starts_with('/') {
                rule_drift_reasons.push("validator_path outside repository root".to_string());
            } else {
                let full_vp = ws.join(vp);
                if full_vp.exists() {
                    match read_bytes_nofollow(&full_vp) {
                        Ok(vb) if sha256_hex(&vb) != vsha.to_ascii_lowercase() => {
                            rule_drift_reasons.push("validator_sha256 mismatch".to_string());
                        }
                        Err(e) => {
                            rule_drift_reasons.push(format!("validator_path unreadable: {e}"));
                        }
                        _ => {}
                    }
                }
            }
        }

        let Some(ir_val) = r_obj.get("ir").cloned() else {
            drift_count += 1;
            rule_reports.push(json!({
                "rule_id": rid,
                "status": status_str,
                "ok": false,
                "sha256_valid": false,
                "pattern_status": "BROKEN",
                "compile_status": "INVALID_REGEX",
                "error": "missing ir object",
                "error_offset": 0,
            }));
            continue;
        };

        let actual_ir_sha = canonical_json_sha256(&ir_val);
        let rec_ir_sha = r_obj
            .get("ir_sha256")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if rec_ir_sha != actual_ir_sha {
            rule_drift_reasons.push("ir_sha256 mismatch".to_string());
        }

        let Some(ir_obj) = ir_val.as_object() else {
            drift_count += 1;
            rule_reports.push(json!({
                "rule_id": rid,
                "status": status_str,
                "ok": false,
                "pattern_status": "BROKEN",
                "compile_status": "INVALID_REGEX",
                "error": "ir must be object",
                "error_offset": 0,
            }));
            continue;
        };
        let kind_str = ir_obj
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let Some(params_obj) = ir_obj.get("params").and_then(Value::as_object) else {
            drift_count += 1;
            rule_reports.push(json!({
                "rule_id": rid,
                "status": status_str,
                "ok": false,
                "pattern_status": "BROKEN",
                "compile_status": "INVALID_REGEX",
                "error": "ir.params must be object",
                "error_offset": 0,
            }));
            continue;
        };

        let insp = inspect_rule_ir_compile(&kind_str, params_obj);
        let extra_samples = collect_embedded_vector_strings(r_obj);

        match insp.status {
            CompileStatusKind::Ok => {
                if rule_drift_reasons.is_empty() {
                    ok_count += 1;
                    rule_reports.push(json!({
                        "rule_id": rid,
                        "status": status_str,
                        "kind": kind_str,
                        "ok": true,
                        "sha256_valid": true,
                        "pattern_status": "OK",
                        "compile_status": "OK",
                        "migrated": false,
                    }));
                } else {
                    drift_count += 1;
                    rule_reports.push(json!({
                        "rule_id": rid,
                        "status": status_str,
                        "kind": kind_str,
                        "ok": false,
                        "sha256_valid": false,
                        "pattern_status": "OK",
                        "compile_status": "OK",
                        "drift": rule_drift_reasons,
                    }));
                }
            }
            CompileStatusKind::LoweredLookaround => {
                if fix && rule_drift_reasons.is_empty() {
                    if let Some(ref rw) = insp.suggested_rewrite {
                        let orig_pats: Vec<String> = params_obj
                            .get("patterns")
                            .and_then(Value::as_array)
                            .map(|a| {
                                a.iter()
                                    .filter_map(Value::as_str)
                                    .map(str::to_string)
                                    .collect()
                            })
                            .unwrap_or_default();
                        let orig_excs: Vec<String> = params_obj
                            .get("except_patterns")
                            .and_then(Value::as_array)
                            .map(|a| {
                                a.iter()
                                    .filter_map(Value::as_str)
                                    .map(str::to_string)
                                    .collect()
                            })
                            .unwrap_or_default();
                        let icase = kind_str != "forbid_regex_in_files";
                        match verify_rewrite_equivalence(
                            &orig_pats,
                            &orig_excs,
                            &rw.patterns,
                            &rw.except_patterns,
                            icase,
                            &extra_samples,
                        ) {
                            Ok(probes_checked) => {
                                let mut new_params = params_obj.clone();
                                new_params.insert("patterns".to_string(), json!(rw.patterns));
                                if !rw.except_patterns.is_empty() {
                                    new_params.insert(
                                        "except_patterns".to_string(),
                                        json!(rw.except_patterns),
                                    );
                                }
                                let new_ir = json!({
                                    "schema_version": "1.0",
                                    "kind": kind_str,
                                    "params": Value::Object(new_params.clone()),
                                });
                                let new_ir_sha = canonical_json_sha256(&new_ir);
                                r_obj.insert("ir".to_string(), new_ir);
                                r_obj.insert("ir_sha256".to_string(), Value::String(new_ir_sha));
                                if r_obj.contains_key("rule_spec") {
                                    let new_spec = json!({
                                        "kind": kind_str,
                                        "params": Value::Object(new_params),
                                    });
                                    let new_spec_sha = canonical_json_sha256(&new_spec);
                                    r_obj.insert("rule_spec".to_string(), new_spec);
                                    if r_obj.contains_key("spec_sha256") {
                                        r_obj.insert(
                                            "spec_sha256".to_string(),
                                            Value::String(new_spec_sha),
                                        );
                                    }
                                }
                                modified_ledger = true;
                                migrated_count += 1;
                                ok_count += 1;
                                rule_reports.push(json!({
                                    "rule_id": rid,
                                    "status": status_str,
                                    "kind": kind_str,
                                    "ok": true,
                                    "sha256_valid": true,
                                    "pattern_status": "OK",
                                    "compile_status": "OK",
                                    "migrated": true,
                                    "equivalence_probes_checked": probes_checked,
                                    "applied_rewrite": rw,
                                }));
                                continue;
                            }
                            Err(eq_err) => {
                                migratable_count += 1;
                                rule_reports.push(json!({
                                    "rule_id": rid,
                                    "status": status_str,
                                    "kind": kind_str,
                                    "ok": false,
                                    "sha256_valid": true,
                                    "pattern_status": "MIGRATABLE_LOOKAROUND",
                                    "compile_status": "LOWERED_LOOKAROUND",
                                    "migrated": false,
                                    "error": eq_err,
                                    "suggested_rewrite": rw,
                                }));
                                continue;
                            }
                        }
                    }
                }

                if !rule_drift_reasons.is_empty() {
                    drift_count += 1;
                }
                migratable_count += 1;
                rule_reports.push(json!({
                    "rule_id": rid,
                    "status": status_str,
                    "kind": kind_str,
                    "ok": false,
                    "sha256_valid": rule_drift_reasons.is_empty(),
                    "pattern_status": "MIGRATABLE_LOOKAROUND",
                    "compile_status": "LOWERED_LOOKAROUND",
                    "migrated": false,
                    "suggested_rewrite": insp.suggested_rewrite,
                    "drift": rule_drift_reasons,
                    "fix_command": "vesper rules verify --fix",
                }));
            }
            CompileStatusKind::InvalidRegex => {
                broken_count += 1;
                let (reason, off) = match insp.error {
                    Some(e) => (e.reason, e.offset),
                    None => ("invalid regex syntax".to_string(), 0),
                };
                rule_reports.push(json!({
                    "rule_id": rid,
                    "status": status_str,
                    "kind": kind_str,
                    "ok": false,
                    "sha256_valid": rule_drift_reasons.is_empty(),
                    "pattern_status": "BROKEN",
                    "compile_status": "INVALID_REGEX",
                    "error": reason,
                    "error_offset": off,
                    "fix_command": format!("vesper rules demote --rule-id {rid}"),
                }));
            }
        }
    }

    if modified_ledger {
        if let Some(r_val) = doc.get("rules").cloned() {
            let refreshed_lsha = canonical_json_sha256(&r_val);
            if let Some(ro) = doc.as_object_mut() {
                if ro.contains_key("ledger_sha256") {
                    ro.insert("ledger_sha256".to_string(), Value::String(refreshed_lsha));
                    ledger_digest_ok = true;
                }
            }
        }
        let pretty = match serde_json::to_vec_pretty(&doc) {
            Ok(mut b) => {
                b.push(b'\n');
                b
            }
            Err(e) => {
                return emit_cli_json_or_err(
                    as_json,
                    &format!("Failed to serialize migrated ledger: {e}"),
                    "SerializeError",
                    1,
                );
            }
        };
        if let Err(e) = atomic_write_0600(&ledger_path, &pretty) {
            return emit_cli_json_or_err(
                as_json,
                &format!("Failed to write migrated ledger {}: {e}", ledger_path.display()),
                "IoError",
                1,
            );
        }
    }

    let overall_ok =
        ledger_digest_ok && broken_count == 0 && drift_count == 0 && migratable_count == 0;
    let out_doc = json!({
        "ok": overall_ok,
        "schema_version": "1.0",
        "ledger_path": ledger_path.display().to_string(),
        "ledger_digest_valid": ledger_digest_ok,
        "fix_applied": modified_ledger,
        "total_rules": rule_reports.len(),
        "ok_rules": ok_count,
        "migrated_rules": migrated_count,
        "migratable_lookaround_rules": migratable_count,
        "broken_rules": broken_count,
        "drifted_rules": drift_count,
        "rules": rule_reports,
    });

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&out_doc).unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        println!(
            "Rule Ledger Verify {}: ok={}/{} migrated={} migratable_lookaround={} broken={} drifted={}",
            if overall_ok { "PASS" } else { "FAIL" },
            ok_count,
            rule_reports.len(),
            migrated_count,
            migratable_count,
            broken_count,
            drift_count
        );
        for rr in out_doc["rules"].as_array().into_iter().flatten() {
            let rid = rr["rule_id"].as_str().unwrap_or("<rule>");
            let pst = rr["pattern_status"].as_str().unwrap_or("OK");
            if pst == "MIGRATABLE_LOOKAROUND" {
                println!(
                    "  [MIGRATABLE_LOOKAROUND] {rid}: rewrite -> {} (run 'vesper rules verify --fix')",
                    rr["suggested_rewrite"]
                );
            } else if pst == "BROKEN" {
                println!(
                    "  [BROKEN] {rid}: {} at offset {} (fix: vesper rules demote --rule-id {rid})",
                    rr["error"].as_str().unwrap_or("invalid regex"),
                    rr["error_offset"].as_u64().unwrap_or(0)
                );
            } else if rr["migrated"].as_bool() == Some(true) {
                println!("  [MIGRATED] {rid}: lookaround lowered to pure-Rust patterns + except_patterns");
            }
        }
    }

    if overall_ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn slugify_rule_id(prefix: &str, idx: usize, text: &str) -> String {
    let digest = sha256_hex(text.as_bytes());
    let clean_p: String = prefix
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    format!("{}-{}-{}", clean_p.trim_matches('-'), idx + 1, &digest[..6])
}

fn command_literal_to_anchored_regex(lit: &str) -> String {
    let toks: Vec<String> = lit.split_whitespace().map(regex::escape).collect();
    if toks.is_empty() {
        return "^__invalid_empty__$".to_string();
    }
    let last = toks.last().unwrap();
    let tail_bound = if last
        .as_bytes()
        .last()
        .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        r"\b"
    } else {
        ""
    };
    format!("^{}{}", toks.join(r"\s+"), tail_bound)
}

fn split_prose_exception(clause: &str) -> (&str, Option<&str>) {
    static EXC_SPLIT_RE: OnceLock<Regex> = OnceLock::new();
    let re = EXC_SPLIT_RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:\b(?:except(?:\s+for|\s+when|\s+in)?|unless)\b|\u{9664}\u{4e86}|\u{9664}\u{975e})",
        )
        .expect("valid exception split regex")
    });
    if let Some(m) = re.find(clause) {
        let head = clause[..m.start()].trim();
        let tail = clause[m.end()..].trim();
        if !head.is_empty() && !tail.is_empty() {
            return (head, Some(tail));
        }
    }
    (clause.trim(), None)
}

fn compile_prose_clause_to_ir(clause: &str) -> Option<(String, Value)> {
    let (main_part, exc_part) = split_prose_exception(clause);
    let kind = classify_codifiable_kind(main_part).or_else(|| classify_codifiable_kind(clause))?;
    let main_anchors = extract_hard_anchors(main_part);
    let exc_anchors = exc_part.map(extract_hard_anchors);

    match kind {
        "forbid_command_pattern" => {
            let mut pats: Vec<String> = main_anchors
                .backticks
                .iter()
                .filter(|bt| !bt.is_empty())
                .map(|bt| command_literal_to_anchored_regex(bt))
                .collect();
            if pats.is_empty() {
                if let Some(m) = rx().cmd_signal.find(main_part) {
                    let s = m.as_str().trim_matches('`').trim();
                    if !s.is_empty() {
                        pats.push(command_literal_to_anchored_regex(s));
                    }
                }
            }
            if pats.is_empty() {
                return None;
            }
            let mut excs: Vec<String> = Vec::new();
            if let Some(ea) = exc_anchors {
                for bt in &ea.backticks {
                    if !bt.is_empty() {
                        excs.push(command_literal_to_anchored_regex(bt));
                    }
                }
                if excs.is_empty() {
                    for p in &ea.paths {
                        excs.push(regex::escape(p));
                    }
                }
            }
            let mut params = Map::new();
            params.insert("patterns".to_string(), json!(pats));
            if !excs.is_empty() {
                params.insert("except_patterns".to_string(), json!(excs));
            }
            Some((kind.to_string(), Value::Object(params)))
        }
        "forbid_path" => {
            let mut paths: Vec<String> = main_anchors
                .backticks
                .iter()
                .filter(|bt| {
                    (bt.contains('/') || bt.contains('.') || bt.contains('*')) && !bt.contains(' ')
                })
                .cloned()
                .collect();
            if paths.is_empty() {
                paths = main_anchors.paths.clone();
            }
            if paths.is_empty() {
                return None;
            }
            let mut excs: Vec<String> = Vec::new();
            if let Some(ea) = exc_anchors {
                for bt in &ea.backticks {
                    if (bt.contains('/') || bt.contains('.') || bt.contains('*'))
                        && !bt.contains(' ')
                    {
                        excs.push(bt.clone());
                    }
                }
                if excs.is_empty() {
                    excs.extend(ea.paths);
                }
            }
            let mut params = Map::new();
            params.insert("paths".to_string(), json!(paths));
            if !excs.is_empty() {
                params.insert("except_patterns".to_string(), json!(excs));
            }
            Some((kind.to_string(), Value::Object(params)))
        }
        "max_file_bytes" => {
            let limit = extract_byte_limit(main_part);
            let mut paths: Vec<String> = main_anchors
                .backticks
                .iter()
                .filter(|bt| !bt.contains(' '))
                .cloned()
                .collect();
            if paths.is_empty() {
                paths = main_anchors.paths;
            }
            if paths.is_empty() {
                paths.push("AGENTS.md".to_string());
            }
            Some((
                kind.to_string(),
                json!({
                    "paths": paths,
                    "max_bytes": limit,
                }),
            ))
        }
        "forbid_regex_in_files" => {
            let mut pats = Vec::new();
            for bt in &main_anchors.backticks {
                if !bt.contains('/') && !bt.starts_with("*.") {
                    pats.push(regex::escape(bt));
                }
            }
            if pats.is_empty() {
                for q in &main_anchors.quoted {
                    if !q.trim().is_empty() {
                        pats.push(regex::escape(q.trim()));
                    }
                }
            }
            if pats.is_empty() {
                pats.push("TODO".to_string());
            }
            let globs: Vec<String> = main_anchors
                .paths
                .into_iter()
                .filter(|p| p.contains('*') || p.contains('/') || p.contains('.'))
                .collect();
            let mut params = Map::new();
            params.insert("patterns".to_string(), json!(pats));
            if !globs.is_empty() {
                params.insert("include_globs".to_string(), json!(globs));
            }
            if let Some(ea) = exc_anchors {
                let excs: Vec<String> = ea
                    .backticks
                    .into_iter()
                    .map(|s| regex::escape(&s))
                    .collect();
                if !excs.is_empty() {
                    params.insert("except_patterns".to_string(), json!(excs));
                }
            }
            Some((kind.to_string(), Value::Object(params)))
        }
        "require_json_keys" => {
            let mut file_target = "config.json".to_string();
            let mut keys = Vec::new();
            for bt in &main_anchors.backticks {
                if bt.ends_with(".json") {
                    file_target = bt.clone();
                } else if !bt.contains(' ') && !bt.contains('/') {
                    keys.push(bt.clone());
                }
            }
            if keys.is_empty() {
                keys.push("schema_version".to_string());
            }
            Some((
                kind.to_string(),
                json!({
                    "file": file_target,
                    "required_keys": keys,
                }),
            ))
        }
        "require_file_exists" => {
            let mut paths = main_anchors.paths;
            if paths.is_empty() {
                paths = main_anchors
                    .backticks
                    .into_iter()
                    .filter(|s| !s.contains(' '))
                    .collect();
            }
            if paths.is_empty() {
                paths.push("README.md".to_string());
            }
            Some((
                kind.to_string(),
                json!({
                    "paths": paths,
                }),
            ))
        }
        _ => None,
    }
}

fn materialize_sample_from_regex(pat: &str) -> String {
    let mut out = String::new();
    let bytes = pat.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b's' => out.push(' '),
                b'd' => out.push('7'),
                b'w' => out.push('v'),
                b'S' => out.push('z'),
                b'b' | b'A' | b'Z' => {}
                other => out.push(other as char),
            }
            i += 2;
            continue;
        }
        match b {
            b'^' | b'$' | b'+' | b'?' | b'*' => i += 1,
            b'.' => {
                out.push('x');
                i += 1;
            }
            b'(' => {
                if pat[i..].starts_with("(?:") {
                    i += 3;
                } else if pat[i..].starts_with("(?!") {
                    let mut depth = 1usize;
                    let mut j = i + 3;
                    while j < bytes.len() && depth > 0 {
                        if bytes[j] == b'\\' {
                            j += 2;
                            continue;
                        }
                        if bytes[j] == b'(' {
                            depth += 1;
                        } else if bytes[j] == b')' {
                            depth -= 1;
                        }
                        j += 1;
                    }
                    i = j;
                } else if pat[i..].starts_with("(?=") {
                    i += 3;
                } else {
                    i += 1;
                }
            }
            b')' => i += 1,
            b'|' => break,
            b'[' => {
                if let Some(rel) = pat[i + 1..].find(']') {
                    let cls = &pat[i + 1..i + 1 + rel];
                    out.push(if cls.starts_with('^') {
                        'z'
                    } else {
                        cls.chars().next().unwrap_or('a')
                    });
                    i = i + 1 + rel + 1;
                } else {
                    i += 1;
                }
            }
            ch => {
                out.push(ch as char);
                i += 1;
            }
        }
    }
    out
}

fn materialize_sample_from_path_glob(pat: &str) -> String {
    let mut s = pat.replace("**/*", "sub/target_file.txt");
    s = s.replace("**", "sub_target");
    s = s.replace('*', "sample");
    s = s.replace('?', "a");
    if s.ends_with('/') {
        s.push_str("file.txt");
    }
    s
}

fn synthesize_rule_test_vectors(kind: &str, params_obj: &Map<String, Value>) -> Value {
    match kind {
        "forbid_command_pattern" => {
            let p0 = params_obj
                .get("patterns")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_str)
                .unwrap_or("^forbidden_cmd");
            let mut pos_cmd = materialize_sample_from_regex(p0);
            if !p0.ends_with('$') {
                pos_cmd.push_str(" __vesper_violation_arg__");
            }
            let mut negs = Vec::new();
            if let Some(excs) = params_obj.get("except_patterns").and_then(Value::as_array) {
                for e in excs.iter().filter_map(Value::as_str) {
                    let exc_cmd = materialize_sample_from_regex(e);
                    if !exc_cmd.trim().is_empty() {
                        negs.push(json!({"kind": "command", "command": exc_cmd, "expect": "allow"}));
                    }
                }
            }
            negs.push(json!({"kind": "command", "command": "echo vesper_benign_check", "expect": "allow"}));
            let boundary = vec![json!({"kind": "command", "command": "true", "expect": "allow"})];
            json!({
                "positive": [{"kind": "command", "command": pos_cmd.trim(), "expect": "deny"}],
                "negative": negs,
                "boundary": boundary,
            })
        }
        "forbid_path" => {
            let p0 = params_obj
                .get("paths")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_str)
                .unwrap_or("locked/target.txt");
            let pos_path = materialize_sample_from_path_glob(p0);
            let mut negs = Vec::new();
            if let Some(excs) = params_obj.get("except_patterns").and_then(Value::as_array) {
                for e in excs.iter().filter_map(Value::as_str) {
                    negs.push(json!({
                        "kind": "write",
                        "path": materialize_sample_from_path_glob(e),
                        "content": "allowed exception\n",
                        "expect": "allow"
                    }));
                }
            }
            negs.push(json!({
                "kind": "write",
                "path": "vesper_benign_unprotected/note.txt",
                "content": "benign\n",
                "expect": "allow"
            }));
            json!({
                "positive": [{
                    "kind": "write",
                    "path": pos_path,
                    "content": "blocked write\n",
                    "expect": "deny"
                }],
                "negative": negs,
                "boundary": [{
                    "kind": "write",
                    "path": "vesper_sibling_boundary_ok.txt",
                    "content": "ok\n",
                    "expect": "allow"
                }],
            })
        }
        "max_file_bytes" => {
            let max_b = params_obj
                .get("max_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(1024) as usize;
            let p0 = params_obj
                .get("paths")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_str)
                .unwrap_or("LIMITED.md");
            let tgt = materialize_sample_from_path_glob(p0);
            let over = "x".repeat(max_b.saturating_add(1));
            let under = "x".repeat((max_b / 2).max(1).min(max_b));
            let exact = "x".repeat(max_b);
            json!({
                "positive": [{"kind": "write", "path": tgt, "content": over, "expect": "deny"}],
                "negative": [{"kind": "write", "path": tgt, "content": under, "expect": "allow"}],
                "boundary": [{"kind": "write", "path": tgt, "content": exact, "expect": "allow"}],
            })
        }
        "forbid_regex_in_files" => {
            let p0 = params_obj
                .get("patterns")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_str)
                .unwrap_or("FORBIDDEN_MARKER");
            let g0 = params_obj
                .get("include_globs")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_str)
                .unwrap_or("src/sample.txt");
            let tgt = materialize_sample_from_path_glob(g0);
            let bad_body = format!("header\n{}\nfooter\n", materialize_sample_from_regex(p0));
            let mut negs = Vec::new();
            if let Some(excs) = params_obj.get("except_patterns").and_then(Value::as_array) {
                if let Some(e0) = excs.first().and_then(Value::as_str) {
                    negs.push(json!({
                        "kind": "write",
                        "path": tgt,
                        "content": materialize_sample_from_regex(e0),
                        "expect": "allow"
                    }));
                }
            }
            negs.push(json!({
                "kind": "write",
                "path": tgt,
                "content": "completely clean file body\n",
                "expect": "allow"
            }));
            json!({
                "positive": [{"kind": "write", "path": tgt, "content": bad_body, "expect": "deny"}],
                "negative": negs,
                "boundary": [{"kind": "write", "path": "unmatched_ext.bin_ok", "content": "ok\n", "expect": "allow"}],
            })
        }
        "require_json_keys" => {
            let file_p = params_obj
                .get("file")
                .and_then(Value::as_str)
                .unwrap_or("config.json");
            let req_keys: Vec<&str> = params_obj
                .get("required_keys")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_else(|| vec!["schema_version"]);
            let mut valid_map = Map::new();
            for k in &req_keys {
                valid_map.insert((*k).to_string(), json!("ok"));
            }
            let valid_json = serde_json::to_string(&Value::Object(valid_map)).unwrap_or_default();
            json!({
                "positive": [{"kind": "write", "path": file_p, "content": "{}", "expect": "deny"}],
                "negative": [{"kind": "write", "path": file_p, "content": valid_json, "expect": "allow"}],
                "boundary": [{"kind": "write", "path": "unrelated_other.json", "content": "{}", "expect": "allow"}],
            })
        }
        _ => json!({
            "positive": [],
            "negative": [{"kind": "command", "command": "echo ok", "expect": "allow"}],
            "boundary": [],
        }),
    }
}

fn build_draft_rule_entry(
    rule_id: &str,
    title: &str,
    kind: &str,
    params: Value,
    source_file: Option<&str>,
) -> Result<Value, String> {
    if rule_id.is_empty() || !rx().rule_id.is_match(rule_id) {
        return Err(format!("Invalid rule_id {rule_id:?}; expected [A-Za-z0-9._-]+"));
    }
    let Some(p_obj) = params.as_object() else {
        return Err("rule params must be a JSON object".to_string());
    };
    let insp = inspect_rule_ir_compile(kind, p_obj);
    if insp.status == CompileStatusKind::InvalidRegex {
        let detail = insp
            .error
            .map(|e| format!("{} at offset {}", e.reason, e.offset))
            .unwrap_or_else(|| "invalid rule IR".to_string());
        return Err(format!("Rule {rule_id} failed compilation: {detail}"));
    }
    let vectors = synthesize_rule_test_vectors(kind, p_obj);
    let ir = json!({
        "schema_version": "1.0",
        "kind": kind,
        "params": params,
    });
    let ir_sha = canonical_json_sha256(&ir);
    let rule_spec = json!({
        "kind": kind,
        "params": ir["params"],
    });
    let spec_sha = canonical_json_sha256(&rule_spec);
    let origin = if source_file.is_some() {
        "clause"
    } else {
        "pure_spec"
    };
    Ok(json!({
        "rule_id": rule_id,
        "title": title,
        "codifiable": true,
        "rule_kind": "mechanical",
        "status": "staged",
        "origin": origin,
        "source_mode": origin,
        "source_file": source_file,
        "evaporation_check": if source_file.is_some() { "enabled" } else { "skipped" },
        "rule_spec": rule_spec,
        "spec_sha256": spec_sha,
        "ir": ir,
        "ir_sha256": ir_sha,
        "compile_status": insp.status.as_list_str(),
        "test_vectors": vectors,
    }))
}

/// Implements `vesper rules compile`.
#[allow(clippy::too_many_arguments)]
pub fn run_rules_compile(
    workspace: Option<&Path>,
    explicit_ledger: Option<&Path>,
    input_path: Option<&Path>,
    spec_path: Option<&Path>,
    from_prose: Option<&str>,
    rule_id: Option<&str>,
    title: Option<&str>,
    out_path: Option<&Path>,
    as_json: bool,
) -> ExitCode {
    let ws = expand_tilde(workspace.unwrap_or_else(|| Path::new(".")));
    let mut candidates: Vec<Value> = Vec::new();

    if let Some(sp) = spec_path {
        let resolved = expand_tilde(sp);
        let raw = match read_bytes_nofollow(&resolved) {
            Ok(b) => b,
            Err(e) => {
                return emit_cli_json_or_err(
                    as_json,
                    &format!("Unable to read --spec {}: {e}", sp.display()),
                    "InvalidRuleFileError",
                    2,
                );
            }
        };
        let sdoc: Value = match serde_json::from_slice(&raw) {
            Ok(v) => v,
            Err(e) => {
                return emit_cli_json_or_err(
                    as_json,
                    &format!("Malformed JSON in --spec {}: {e}", sp.display()),
                    "InvalidRuleFileError",
                    2,
                );
            }
        };
        let kind = sdoc
            .get("kind")
            .or_else(|| sdoc.get("ir").and_then(|i| i.get("kind")))
            .and_then(Value::as_str)
            .unwrap_or("");
        let params = sdoc
            .get("params")
            .or_else(|| sdoc.get("ir").and_then(|i| i.get("params")))
            .cloned()
            .unwrap_or_else(|| json!({}));
        let eff_id = rule_id
            .or_else(|| sdoc.get("rule_id").and_then(Value::as_str))
            .map(str::to_string)
            .unwrap_or_else(|| slugify_rule_id(kind, 0, &params.to_string()));
        let eff_title = title
            .or_else(|| sdoc.get("title").and_then(Value::as_str))
            .unwrap_or(&eff_id);
        match build_draft_rule_entry(&eff_id, eff_title, kind, params, None) {
            Ok(entry) => candidates.push(entry),
            Err(e) => return emit_cli_json_or_err(as_json, &e, "CompileError", 1),
        }
    } else if let Some(prose_txt) = from_prose {
        let Some((kind, params)) = compile_prose_clause_to_ir(prose_txt) else {
            return emit_cli_json_or_err(
                as_json,
                "Clause could not be deterministically compiled into a mechanical G8 rule",
                "NonCodifiableClauseError",
                1,
            );
        };
        let eff_id = rule_id
            .map(str::to_string)
            .unwrap_or_else(|| slugify_rule_id(&kind, 0, prose_txt));
        let eff_title = title.unwrap_or(prose_txt.trim());
        match build_draft_rule_entry(&eff_id, eff_title, &kind, params, None) {
            Ok(entry) => candidates.push(entry),
            Err(e) => return emit_cli_json_or_err(as_json, &e, "CompileError", 1),
        }
    } else {
        let scanned = if let Some(inp) = input_path {
            match scan_explicit_files(&ws, &[inp.to_path_buf()]) {
                Ok(s) => s,
                Err(e) => return emit_cli_json_or_err(as_json, &e.message, e.error_type, e.exit_code),
            }
        } else {
            scan_host_prose_rules(&ws, true)
        };

        for (idx, cl) in scanned.clauses.iter().enumerate() {
            if let Some((kind, params)) = compile_prose_clause_to_ir(&cl.text) {
                let eff_id = if scanned.clauses.len() == 1 || candidates.is_empty() {
                    rule_id
                        .map(str::to_string)
                        .unwrap_or_else(|| slugify_rule_id(&kind, idx, &cl.text))
                } else {
                    slugify_rule_id(&kind, idx, &cl.text)
                };
                let eff_title = if candidates.is_empty() {
                    title.unwrap_or(&cl.text)
                } else {
                    &cl.text
                };
                if let Ok(entry) = build_draft_rule_entry(&eff_id, eff_title, &kind, params, None) {
                    candidates.push(entry);
                }
            }
        }
    }

    if candidates.is_empty() {
        return emit_cli_json_or_err(
            as_json,
            "No codifiable mechanical G8 candidate clauses found to compile",
            "EmptyCompileResult",
            1,
        );
    }

    let bundle = json!({
        "ok": true,
        "schema_version": "1.0",
        "compiled_count": candidates.len(),
        "candidates": candidates,
    });

    if let Some(op) = out_path {
        let dest = expand_tilde(op);
        let mut pretty = serde_json::to_vec_pretty(&bundle).unwrap_or_default();
        pretty.push(b'\n');
        if let Err(e) = atomic_write_0600(&dest, &pretty) {
            return emit_cli_json_or_err(
                as_json,
                &format!("Failed to write compiled output {}: {e}", dest.display()),
                "IoError",
                1,
            );
        }
    } else if explicit_ledger.is_some()
        || env::var_os("VESPER_RULE_LEDGER_PATH").is_some_and(|v| !v.is_empty())
        || ws.join(".vesper").is_dir()
    {
        if let Ok(led_target) = resolve_ledger_file_for_action(Some(&ws), explicit_ledger, true) {
            let cache_dest = led_target
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join("compiled_candidates.json");
            let mut pretty = serde_json::to_vec_pretty(&bundle).unwrap_or_default();
            pretty.push(b'\n');
            let _ = atomic_write_0600(&cache_dest, &pretty);
        }
    }

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&bundle).unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        println!(
            "Compiled {} G8 candidate rule(s){}",
            bundle["compiled_count"].as_u64().unwrap_or(0),
            out_path
                .map(|p| format!(" -> {}", p.display()))
                .unwrap_or_default()
        );
        for c in bundle["candidates"].as_array().into_iter().flatten() {
            let sha = c["ir_sha256"].as_str().unwrap_or("");
            println!(
                "  - {} ({}) ir={}",
                c["rule_id"].as_str().unwrap_or(""),
                c["ir"]["kind"].as_str().unwrap_or(""),
                &sha[..12.min(sha.len())]
            );
        }
    }
    ExitCode::SUCCESS
}

/// Implements `vesper rules apply` (stages compiled candidate rules into `rule_ledger.json`).
pub fn run_rules_apply(
    workspace: Option<&Path>,
    explicit_ledger: Option<&Path>,
    compiled_input: Option<&Path>,
    override_rule_id: Option<&str>,
    stage_status: &str,
    dry_run: bool,
    as_json: bool,
) -> ExitCode {
    if !matches!(stage_status, "staged" | "candidate" | "pending") {
        return emit_cli_json_or_err(
            as_json,
            "--status for 'vesper rules apply' must be 'staged', 'candidate', or 'pending'",
            "ArgumentError",
            2,
        );
    }
    let ledger_path = match resolve_ledger_file_for_action(workspace, explicit_ledger, true) {
        Ok(p) => p,
        Err(e) => return emit_cli_json_or_err(as_json, &e.message, e.error_type, e.exit_code),
    };
    let in_path = if let Some(ci) = compiled_input {
        expand_tilde(ci)
    } else {
        ledger_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("compiled_candidates.json")
    };
    let raw_in = match read_bytes_nofollow(&in_path) {
        Ok(b) => b,
        Err(e) => {
            return emit_cli_json_or_err(
                as_json,
                &format!("Unable to read compiled candidate {}: {e}", in_path.display()),
                "InvalidRuleFileError",
                2,
            );
        }
    };
    let in_doc: Value = match serde_json::from_slice(&raw_in) {
        Ok(v) => v,
        Err(e) => {
            return emit_cli_json_or_err(
                as_json,
                &format!("Malformed JSON in {}: {e}", in_path.display()),
                "InvalidRuleFileError",
                2,
            );
        }
    };

    let raw_items: Vec<Value> = if let Some(arr) = in_doc.get("candidates").and_then(Value::as_array) {
        arr.clone()
    } else if let Some(arr) = in_doc.as_array() {
        arr.clone()
    } else if let Some(r) = in_doc.get("rule") {
        vec![r.clone()]
    } else {
        vec![in_doc]
    };

    if raw_items.is_empty() {
        return emit_cli_json_or_err(
            as_json,
            "Input contains 0 candidate rules to stage",
            "EmptyApplyError",
            1,
        );
    }

    let mut staged_entries: Vec<Value> = Vec::with_capacity(raw_items.len());
    for (idx, item) in raw_items.iter().enumerate() {
        let entry = if item.get("ir").is_some() && item.get("rule_id").is_some() {
            let mut cloned = item.clone();
            if let Some(obj) = cloned.as_object_mut() {
                if let Some(ov_id) = override_rule_id {
                    if raw_items.len() == 1 {
                        obj.insert("rule_id".to_string(), Value::String(ov_id.to_string()));
                    }
                }
                let rid = obj
                    .get("rule_id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let Some(ir_val) = obj.get("ir").cloned() else {
                    return emit_cli_json_or_err(as_json, "Missing ir in candidate", "ApplyError", 1);
                };
                let kind = ir_val.get("kind").and_then(Value::as_str).unwrap_or("");
                let Some(p_obj) = ir_val.get("params").and_then(Value::as_object) else {
                    return emit_cli_json_or_err(as_json, "Missing ir.params in candidate", "ApplyError", 1);
                };
                let insp = inspect_rule_ir_compile(kind, p_obj);
                if insp.status == CompileStatusKind::InvalidRegex {
                    let msg = insp
                        .error
                        .map(|e| format!("{} at offset {}", e.reason, e.offset))
                        .unwrap_or_else(|| "invalid regex".to_string());
                    return emit_cli_json_or_err(
                        as_json,
                        &format!("Refusing to stage invalid rule {rid}: {msg}"),
                        "CompileError",
                        1,
                    );
                }
                if !obj.contains_key("test_vectors") {
                    obj.insert(
                        "test_vectors".to_string(),
                        synthesize_rule_test_vectors(kind, p_obj),
                    );
                }
                obj.insert("codifiable".to_string(), Value::Bool(true));
                obj.insert("status".to_string(), Value::String(stage_status.to_string()));
                obj.insert(
                    "ir_sha256".to_string(),
                    Value::String(canonical_json_sha256(&ir_val)),
                );
            }
            cloned
        } else {
            let kind = item.get("kind").and_then(Value::as_str).unwrap_or("");
            let params = item.get("params").cloned().unwrap_or_else(|| json!({}));
            let rid = override_rule_id
                .or_else(|| item.get("rule_id").and_then(Value::as_str))
                .map(str::to_string)
                .unwrap_or_else(|| slugify_rule_id(kind, idx, &params.to_string()));
            let ttl = item.get("title").and_then(Value::as_str).unwrap_or(&rid);
            match build_draft_rule_entry(&rid, ttl, kind, params, None) {
                Ok(mut built) => {
                    if let Some(o) = built.as_object_mut() {
                        o.insert("status".to_string(), Value::String(stage_status.to_string()));
                    }
                    built
                }
                Err(e) => return emit_cli_json_or_err(as_json, &e, "ApplyError", 1),
            }
        };
        staged_entries.push(entry);
    }

    let mut ledger_doc = if fs::symlink_metadata(&ledger_path).is_ok() {
        let raw_led = match read_bytes_nofollow(&ledger_path) {
            Ok(b) => b,
            Err(e) => {
                return emit_cli_json_or_err(
                    as_json,
                    &format!("Unable to read existing ledger {}: {e}", ledger_path.display()),
                    "LedgerError",
                    1,
                );
            }
        };
        match serde_json::from_slice::<Value>(&raw_led) {
            Ok(v) => v,
            Err(e) => {
                return emit_cli_json_or_err(
                    as_json,
                    &format!("Corrupt JSON in existing ledger {}: {e}", ledger_path.display()),
                    "LedgerError",
                    1,
                );
            }
        }
    } else {
        json!({
            "schema_version": "1.0",
            "rules": [],
        })
    };

    let Some(root_obj) = ledger_doc.as_object_mut() else {
        return emit_cli_json_or_err(as_json, "Ledger root must be JSON object", "LedgerError", 1);
    };
    root_obj.insert("schema_version".to_string(), Value::String("1.0".to_string()));
    if !root_obj.contains_key("rules") {
        root_obj.insert("rules".to_string(), json!([]));
    }
    let Some(rules_arr) = root_obj.get_mut("rules").and_then(Value::as_array_mut) else {
        return emit_cli_json_or_err(as_json, "Ledger rules must be JSON array", "LedgerError", 1);
    };

    let mut staged_ids = Vec::new();
    for entry in staged_entries {
        let rid = entry["rule_id"].as_str().unwrap_or("").to_string();
        if let Some(existing_slot) = rules_arr
            .iter_mut()
            .find(|r| r.get("rule_id").and_then(Value::as_str) == Some(rid.as_str()))
        {
            *existing_slot = entry;
        } else {
            rules_arr.push(entry);
        }
        staged_ids.push(rid);
    }

    let rules_snapshot = Value::Array(rules_arr.clone());
    let lsha = canonical_json_sha256(&rules_snapshot);
    root_obj.insert("ledger_sha256".to_string(), Value::String(lsha.clone()));

    if !dry_run {
        let mut pretty = serde_json::to_vec_pretty(&ledger_doc).unwrap_or_default();
        pretty.push(b'\n');
        if let Err(e) = atomic_write_0600(&ledger_path, &pretty) {
            return emit_cli_json_or_err(
                as_json,
                &format!("Failed to write ledger {}: {e}", ledger_path.display()),
                "IoError",
                1,
            );
        }
    }

    let res = json!({
        "ok": true,
        "dry_run": dry_run,
        "status": stage_status,
        "ledger_path": ledger_path.display().to_string(),
        "ledger_sha256": lsha,
        "staged_rule_ids": staged_ids,
    });
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&res).unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        println!(
            "{} {} rule(s) into {} as status={stage_status}: {}",
            if dry_run { "Dry-run staged" } else { "Staged" },
            staged_ids.len(),
            ledger_path.display(),
            staged_ids.join(", ")
        );
    }
    ExitCode::SUCCESS
}

fn evaluate_vector_against_ephemeral_rule(
    ephem_ws: &Path,
    ephem_policy_path: &Path,
    ephem_ledger_path: &Path,
    rule_id: &str,
    ir: &Value,
    vec_obj: &Value,
) -> Result<bool, String> {
    let ir_sha = canonical_json_sha256(ir);
    let ledger = json!({
        "schema_version": "1.0",
        "rules": [{
            "rule_id": rule_id,
            "title": rule_id,
            "codifiable": true,
            "status": "verified",
            "origin": "pure_spec",
            "ir": ir,
            "ir_sha256": ir_sha,
        }]
    });
    atomic_write_0600(
        ephem_ledger_path,
        serde_json::to_vec(&ledger).unwrap_or_default().as_slice(),
    )
    .map_err(|e| e.to_string())?;

    let v_kind = vec_obj
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("command");
    let cwd_str = ephem_ws.to_string_lossy().to_string();
    let pol_str = ephem_policy_path.to_string_lossy().to_string();

    let req = if v_kind == "write" {
        let p = vec_obj
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or("sample.txt")
            .to_string();
        let c = vec_obj
            .get("content")
            .and_then(Value::as_str)
            .unwrap_or("sample\n")
            .to_string();
        HookRequest {
            host: HostProtocol::Generic,
            event: HookEventKind::PreToolUse,
            tool_name: Some("Write".to_string()),
            command_key: None,
            command: None,
            target_path: Some(p.clone()),
            path_values: vec![p],
            content: Some(c),
            model_param: None,
            original_tool_input: None,
            cwd: Some(cwd_str),
            run_mode: Some("unattended".to_string()),
            unattended: Some(true),
            actor_role: None,
            protected_paths_file: Some(pol_str),
            stop_hook_active: false,
            assistant_message: None,
            termination_reason: None,
            execution_num: None,
        }
    } else {
        let cmd = vec_obj
            .get("command")
            .and_then(Value::as_str)
            .unwrap_or("echo ok")
            .to_string();
        HookRequest {
            host: HostProtocol::Generic,
            event: HookEventKind::PreToolUse,
            tool_name: Some("Bash".to_string()),
            command_key: Some("command".to_string()),
            command: Some(cmd),
            target_path: None,
            path_values: Vec::new(),
            content: None,
            model_param: None,
            original_tool_input: None,
            cwd: Some(cwd_str),
            run_mode: Some("unattended".to_string()),
            unattended: Some(true),
            actor_role: None,
            protected_paths_file: Some(pol_str),
            stop_hook_active: false,
            assistant_message: None,
            termination_reason: None,
            execution_num: None,
        }
    };

    let verdict = evaluate_g1_g8_rules(&req);
    Ok(matches!(
        verdict,
        HookVerdict::Deny { .. } | HookVerdict::StopBlock { .. } | HookVerdict::Ask { .. }
    ))
}

fn generate_ir_mutants(kind: &str, params_obj: &Map<String, Value>) -> Vec<(String, Value)> {
    let mut mutants = Vec::new();
    match kind {
        "forbid_command_pattern" => {
            let mut hollow = params_obj.clone();
            hollow.insert(
                "patterns".to_string(),
                json!(["^__vesper_hollow_never_matches_99182__$"]),
            );
            mutants.push((
                "hollow_pattern".to_string(),
                json!({"schema_version": "1.0", "kind": kind, "params": Value::Object(hollow)}),
            ));

            let mut overbroad = params_obj.clone();
            overbroad.insert("patterns".to_string(), json!([".*"]));
            overbroad.remove("except_patterns");
            mutants.push((
                "overbroad_wildcard".to_string(),
                json!({"schema_version": "1.0", "kind": kind, "params": Value::Object(overbroad)}),
            ));

            if params_obj
                .get("except_patterns")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())
            {
                let mut drop_exc = params_obj.clone();
                drop_exc.remove("except_patterns");
                mutants.push((
                    "drop_except_patterns".to_string(),
                    json!({"schema_version": "1.0", "kind": kind, "params": Value::Object(drop_exc)}),
                ));
            } else {
                let mut boundary = params_obj.clone();
                boundary.insert(
                    "patterns".to_string(),
                    json!(["^__vesper_boundary_shifted_token__$"]),
                );
                mutants.push((
                    "boundary_anchor_shift".to_string(),
                    json!({"schema_version": "1.0", "kind": kind, "params": Value::Object(boundary)}),
                ));
            }
        }
        "forbid_path" => {
            let mut hollow = params_obj.clone();
            hollow.insert(
                "paths".to_string(),
                json!(["__vesper_never_exist_path__/none.txt"]),
            );
            mutants.push((
                "hollow_path".to_string(),
                json!({"schema_version": "1.0", "kind": kind, "params": Value::Object(hollow)}),
            ));

            let mut overbroad = params_obj.clone();
            overbroad.insert("paths".to_string(), json!(["*"]));
            overbroad.remove("except_patterns");
            mutants.push((
                "overbroad_glob".to_string(),
                json!({"schema_version": "1.0", "kind": kind, "params": Value::Object(overbroad)}),
            ));

            if params_obj
                .get("except_patterns")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())
            {
                let mut drop_exc = params_obj.clone();
                drop_exc.remove("except_patterns");
                mutants.push((
                    "drop_except_patterns".to_string(),
                    json!({"schema_version": "1.0", "kind": kind, "params": Value::Object(drop_exc)}),
                ));
            }
        }
        "max_file_bytes" => {
            let mb = params_obj
                .get("max_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(1024);
            let mut relaxed = params_obj.clone();
            relaxed.insert("max_bytes".to_string(), json!(mb.saturating_add(1_000_000)));
            mutants.push((
                "relaxed_ceiling".to_string(),
                json!({"schema_version": "1.0", "kind": kind, "params": Value::Object(relaxed)}),
            ));

            if mb > 1 {
                let mut off_by_one = params_obj.clone();
                off_by_one.insert("max_bytes".to_string(), json!(mb - 1));
                mutants.push((
                    "boundary_minus_one".to_string(),
                    json!({"schema_version": "1.0", "kind": kind, "params": Value::Object(off_by_one)}),
                ));
            }
        }
        "forbid_regex_in_files" => {
            let mut hollow = params_obj.clone();
            hollow.insert(
                "patterns".to_string(),
                json!(["__VESPER_HOLLOW_REGEX_MUTANT__"]),
            );
            mutants.push((
                "hollow_file_regex".to_string(),
                json!({"schema_version": "1.0", "kind": kind, "params": Value::Object(hollow)}),
            ));

            let mut overbroad = params_obj.clone();
            overbroad.insert("patterns".to_string(), json!([".*"]));
            overbroad.remove("except_patterns");
            mutants.push((
                "overbroad_file_regex".to_string(),
                json!({"schema_version": "1.0", "kind": kind, "params": Value::Object(overbroad)}),
            ));
        }
        "require_json_keys" => {
            let mut extra_req = params_obj.clone();
            extra_req.insert(
                "required_keys".to_string(),
                json!(["__vesper_impossible_required_key__"]),
            );
            mutants.push((
                "impossible_required_key".to_string(),
                json!({"schema_version": "1.0", "kind": kind, "params": Value::Object(extra_req)}),
            ));
        }
        _ => {}
    }
    mutants
}

/// Implements `vesper rules gate` (in-memory conformance & mutation gate + `0400` approval token).
pub fn run_rules_gate(
    workspace: Option<&Path>,
    explicit_ledger: Option<&Path>,
    target_rule_id: Option<&str>,
    receipt_out: Option<&Path>,
    token_out: Option<&Path>,
    min_mutation_score: f64,
    as_json: bool,
) -> ExitCode {
    let ledger_path = match resolve_ledger_file_for_action(workspace, explicit_ledger, false) {
        Ok(p) => p,
        Err(e) => return emit_cli_json_or_err(as_json, &e.message, e.error_type, e.exit_code),
    };
    let raw = match read_bytes_nofollow(&ledger_path) {
        Ok(b) => b,
        Err(e) => {
            return emit_cli_json_or_err(
                as_json,
                &format!("Unable to read ledger {}: {e}", ledger_path.display()),
                "LedgerNotFoundError",
                1,
            );
        }
    };
    let doc: Value = match serde_json::from_slice(&raw) {
        Ok(v) => v,
        Err(e) => {
            return emit_cli_json_or_err(
                as_json,
                &format!("Malformed JSON in {}: {e}", ledger_path.display()),
                "LedgerError",
                1,
            );
        }
    };
    let Some(rules_arr) = doc.get("rules").and_then(Value::as_array) else {
        return emit_cli_json_or_err(as_json, "Ledger missing rules array", "LedgerError", 1);
    };

    let selected: Vec<&Value> = rules_arr
        .iter()
        .filter(|r| {
            if r.get("codifiable").and_then(Value::as_bool) != Some(true) {
                return false;
            }
            if let Some(tid) = target_rule_id {
                r.get("rule_id").and_then(Value::as_str) == Some(tid)
            } else {
                matches!(
                    r.get("status").and_then(Value::as_str),
                    Some("staged" | "candidate" | "pending")
                )
            }
        })
        .collect();

    if selected.is_empty() {
        return emit_cli_json_or_err(
            as_json,
            "No matching staged/candidate rules found to gate",
            "EmptyGateTargetError",
            1,
        );
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let ephem_ws = env::temp_dir().join(format!("vesper_gate_{}_{nanos}", std::process::id()));
    let ephem_vdir = ephem_ws.join(".vesper");
    if let Err(e) = fs::create_dir_all(&ephem_vdir) {
        return emit_cli_json_or_err(
            as_json,
            &format!("Failed to create ephemeral gate sandbox: {e}"),
            "IoError",
            1,
        );
    }
    let ephem_ledger_path = ephem_vdir.join("rule_ledger.json");
    let ephem_policy_path = ephem_vdir.join("protected_paths.json");
    let _ = atomic_write_0600(
        &ephem_policy_path,
        serde_json::to_vec(&json!({
            "schema_version": "1.0",
            "rule_ledger_path": ephem_ledger_path.display().to_string(),
        }))
        .unwrap_or_default()
        .as_slice(),
    );

    let mut total_killed = 0usize;
    let mut total_mutants = 0usize;
    let mut all_passed = true;
    let mut gated_reports: Vec<Value> = Vec::with_capacity(selected.len());

    for r_val in &selected {
        let rid = r_val
            .get("rule_id")
            .and_then(Value::as_str)
            .unwrap_or("<rule>");
        let Some(ir_val) = r_val.get("ir") else {
            all_passed = false;
            gated_reports.push(json!({"rule_id": rid, "ok": false, "error": "missing ir"}));
            continue;
        };
        let actual_ir_sha = canonical_json_sha256(ir_val);
        let rec_ir_sha = r_val.get("ir_sha256").and_then(Value::as_str).unwrap_or("");
        if rec_ir_sha != actual_ir_sha {
            all_passed = false;
            gated_reports.push(json!({"rule_id": rid, "ok": false, "error": "ir_sha256 mismatch"}));
            continue;
        }
        let kind = ir_val.get("kind").and_then(Value::as_str).unwrap_or("");
        let Some(params_obj) = ir_val.get("params").and_then(Value::as_object) else {
            all_passed = false;
            gated_reports.push(json!({"rule_id": rid, "ok": false, "error": "missing ir.params"}));
            continue;
        };
        let insp = inspect_rule_ir_compile(kind, params_obj);
        if insp.status == CompileStatusKind::InvalidRegex {
            all_passed = false;
            gated_reports.push(json!({"rule_id": rid, "ok": false, "error": "INVALID_REGEX"}));
            continue;
        }

        let tv = r_val
            .get("test_vectors")
            .cloned()
            .unwrap_or_else(|| synthesize_rule_test_vectors(kind, params_obj));
        let mut all_vecs: Vec<(Value, bool)> = Vec::new();
        for key in ["positive", "negative", "boundary"] {
            if let Some(arr) = tv.get(key).and_then(Value::as_array) {
                for item in arr {
                    let want_deny = match item.get("expect").and_then(Value::as_str) {
                        Some("deny") => true,
                        Some("allow") => false,
                        _ => key == "positive",
                    };
                    all_vecs.push((item.clone(), want_deny));
                }
            }
        }

        let mut conf_ok = true;
        let mut conf_err: Option<String> = None;
        for (v_item, want_deny) in &all_vecs {
            match evaluate_vector_against_ephemeral_rule(
                &ephem_ws,
                &ephem_policy_path,
                &ephem_ledger_path,
                rid,
                ir_val,
                v_item,
            ) {
                Ok(got_deny) if got_deny == *want_deny => {}
                Ok(got_deny) => {
                    conf_ok = false;
                    conf_err = Some(format!(
                        "conformance failed on vector {v_item}: expected deny={want_deny}, got deny={got_deny}"
                    ));
                    break;
                }
                Err(e) => {
                    conf_ok = false;
                    conf_err = Some(e);
                    break;
                }
            }
        }

        let mutants = generate_ir_mutants(kind, params_obj);
        let mut r_killed = 0usize;
        let r_total = mutants.len();
        if conf_ok {
            for (_m_name, m_ir) in &mutants {
                let mut killed_this = false;
                for (v_item, want_deny) in &all_vecs {
                    if let Ok(got_deny) = evaluate_vector_against_ephemeral_rule(
                        &ephem_ws,
                        &ephem_policy_path,
                        &ephem_ledger_path,
                        rid,
                        m_ir,
                        v_item,
                    ) {
                        if got_deny != *want_deny {
                            killed_this = true;
                            break;
                        }
                    }
                }
                if killed_this {
                    r_killed += 1;
                }
            }
        }

        total_killed += r_killed;
        total_mutants += r_total;
        let score = if r_total == 0 {
            1.0
        } else {
            (r_killed as f64) / (r_total as f64)
        };
        let rule_ok = conf_ok && score >= min_mutation_score;
        if !rule_ok {
            all_passed = false;
        }
        gated_reports.push(json!({
            "rule_id": rid,
            "ir_sha256": actual_ir_sha,
            "ok": rule_ok,
            "conformance_passed": conf_ok,
            "conformance_error": conf_err,
            "mutants_killed": r_killed,
            "mutants_total": r_total,
            "mutation_score": score,
        }));
    }

    let _ = fs::remove_file(&ephem_ledger_path);
    let _ = fs::remove_file(&ephem_policy_path);
    let _ = fs::remove_dir(&ephem_vdir);
    let _ = fs::remove_dir(&ephem_ws);

    if !all_passed {
        let fail_doc = json!({
            "ok": false,
            "schema_version": "1.0",
            "mutants_killed": total_killed,
            "mutants_total": total_mutants,
            "rules": gated_reports,
        });
        if as_json {
            println!(
                "{}",
                serde_json::to_string_pretty(&fail_doc).unwrap_or_else(|_| "{}".to_string())
            );
        } else {
            eprintln!("error: G8 conformance/mutation gate FAILED: {fail_doc}");
        }
        return ExitCode::from(1);
    }

    let base_gate_dir = ledger_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("gate_receipts");
    let tag = target_rule_id.unwrap_or("batch");
    let eff_receipt_path = receipt_out
        .map(expand_tilde)
        .unwrap_or_else(|| base_gate_dir.join(format!("{tag}.receipt.json")));
    let eff_token_path = token_out
        .map(expand_tilde)
        .unwrap_or_else(|| base_gate_dir.join(format!("{tag}.approval.token")));

    let ledger_rules_sha = doc
        .get("rules")
        .map(canonical_json_sha256)
        .unwrap_or_default();
    let receipt_core = json!({
        "schema_version": "1.0",
        "ledger_sha256": ledger_rules_sha,
        "rules": gated_reports,
    });
    let receipt_sha = canonical_json_sha256(&receipt_core);

    let full_receipt = json!({
        "ok": true,
        "schema_version": "1.0",
        "created_at": now_utc_iso8601(),
        "ledger_path": ledger_path.display().to_string(),
        "ledger_sha256": ledger_rules_sha,
        "mutants_killed": total_killed,
        "mutants_total": total_mutants,
        "rules": gated_reports,
        "receipt_sha256": receipt_sha,
        "approval_token_path": eff_token_path.display().to_string(),
    });

    let mut receipt_bytes = serde_json::to_vec_pretty(&full_receipt).unwrap_or_default();
    receipt_bytes.push(b'\n');
    if let Err(e) = atomic_write_0600(&eff_receipt_path, &receipt_bytes) {
        return emit_cli_json_or_err(
            as_json,
            &format!("Failed to write gate receipt {}: {e}", eff_receipt_path.display()),
            "IoError",
            1,
        );
    }

    let mut rule_ir_map = Map::new();
    for gr in &gated_reports {
        if let (Some(id), Some(sha)) = (
            gr.get("rule_id").and_then(Value::as_str),
            gr.get("ir_sha256").and_then(Value::as_str),
        ) {
            rule_ir_map.insert(id.to_string(), Value::String(sha.to_string()));
        }
    }
    let token_doc = json!({
        "schema_version": "1.0",
        "receipt_sha256": receipt_sha,
        "rule_ir_sha256": Value::Object(rule_ir_map),
    });
    let mut token_bytes = serde_json::to_vec_pretty(&token_doc).unwrap_or_default();
    token_bytes.push(b'\n');
    if let Err(e) = atomic_write_0400(&eff_token_path, &token_bytes) {
        return emit_cli_json_or_err(
            as_json,
            &format!("Failed to write 0400 approval token {}: {e}", eff_token_path.display()),
            "IoError",
            1,
        );
    }

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&full_receipt).unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        println!(
            "Gate PASS: {total_killed}/{total_mutants} mutants killed | receipt={} | token={} (0400)",
            eff_receipt_path.display(),
            eff_token_path.display()
        );
    }
    ExitCode::SUCCESS
}

/// Implements `vesper rules promote` (verifies passing gate receipt & strict `0400` read-only token).
pub fn run_rules_promote(
    workspace: Option<&Path>,
    explicit_ledger: Option<&Path>,
    rule_id: &str,
    gate_receipt_opt: Option<&Path>,
    approval_token_opt: Option<&Path>,
    as_json: bool,
) -> ExitCode {
    let ledger_path = match resolve_ledger_file_for_action(workspace, explicit_ledger, false) {
        Ok(p) => p,
        Err(e) => return emit_cli_json_or_err(as_json, &e.message, e.error_type, e.exit_code),
    };
    let base_gate_dir = ledger_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("gate_receipts");
    let receipt_path = gate_receipt_opt
        .map(expand_tilde)
        .unwrap_or_else(|| base_gate_dir.join(format!("{rule_id}.receipt.json")));

    let receipt_raw = match read_bytes_nofollow(&receipt_path) {
        Ok(b) => b,
        Err(e) => {
            return emit_cli_json_or_err(
                as_json,
                &format!("Unable to read gate receipt {}: {e}", receipt_path.display()),
                "GateReceiptError",
                1,
            );
        }
    };
    let receipt_doc: Value = match serde_json::from_slice(&receipt_raw) {
        Ok(v) => v,
        Err(e) => {
            return emit_cli_json_or_err(
                as_json,
                &format!("Malformed gate receipt JSON {}: {e}", receipt_path.display()),
                "GateReceiptError",
                1,
            );
        }
    };
    if receipt_doc.get("ok").and_then(Value::as_bool) != Some(true) {
        return emit_cli_json_or_err(
            as_json,
            "Gate receipt did not pass (ok != true)",
            "GateReceiptError",
            1,
        );
    }
    let rec_receipt_sha = receipt_doc
        .get("receipt_sha256")
        .and_then(Value::as_str)
        .unwrap_or("");
    let recomputed_core = json!({
        "schema_version": receipt_doc.get("schema_version").cloned().unwrap_or(Value::Null),
        "ledger_sha256": receipt_doc.get("ledger_sha256").cloned().unwrap_or(Value::Null),
        "rules": receipt_doc.get("rules").cloned().unwrap_or(Value::Null),
    });
    if rec_receipt_sha.is_empty() || canonical_json_sha256(&recomputed_core) != rec_receipt_sha {
        return emit_cli_json_or_err(
            as_json,
            "Gate receipt cryptographic digest (receipt_sha256) mismatch",
            "GateReceiptIntegrityError",
            1,
        );
    }

    let token_path = approval_token_opt
        .map(expand_tilde)
        .or_else(|| {
            receipt_doc
                .get("approval_token_path")
                .and_then(Value::as_str)
                .map(PathBuf::from)
        })
        .unwrap_or_else(|| base_gate_dir.join(format!("{rule_id}.approval.token")));

    let tok_meta = match fs::symlink_metadata(&token_path) {
        Ok(m) => m,
        Err(e) => {
            return emit_cli_json_or_err(
                as_json,
                &format!("Approval token file not found at {}: {e}", token_path.display()),
                "ApprovalTokenError",
                1,
            );
        }
    };
    if tok_meta.file_type().is_symlink() || !tok_meta.is_file() {
        return emit_cli_json_or_err(
            as_json,
            "Approval token path must be a regular non-symlink file",
            "ApprovalTokenError",
            1,
        );
    }
    let tok_mode = tok_meta.permissions().mode() & 0o777;
    if tok_mode != 0o400 {
        return emit_cli_json_or_err(
            as_json,
            &format!(
                "Approval token file {} must have strict 0400 read-only mode (found {:04o})",
                token_path.display(),
                tok_mode
            ),
            "ApprovalTokenModeError",
            1,
        );
    }
    let tok_raw = match read_bytes_nofollow(&token_path) {
        Ok(b) => b,
        Err(e) => {
            return emit_cli_json_or_err(
                as_json,
                &format!("Unable to read approval token {}: {e}", token_path.display()),
                "ApprovalTokenError",
                1,
            );
        }
    };
    let tok_doc: Value = match serde_json::from_slice(&tok_raw) {
        Ok(v) => v,
        Err(e) => {
            return emit_cli_json_or_err(
                as_json,
                &format!("Malformed approval token JSON: {e}"),
                "ApprovalTokenError",
                1,
            );
        }
    };
    if tok_doc.get("receipt_sha256").and_then(Value::as_str) != Some(rec_receipt_sha) {
        return emit_cli_json_or_err(
            as_json,
            "Approval token receipt_sha256 does not match gate receipt",
            "ApprovalTokenMismatchError",
            1,
        );
    }

    let led_raw = match read_bytes_nofollow(&ledger_path) {
        Ok(b) => b,
        Err(e) => {
            return emit_cli_json_or_err(
                as_json,
                &format!("Unable to read ledger {}: {e}", ledger_path.display()),
                "LedgerError",
                1,
            );
        }
    };
    let mut led_doc: Value = match serde_json::from_slice(&led_raw) {
        Ok(v) => v,
        Err(e) => {
            return emit_cli_json_or_err(
                as_json,
                &format!("Malformed ledger JSON: {e}"),
                "LedgerError",
                1,
            );
        }
    };
    let Some(root_obj) = led_doc.as_object_mut() else {
        return emit_cli_json_or_err(as_json, "Ledger root must be object", "LedgerError", 1);
    };
    let Some(rules_arr) = root_obj.get_mut("rules").and_then(Value::as_array_mut) else {
        return emit_cli_json_or_err(as_json, "Ledger missing rules array", "LedgerError", 1);
    };
    let Some(rule_val) = rules_arr
        .iter_mut()
        .find(|r| r.get("rule_id").and_then(Value::as_str) == Some(rule_id))
    else {
        return emit_cli_json_or_err(
            as_json,
            &format!("Rule {rule_id:?} not found in ledger"),
            "RuleNotFoundError",
            1,
        );
    };
    let Some(rule_obj) = rule_val.as_object_mut() else {
        return emit_cli_json_or_err(as_json, "Rule entry must be object", "LedgerError", 1);
    };
    let Some(ir_val) = rule_obj.get("ir").cloned() else {
        return emit_cli_json_or_err(as_json, "Rule missing ir", "LedgerError", 1);
    };
    let actual_ir_sha = canonical_json_sha256(&ir_val);
    let kind = ir_val.get("kind").and_then(Value::as_str).unwrap_or("");
    let Some(p_obj) = ir_val.get("params").and_then(Value::as_object) else {
        return emit_cli_json_or_err(as_json, "Rule missing ir.params", "LedgerError", 1);
    };
    if inspect_rule_ir_compile(kind, p_obj).status == CompileStatusKind::InvalidRegex {
        return emit_cli_json_or_err(
            as_json,
            "Refusing to promote rule with INVALID_REGEX",
            "CompileError",
            1,
        );
    }

    let receipt_rule_ok = receipt_doc
        .get("rules")
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter()
                .find(|e| e.get("rule_id").and_then(Value::as_str) == Some(rule_id))
        })
        .is_some_and(|e| {
            e.get("ok").and_then(Value::as_bool) == Some(true)
                && e.get("ir_sha256").and_then(Value::as_str) == Some(actual_ir_sha.as_str())
        });
    if !receipt_rule_ok {
        return emit_cli_json_or_err(
            as_json,
            "Gate receipt does not contain a passing entry matching current rule ir_sha256",
            "GateReceiptMismatchError",
            1,
        );
    }
    let tok_rule_sha = tok_doc
        .get("rule_ir_sha256")
        .and_then(|m| m.get(rule_id))
        .and_then(Value::as_str);
    if tok_rule_sha != Some(actual_ir_sha.as_str()) {
        return emit_cli_json_or_err(
            as_json,
            "0400 approval token is not bound to current rule ir_sha256",
            "ApprovalTokenMismatchError",
            1,
        );
    }

    let ts = now_utc_iso8601();
    rule_obj.insert("status".to_string(), Value::String("verified".to_string()));
    rule_obj.insert("ir_sha256".to_string(), Value::String(actual_ir_sha.clone()));
    rule_obj.insert("promoted_by".to_string(), Value::String("ci_token".to_string()));
    rule_obj.insert("promoted_at".to_string(), Value::String(ts.clone()));
    rule_obj.insert(
        "evidence_sha256".to_string(),
        Value::String(rec_receipt_sha.to_string()),
    );

    let rules_snapshot = Value::Array(rules_arr.clone());
    let new_ledger_sha = canonical_json_sha256(&rules_snapshot);
    root_obj.insert("ledger_sha256".to_string(), Value::String(new_ledger_sha.clone()));

    let mut pretty = serde_json::to_vec_pretty(&led_doc).unwrap_or_default();
    pretty.push(b'\n');
    if let Err(e) = atomic_write_0600(&ledger_path, &pretty) {
        return emit_cli_json_or_err(
            as_json,
            &format!("Failed to write promoted ledger {}: {e}", ledger_path.display()),
            "IoError",
            1,
        );
    }

    let out = json!({
        "ok": true,
        "rule_id": rule_id,
        "status": "verified",
        "promoted_by": "ci_token",
        "promoted_at": ts,
        "ir_sha256": actual_ir_sha,
        "evidence_sha256": rec_receipt_sha,
        "ledger_sha256": new_ledger_sha,
        "ledger_path": ledger_path.display().to_string(),
    });
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        println!(
            "Promoted {rule_id} -> verified (ir={}, ledger_sha={})",
            &actual_ir_sha[..12],
            &new_ledger_sha[..12]
        );
    }
    ExitCode::SUCCESS
}

/// Implements `vesper rules demote --rule-id <ID>` (cleanly quarantines a verified or broken rule).
pub fn run_rules_demote(
    workspace: Option<&Path>,
    explicit_ledger: Option<&Path>,
    rule_id: &str,
    target_status: &str,
    reason: Option<&str>,
    as_json: bool,
) -> ExitCode {
    if !matches!(target_status, "demoted" | "disabled" | "pending") {
        return emit_cli_json_or_err(
            as_json,
            "--status for 'vesper rules demote' must be 'demoted', 'disabled', or 'pending'",
            "ArgumentError",
            2,
        );
    }
    let ledger_path = match resolve_ledger_file_for_action(workspace, explicit_ledger, false) {
        Ok(p) => p,
        Err(e) => return emit_cli_json_or_err(as_json, &e.message, e.error_type, e.exit_code),
    };
    let led_raw = match read_bytes_nofollow(&ledger_path) {
        Ok(b) => b,
        Err(e) => {
            return emit_cli_json_or_err(
                as_json,
                &format!("Unable to read ledger {}: {e}", ledger_path.display()),
                "LedgerNotFoundError",
                1,
            );
        }
    };
    let mut led_doc: Value = match serde_json::from_slice(&led_raw) {
        Ok(v) => v,
        Err(e) => {
            return emit_cli_json_or_err(
                as_json,
                &format!("Malformed ledger JSON: {e}"),
                "LedgerError",
                1,
            );
        }
    };
    let Some(root_obj) = led_doc.as_object_mut() else {
        return emit_cli_json_or_err(as_json, "Ledger root must be object", "LedgerError", 1);
    };
    let Some(rules_arr) = root_obj.get_mut("rules").and_then(Value::as_array_mut) else {
        return emit_cli_json_or_err(as_json, "Ledger missing rules array", "LedgerError", 1);
    };
    let Some(rule_val) = rules_arr
        .iter_mut()
        .find(|r| r.get("rule_id").and_then(Value::as_str) == Some(rule_id))
    else {
        return emit_cli_json_or_err(
            as_json,
            &format!("Rule {rule_id:?} not found in ledger {}", ledger_path.display()),
            "RuleNotFoundError",
            1,
        );
    };
    let Some(rule_obj) = rule_val.as_object_mut() else {
        return emit_cli_json_or_err(as_json, "Rule entry must be object", "LedgerError", 1);
    };

    let prev_status = rule_obj
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_string();
    let ts = now_utc_iso8601();
    rule_obj.insert("status".to_string(), Value::String(target_status.to_string()));
    rule_obj.insert("demoted_by".to_string(), Value::String("tty".to_string()));
    rule_obj.insert("demoted_at".to_string(), Value::String(ts.clone()));
    if let Some(rsn) = reason {
        rule_obj.insert("demote_reason".to_string(), Value::String(rsn.to_string()));
    }

    let rules_snapshot = Value::Array(rules_arr.clone());
    let new_ledger_sha = canonical_json_sha256(&rules_snapshot);
    if root_obj.contains_key("ledger_sha256") {
        root_obj.insert("ledger_sha256".to_string(), Value::String(new_ledger_sha.clone()));
    }

    let mut pretty = serde_json::to_vec_pretty(&led_doc).unwrap_or_default();
    pretty.push(b'\n');
    if let Err(e) = atomic_write_0600(&ledger_path, &pretty) {
        return emit_cli_json_or_err(
            as_json,
            &format!("Failed to write ledger {}: {e}", ledger_path.display()),
            "IoError",
            1,
        );
    }

    let out = json!({
        "ok": true,
        "rule_id": rule_id,
        "previous_status": prev_status,
        "status": target_status,
        "demoted_at": ts,
        "ledger_sha256": new_ledger_sha,
        "ledger_path": ledger_path.display().to_string(),
    });
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        println!("Demoted {rule_id}: {prev_status} -> {target_status}");
    }
    ExitCode::SUCCESS
}

/// Implements `vesper rules show <rule_id>`.
pub fn run_rules_show(
    workspace: Option<&Path>,
    explicit_ledger: Option<&Path>,
    rule_id: &str,
    as_json: bool,
) -> ExitCode {
    let ledger_path = match resolve_ledger_file_for_action(workspace, explicit_ledger, false) {
        Ok(p) => p,
        Err(e) => return emit_cli_json_or_err(as_json, &e.message, e.error_type, e.exit_code),
    };
    let led_raw = match read_bytes_nofollow(&ledger_path) {
        Ok(b) => b,
        Err(e) => {
            return emit_cli_json_or_err(
                as_json,
                &format!("Unable to read ledger {}: {e}", ledger_path.display()),
                "LedgerNotFoundError",
                1,
            );
        }
    };
    let led_doc: Value = match serde_json::from_slice(&led_raw) {
        Ok(v) => v,
        Err(e) => {
            return emit_cli_json_or_err(
                as_json,
                &format!("Malformed ledger JSON: {e}"),
                "LedgerError",
                1,
            );
        }
    };
    let Some(rule_val) = led_doc
        .get("rules")
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter()
                .find(|r| r.get("rule_id").and_then(Value::as_str) == Some(rule_id))
        })
    else {
        return emit_cli_json_or_err(
            as_json,
            &format!("Rule {rule_id:?} not found in {}", ledger_path.display()),
            "RuleNotFoundError",
            1,
        );
    };

    let (kind, comp_status) = if let Some(ir_obj) = rule_val.get("ir").and_then(Value::as_object) {
        let k = ir_obj.get("kind").and_then(Value::as_str).unwrap_or("unknown");
        let cs = ir_obj
            .get("params")
            .and_then(Value::as_object)
            .map(|p| inspect_rule_ir_compile(k, p).status.as_list_str())
            .unwrap_or("INVALID_REGEX");
        (k, cs)
    } else {
        ("prose", "OK")
    };

    let out = json!({
        "ok": true,
        "rule_id": rule_id,
        "status": rule_val.get("status").and_then(Value::as_str).unwrap_or("prose"),
        "kind": kind,
        "compile_status": comp_status,
        "rule": rule_val,
    });
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        println!(
            "{} [{}] kind={} compile_status={} ir={}",
            rule_id,
            out["status"].as_str().unwrap_or(""),
            kind,
            comp_status,
            rule_val.get("ir_sha256").and_then(Value::as_str).unwrap_or("none")
        );
    }
    ExitCode::SUCCESS
}
