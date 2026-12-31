//! Core `PolicyIR`, 3x4 prompt-budget ratchet cell evaluator, and Cache-Aware Honest Ledger math.

use serde::{Deserialize, Serialize};

/// Uncached input token weight (`1.0x`).
pub const UNCACHED_TOKEN_WEIGHT: f64 = 1.0;
/// Prompt-cache read token discount weight (`0.10x`, matching 90% provider cache-read discount).
pub const CACHE_READ_DISCOUNT_WEIGHT: f64 = 0.10;
/// Retry penalty window in milliseconds (`60s`).
pub const RETRY_PENALTY_WINDOW_MS: i64 = 60_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeclarativeRuleKind {
    ForbidPath,
    ForbidCommandPattern,
    RequireFileExists,
    MaxFileBytes,
    ForbidRegexInFiles,
    RequireJsonKeys,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyIR {
    pub schema_version: String,
    pub rule_id: String,
    pub kind: DeclarativeRuleKind,
    pub params: serde_json::Value,
    pub ir_sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RatchetVerdict {
    AllowNoop,
    AllowUnderBudget,
    AllowShrink,
    AllowFlatOptIn,
    DenyBudgetExceeded,
    DenyRatchetGrowth,
    DenyRatchetFlatAtBudget,
    DenyRatchetFlatOverBudget,
}

/// Evaluates a single cell of VesperOS's 3x4 prompt-budget ratchet truth table.
pub fn evaluate_ratchet_cell(
    old_bytes: usize,
    new_bytes: usize,
    budget: usize,
    same_content: bool,
    allow_flat_rewrite: bool,
) -> (bool, RatchetVerdict) {
    if same_content {
        return (true, RatchetVerdict::AllowNoop);
    }
    if new_bytes < old_bytes {
        return (true, RatchetVerdict::AllowShrink);
    }
    if new_bytes > old_bytes {
        if old_bytes < budget && new_bytes <= budget {
            return (true, RatchetVerdict::AllowUnderBudget);
        }
        if old_bytes < budget {
            return (false, RatchetVerdict::DenyBudgetExceeded);
        }
        return (false, RatchetVerdict::DenyRatchetGrowth);
    }
    if old_bytes < budget {
        return (true, RatchetVerdict::AllowUnderBudget);
    }
    if old_bytes == budget {
        if allow_flat_rewrite {
            return (true, RatchetVerdict::AllowFlatOptIn);
        }
        return (false, RatchetVerdict::DenyRatchetFlatAtBudget);
    }
    (false, RatchetVerdict::DenyRatchetFlatOverBudget)
}

/// Estimates LLM tokens from raw byte slices (`~4.0` bytes/tok for ASCII, `~2.2` bytes/tok for non-ASCII).
pub fn estimate_tokens_from_bytes(raw: &[u8]) -> i64 {
    if raw.is_empty() {
        return 0;
    }
    let ascii = raw.iter().filter(|&&b| b < 128).count();
    let non_ascii = raw.len().saturating_sub(ascii);
    let est = (ascii as f64) / 4.0 + (non_ascii as f64) / 2.2;
    (est.round() as i64).max(1)
}

/// Cache-aware honest savings ledger breakdown:
/// `1.0x` uncached tokens + `0.10x` cache-read discounted tokens - recall spend - 60s retry penalty.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetSavedBreakdown {
    pub uncached_saved_tokens: i64,
    pub cached_read_saved_tokens: i64,
    pub gross_raw_saved_tokens: i64,
    pub cache_adjusted_saved_tokens: i64,
    pub recall_spent_tokens: i64,
    pub retry_penalty_tokens: i64,
    pub net_honest_tokens: i64,
}

impl NetSavedBreakdown {
    pub fn compute(
        uncached_saved_tokens: i64,
        cached_read_saved_tokens: i64,
        recall_spent_tokens: i64,
        retry_penalty_tokens: i64,
    ) -> Self {
        let gross_raw_saved_tokens = uncached_saved_tokens.saturating_add(cached_read_saved_tokens);
        let weighted_tenths = 10 * i128::from(uncached_saved_tokens)
            + i128::from(cached_read_saved_tokens);
        // Round half away from zero without floating-point precision loss.
        let adjusted = (weighted_tenths + 5 * weighted_tenths.signum()) / 10;
        let net = adjusted - i128::from(recall_spent_tokens) - i128::from(retry_penalty_tokens);
        let clamp = |tokens: i128| tokens.clamp(i64::MIN.into(), i64::MAX.into()) as i64;
        let cache_adjusted_saved_tokens = clamp(adjusted);
        let net_honest_tokens = clamp(net);
        Self {
            uncached_saved_tokens,
            cached_read_saved_tokens,
            gross_raw_saved_tokens,
            cache_adjusted_saved_tokens,
            recall_spent_tokens,
            retry_penalty_tokens,
            net_honest_tokens,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn net_saved_breakdown_applies_10_percent_cache_discount_and_penalties() {
        // 2,000 uncached (1.0x = 2,000) + 10,000 cached-read (0.10x = 1,000) -> 3,000 adjusted
        // minus 400 recall spend minus 350 retry-within-60s penalty = 2,250 net honest tokens.
        let b = NetSavedBreakdown::compute(2_000, 10_000, 400, 350);
        assert_eq!(b.gross_raw_saved_tokens, 12_000);
        assert_eq!(b.cache_adjusted_saved_tokens, 3_000);
        assert_eq!(b.net_honest_tokens, 2_250);

        // Over-eager folding where recall + 60s retry exceeds savings reports negative net honestly.
        let loss = NetSavedBreakdown::compute(0, 5_000, 400, 300);
        assert_eq!(loss.cache_adjusted_saved_tokens, 500);
        assert_eq!(loss.net_honest_tokens, -200);
    }

    #[test]
    fn ratchet_3x4_truth_table_locks_flat_over_budget() {
        assert_eq!(
            evaluate_ratchet_cell(3000, 4096, 4096, false, false),
            (true, RatchetVerdict::AllowUnderBudget)
        );
        assert_eq!(
            evaluate_ratchet_cell(4096, 4096, 4096, false, false),
            (false, RatchetVerdict::DenyRatchetFlatAtBudget)
        );
        assert_eq!(
            evaluate_ratchet_cell(4096, 4096, 4096, false, true),
            (true, RatchetVerdict::AllowFlatOptIn)
        );
        // Even with allow_flat_rewrite=true, O > B flat rewrite is strictly denied.
        assert_eq!(
            evaluate_ratchet_cell(5000, 5000, 4096, false, true),
            (false, RatchetVerdict::DenyRatchetFlatOverBudget)
        );
    }
}
