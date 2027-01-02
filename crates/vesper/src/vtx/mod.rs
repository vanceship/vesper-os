//! Layer 2.5 `VTX` (`Bounded-Capability Speculative Effect Transaction`) Engine.
//!
//! Combines four orthogonal runtime guarantees:
//!   1. `Cap`: Ephemeral macOS XNU Seatbelt capability envelope (`macos_seatbelt`) with zero
//!      workspace dotfiles, or honest cross-OS transactional post-execution gate (`portable_tx_gate`).
//!   2. `Delta`: `L0` read-only execution with no undo staging on disk (`0 B`) and `L1` `.gitignore`-skipping
//!      APFS `clonefile(2)` Copy-on-Write staging pruned to `O(|Delta|)` (`DAR = 1.0x`).
//!   3. `MVCC / Lineage`: Blast-radius auto-breaker (`exit 70`), `19+1` MVCC concurrent human-edit
//!      protection (`UNDONE_PARTIAL_MVCC`), conflict diff disclosure, `--verify-cmd` gate (`exit 76`),
//!      and transitive `--depends-on` lineage invalidation (`exit 75`).
//!   4. `CausalEvidence`: `O(1)`-memory streaming unified CAS capture (`blobs/sha256/<2hex>/<64hex>`)
//!      with two-priority mid-log fault/warning anchor queues and `< 2 ms` verified recall.

pub mod cas_fold;
pub mod sbpl;
pub mod tx_engine;

use std::env;
use std::path::Path;

/// Returns the active VTX capability backend honestly (`"macos_seatbelt"` vs `"portable_tx_gate"`).
pub fn active_vtx_cap_backend() -> &'static str {
    if env::var("VESPER_VTX_FORCE_PORTABLE")
        .ok()
        .is_some_and(|v| v.trim() == "1" || v.trim().eq_ignore_ascii_case("true"))
    {
        return "portable_tx_gate";
    }
    #[cfg(target_os = "macos")]
    {
        if Path::new("/usr/bin/sandbox-exec").is_file() {
            return "macos_seatbelt";
        }
    }
    "portable_tx_gate"
}
