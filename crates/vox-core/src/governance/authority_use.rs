//! Authority-use dependency fencing for later cut consumers. FP-2 exposes this
//! contract without activating it or changing any existing authorization digest.

use super::authority_cut::{Purpose, VerifiedAuthority};
use crate::error::{Error, Result};
use crate::hash::{sha256_concat, Digest32};
use crate::log::history::ConsistentPrefix;

/// Exact consistent-branch comparison; numeric position alone never establishes this.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Relation {
    /// Same exact boundaries; creator preference may decide selection.
    Equal,
    /// The first cut dominates the second on independently proven consistent branches.
    Dominates,
    /// The second cut dominates the first on independently proven consistent branches.
    Dominated,
    /// Incomparable coordinates/issuer sets or missing branch proof: do not splice.
    Incomparable,
    /// Same-position incompatible original branch assertions.
    Conflict,
}

/// Compare complete admitted boundaries with original consistency-verifier receipts.
pub fn compare(
    first: &VerifiedAuthority,
    second: &VerifiedAuthority,
    proofs: &[ConsistentPrefix],
) -> Relation {
    let a = first.statement();
    let b = second.statement();
    if a.room != b.room || a.epoch != b.epoch || a.boundaries.len() != b.boundaries.len() {
        return Relation::Incomparable;
    }
    let mut ahead = false;
    let mut behind = false;
    for (a, b) in a.boundaries.iter().zip(&b.boundaries) {
        if a.head.binding != b.head.binding {
            return Relation::Incomparable;
        }
        if a.head.root.leaves == b.head.root.leaves {
            if a != b {
                return Relation::Conflict;
            }
            continue;
        }
        let (small, large) = if a.head.root.leaves < b.head.root.leaves {
            (a, b)
        } else {
            (b, a)
        };
        if !proofs.iter().any(|p| {
            p.binding() == large.head.binding
                && p.head_id() == large.head.id()
                && p.root() == large.head.root
                && p.prefix() == small.head.root
        }) {
            return Relation::Incomparable;
        }
        ahead |= a.head.root.leaves > b.head.root.leaves;
        behind |= a.head.root.leaves < b.head.root.leaves;
    }
    match (ahead, behind) {
        (false, false) => Relation::Equal,
        (true, false) => Relation::Dominates,
        (false, true) => Relation::Dominated,
        (true, true) => Relation::Incomparable,
    }
}

/// Select one compatible stronger cut. Never combine incomparable cuts' facts.
pub fn prefer<'a>(
    first: &'a VerifiedAuthority,
    second: &'a VerifiedAuthority,
    proofs: &[ConsistentPrefix],
) -> Option<&'a VerifiedAuthority> {
    match compare(first, second, proofs) {
        Relation::Dominates => Some(first),
        Relation::Dominated => Some(second),
        Relation::Equal => Some(
            if second.statement().purpose == Purpose::CreatorBase
                && first.statement().purpose != Purpose::CreatorBase
            {
                second
            } else {
                first
            },
        ),
        Relation::Incomparable | Relation::Conflict => None,
    }
}

/// Current independent authority lineage for queued consumers. The token stays stable
/// over compatible refreshes, and changes on loss/conflict/reanchor. This does not grant rights.
#[derive(Default)]
pub struct AuthorityUse {
    current: Option<VerifiedAuthority>,
    token: Option<Digest32>,
    generation: u64,
}
impl AuthorityUse {
    /// No adopted basis contributes no bytes: existing authorization digests remain identical.
    pub fn token(&self) -> Option<Digest32> {
        self.token
    }
    /// Current admitted basis, absent after loss/conflict until independent reanchoring.
    pub fn current(&self) -> Option<&VerifiedAuthority> {
        self.current.as_ref()
    }
    /// Independently reanchor; stale work cannot revive even if the same signer returns.
    pub fn reanchor(&mut self, authority: VerifiedAuthority) -> Result<()> {
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or(Error::SizeLimitExceeded("authority-use generation"))?;
        self.token = Some(sha256_concat(&[
            b"vox/authority-use/v1",
            &self.generation.to_be_bytes(),
            &authority.basis(),
        ]));
        self.current = Some(authority);
        Ok(())
    }
    /// Compatible same-lineage refresh changes no queued-work token. A downgrade,
    /// incomparable cut or conflict requires independent evidence/reanchoring instead.
    pub fn refresh(
        &mut self,
        authority: VerifiedAuthority,
        proofs: &[ConsistentPrefix],
    ) -> Result<bool> {
        let Some(current) = &self.current else {
            return Ok(false);
        };
        match compare(&authority, current, proofs) {
            Relation::Dominates | Relation::Equal => {
                self.current = Some(authority);
                Ok(true)
            }
            Relation::Conflict => {
                self.lose()?;
                Ok(false)
            }
            _ => Ok(false),
        }
    }
    /// Immediately fence all dependent work; leave independently owned sender state alone.
    pub fn lose(&mut self) -> Result<()> {
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or(Error::SizeLimitExceeded("authority-use generation"))?;
        if let Some(old) = self.token {
            self.token = Some(sha256_concat(&[
                b"vox/authority-loss/v1",
                &old,
                &self.generation.to_be_bytes(),
            ]));
        }
        self.current = None;
        Ok(())
    }
    /// Recheck just before a consumer's physical write/commit/install. No active basis means
    /// a captured token cannot authorize any use, including immediately after signer loss.
    pub fn permits(&self, captured: Digest32) -> bool {
        self.current.is_some() && self.token == Some(captured)
    }
}
