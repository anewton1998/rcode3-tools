//! Stale-result sweep shared by `nro-dequeue`'s drain-edge purge and the
//! `geofeed-purge` binary.
//!
//! A stored `rdap_results` row is **stale** when the NRO delegation table no
//! longer vouches for it: no `nro_ip_networks` row both *contains* the
//! result's address and carries the *same registry* (see
//! [`db::results::count_stale_results`] for the predicate). The registry arm
//! is what catches a network re-delegated to a different RIR — under
//! address-only containment the old row would survive underneath its new
//! owner's block.
//!
//! `geofeed_entries` are never selected directly: they hang off their
//! `rdap_results` row via `ON DELETE CASCADE`, so a deleted result takes its
//! advertised feed's lines with it. Deliberately *not* swept on their own
//! `prefix` — the overclaimed lines are the interesting data the `claim` /
//! `sig_claim` columns exist to surface, not staleness.
//!
//! `geofeed_errors` and `rdap_errors` rows are swept in the same pass but
//! on their *own* staleness predicate — the same "no same-registry
//! delegation contains the address" rule, evaluated against the error's
//! `rdap_result_address` instead of a result row (they have no FK to
//! cascade from: a geofeed fetch failure or an RDAP-query failure records
//! an error without ever storing a result). The error sweeps run even when
//! the registry's result set holds nothing stale, so orphaned failure
//! errors are retired too.
//!
//! Like [`crate::nro_store::sweep`], the sweep is modelled as an *outcome*
//! rather than a bare count, so "deleted nothing" and "refused to delete"
//! never look alike. Four guards stand between a bad delegation-table state
//! and a mass delete:
//!
//! - [`SweepSkipReason::LockHeld`] — another purge already holds the advisory
//!   lock and is deleting the same doomed set; the sweep stands down instead
//!   of waiting on it.
//! - [`SweepSkipReason::NoDelegations`] — `nro_ip_networks` is empty
//!   entirely, so every stored result would read as stale.
//! - [`SweepSkipReason::RegistryNotDelegated`] — the registry has no
//!   delegation rows at all: a partial load (a registry missing from the
//!   snapshot) would delete that registry's whole result set.
//! - [`SweepSkipReason::VolumeTolerance`] — the stale share of the
//!   registry's stored rows exceeds the configured tolerance, which reads
//!   as a truncated feed rather than a day of churn. The ratio folds both
//!   error tables into `rdap_results` (stale results + stale geofeed
//!   errors + stale rdap errors over the matching totals), because a
//!   fetch-failure or RDAP-query-failure error lives in a block that
//!   stores no result row and so is invisible to a results-only ratio —
//!   exactly the rows a truncated load could otherwise wipe with no
//!   signal.
//!
//! The whole per-registry sequence (guards + deletes) runs inside one
//! `REPEATABLE READ` transaction holding
//! [`db::results::try_lock_stale_purge_tx`] (opened by
//! [`db::results::begin_stale_purge_tx`]). Both halves matter, and for
//! different races:
//!
//! - The advisory lock serializes *purge-vs-purge* (a drain-edge sweep and a
//!   `geofeed-purge` run) so two of them never interleave deletes against a
//!   shared guard read.
//! - `REPEATABLE READ` pins *one snapshot* for every statement in the
//!   transaction, so the volume guard's stale/total counts and the doomed
//!   set the deletes actually remove are computed against the *same* state.
//!   Under the default `READ COMMITTED` each statement takes a fresh
//!   snapshot, and a delegation-table commit landing between the guard and
//!   the deletes (the `nro-enqueue` sweep holds a *different* advisory key
//!   and does not block us) could let the deletes remove far more than the
//!   guard approved — bypassing the very mass-retirement case the guard
//!   exists to police.
//!
//! The purge only *reads* the delegation tables, so `REPEATABLE READ`
//! cannot hit a write-write conflict there; a concurrent update to a
//! `rdap_results` row we are about to delete raises a serialization
//! failure, which surfaces as a sweep error and is counted as a skip rather
//! than corrupting anything.

use db::{Db, geofeed_errors, nro, rdap_errors, results, results::Registry};

/// Default rows deleted per batch.
pub const DEFAULT_BATCH_SIZE: u64 = 5_000;

/// Default upper bound on the share of a registry's stored results one sweep
/// may delete, as a fraction. Mirrors
/// [`crate::nro_store::MAX_STALE_DELETION_RATIO`]: a larger share means a
/// truncated or partial delegation load, and the sweep stands down instead.
pub const DEFAULT_MAX_DELETE_RATIO: f64 = 0.05;

/// Tunables for one [`sweep_registries`] pass.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SweepConfig {
    /// Result rows deleted per statement; the sweep loops until a pass
    /// deletes none. This bounds each *statement's* work (and the doomed-set
    /// size it locks), not the transaction's: the whole per-registry sweep
    /// still runs in one transaction holding the purge lock, so a large
    /// backlog keeps that transaction — and a pooled connection — open for
    /// the duration of the pass.
    pub batch_size: u64,
    /// Largest share of a registry's stored results the sweep may delete in
    /// one pass (`0.0..=1.0`). At `0.0` no deletion is tolerated at all —
    /// the sweep skips whenever any row is stale; at `1.0` the guard cannot
    /// trip.
    pub max_delete_ratio: f64,
    /// Report what would be deleted without deleting anything.
    pub dry_run: bool,
}

impl Default for SweepConfig {
    fn default() -> Self {
        Self {
            batch_size: DEFAULT_BATCH_SIZE,
            max_delete_ratio: DEFAULT_MAX_DELETE_RATIO,
            dry_run: false,
        }
    }
}

/// Why the sweep stood down for a registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SweepSkipReason {
    /// Another purge holds the advisory lock, so it is already deleting this
    /// same doomed set. Standing down rather than waiting keeps the sweep from
    /// parking an uninterruptible lock wait (see
    /// [`db::results::try_lock_stale_purge_tx`]).
    LockHeld,
    /// `nro_ip_networks` holds no rows at all, so every stored result would
    /// read as stale — the delegation load never ran (or failed wholesale).
    NoDelegations,
    /// This registry has no delegation rows, so the sweep would delete every
    /// result it ever stored. Reads as a snapshot missing this RIR, not as
    /// churn.
    RegistryNotDelegated,
    /// More than the configured tolerance of this registry's stored results
    /// went stale at once — a truncated feed rather than a day of churn.
    VolumeTolerance,
}

impl SweepSkipReason {
    /// A stable snake_case token for the `task_runs` detail JSON.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LockHeld => "lock_held",
            Self::NoDelegations => "no_delegations",
            Self::RegistryNotDelegated => "registry_not_delegated",
            Self::VolumeTolerance => "volume_tolerance",
        }
    }
}

/// What the sweep did (or refused to do) for one registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SweepOutcome {
    /// Stale results were deleted (or, under `dry_run`, would be).
    /// `entries_cascaded` counts the `geofeed_entries` rows removed by
    /// cascade with those results; `geofeed_errors_deleted` and
    /// `rdap_errors_deleted` count the two error tables' rows removed by
    /// the same sweep on their own staleness predicates.
    Executed {
        /// `rdap_results` rows deleted.
        results_deleted: u64,
        /// `geofeed_entries` rows removed by `ON DELETE CASCADE`.
        entries_cascaded: u64,
        /// `geofeed_errors` rows deleted by the mirrored staleness
        /// predicate (see [`db::geofeed_errors::delete_stale_errors_tx`]).
        ///
        /// These rows are covered by the volume-tolerance guard: the
        /// guard's stale/total ratio folds the error tables into the
        /// results table, so a truncated delegation load cannot wipe a
        /// registry's whole error set while the results-only ratio stays
        /// blind to it.
        geofeed_errors_deleted: u64,
        /// `rdap_errors` rows deleted by the mirrored staleness predicate
        /// (see [`db::rdap_errors::delete_stale_errors_tx`]). Covered by
        /// the volume-tolerance guard for the same reason as the geofeed
        /// errors: an RDAP-query failure stores no result row, so a
        /// results-only ratio cannot see it.
        rdap_errors_deleted: u64,
    },
    /// The sweep stood down; [`SweepSkipReason`] says why.
    Skipped(SweepSkipReason),
}

/// One registry's [`SweepOutcome`], tagged with the registry it belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegistrySweep {
    /// The registry this sweep covered.
    pub registry: Registry,
    /// What it did (or refused to do).
    pub outcome: SweepOutcome,
}

/// The result of a whole [`sweep_registries`] pass: one [`RegistrySweep`]
/// per requested registry, in request order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SweepReport {
    /// Per-registry outcomes, in the order the registries were swept.
    pub sweeps: Vec<RegistrySweep>,
}

impl SweepReport {
    /// Total `rdap_results` rows deleted (or, under `dry_run`, that would
    /// have been) across every executed sweep.
    pub fn results_deleted(&self) -> u64 {
        self.sweeps.iter().fold(0, |acc, s| match s.outcome {
            SweepOutcome::Executed {
                results_deleted, ..
            } => acc + results_deleted,
            SweepOutcome::Skipped(_) => acc,
        })
    }

    /// Total `geofeed_entries` rows cascaded away with those results.
    pub fn entries_cascaded(&self) -> u64 {
        self.sweeps.iter().fold(0, |acc, s| match s.outcome {
            SweepOutcome::Executed {
                entries_cascaded, ..
            } => acc + entries_cascaded,
            SweepOutcome::Skipped(_) => acc,
        })
    }

    /// Total `geofeed_errors` rows deleted by those sweeps (on the errors'
    /// own staleness predicate, not by cascade).
    pub fn geofeed_errors_deleted(&self) -> u64 {
        self.sweeps.iter().fold(0, |acc, s| match s.outcome {
            SweepOutcome::Executed {
                geofeed_errors_deleted,
                ..
            } => acc + geofeed_errors_deleted,
            SweepOutcome::Skipped(_) => acc,
        })
    }

    /// Total `rdap_errors` rows deleted by those sweeps (on the errors'
    /// own staleness predicate, not by cascade).
    pub fn rdap_errors_deleted(&self) -> u64 {
        self.sweeps.iter().fold(0, |acc, s| match s.outcome {
            SweepOutcome::Executed {
                rdap_errors_deleted,
                ..
            } => acc + rdap_errors_deleted,
            SweepOutcome::Skipped(_) => acc,
        })
    }

    /// How many registries the sweep stood down on, and why — the skip
    /// reasons as `registry -> token` pairs for the detail JSON.
    fn skipped_map(&self) -> serde_json::Map<String, serde_json::Value> {
        self.sweeps
            .iter()
            .filter_map(|s| match s.outcome {
                SweepOutcome::Skipped(reason) => Some((
                    s.registry.to_string(),
                    serde_json::Value::String(reason.as_str().to_string()),
                )),
                SweepOutcome::Executed { .. } => None,
            })
            .collect()
    }

    /// Render the pass as the `task_runs` detail JSON: the run's
    /// configuration, the aggregate counts, and the per-registry skip
    /// reasons (absent when nothing skipped).
    pub fn to_detail_json(&self, config: &SweepConfig) -> serde_json::Value {
        serde_json::json!({
            "dry_run": config.dry_run,
            "batch_size": config.batch_size,
            "max_delete_ratio": config.max_delete_ratio,
            "registries": self
                .sweeps
                .iter()
                .map(|s| s.registry.to_string())
                .collect::<Vec<_>>(),
            "results_deleted": self.results_deleted(),
            "entries_cascaded": self.entries_cascaded(),
            "geofeed_errors_deleted": self.geofeed_errors_deleted(),
            "rdap_errors_deleted": self.rdap_errors_deleted(),
            "skipped": self.skipped_map(),
        })
    }
}

/// Sweep each of `registries` for stale results, in order.
///
/// The global [`SweepSkipReason::NoDelegations`] check runs once up front
/// (an empty delegation table skips every registry without per-registry
/// queries); the per-registry guards run inside each sweep's transaction.
///
/// # Errors
///
/// Returns [`db::DbError::Sql`] if any count, lock, or delete fails. A
/// guard-triggered skip is a reported outcome, not an error.
pub async fn sweep_registries(
    db: &Db,
    registries: &[Registry],
    config: &SweepConfig,
) -> db::Result<SweepReport> {
    if nro::count_ip_networks(db).await? == 0 {
        return Ok(SweepReport {
            sweeps: registries
                .iter()
                .map(|&registry| RegistrySweep {
                    registry,
                    outcome: SweepOutcome::Skipped(SweepSkipReason::NoDelegations),
                })
                .collect(),
        });
    }
    let mut sweeps = Vec::with_capacity(registries.len());
    for &registry in registries {
        sweeps.push(sweep_one(db, registry, config).await?);
    }
    Ok(SweepReport { sweeps })
}

/// Sweep one registry: open the purge transaction (a `REPEATABLE READ`
/// snapshot holding the purge lock — see
/// [`db::results::begin_stale_purge_tx`]), run the guards against that
/// snapshot, then delete in batches (or count them, under `dry_run`) and
/// commit.
async fn sweep_one(db: &Db, registry: Registry, config: &SweepConfig) -> db::Result<RegistrySweep> {
    // The lock and the isolation level are both load-bearing, and bundling
    // them means neither can be forgotten: the lock serializes purge-vs-
    // purge, the snapshot makes the guard counts and the doomed sets agree.
    let Some(mut tx) = results::begin_stale_purge_tx(db).await? else {
        return Ok(RegistrySweep {
            registry,
            outcome: SweepOutcome::Skipped(SweepSkipReason::LockHeld),
        });
    };

    let delegated = nro::count_ip_networks_for_registry_tx(&mut tx, registry).await?;
    if delegated == 0 {
        tx.rollback().await?;
        return Ok(RegistrySweep {
            registry,
            outcome: SweepOutcome::Skipped(SweepSkipReason::RegistryNotDelegated),
        });
    }

    let stale = results::count_stale_results_tx(&mut tx, registry).await?;
    let total = results::count_results_for_registry_tx(&mut tx, registry).await?;
    // The guard weighs both error tables alongside the results table so a
    // fetch-failure or RDAP-query-failure error is not invisible to it:
    // such an error lives in a block that stores no result row, so a
    // results-only ratio cannot see it going stale. Folding all three
    // tables into one combined stale-share keeps the guard's purpose — "a
    // large share means a truncated feed, not a day of churn" — honest
    // for the rows the results table alone would hide.
    //
    // The protection is *proportional*, not per-table: the guard trips when
    // the error tables are a material share of the registry's combined
    // rows. A small error table that is entirely stale can be diluted by a
    // large fresh-results denominator and still be swept. That is
    // deliberate — a per-table share check was considered and rejected:
    // these error tables are small and high-variance (only failures land
    // there), so 2 stale of 10 would read as 20% and block the whole
    // sweep on ordinary churn. The combined ratio is the stable shape.
    let stale_geofeed_errors = geofeed_errors::count_stale_errors_tx(&mut tx, registry).await?;
    let total_geofeed_errors = geofeed_errors::count_for_registry_tx(&mut tx, registry).await?;
    let stale_rdap_errors = rdap_errors::count_stale_errors_tx(&mut tx, registry).await?;
    let total_rdap_errors = rdap_errors::count_for_registry_tx(&mut tx, registry).await?;
    if volume_exceeds_tolerance(
        stale + stale_geofeed_errors + stale_rdap_errors,
        total + total_geofeed_errors + total_rdap_errors,
        config.max_delete_ratio,
    ) {
        tx.rollback().await?;
        return Ok(RegistrySweep {
            registry,
            outcome: SweepOutcome::Skipped(SweepSkipReason::VolumeTolerance),
        });
    }

    if config.dry_run {
        let entries = results::count_stale_entries_tx(&mut tx, registry).await?;
        tx.rollback().await?;
        return Ok(RegistrySweep {
            registry,
            outcome: SweepOutcome::Executed {
                results_deleted: stale,
                entries_cascaded: entries,
                geofeed_errors_deleted: stale_geofeed_errors,
                rdap_errors_deleted: stale_rdap_errors,
            },
        });
    }

    let mut deleted = 0u64;
    let mut cascaded = 0u64;
    loop {
        let (d, c) = results::delete_stale_results_tx(&mut tx, registry, config.batch_size).await?;
        deleted += d;
        cascaded += c;
        if d == 0 {
            break;
        }
    }
    // Error rows are swept on their own staleness predicate, not by
    // cascade: a fetch-failure or RDAP-query-failure error has no result
    // row to hang off, so it must be retired even when the registry's
    // result set held nothing stale. This is why the old `stale == 0`
    // early return is gone — it would have skipped those orphans.
    let mut geofeed_errors_deleted = 0u64;
    loop {
        let e =
            geofeed_errors::delete_stale_errors_tx(&mut tx, registry, config.batch_size).await?;
        geofeed_errors_deleted += e;
        if e == 0 {
            break;
        }
    }
    let mut rdap_errors_deleted = 0u64;
    loop {
        let e = rdap_errors::delete_stale_errors_tx(&mut tx, registry, config.batch_size).await?;
        rdap_errors_deleted += e;
        if e == 0 {
            break;
        }
    }
    tx.commit().await?;
    Ok(RegistrySweep {
        registry,
        outcome: SweepOutcome::Executed {
            results_deleted: deleted,
            entries_cascaded: cascaded,
            geofeed_errors_deleted,
            rdap_errors_deleted,
        },
    })
}

/// Whether deleting `stale` of `total` stored rows would exceed `max_ratio`.
///
/// Strictly greater-than, so a share exactly equal to the tolerance passes.
/// At `max_ratio = 0.0` any stale row trips the guard (no deletion
/// tolerated); `total = 0` forces `stale = 0`, so the guard cannot
/// divide-by-zero.
///
/// A `NaN` ratio would make every comparison false and silently *disable*
/// the guard. The CLI parsers reject it, but the fields are `pub`, so a
/// library caller could still set one — caught here in debug builds.
fn volume_exceeds_tolerance(stale: u64, total: u64, max_ratio: f64) -> bool {
    debug_assert!(
        max_ratio.is_finite(),
        "max_delete_ratio must be finite; NaN silently disables the volume guard"
    );
    (stale as f64) > max_ratio * (total as f64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn executed(
        results_deleted: u64,
        entries_cascaded: u64,
        geofeed_errors_deleted: u64,
        rdap_errors_deleted: u64,
    ) -> SweepOutcome {
        SweepOutcome::Executed {
            results_deleted,
            entries_cascaded,
            geofeed_errors_deleted,
            rdap_errors_deleted,
        }
    }

    fn report(sweeps: &[RegistrySweep]) -> SweepReport {
        SweepReport {
            sweeps: sweeps.to_vec(),
        }
    }

    #[test]
    fn default_config_uses_the_documented_constants() {
        // GIVEN the default sweep config
        let config = SweepConfig::default();
        // THEN it carries the module constants and is not a dry run
        assert_eq!(config.batch_size, DEFAULT_BATCH_SIZE);
        assert_eq!(config.max_delete_ratio, DEFAULT_MAX_DELETE_RATIO);
        assert!(!config.dry_run);
    }

    #[test]
    fn skip_reason_tokens_are_stable_snake_case() {
        // GIVEN each skip reason
        // THEN its detail-JSON token is the documented snake_case string
        assert_eq!(SweepSkipReason::LockHeld.as_str(), "lock_held");
        assert_eq!(SweepSkipReason::NoDelegations.as_str(), "no_delegations");
        assert_eq!(
            SweepSkipReason::RegistryNotDelegated.as_str(),
            "registry_not_delegated"
        );
        assert_eq!(
            SweepSkipReason::VolumeTolerance.as_str(),
            "volume_tolerance"
        );
    }

    #[test]
    fn zero_tolerance_trips_on_any_stale_row() {
        // GIVEN a tolerance of nothing
        // THEN a single stale row trips the guard, and none does not
        assert!(volume_exceeds_tolerance(1, 100, 0.0));
        assert!(!volume_exceeds_tolerance(0, 100, 0.0));
    }

    #[test]
    fn a_share_exactly_at_tolerance_passes() {
        // GIVEN a stale share exactly equal to the tolerance
        // THEN the guard does not trip (it is strictly greater-than)
        assert!(!volume_exceeds_tolerance(5, 100, 0.05));
        // AND one row more does
        assert!(volume_exceeds_tolerance(6, 100, 0.05));
    }

    #[test]
    fn full_tolerance_never_trips() {
        // GIVEN a tolerance of everything
        // THEN even an all-stale registry passes
        assert!(!volume_exceeds_tolerance(10_000, 10_000, 1.0));
    }

    #[test]
    fn an_empty_registry_cannot_trip_the_guard() {
        // GIVEN no stored rows at all (total = 0 forces stale = 0)
        // THEN no tolerance value divides by zero or trips
        for ratio in [0.0, 0.05, 1.0] {
            assert!(!volume_exceeds_tolerance(0, 0, ratio));
        }
    }

    #[test]
    fn report_totals_sum_only_executed_sweeps() {
        // GIVEN a report mixing executed and skipped registries
        let r = report(&[
            RegistrySweep {
                registry: Registry::Arin,
                outcome: executed(7, 21, 3, 5),
            },
            RegistrySweep {
                registry: Registry::Apnic,
                outcome: SweepOutcome::Skipped(SweepSkipReason::VolumeTolerance),
            },
            RegistrySweep {
                registry: Registry::Ripencc,
                outcome: executed(4, 0, 1, 2),
            },
        ]);
        // THEN the totals ignore the skipped registry
        assert_eq!(r.results_deleted(), 11);
        assert_eq!(r.entries_cascaded(), 21);
        assert_eq!(r.geofeed_errors_deleted(), 4);
        assert_eq!(r.rdap_errors_deleted(), 7);
    }

    #[test]
    fn an_empty_report_totals_zero() {
        // GIVEN nothing was swept
        let r = report(&[]);
        // THEN all totals are zero
        assert_eq!(r.results_deleted(), 0);
        assert_eq!(r.entries_cascaded(), 0);
        assert_eq!(r.geofeed_errors_deleted(), 0);
        assert_eq!(r.rdap_errors_deleted(), 0);
    }

    #[test]
    fn detail_json_carries_config_counts_and_skip_reasons() {
        // GIVEN a report with one executed and one skipped registry
        let config = SweepConfig {
            batch_size: 123,
            max_delete_ratio: 0.25,
            dry_run: true,
        };
        let r = report(&[
            RegistrySweep {
                registry: Registry::Arin,
                outcome: executed(2, 5, 9, 4),
            },
            RegistrySweep {
                registry: Registry::Lacnic,
                outcome: SweepOutcome::Skipped(SweepSkipReason::RegistryNotDelegated),
            },
        ]);
        // WHEN rendered
        let json = r.to_detail_json(&config);
        // THEN it carries the config, the registry list, the totals, and only
        // the skipped registry's reason
        assert_eq!(json["dry_run"], true);
        assert_eq!(json["batch_size"], 123);
        assert_eq!(json["max_delete_ratio"], 0.25);
        assert_eq!(json["results_deleted"], 2);
        assert_eq!(json["entries_cascaded"], 5);
        assert_eq!(json["geofeed_errors_deleted"], 9);
        assert_eq!(json["rdap_errors_deleted"], 4);
        assert_eq!(json["registries"], serde_json::json!(["arin", "lacnic"]));
        assert_eq!(json["skipped"]["lacnic"], "registry_not_delegated");
        assert!(json["skipped"].get("arin").is_none());
    }

    #[test]
    fn detail_json_skipped_map_is_empty_when_nothing_skipped() {
        // GIVEN an all-executed report
        let r = report(&[RegistrySweep {
            registry: Registry::Afrinic,
            outcome: executed(1, 1, 0, 0),
        }]);
        // THEN the skip map is present but empty
        let json = r.to_detail_json(&SweepConfig::default());
        assert_eq!(json["skipped"], serde_json::json!({}));
    }
}
