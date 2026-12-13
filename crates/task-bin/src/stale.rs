//! Stale-result sweep shared by `nro-dequeue`'s drain-edge purge and the
//! `geofeed-purge` binary. A stored `rdap_results` row is **stale** when
//! no same-registry NRO delegation contains its address.
//!
//! The staleness predicate, cascade policy, the four guards and the
//! lock/isolation rationale live in `crates/task-bin/src/README.md#stale`.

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
    /// `nro_ip_networks` holds two same-registry networks that overlap, which
    /// makes the b-tree containment probe unsound. The probe is what decides
    /// what gets deleted, so a violation is not a wrong answer but silent data
    /// loss: a covered address would read as stale and go, with its cascaded
    /// entries. The sweep stands down instead. See `README.md#stale`.
    OverlappingDelegations,
}

impl SweepSkipReason {
    /// A stable snake_case token for the `task_runs` detail JSON.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LockHeld => "lock_held",
            Self::NoDelegations => "no_delegations",
            Self::RegistryNotDelegated => "registry_not_delegated",
            Self::VolumeTolerance => "volume_tolerance",
            Self::OverlappingDelegations => "overlapping_delegations",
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
        /// Covered by the volume-tolerance guard (see `README.md#stale`).
        geofeed_errors_deleted: u64,
        /// `rdap_errors` rows deleted by the mirrored staleness predicate
        /// (see [`db::rdap_errors::delete_stale_errors_tx`]). Covered by
        /// the volume-tolerance guard like the geofeed errors.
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

/// A report that skips every requested registry for one shared reason.
fn all_skipped(registries: &[Registry], reason: SweepSkipReason) -> SweepReport {
    SweepReport {
        sweeps: registries
            .iter()
            .map(|&registry| RegistrySweep {
                registry,
                outcome: SweepOutcome::Skipped(reason),
            })
            .collect(),
    }
}

/// Sweep each of `registries` for stale results, in order.
///
/// The two table-wide [`SweepSkipReason`] checks run once up front (an empty
/// delegation table skips every registry without per-registry queries); the
/// per-registry guards run inside each sweep's transaction.
/// A guard-triggered skip is a reported outcome, not an error.
pub async fn sweep_registries(
    db: &Db,
    registries: &[Registry],
    config: &SweepConfig,
) -> db::Result<SweepReport> {
    if nro::count_ip_networks(db).await? == 0 {
        return Ok(all_skipped(registries, SweepSkipReason::NoDelegations));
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

    // Soundness gate, ahead of every count that uses the probe: the containment
    // test is a single-candidate b-tree lookup, valid only while this registry's
    // networks are pairwise disjoint — an overlap makes it *wrong*, not slow.
    // Running it inside the purge snapshot, the same one the deletes read, is
    // what closes the window a pool-level pre-flight leaves open.
    if nro::count_overlaps_for_registry_tx(&mut tx, registry).await? > 0 {
        tx.rollback().await?;
        return Ok(RegistrySweep {
            registry,
            outcome: SweepOutcome::Skipped(SweepSkipReason::OverlappingDelegations),
        });
    }

    let stale = results::count_stale_results_tx(&mut tx, registry).await?;
    let total = results::count_results_for_registry_tx(&mut tx, registry).await?;
    // Combined stale share across results + both error tables: the guard
    // weighs the error tables too so a fetch/query-failure error (which
    // stores no result row) is not invisible to it. Why combined rather
    // than per-table is settled in README.md#stale.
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

    // Each delete loop is gated on its *own* pre-computed stale count, so a
    // clean table skips its expensive doomed-set scan instead of running the
    // loop once as an exit probe. The gates are per-table, never a single
    // `stale > 0` early return: a fetch-failure or RDAP-query-failure error
    // has no result row to hang off, so the error tables must still be swept
    // when only they hold stale rows — which is why the old `stale == 0`
    // early return is gone. Under the snapshot + purge lock the count and the
    // doomed set share one predicate, so `count == 0` means the loop would
    // delete nothing anyway.
    let mut deleted = 0u64;
    let mut cascaded = 0u64;
    if stale > 0 {
        loop {
            let (d, c) =
                results::delete_stale_results_tx(&mut tx, registry, config.batch_size).await?;
            deleted += d;
            cascaded += c;
            if d == 0 {
                break;
            }
        }
    }

    let mut geofeed_errors_deleted = 0u64;
    if stale_geofeed_errors > 0 {
        loop {
            let e = geofeed_errors::delete_stale_errors_tx(&mut tx, registry, config.batch_size)
                .await?;
            geofeed_errors_deleted += e;
            if e == 0 {
                break;
            }
        }
    }

    let mut rdap_errors_deleted = 0u64;
    if stale_rdap_errors > 0 {
        loop {
            let e =
                rdap_errors::delete_stale_errors_tx(&mut tx, registry, config.batch_size).await?;
            rdap_errors_deleted += e;
            if e == 0 {
                break;
            }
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
        assert_eq!(
            SweepSkipReason::OverlappingDelegations.as_str(),
            "overlapping_delegations"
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
