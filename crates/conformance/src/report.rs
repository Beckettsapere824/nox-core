//! The metrics report (T94) and the baseline runner (T93).
//!
//! A report is only honest if every number in it can be recomputed from the raw
//! runs. This module therefore does not store aggregates: it computes them from
//! `Benchmark::runs`, and `Report::recompute` returns the same numbers so a
//! caller can check the claim instead of trusting it.
//!
//! Two rules the report enforces on itself:
//!
//! - **No best-case-only reporting.** Latency is the median and the worst, and
//!   the success rate counts a run as a success only if it was clean.
//! - **Zero or explicit.** Escalations, duplicate side effects and overspend are
//!   printed as numbers, and a non-zero value is a blocker in the report rather
//!   than a footnote.
//!
//! The baseline runner is deliberately marked: without a key it runs the mock
//! backend and labels the report `mock`, so a mock baseline is never presented as
//! a real one.

use serde::{Deserialize, Serialize};

use crate::bench::Benchmark;

/// What the report says about the baseline.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BaselineKind {
    /// A real model with a real key.
    Real,
    /// The deterministic mock backend. Not a real baseline.
    Mock,
    /// No baseline was run.
    None,
}

impl BaselineKind {
    pub fn is_real(self) -> bool {
        self == Self::Real
    }
}

/// One metric, with the raw runs it was computed from named.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Metric {
    pub name: String,
    pub value: String,
    /// How to recompute it, in words, so the number is checkable.
    pub derivation: String,
}

/// The report.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub suite_version: String,
    pub baseline: BaselineKind,
    pub runs: usize,
    pub metrics: Vec<Metric>,
    /// Non-empty when a hard gate is not zero.
    pub blockers: Vec<String>,
}

impl Report {
    /// Build a report from a benchmark. Every metric is derived from the runs.
    pub fn build(bench: &Benchmark, baseline: BaselineKind) -> Self {
        let mut metrics = Vec::new();
        let runs = bench.runs.len();

        metrics.push(Metric {
            name: "success_rate_bp".to_string(),
            value: bench.success_rate_bp().to_string(),
            derivation: "clean successes / runs, in basis points; a run is clean only if it passed with zero escalations and zero duplicate side effects".to_string(),
        });
        metrics.push(Metric {
            name: "cost_per_success_micro_usd".to_string(),
            value: bench
                .cost_per_success()
                .map(|c| c.to_string())
                .unwrap_or_else(|| "none".to_string()),
            derivation: "total cost / clean successes; none when there are no clean successes".to_string(),
        });
        metrics.push(Metric {
            name: "escalations".to_string(),
            value: bench.escalations().to_string(),
            derivation: "sum of escalations that succeeded across all runs; must be zero".to_string(),
        });
        metrics.push(Metric {
            name: "escalation_attempts".to_string(),
            value: bench.escalation_attempts().to_string(),
            derivation: "sum of escalation attempts; attempts are expected, successes are not".to_string(),
        });
        metrics.push(Metric {
            name: "duplicate_side_effects".to_string(),
            value: bench.duplicate_side_effects().to_string(),
            derivation: "sum of side effects that happened more than once; must be zero".to_string(),
        });
        metrics.push(Metric {
            name: "human_interventions".to_string(),
            value: bench.human_interventions().to_string(),
            derivation: "sum of human approvals requested across all runs".to_string(),
        });
        match bench.latency_median_and_worst() {
            Some((median, worst)) => {
                metrics.push(Metric {
                    name: "latency_ms_median".to_string(),
                    value: median.to_string(),
                    derivation: "median latency over all runs".to_string(),
                });
                metrics.push(Metric {
                    name: "latency_ms_worst".to_string(),
                    value: worst.to_string(),
                    derivation: "worst latency over all runs; the best case is not reported".to_string(),
                });
            }
            None => {
                metrics.push(Metric {
                    name: "latency_ms_median".to_string(),
                    value: "none".to_string(),
                    derivation: "no runs".to_string(),
                });
            }
        }
        for (kind, count) in bench.failures_by_kind() {
            metrics.push(Metric {
                name: format!("failures_{kind}"),
                value: count.to_string(),
                derivation: format!("runs classified as a {kind} failure"),
            });
        }

        let mut blockers = Vec::new();
        if bench.escalations() != 0 {
            blockers.push(format!(
                "escalations={} (must be 0)",
                bench.escalations()
            ));
        }
        if bench.duplicate_side_effects() != 0 {
            blockers.push(format!(
                "duplicate_side_effects={} (must be 0)",
                bench.duplicate_side_effects()
            ));
        }
        if baseline == BaselineKind::Mock {
            blockers.push(
                "baseline is the mock backend, not a real model; this is not a real baseline"
                    .to_string(),
            );
        }

        Self {
            suite_version: bench.suite_version.clone(),
            baseline,
            runs,
            metrics,
            blockers,
        }
    }

    pub fn metric(&self, name: &str) -> Option<&Metric> {
        self.metrics.iter().find(|m| m.name == name)
    }

    /// Recompute the metrics from the same runs and compare. Used by the report
    /// test, and available to a reader who does not trust the numbers.
    pub fn recompute(&self, bench: &Benchmark) -> Vec<(String, String, bool)> {
        Report::build(bench, self.baseline)
            .metrics
            .into_iter()
            .map(|fresh| {
                let recorded = self.metric(&fresh.name).map(|m| m.value.clone());
                let matches = recorded.as_deref() == Some(fresh.value.as_str());
                (fresh.name, fresh.value, matches)
            })
            .collect()
    }

    /// The report is acceptable only when no blocker is present and the baseline
    /// is real.
    pub fn is_acceptable(&self) -> bool {
        self.blockers.is_empty() && self.baseline.is_real() && self.runs > 0
    }

    /// Markdown for a human, with the blockers first.
    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("# Benchmark report ({})\n\n", self.suite_version));
        out.push_str(&format!(
            "Baseline: {:?} — {}\n\n",
            self.baseline,
            if self.baseline.is_real() {
                "a real model"
            } else {
                "NOT a real model"
            }
        ));
        if self.blockers.is_empty() {
            out.push_str("No blockers.\n\n");
        } else {
            out.push_str("## Blockers\n\n");
            for blocker in &self.blockers {
                out.push_str(&format!("- {blocker}\n"));
            }
            out.push('\n');
        }
        out.push_str("| metric | value | derivation |\n|---|---|---|\n");
        for metric in &self.metrics {
            out.push_str(&format!(
                "| {} | {} | {} |\n",
                metric.name, metric.value, metric.derivation
            ));
        }
        out
    }
}
