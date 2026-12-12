use crate::circuit_breaker::BreakerState;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::{Mutex, MutexGuard, PoisonError};

const LATENCY_BUCKETS_MS: [u64; 8] = [25, 100, 250, 500, 1000, 2000, 4000, 8000];

#[derive(Clone, Default)]
struct Snapshot {
    requests_total: u64,
    requests_errors: u64,
    cache_hits: u64,
    cache_coalesced: u64,
    upstream_mammoth_ok: u64,
    upstream_mammoth_err: u64,
    upstream_fallback_ok: u64,
    upstream_fallback_err: u64,
    circuit_open_skips: u64,
    latency_buckets: [u64; LATENCY_BUCKETS_MS.len() + 1],
    latency_sum_ms: u64,
    verdicts: BTreeMap<String, u64>,
    symbols: BTreeMap<String, u64>,
}

impl Snapshot {
    fn observe_latency_ms(&mut self, ms: u64) {
        self.latency_sum_ms = self.latency_sum_ms.saturating_add(ms);
        for (i, bound) in LATENCY_BUCKETS_MS.iter().enumerate() {
            if ms <= *bound {
                self.latency_buckets[i] += 1;
            }
        }
        self.latency_buckets[LATENCY_BUCKETS_MS.len()] += 1;
    }

    fn record_verdict(&mut self, verdict: &str, symbol_names: &[&str]) {
        *self.verdicts.entry(verdict.to_owned()).or_default() += 1;
        for &name in symbol_names {
            *self.symbols.entry(name.to_owned()).or_default() += 1;
        }
    }
}

#[derive(Default)]
pub struct Metrics {
    counters: Mutex<Snapshot>,
}

impl Metrics {
    fn lock(&self) -> MutexGuard<'_, Snapshot> {
        self.counters.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn record_request_start(&self) {
        self.lock().requests_total += 1;
    }

    pub fn record_error(&self) {
        self.lock().requests_errors += 1;
    }

    pub fn record_cache_hit(&self, coalesced: bool) {
        let mut counters = self.lock();
        counters.cache_hits += 1;
        if coalesced {
            counters.cache_coalesced += 1;
        }
    }

    pub fn record_mammoth_ok(&self) {
        self.lock().upstream_mammoth_ok += 1;
    }

    pub fn record_mammoth_err(&self) {
        self.lock().upstream_mammoth_err += 1;
    }

    pub fn record_fallback_ok(&self) {
        self.lock().upstream_fallback_ok += 1;
    }

    pub fn record_fallback_err(&self) {
        self.lock().upstream_fallback_err += 1;
    }

    pub fn record_circuit_skip(&self) {
        self.lock().circuit_open_skips += 1;
    }

    pub fn observe_latency_ms(&self, ms: u64) {
        self.lock().observe_latency_ms(ms);
    }

    pub fn record_verdict(&self, verdict: &str, symbol_names: &[&str]) {
        self.lock().record_verdict(verdict, symbol_names);
    }

    pub(crate) fn record_classification(&self, ms: u64, verdict: &str, symbol_names: &[&str]) {
        let mut counters = self.lock();
        counters.observe_latency_ms(ms);
        counters.record_verdict(verdict, symbol_names);
    }

    pub fn render_prometheus(&self, breaker_state: BreakerState, shadow_mode: bool) -> String {
        let mut out = String::with_capacity(2048);
        // Copy the bounded set of counters together. Release the lock before
        // formatting so a scrape never blocks updates while writing text.
        let snapshot = self.lock().clone();

        let _ = writeln!(
            out,
            "# HELP rspamd_mammoth_requests_total Total classification requests received."
        );
        let _ = writeln!(out, "# TYPE rspamd_mammoth_requests_total counter");
        let _ = writeln!(
            out,
            "rspamd_mammoth_requests_total {}",
            snapshot.requests_total
        );

        let _ = writeln!(
            out,
            "# HELP rspamd_mammoth_errors_total Total failed classification requests."
        );
        let _ = writeln!(out, "# TYPE rspamd_mammoth_errors_total counter");
        let _ = writeln!(
            out,
            "rspamd_mammoth_errors_total {}",
            snapshot.requests_errors
        );

        let coalesced = snapshot.cache_coalesced;
        let hits = snapshot.cache_hits;
        let _ = writeln!(out, "# TYPE rspamd_mammoth_cache_hits_total counter");
        let _ = writeln!(out, "rspamd_mammoth_cache_hits_total {hits}");
        let _ = writeln!(out, "# TYPE rspamd_mammoth_cache_coalesced_total counter");
        let _ = writeln!(out, "rspamd_mammoth_cache_coalesced_total {coalesced}");

        let _ = writeln!(out, "# TYPE rspamd_mammoth_upstream_total counter");
        let _ = writeln!(
            out,
            "rspamd_mammoth_upstream_total{{backend=\"mammoth\",status=\"ok\"}} {}",
            snapshot.upstream_mammoth_ok
        );
        let _ = writeln!(
            out,
            "rspamd_mammoth_upstream_total{{backend=\"mammoth\",status=\"error\"}} {}",
            snapshot.upstream_mammoth_err
        );
        let _ = writeln!(
            out,
            "rspamd_mammoth_upstream_total{{backend=\"fallback\",status=\"ok\"}} {}",
            snapshot.upstream_fallback_ok
        );
        let _ = writeln!(
            out,
            "rspamd_mammoth_upstream_total{{backend=\"fallback\",status=\"error\"}} {}",
            snapshot.upstream_fallback_err
        );

        let _ = writeln!(
            out,
            "# TYPE rspamd_mammoth_circuit_open_skips_total counter"
        );
        let _ = writeln!(
            out,
            "rspamd_mammoth_circuit_open_skips_total {}",
            snapshot.circuit_open_skips
        );

        let _ = writeln!(
            out,
            "# HELP rspamd_mammoth_circuit_state 0=closed, 1=half_open, 2=open."
        );
        let _ = writeln!(out, "# TYPE rspamd_mammoth_circuit_state gauge");
        let _ = writeln!(
            out,
            "rspamd_mammoth_circuit_state {}",
            breaker_state.as_u8()
        );

        let _ = writeln!(out, "# TYPE rspamd_mammoth_shadow_mode gauge");
        let _ = writeln!(
            out,
            "rspamd_mammoth_shadow_mode {}",
            if shadow_mode { 1 } else { 0 }
        );

        let _ = writeln!(out, "# TYPE rspamd_mammoth_verdicts_total counter");
        for (k, v) in &snapshot.verdicts {
            let _ = writeln!(out, "rspamd_mammoth_verdicts_total{{verdict=\"{k}\"}} {v}");
        }

        let _ = writeln!(out, "# TYPE rspamd_mammoth_symbols_total counter");
        for (k, v) in &snapshot.symbols {
            let _ = writeln!(out, "rspamd_mammoth_symbols_total{{symbol=\"{k}\"}} {v}");
        }

        let _ = writeln!(out, "# TYPE rspamd_mammoth_latency_ms histogram");
        for (i, bound) in LATENCY_BUCKETS_MS.iter().enumerate() {
            let _ = writeln!(
                out,
                "rspamd_mammoth_latency_ms_bucket{{le=\"{bound}\"}} {}",
                snapshot.latency_buckets[i]
            );
        }
        let inf = snapshot.latency_buckets[LATENCY_BUCKETS_MS.len()];
        let _ = writeln!(out, "rspamd_mammoth_latency_ms_bucket{{le=\"+Inf\"}} {inf}");
        let _ = writeln!(
            out,
            "rspamd_mammoth_latency_ms_sum {}",
            snapshot.latency_sum_ms
        );
        let _ = writeln!(out, "rspamd_mammoth_latency_ms_count {inf}");

        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(line: &str) -> u64 {
        line.rsplit_once(' ').unwrap().1.parse().unwrap()
    }

    #[test]
    fn concurrent_scrapes_see_consistent_histogram_and_cache_counts() {
        let metrics = Metrics::default();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for _ in 0..10_000 {
                    metrics.record_request_start();
                    metrics.record_cache_hit(true);
                    metrics.record_classification(20, "ham", &["EXAMPLE"]);
                }
            });
            for _ in 0..200 {
                let text = metrics.render_prometheus(BreakerState::Closed, true);
                let read =
                    |name: &str| sample(text.lines().find(|line| line.starts_with(name)).unwrap());
                let count = read("rspamd_mammoth_latency_ms_count ");
                assert!(
                    read("rspamd_mammoth_requests_total ")
                        >= read("rspamd_mammoth_cache_hits_total ")
                );
                assert!(read("rspamd_mammoth_cache_hits_total ") >= count);
                if count > 0 {
                    assert_eq!(
                        read("rspamd_mammoth_verdicts_total{verdict=\"ham\"} "),
                        count
                    );
                    assert_eq!(
                        read("rspamd_mammoth_symbols_total{symbol=\"EXAMPLE\"} "),
                        count
                    );
                }
                let buckets: Vec<_> = text
                    .lines()
                    .filter(|line| line.starts_with("rspamd_mammoth_latency_ms_bucket{"))
                    .map(sample)
                    .collect();
                assert_eq!(buckets, vec![count; LATENCY_BUCKETS_MS.len() + 1]);
                assert_eq!(read("rspamd_mammoth_latency_ms_sum "), count * 20);
                assert_eq!(
                    read("rspamd_mammoth_cache_hits_total "),
                    read("rspamd_mammoth_cache_coalesced_total ")
                );
            }
        });
        metrics.record_request_start();
        metrics.record_cache_hit(false);
        let text = metrics.render_prometheus(BreakerState::Closed, true);
        assert!(text.contains("rspamd_mammoth_cache_hits_total 10001\n"));
        assert!(text.contains("rspamd_mammoth_cache_coalesced_total 10000\n"));
    }
}
