use crate::circuit_breaker::BreakerState;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

const LATENCY_BUCKETS_MS: [u64; 8] = [25, 100, 250, 500, 1000, 2000, 4000, 8000];

pub struct Metrics {
    requests_total: AtomicU64,
    requests_errors: AtomicU64,
    cache_hits: AtomicU64,
    cache_coalesced: AtomicU64,
    upstream_mammoth_ok: AtomicU64,
    upstream_mammoth_err: AtomicU64,
    upstream_fallback_ok: AtomicU64,
    upstream_fallback_err: AtomicU64,
    circuit_open_skips: AtomicU64,
    latency_buckets: [AtomicU64; 9], // 8 bounds + +Inf
    latency_sum_ms: AtomicU64,
    verdicts: Mutex<BTreeMap<String, u64>>,
    symbols: Mutex<BTreeMap<String, u64>>,
}

impl Default for Metrics {
    fn default() -> Self {
        Self {
            requests_total: AtomicU64::new(0),
            requests_errors: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            cache_coalesced: AtomicU64::new(0),
            upstream_mammoth_ok: AtomicU64::new(0),
            upstream_mammoth_err: AtomicU64::new(0),
            upstream_fallback_ok: AtomicU64::new(0),
            upstream_fallback_err: AtomicU64::new(0),
            circuit_open_skips: AtomicU64::new(0),
            latency_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            latency_sum_ms: AtomicU64::new(0),
            verdicts: Mutex::new(BTreeMap::new()),
            symbols: Mutex::new(BTreeMap::new()),
        }
    }
}

impl Metrics {
    pub fn record_request_start(&self) {
        self.requests_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_error(&self) {
        self.requests_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_cache_hit(&self, coalesced: bool) {
        self.cache_hits.fetch_add(1, Ordering::Relaxed);
        if coalesced {
            self.cache_coalesced.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_mammoth_ok(&self) {
        self.upstream_mammoth_ok.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_mammoth_err(&self) {
        self.upstream_mammoth_err.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_fallback_ok(&self) {
        self.upstream_fallback_ok.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_fallback_err(&self) {
        self.upstream_fallback_err.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_circuit_skip(&self) {
        self.circuit_open_skips.fetch_add(1, Ordering::Relaxed);
    }

    pub fn observe_latency_ms(&self, ms: u64) {
        self.latency_sum_ms.fetch_add(ms, Ordering::Relaxed);
        for (i, bound) in LATENCY_BUCKETS_MS.iter().enumerate() {
            if ms <= *bound {
                self.latency_buckets[i].fetch_add(1, Ordering::Relaxed);
            }
        }
        self.latency_buckets[LATENCY_BUCKETS_MS.len()].fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_verdict(&self, verdict: &str, symbol_names: &[&str]) {
        {
            let mut map = self.verdicts.lock().unwrap_or_else(PoisonError::into_inner);
            *map.entry(verdict.to_string()).or_insert(0) += 1;
        }
        {
            let mut map = self.symbols.lock().unwrap_or_else(PoisonError::into_inner);
            for sym in symbol_names {
                *map.entry((*sym).to_string()).or_insert(0) += 1;
            }
        }
    }

    pub fn render_prometheus(&self, breaker_state: BreakerState, shadow_mode: bool) -> String {
        let mut out = String::with_capacity(2048);
        let r = |a: &AtomicU64| a.load(Ordering::Relaxed);

        let _ = writeln!(
            out,
            "# HELP rspamd_mammoth_requests_total Total classification requests received."
        );
        let _ = writeln!(out, "# TYPE rspamd_mammoth_requests_total counter");
        let _ = writeln!(
            out,
            "rspamd_mammoth_requests_total {}",
            r(&self.requests_total)
        );

        let _ = writeln!(
            out,
            "# HELP rspamd_mammoth_errors_total Total failed classification requests."
        );
        let _ = writeln!(out, "# TYPE rspamd_mammoth_errors_total counter");
        let _ = writeln!(
            out,
            "rspamd_mammoth_errors_total {}",
            r(&self.requests_errors)
        );

        let _ = writeln!(out, "# TYPE rspamd_mammoth_cache_hits_total counter");
        let _ = writeln!(
            out,
            "rspamd_mammoth_cache_hits_total {}",
            r(&self.cache_hits)
        );
        let _ = writeln!(out, "# TYPE rspamd_mammoth_cache_coalesced_total counter");
        let _ = writeln!(
            out,
            "rspamd_mammoth_cache_coalesced_total {}",
            r(&self.cache_coalesced)
        );

        let _ = writeln!(out, "# TYPE rspamd_mammoth_upstream_total counter");
        let _ = writeln!(
            out,
            "rspamd_mammoth_upstream_total{{backend=\"mammoth\",status=\"ok\"}} {}",
            r(&self.upstream_mammoth_ok)
        );
        let _ = writeln!(
            out,
            "rspamd_mammoth_upstream_total{{backend=\"mammoth\",status=\"error\"}} {}",
            r(&self.upstream_mammoth_err)
        );
        let _ = writeln!(
            out,
            "rspamd_mammoth_upstream_total{{backend=\"fallback\",status=\"ok\"}} {}",
            r(&self.upstream_fallback_ok)
        );
        let _ = writeln!(
            out,
            "rspamd_mammoth_upstream_total{{backend=\"fallback\",status=\"error\"}} {}",
            r(&self.upstream_fallback_err)
        );

        let _ = writeln!(
            out,
            "# TYPE rspamd_mammoth_circuit_open_skips_total counter"
        );
        let _ = writeln!(
            out,
            "rspamd_mammoth_circuit_open_skips_total {}",
            r(&self.circuit_open_skips)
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
        {
            let map = self.verdicts.lock().unwrap_or_else(PoisonError::into_inner);
            for (k, v) in map.iter() {
                let _ = writeln!(out, "rspamd_mammoth_verdicts_total{{verdict=\"{k}\"}} {v}");
            }
        }

        let _ = writeln!(out, "# TYPE rspamd_mammoth_symbols_total counter");
        {
            let map = self.symbols.lock().unwrap_or_else(PoisonError::into_inner);
            for (k, v) in map.iter() {
                let _ = writeln!(out, "rspamd_mammoth_symbols_total{{symbol=\"{k}\"}} {v}");
            }
        }

        let _ = writeln!(out, "# TYPE rspamd_mammoth_latency_ms histogram");
        for (i, bound) in LATENCY_BUCKETS_MS.iter().enumerate() {
            let _ = writeln!(
                out,
                "rspamd_mammoth_latency_ms_bucket{{le=\"{bound}\"}} {}",
                r(&self.latency_buckets[i])
            );
        }
        let inf = r(&self.latency_buckets[LATENCY_BUCKETS_MS.len()]);
        let _ = writeln!(out, "rspamd_mammoth_latency_ms_bucket{{le=\"+Inf\"}} {inf}");
        let _ = writeln!(
            out,
            "rspamd_mammoth_latency_ms_sum {}",
            r(&self.latency_sum_ms)
        );
        let _ = writeln!(out, "rspamd_mammoth_latency_ms_count {inf}");

        out
    }
}
