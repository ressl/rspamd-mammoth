use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakerState {
    Closed,
    Open,
    HalfOpen,
}

impl BreakerState {
    pub fn as_u8(self) -> u8 {
        match self {
            Self::Closed => 0,
            Self::HalfOpen => 1,
            Self::Open => 2,
        }
    }
}

struct Inner {
    state: BreakerState,
    consecutive_failures: u32,
    opened_at: Option<Instant>,
    generation: u64,
}

/// One admitted call. Dropping an unfinished probe restarts the cooldown.
#[must_use]
pub struct CallPermit<'a> {
    breaker: &'a CircuitBreaker,
    generation: u64,
    probe: bool,
}

impl CallPermit<'_> {
    pub fn record_success(mut self) {
        self.probe = false;
        self.breaker.finish(self.generation, true);
    }

    pub fn record_failure(mut self) {
        self.probe = false;
        self.breaker.finish(self.generation, false);
    }
}

impl Drop for CallPermit<'_> {
    fn drop(&mut self) {
        if self.probe {
            self.breaker.finish(self.generation, false);
        }
    }
}

/// Simple, deterministic Closed -> Open -> HalfOpen circuit breaker.
pub struct CircuitBreaker {
    failure_threshold: u32,
    cooldown: Duration,
    inner: Mutex<Inner>,
}

impl CircuitBreaker {
    pub fn new(failure_threshold: u32, cooldown: Duration) -> Self {
        Self {
            failure_threshold: failure_threshold.max(1),
            cooldown,
            inner: Mutex::new(Inner {
                state: BreakerState::Closed,
                consecutive_failures: 0,
                opened_at: None,
                generation: 0,
            }),
        }
    }

    /// Reserve a call without holding a lock across the upstream request.
    pub fn try_acquire(&self) -> Option<CallPermit<'_>> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let probe = match inner.state {
            BreakerState::Closed => false,
            BreakerState::Open
                if inner
                    .opened_at
                    .is_some_and(|t| t.elapsed() >= self.cooldown) =>
            {
                inner.state = BreakerState::HalfOpen;
                true
            }
            BreakerState::Open | BreakerState::HalfOpen => return None,
        };
        Some(CallPermit {
            breaker: self,
            generation: inner.generation,
            probe,
        })
    }

    fn finish(&self, generation: u64, success: bool) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if generation != inner.generation {
            return;
        }
        if success {
            inner.state = BreakerState::Closed;
            inner.consecutive_failures = 0;
            inner.opened_at = None;
            return;
        }

        inner.consecutive_failures = inner.consecutive_failures.saturating_add(1);
        if inner.state == BreakerState::HalfOpen
            || inner.consecutive_failures >= self.failure_threshold
        {
            // Every outstanding permit from the old closed period is now stale.
            inner.generation = inner.generation.wrapping_add(1);
            inner.state = BreakerState::Open;
            inner.opened_at = Some(Instant::now());
        }
    }

    pub fn state(&self) -> BreakerState {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.state
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opens_after_threshold_and_recovers_after_cooldown() {
        let mut cb = CircuitBreaker::new(2, Duration::from_secs(60));
        cb.try_acquire().unwrap().record_failure();
        assert_eq!(cb.state(), BreakerState::Closed);
        cb.try_acquire().unwrap().record_failure();
        assert_eq!(cb.state(), BreakerState::Open);
        assert!(cb.try_acquire().is_none());

        cb.cooldown = Duration::ZERO;
        let probe = cb.try_acquire().unwrap();
        assert_eq!(cb.state(), BreakerState::HalfOpen);
        assert!(cb.try_acquire().is_none());
        probe.record_success();
        assert_eq!(cb.state(), BreakerState::Closed);
        assert!(cb.try_acquire().is_some());
    }

    #[test]
    fn cancelled_probe_allows_a_later_retry() {
        let cb = CircuitBreaker::new(1, Duration::ZERO);
        drop(cb.try_acquire().unwrap());
        assert_eq!(cb.state(), BreakerState::Closed);
        cb.try_acquire().unwrap().record_failure();
        let probe = cb.try_acquire().unwrap();
        assert_eq!(cb.state(), BreakerState::HalfOpen);
        drop(probe);
        assert_eq!(cb.state(), BreakerState::Open);
        cb.try_acquire().unwrap().record_success();
        assert_eq!(cb.state(), BreakerState::Closed);
    }

    #[test]
    fn stale_calls_cannot_change_a_later_probe_or_its_result() {
        let cb = CircuitBreaker::new(1, Duration::ZERO);
        let old_success = cb.try_acquire().unwrap();
        let old_failure = cb.try_acquire().unwrap();
        let last = cb.try_acquire().unwrap();
        cb.try_acquire().unwrap().record_failure();
        let probe = cb.try_acquire().unwrap();
        old_success.record_success();
        old_failure.record_failure();
        assert_eq!(cb.state(), BreakerState::HalfOpen);
        assert!(cb.try_acquire().is_none());
        probe.record_success();
        last.record_failure();
        assert_eq!(cb.state(), BreakerState::Closed);
    }
}
