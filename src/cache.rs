//! Async-friendly concurrent TTL + O(1) intrusive LRU cache with singleflight
//! request coalescing (zero `unsafe`, double-checked locking, panic/cancel-safe).

use std::collections::HashMap;
use std::future::Future;
use std::hash::Hash;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CacheLookupMeta {
    pub cached: bool,
    pub coalesced: bool,
}

#[derive(Debug)]
pub enum FlightError<E> {
    Loader(E),
    LeaderFailed,
    LeaderAborted,
}

struct Node<K, V> {
    key: K,
    value: V,
    expires_at: Instant,
    prev: Option<usize>,
    next: Option<usize>,
}

struct LruStore<K, V> {
    map: HashMap<K, usize>,
    slots: Vec<Option<Node<K, V>>>,
    free: Vec<usize>,
    head: Option<usize>,
    tail: Option<usize>,
}

impl<K, V> Default for LruStore<K, V> {
    fn default() -> Self {
        Self {
            map: HashMap::new(),
            slots: Vec::new(),
            free: Vec::new(),
            head: None,
            tail: None,
        }
    }
}

impl<K, V> LruStore<K, V>
where
    K: Eq + Hash + Clone,
{
    fn unlink(&mut self, idx: usize) {
        let (prev, next) = {
            let n = self.slots[idx].as_ref().expect("live LRU slot");
            (n.prev, n.next)
        };
        match prev {
            Some(p) => self.slots[p].as_mut().expect("live LRU slot").next = next,
            None => self.head = next,
        }
        match next {
            Some(n) => self.slots[n].as_mut().expect("live LRU slot").prev = prev,
            None => self.tail = prev,
        }
        let n = self.slots[idx].as_mut().expect("live LRU slot");
        n.prev = None;
        n.next = None;
    }

    fn link_front(&mut self, idx: usize) {
        let old_head = self.head;
        {
            let n = self.slots[idx].as_mut().expect("live LRU slot");
            n.prev = None;
            n.next = old_head;
        }
        if let Some(h) = old_head {
            self.slots[h].as_mut().expect("live LRU slot").prev = Some(idx);
        }
        self.head = Some(idx);
        if self.tail.is_none() {
            self.tail = Some(idx);
        }
    }

    fn touch(&mut self, idx: usize) {
        if self.head != Some(idx) {
            self.unlink(idx);
            self.link_front(idx);
        }
    }

    fn detach(&mut self, idx: usize) {
        self.unlink(idx);
        if let Some(node) = self.slots[idx].take() {
            self.map.remove(&node.key);
            self.free.push(idx);
        }
    }

    fn get_live(&mut self, key: &K, now: Instant) -> Option<V>
    where
        V: Clone,
    {
        let &idx = self.map.get(key)?;
        let expired = self.slots[idx]
            .as_ref()
            .is_some_and(|n| n.expires_at <= now);
        if expired {
            self.detach(idx);
            return None;
        }
        self.touch(idx);
        self.slots[idx].as_ref().map(|n| n.value.clone())
    }

    fn purge_expired(&mut self, now: Instant) {
        for idx in 0..self.slots.len() {
            let expired = self.slots[idx]
                .as_ref()
                .is_some_and(|n| n.expires_at <= now);
            if expired {
                self.detach(idx);
            }
        }
    }

    fn put(&mut self, key: K, value: V, expires_at: Instant, capacity: usize, now: Instant) {
        if capacity == 0 {
            return;
        }
        if let Some(&idx) = self.map.get(&key) {
            if let Some(node) = self.slots[idx].as_mut() {
                node.value = value;
                node.expires_at = expires_at;
            }
            self.touch(idx);
            return;
        }

        if self.map.len() >= capacity {
            self.purge_expired(now);
            while self.map.len() >= capacity {
                if let Some(tail) = self.tail {
                    self.detach(tail);
                } else {
                    break;
                }
            }
        }

        let idx = match self.free.pop() {
            Some(i) => i,
            None => {
                self.slots.push(None);
                self.slots.len() - 1
            }
        };
        self.map.insert(key.clone(), idx);
        self.slots[idx] = Some(Node {
            key,
            value,
            expires_at,
            prev: None,
            next: None,
        });
        self.link_front(idx);
    }
}

enum FlightOutcome<V> {
    Ready(V),
    Failed,
    Aborted,
}

struct Flight<V> {
    outcome: Mutex<Option<FlightOutcome<V>>>,
    notify: Notify,
}

impl<V> Default for Flight<V> {
    fn default() -> Self {
        Self {
            outcome: Mutex::new(None),
            notify: Notify::new(),
        }
    }
}

struct Inner<K, V> {
    store: LruStore<K, V>,
    flights: HashMap<K, Arc<Flight<V>>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

struct FlightGuard<'a, K, V>
where
    K: Eq + Hash + Clone,
{
    inner: &'a Mutex<Inner<K, V>>,
    key: K,
    flight: Arc<Flight<V>>,
    done: bool,
}

impl<K, V> FlightGuard<'_, K, V>
where
    K: Eq + Hash + Clone,
{
    fn finish(&mut self, outcome: FlightOutcome<V>, insert_value: Option<(V, Instant, usize)>) {
        {
            let mut st = lock(&self.flight.outcome);
            *st = Some(outcome);
        }
        {
            let mut inner = lock(self.inner);
            if let Some((val, expires_at, capacity)) = insert_value {
                inner
                    .store
                    .put(self.key.clone(), val, expires_at, capacity, Instant::now());
            }
            if inner
                .flights
                .get(&self.key)
                .is_some_and(|cur| Arc::ptr_eq(cur, &self.flight))
            {
                inner.flights.remove(&self.key);
            }
        }
        self.flight.notify.notify_waiters();
        self.done = true;
    }
}

impl<K, V> Drop for FlightGuard<'_, K, V>
where
    K: Eq + Hash + Clone,
{
    fn drop(&mut self) {
        if !self.done {
            // Cancelled future or panicking loader: wake all followers cleanly.
            self.finish(FlightOutcome::Aborted, None);
        }
    }
}

/// Concurrent async TTL + LRU cache with singleflight coalescing.
///
/// Checking the LRU store AND joining/creating a flight happen atomically under a
/// single short-lived mutex (zero check-then-register race window), while the async
/// loader runs completely outside the lock.
pub struct SingleflightCache<K, V> {
    inner: Mutex<Inner<K, V>>,
    capacity: usize,
    ttl: Duration,
    enabled: bool,
}

impl<K, V> SingleflightCache<K, V>
where
    K: Eq + Hash + Clone,
    V: Clone,
{
    pub fn new(enabled: bool, capacity: usize, ttl: Duration) -> Self {
        Self {
            inner: Mutex::new(Inner {
                store: LruStore::default(),
                flights: HashMap::new(),
            }),
            capacity,
            ttl,
            enabled,
        }
    }

    pub async fn get_or_load<E, Fut, F>(
        &self,
        key: K,
        loader: F,
    ) -> Result<(V, CacheLookupMeta), FlightError<E>>
    where
        E: std::fmt::Display,
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<V, E>>,
    {
        if !self.enabled || self.capacity == 0 || self.ttl.is_zero() {
            let val = loader().await.map_err(FlightError::Loader)?;
            return Ok((
                val,
                CacheLookupMeta {
                    cached: false,
                    coalesced: false,
                },
            ));
        }

        enum Action<V> {
            Hit(V),
            Join(Arc<Flight<V>>),
            Lead(Arc<Flight<V>>),
        }

        let action = {
            let mut inner = lock(&self.inner);
            if let Some(hit) = inner.store.get_live(&key, Instant::now()) {
                Action::Hit(hit)
            } else if let Some(existing) = inner.flights.get(&key) {
                Action::Join(Arc::clone(existing))
            } else {
                let flight = Arc::new(Flight::default());
                inner.flights.insert(key.clone(), Arc::clone(&flight));
                Action::Lead(flight)
            }
        };

        match action {
            Action::Hit(val) => Ok((
                val,
                CacheLookupMeta {
                    cached: true,
                    coalesced: false,
                },
            )),
            Action::Join(flight) => {
                loop {
                    // Register waiter BEFORE checking outcome to prevent missed wakeup!
                    let notified = flight.notify.notified();
                    {
                        let st = lock(&flight.outcome);
                        match st.as_ref() {
                            Some(FlightOutcome::Ready(v)) => {
                                return Ok((
                                    v.clone(),
                                    CacheLookupMeta {
                                        cached: true,
                                        coalesced: true,
                                    },
                                ));
                            }
                            Some(FlightOutcome::Failed) => {
                                return Err(FlightError::LeaderFailed);
                            }
                            Some(FlightOutcome::Aborted) => {
                                return Err(FlightError::LeaderAborted);
                            }
                            None => {}
                        }
                    }
                    notified.await;
                }
            }
            Action::Lead(flight) => {
                let mut guard = FlightGuard {
                    inner: &self.inner,
                    key,
                    flight,
                    done: false,
                };
                match loader().await {
                    Ok(val) => {
                        let expires_at = Instant::now() + self.ttl;
                        guard.finish(
                            FlightOutcome::Ready(val.clone()),
                            Some((val.clone(), expires_at, self.capacity)),
                        );
                        Ok((
                            val,
                            CacheLookupMeta {
                                cached: false,
                                coalesced: false,
                            },
                        ))
                    }
                    Err(err) => {
                        guard.finish(FlightOutcome::Failed, None);
                        Err(FlightError::Loader(err))
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Barrier;

    #[tokio::test]
    async fn coalesces_concurrent_requests_to_single_load() {
        let cache = Arc::new(SingleflightCache::<String, u64>::new(
            true,
            16,
            Duration::from_secs(30),
        ));
        let barrier = Arc::new(Barrier::new(12));
        let calls = Arc::new(AtomicUsize::new(0));

        let mut tasks = Vec::new();
        for _ in 0..12 {
            let c = Arc::clone(&cache);
            let b = Arc::clone(&barrier);
            let n = Arc::clone(&calls);
            tasks.push(tokio::spawn(async move {
                b.wait().await;
                c.get_or_load("same".to_string(), || async {
                    n.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    Ok::<u64, String>(42)
                })
                .await
            }));
        }

        let mut coalesced = 0usize;
        for t in tasks {
            let (v, meta) = t.await.unwrap().unwrap();
            assert_eq!(v, 42);
            if meta.coalesced {
                coalesced += 1;
            }
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(coalesced, 11);

        // Subsequent call hits cache directly
        let (v, meta) = cache
            .get_or_load("same".to_string(), || async {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok::<u64, String>(99)
            })
            .await
            .unwrap();
        assert_eq!(v, 42);
        assert!(meta.cached && !meta.coalesced);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn failed_loader_and_cancelled_loader_have_distinct_outcomes() {
        let cache = SingleflightCache::new(true, 8, Duration::from_secs(60));
        let leader = cache.get_or_load("key", || async {
            tokio::task::yield_now().await;
            Err::<u64, _>("upstream error")
        });
        let follower = cache.get_or_load("key", || async { Ok::<_, &str>(42) });
        let (first, second) = tokio::join!(biased; leader, follower);
        assert!(matches!(first, Err(FlightError::Loader("upstream error"))));
        assert!(matches!(second, Err(FlightError::LeaderFailed)));
        let (value, meta) = cache
            .get_or_load("key", || async { Ok::<_, &str>(7) })
            .await
            .unwrap();
        assert_eq!(value, 7);
        assert!(!meta.cached);
    }

    #[tokio::test]
    async fn cancelled_leader_wakes_followers_without_deadlock() {
        let cache = Arc::new(SingleflightCache::<String, u64>::new(
            true,
            16,
            Duration::from_secs(30),
        ));
        let started = Arc::new(Notify::new());

        let c1 = Arc::clone(&cache);
        let s1 = Arc::clone(&started);
        let leader = tokio::spawn(async move {
            let _ = c1
                .get_or_load("abort_key".to_string(), || async move {
                    s1.notify_one();
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    Ok::<u64, String>(1)
                })
                .await;
        });

        started.notified().await;

        let c2 = Arc::clone(&cache);
        let follower = tokio::spawn(async move {
            c2.get_or_load("abort_key".to_string(), || async { Ok::<u64, String>(2) })
                .await
        });

        tokio::time::sleep(Duration::from_millis(20)).await;
        leader.abort();

        let res = tokio::time::timeout(Duration::from_secs(2), follower)
            .await
            .expect("follower must not deadlock")
            .unwrap();
        assert!(matches!(res, Err(FlightError::LeaderAborted)));

        // Recovery works cleanly
        let (v, _) = cache
            .get_or_load("abort_key".to_string(), || async { Ok::<u64, String>(77) })
            .await
            .unwrap();
        assert_eq!(v, 77);
    }
}
