//! Client-side request timeouts without a tokio timer per request.
//!
//! `tokio::time::timeout` registers a timer entry in the runtime's timer wheel,
//! which takes a lock shared by all worker threads, and removes it again when
//! the request completes. At several hundred thousand requests per second that
//! lock dominates the cost of a request. Here each request records its deadline
//! in a shard picked by the current thread, and one task per session sweeps the
//! shards every [`TICK`], waking requests whose deadline passed. A timeout then
//! fires up to one tick late, so timeouts shorter than [`MIN_COARSE_TIMEOUT`]
//! still use a tokio timer.

use std::cell::Cell;
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Poll, Waker};
use std::time::Duration;

use futures::FutureExt;
use futures::future::RemoteHandle;
use tokio::sync::Notify;
use tokio::time::Instant;

/// How often the sweeper checks deadlines while requests are pending.
pub(crate) const TICK: Duration = Duration::from_millis(10);

/// Timeouts below this use `tokio::time::timeout`, so that one tick of delay
/// stays small relative to the timeout.
pub(crate) const MIN_COARSE_TIMEOUT: Duration = Duration::from_secs(1);

/// The deadlines of a session's in-flight requests.
pub(crate) struct RequestDeadlines {
    shards: Box<[Shard]>,
    /// Set by the sweeper before it waits for a registration.
    sweeper_parked: AtomicBool,
    sweeper_wakeup: Notify,
}

// Aligned so that shards used by different threads don't share cache lines.
#[repr(align(128))]
struct Shard(Mutex<Slots>);

#[derive(Default)]
struct Slots {
    entries: Vec<Entry>,
    free: Vec<u32>,
    live: usize,
}

struct Entry {
    deadline: Instant,
    /// Taken by the sweeper when the deadline passes.
    waker: Option<Waker>,
}

/// The request timed out.
pub(crate) struct Elapsed;

/// Runs `future` with `timeout`, if any. Timeouts of at least
/// [`MIN_COARSE_TIMEOUT`] are tracked by `deadlines` when given. The future is
/// pinned by the caller, so that its state isn't kept twice.
pub(crate) async fn with_timeout<F: Future>(
    deadlines: Option<&RequestDeadlines>,
    timeout: Option<Duration>,
    mut future: Pin<&mut F>,
) -> Result<F::Output, Elapsed> {
    let Some(timeout) = timeout else {
        return Ok(future.await);
    };
    // A deadline too far to represent is no deadline, as for tokio timers.
    let Some(deadline) = Instant::now().checked_add(timeout) else {
        return Ok(future.await);
    };
    let deadlines = match deadlines {
        Some(deadlines) if timeout >= MIN_COARSE_TIMEOUT => deadlines,
        _ => {
            return tokio::time::timeout_at(deadline, future)
                .await
                .map_err(|_| Elapsed);
        }
    };

    let mut registration = Registration {
        deadlines,
        slot: None,
    };
    poll_fn(|cx| {
        if let Poll::Ready(output) = future.as_mut().poll(cx) {
            return Poll::Ready(Ok(output));
        }
        match registration.slot {
            None => {
                registration.slot = Some(deadlines.register(deadline, cx.waker()));
                Poll::Pending
            }
            Some(slot) if deadlines.update(slot, cx.waker()) => Poll::Pending,
            Some(_) => Poll::Ready(Err(Elapsed)),
        }
    })
    .await
}

/// Removes a request's deadline when the request completes or is dropped.
struct Registration<'a> {
    deadlines: &'a RequestDeadlines,
    slot: Option<(usize, u32)>,
}

impl Drop for Registration<'_> {
    fn drop(&mut self) {
        if let Some(slot) = self.slot {
            self.deadlines.unregister(slot);
        }
    }
}

impl RequestDeadlines {
    /// Creates the deadlines and the sweeper future, which runs until the
    /// returned handle is dropped.
    pub(crate) fn new() -> (Arc<Self>, RemoteHandle<()>) {
        let shard_count = std::thread::available_parallelism()
            .map_or(8, |n| n.get())
            .clamp(1, 64);
        let deadlines = Arc::new(Self {
            shards: (0..shard_count).map(|_| Shard(Mutex::default())).collect(),
            sweeper_parked: AtomicBool::new(false),
            sweeper_wakeup: Notify::new(),
        });
        let (sweeper, handle) = Self::sweep(Arc::clone(&deadlines)).remote_handle();
        tokio::spawn(sweeper);
        (deadlines, handle)
    }

    fn current_shard(&self) -> usize {
        thread_local! {
            static THREAD_INDEX: Cell<Option<usize>> = const { Cell::new(None) };
        }
        static NEXT_THREAD_INDEX: AtomicUsize = AtomicUsize::new(0);
        let index = THREAD_INDEX.with(|i| {
            i.get().unwrap_or_else(|| {
                let index = NEXT_THREAD_INDEX.fetch_add(1, Ordering::Relaxed);
                i.set(Some(index));
                index
            })
        });
        index % self.shards.len()
    }

    fn register(&self, deadline: Instant, waker: &Waker) -> (usize, u32) {
        let shard = self.current_shard();
        let (key, was_empty) = {
            let mut slots = self.shards[shard].0.lock().unwrap();
            let entry = Entry {
                deadline,
                waker: Some(waker.clone()),
            };
            let key = match slots.free.pop() {
                Some(key) => {
                    slots.entries[key as usize] = entry;
                    key
                }
                None => {
                    slots.entries.push(entry);
                    (slots.entries.len() - 1) as u32
                }
            };
            slots.live += 1;
            (key, slots.live == 1)
        };
        // The sweeper parks only after seeing every shard empty, so only a
        // registration into an empty shard can find it parked. The shard's lock
        // orders this read against the sweeper's flag and scan.
        if was_empty
            && self.sweeper_parked.load(Ordering::SeqCst)
            && self.sweeper_parked.swap(false, Ordering::SeqCst)
        {
            self.sweeper_wakeup.notify_one();
        }
        (shard, key)
    }

    /// Returns `false` if the deadline passed; otherwise keeps `waker` for the
    /// sweeper.
    fn update(&self, (shard, key): (usize, u32), waker: &Waker) -> bool {
        let mut slots = self.shards[shard].0.lock().unwrap();
        match &mut slots.entries[key as usize].waker {
            Some(w) => {
                w.clone_from(waker);
                true
            }
            None => false,
        }
    }

    fn unregister(&self, (shard, key): (usize, u32)) {
        let mut slots = self.shards[shard].0.lock().unwrap();
        slots.live -= 1;
        if slots.live == 0 {
            // A shard that empties starts again from no slots, so that sweeps
            // don't keep visiting the slots of an earlier burst.
            slots.entries.clear();
            slots.free.clear();
        } else {
            slots.entries[key as usize].waker = None;
            slots.free.push(key);
        }
    }

    /// Runs until the session drops the handle returned by [`Self::new`].
    async fn sweep(deadlines: Arc<Self>) {
        let mut expired = Vec::new();
        loop {
            if !deadlines.expire(Instant::now(), &mut expired) {
                deadlines.sweeper_parked.store(true, Ordering::SeqCst);
                if !deadlines.expire(Instant::now(), &mut expired) {
                    deadlines.sweeper_wakeup.notified().await;
                    continue;
                }
                deadlines.sweeper_parked.store(false, Ordering::SeqCst);
            }
            tokio::time::sleep(TICK).await;
        }
    }

    /// Wakes the requests whose deadline is at or before `now`. Returns
    /// whether any request is still pending.
    fn expire(&self, now: Instant, expired: &mut Vec<Waker>) -> bool {
        let mut pending = false;
        for shard in self.shards.iter() {
            let mut slots = shard.0.lock().unwrap();
            if slots.live == 0 {
                continue;
            }
            pending = true;
            for entry in slots.entries.iter_mut() {
                if entry.deadline <= now
                    && let Some(waker) = entry.waker.take()
                {
                    expired.push(waker);
                }
            }
        }
        // Woken outside the shard locks: a waker may poll the request inline.
        expired.drain(..).for_each(Waker::wake);
        pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::pin;

    fn live(deadlines: &RequestDeadlines) -> usize {
        deadlines
            .shards
            .iter()
            .map(|s| s.0.lock().unwrap().live)
            .sum()
    }

    #[tokio::test(start_paused = true)]
    async fn pending_request_times_out() {
        let (deadlines, _sweeper) = RequestDeadlines::new();
        let start = Instant::now();
        let result = with_timeout(
            Some(&deadlines),
            Some(Duration::from_secs(2)),
            pin!(std::future::pending::<()>()),
        )
        .await;
        assert!(result.is_err());
        assert!(start.elapsed() < Duration::from_secs(2) + 2 * TICK);
        assert_eq!(live(&deadlines), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn dropped_request_frees_its_slot() {
        let (deadlines, _sweeper) = RequestDeadlines::new();
        let mut pending = pin!(std::future::pending::<()>());
        let mut request = Box::pin(with_timeout(
            Some(&deadlines),
            Some(Duration::from_secs(5)),
            pending.as_mut(),
        ));
        assert!(futures::poll!(request.as_mut()).is_pending());
        assert_eq!(live(&deadlines), 1);
        drop(request);
        assert_eq!(live(&deadlines), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn sweeper_resumes_after_parking() {
        let (deadlines, _sweeper) = RequestDeadlines::new();
        // Let the sweeper find nothing pending and park.
        tokio::time::sleep(3 * TICK).await;
        let result = with_timeout(
            Some(&deadlines),
            Some(Duration::from_secs(1)),
            pin!(std::future::pending::<()>()),
        )
        .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn unrepresentable_deadline_means_no_timeout() {
        let (deadlines, _sweeper) = RequestDeadlines::new();
        let result = with_timeout(Some(&deadlines), Some(Duration::MAX), pin!(async { 42 })).await;
        assert!(matches!(result, Ok(42)));
    }

    /// Requests on many threads, completing and timing out while the sweeper
    /// parks and resumes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_requests_complete_or_time_out() {
        let (deadlines, _sweeper) = RequestDeadlines::new();
        let tasks: Vec<_> = (0..200u64)
            .map(|i| {
                let deadlines = Arc::clone(&deadlines);
                tokio::spawn(async move {
                    let request_time = Duration::from_millis(if i % 4 == 0 { 2000 } else { i % 7 });
                    with_timeout(
                        Some(&deadlines),
                        Some(Duration::from_secs(1)),
                        pin!(tokio::time::sleep(request_time)),
                    )
                    .await
                    .is_ok()
                })
            })
            .collect();
        // The requests that outlive their timeout are registered meanwhile.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(live(&deadlines), 50);
        for (i, task) in tasks.into_iter().enumerate() {
            assert_eq!(task.await.unwrap(), i % 4 != 0, "request {i}");
        }
        assert_eq!(live(&deadlines), 0);
        // Emptied shards drop their slots.
        assert!(
            deadlines
                .shards
                .iter()
                .all(|s| s.0.lock().unwrap().entries.is_empty())
        );
    }
}
