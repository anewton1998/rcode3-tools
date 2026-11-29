//! Cooperative graceful-shutdown plumbing for the long-running support binaries.
//!
//! A [`Shutdown`] is a cheap, shareable flag that a worker loop observes at safe
//! points. The owning binary registers SIGTERM and Ctrl-C once and triggers it;
//! the loop then stops claiming new work, releases anything it claimed but has
//! not started, and returns so the process can exit cleanly.
//!
//! The flag is built on a [`tokio::sync::watch`] channel so a worker parked in
//! [`Shutdown::wait`] (e.g. during an idle poll or a rate-limit wait) wakes the
//! instant shutdown is requested, rather than only at the next poll tick.

use std::io;

use tokio::sync::watch;

/// A cooperative, shareable shutdown flag.
///
/// `Clone` is intentionally *not* implemented: the sender must stay unique. Share
/// an `Arc<Shutdown>` across tasks instead — the worker loop borrows
/// `&Shutdown` while a signal-handler task holds a clone of the `Arc` and calls
/// [`trigger`](Self::trigger).
#[derive(Debug)]
pub struct Shutdown {
    tx: watch::Sender<bool>,
    rx: watch::Receiver<bool>,
}

impl Default for Shutdown {
    fn default() -> Self {
        Self::new()
    }
}

impl Shutdown {
    /// Create a not-yet-triggered shutdown flag.
    pub fn new() -> Self {
        let (tx, rx) = watch::channel(false);
        Self { tx, rx }
    }

    /// Signal every waiter that shutdown has been requested. Idempotent.
    pub fn trigger(&self) {
        // The receiver lives as long as this struct, so a send error is only
        // possible once every receiver was dropped — nothing left to notify.
        let _ = self.tx.send(true);
    }

    /// Whether shutdown has been requested.
    pub fn is_triggered(&self) -> bool {
        *self.rx.borrow()
    }

    /// Resolve as soon as shutdown is requested (immediately if already so).
    ///
    /// Cheap to call repeatedly and safe to race against other futures inside a
    /// `tokio::select!`, which is how the dequeue loop aborts an idle sleep or a
    /// rate-limit wait the moment a termination signal lands.
    pub async fn wait(&self) {
        let mut rx = self.rx.clone();
        while !*rx.borrow_and_update() {
            // A send error means the sender was dropped; treat that as "no
            // further updates" and stop waiting rather than looping forever.
            if rx.changed().await.is_err() {
                break;
            }
        }
    }
}

/// Wait for a termination signal (SIGTERM or Ctrl-C) and trigger `shutdown`.
///
/// Intended to be spawned as a background task by a long-running binary. On
/// Unix it listens for both SIGTERM (container / systemd stop) and SIGINT
/// (Ctrl-C); on other platforms it falls back to Ctrl-C only.
///
/// # Errors
///
/// Returns an [`io::Error`] if a signal handler cannot be registered.
pub async fn wait_for_termination(shutdown: &Shutdown) -> io::Result<()> {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            _ = terminate.recv() => {}
            // Propagate a Ctrl-C registration failure rather than discarding it:
            // an `Err` here means the handler could not be installed, which must
            // surface as an error (not be mistaken for a termination signal).
            r = tokio::signal::ctrl_c() => r?,
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await?;
    }
    shutdown.trigger();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    #[test]
    fn fresh_shutdown_is_not_triggered() {
        // GIVEN a freshly created flag
        let shutdown = Shutdown::new();
        // THEN it reports not triggered
        assert!(!shutdown.is_triggered());
    }

    #[test]
    fn trigger_marks_it_triggered_and_is_idempotent() {
        // GIVEN a fresh flag
        let shutdown = Shutdown::new();
        // WHEN triggered twice
        shutdown.trigger();
        shutdown.trigger();
        // THEN it reports triggered
        assert!(shutdown.is_triggered());
    }

    #[tokio::test]
    async fn wait_resolves_when_triggered_from_another_task() {
        // GIVEN a fresh flag and a task that triggers it shortly
        let shutdown = Arc::new(Shutdown::new());
        let trigger = {
            let s = Arc::clone(&shutdown);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(20)).await;
                s.trigger();
            })
        };
        // WHEN we wait for shutdown
        shutdown.wait().await;
        // THEN the wait resolved and the flag is set
        assert!(shutdown.is_triggered());
        trigger.await.expect("trigger task ran");
    }

    #[tokio::test]
    async fn wait_returns_immediately_when_already_triggered() {
        // GIVEN an already-triggered flag
        let shutdown = Shutdown::new();
        shutdown.trigger();
        // WHEN we wait
        // THEN it resolves without blocking
        tokio::time::timeout(Duration::from_millis(50), shutdown.wait())
            .await
            .expect("should resolve immediately");
    }
}
