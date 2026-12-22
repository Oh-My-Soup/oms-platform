//! Confined children that are killed together when the authority they run under is revoked.

use std::{
    error::Error,
    fmt,
    future::Future,
    io,
    process::ExitStatus,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use tokio::sync::Mutex;

use crate::{child::ConfinedChild, process_tree::ProcessTree};

/// A confined child shared between its client and [`RevocableChildren`]. Whoever kills the child
/// first takes it out and leaves `None`.
pub type ChildSlot = Arc<Mutex<Option<ConfinedChild>>>;

/// Like [`ChildSlot`], for a child without a sandbox that is the root of its own process tree.
pub type TreeSlot = Arc<Mutex<Option<ProcessTree>>>;

/// The authority was already revoked, so the child that should be attached was killed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Revoked;

impl fmt::Display for Revoked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the authority of this child process was revoked")
    }
}

impl Error for Revoked {}

/// The revoked flag of one authority and the children that run under it.
#[derive(Debug, Default)]
pub struct RevocableChildren {
    revoked: AtomicBool,
    attached: Mutex<Vec<ChildSlot>>,
    attached_trees: Mutex<Vec<TreeSlot>>,
}

impl RevocableChildren {
    /// An authority that is not revoked and has no children.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` once [`Self::revoke`] was called, even if a kill failed.
    pub fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::SeqCst)
    }

    /// Attach a child so that [`Self::revoke`] kills its process tree.
    ///
    /// # Errors
    ///
    /// If the authority was already revoked, also concurrently, the child is killed immediately and
    /// [`Revoked`] is returned.
    pub async fn attach(&self, slot: ChildSlot) -> Result<(), Revoked> {
        self.attach_to(&self.attached, slot).await
    }

    /// Attach a child without a sandbox so that [`Self::revoke`] kills its process tree.
    ///
    /// # Errors
    ///
    /// Same as [`Self::attach`].
    pub async fn attach_tree(&self, slot: TreeSlot) -> Result<(), Revoked> {
        self.attach_to(&self.attached_trees, slot).await
    }

    async fn attach_to<Child: KillChild>(
        &self,
        attached: &Mutex<Vec<Arc<Mutex<Option<Child>>>>>,
        slot: Arc<Mutex<Option<Child>>>,
    ) -> Result<(), Revoked> {
        let mut attached = attached.lock().await;
        if self.is_revoked() {
            drop(attached);
            let child = slot.lock().await.take();
            if let Some(mut child) = child {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort kill: the caller gets Revoked either way and dropping the child retries the kill"
                )]
                let _ = child.kill_all().await;
            }
            return Err(Revoked);
        }
        attached.push(slot);
        Ok(())
    }

    /// Set the revoked flag, then kill every attached child with its process tree.
    ///
    /// Returns the exit status of each child killed by this call.
    ///
    /// # Errors
    ///
    /// Every child is tried. If any kill fails, the first error is returned and the children that
    /// failed stay attached, so calling this again retries them.
    pub async fn revoke(&self) -> io::Result<Vec<ExitStatus>> {
        self.revoked.store(true, Ordering::SeqCst);
        let mut attached = self.attached.lock().await;
        let killed = kill_children(&mut attached).await;
        drop(attached);
        let mut attached_trees = self.attached_trees.lock().await;
        let killed_trees = kill_children(&mut attached_trees).await;
        drop(attached_trees);

        let mut statuses = killed?;
        statuses.extend(killed_trees?);
        Ok(statuses)
    }
}

/// A child whose whole process tree can be killed. Tests implement it to make a kill fail.
trait KillChild {
    fn kill_all(&mut self) -> impl Future<Output = io::Result<ExitStatus>> + Send;
}

impl KillChild for ConfinedChild {
    fn kill_all(&mut self) -> impl Future<Output = io::Result<ExitStatus>> + Send {
        self.kill_tree()
    }
}

impl KillChild for ProcessTree {
    fn kill_all(&mut self) -> impl Future<Output = io::Result<ExitStatus>> + Send {
        self.kill()
    }
}

/// Kill the child in every slot, even after one fails, and return the first error.
///
/// `slots` keeps the children that could not be killed, so another call retries them.
async fn kill_children<Child: KillChild>(
    slots: &mut Vec<Arc<Mutex<Option<Child>>>>,
) -> io::Result<Vec<ExitStatus>> {
    let mut statuses = Vec::with_capacity(slots.len());
    let mut failed = Vec::new();
    let mut first_error = None;
    for slot in &*slots {
        let mut guard = slot.lock().await;
        let Some(child) = guard.as_mut() else {
            continue;
        };
        let outcome = child.kill_all().await;
        match outcome {
            Ok(status) => {
                *guard = None;
                statuses.push(status);
            }
            Err(error) => {
                failed.push(Arc::clone(slot));
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
    }
    *slots = failed;
    match first_error {
        Some(error) => Err(error),
        None => Ok(statuses),
    }
}

#[cfg(test)]
mod tests {
    use std::future::ready;

    use super::*;

    struct FakeChild {
        name: &'static str,
        failures_left: u32,
    }

    impl KillChild for FakeChild {
        fn kill_all(&mut self) -> impl Future<Output = io::Result<ExitStatus>> + Send {
            ready(match self.failures_left.checked_sub(1) {
                Some(left) => {
                    self.failures_left = left;
                    Err(io::Error::other(self.name))
                }
                None => Ok(ExitStatus::default()),
            })
        }
    }

    fn slot(name: &'static str, failures_left: u32) -> Arc<Mutex<Option<FakeChild>>> {
        Arc::new(Mutex::new(Some(FakeChild {
            name,
            failures_left,
        })))
    }

    #[tokio::test]
    async fn failed_kill_does_not_stop_the_others_and_is_retried() {
        let second = slot("second", 0);
        let mut slots = vec![slot("first", 1), Arc::clone(&second), slot("third", 1)];

        let error = kill_children(&mut slots)
            .await
            .expect_err("a failed kill must be reported");
        assert_eq!(error.to_string(), "first");
        assert!(second.lock().await.is_none(), "second child must be killed");
        assert_eq!(slots.len(), 2, "failed children must stay tracked");

        let statuses = kill_children(&mut slots)
            .await
            .expect("the retry must kill the remaining children");
        assert_eq!(statuses.len(), 2);
        assert!(slots.is_empty());
    }
}
