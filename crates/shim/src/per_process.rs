//! Global state that a forked child does not inherit.

use std::ops::Deref;
use std::sync::atomic::{AtomicPtr, Ordering};

/// A global of which every process has its own copy, empty at first.
///
/// Only the thread that calls `fork()` exists in the child. A lock that another
/// thread held at that moment stays locked there forever, and what it guards
/// may be half changed. The child therefore never looks at the parent's copy.
/// That copy is leaked, because dropping it could touch the same locks and the
/// parent's connection.
///
/// A plain `Mutex` or `OnceLock` cannot replace the pointer: after a fork it
/// could itself be locked.
pub(crate) struct PerProcess<T>(AtomicPtr<Owned<T>>);

struct Owned<T> {
    pid: u32,
    value: T,
}

// SAFETY of sharing: `AtomicPtr` is `Sync` for every `T`, so the bound is stated here.
impl<T: Send + Sync> PerProcess<T> {
    pub(crate) const fn new() -> Self {
        Self(AtomicPtr::new(std::ptr::null_mut()))
    }
}

impl<T: Default> PerProcess<T> {
    fn for_pid(&self, pid: u32) -> &T {
        let mut current = self.0.load(Ordering::Acquire);
        // SAFETY: a published copy is never freed or changed except through `T`.
        while unsafe { current.as_ref() }.is_none_or(|owned| owned.pid != pid) {
            let new = Box::into_raw(Box::new(Owned { pid, value: T::default() }));
            match self.0.compare_exchange(current, new, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => current = new,
                Err(winner) => {
                    // SAFETY: `new` was not published, so nobody else has it.
                    drop(unsafe { Box::from_raw(new) });
                    current = winner;
                }
            }
        }
        // SAFETY: as above, and the loop ends only on a non-null pointer.
        unsafe { &(*current).value }
    }
}

impl<T: Default> Deref for PerProcess<T> {
    type Target = T;

    fn deref(&self) -> &T {
        self.for_pid(std::process::id())
    }
}

#[cfg(test)]
mod tests {
    use super::PerProcess;
    use std::sync::Mutex;

    #[test]
    fn a_process_keeps_its_copy_and_a_child_gets_an_empty_one() {
        let cell: PerProcess<Mutex<Vec<u8>>> = PerProcess::new();
        let held = cell.for_pid(1).lock().unwrap();
        // The parent's lock is held here, as if by a thread that is gone.
        cell.for_pid(2).try_lock().expect("the child's lock is free").push(7);
        assert_eq!(*cell.for_pid(2).lock().unwrap(), [7]);
        drop(held);
    }

    #[test]
    fn racing_threads_agree_on_one_copy() {
        let cell: PerProcess<Mutex<u32>> = PerProcess::new();
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| *cell.lock().unwrap() += 1);
            }
        });
        assert_eq!(*cell.lock().unwrap(), 8);
    }
}
