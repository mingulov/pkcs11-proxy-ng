//! Keeps SIGPIPE away from the application.

use std::mem::MaybeUninit;

/// Blocks SIGPIPE on the calling thread while it lives.
///
/// The shim does its socket I/O on the application's thread. Writing to a
/// connection that the daemon closed raises SIGPIPE there, and its default
/// action ends the process. The signal action belongs to the application, so
/// the shim blocks the signal, discards the one it caused, and restores the
/// mask. Rust's own programs ignore SIGPIPE, but a library cannot rely on it.
///
/// Not for Apple systems. They send the signal to the whole process, so another
/// thread would take it. Their sockets have SO_NOSIGPIPE instead, which std, mio
/// and socket2 set on every socket they open.
pub(crate) struct SigpipeGuard {
    set: libc::sigset_t,
    was_blocked: bool,
    /// Not `Send`: the signal mask belongs to the thread.
    _thread: std::marker::PhantomData<*const ()>,
}

impl SigpipeGuard {
    /// Returns `None` if a SIGPIPE is waiting already. The application then
    /// blocks the signal itself, and must still find it afterwards.
    pub(crate) fn new() -> Option<Self> {
        if sigpipe_is_pending() {
            return None;
        }
        let mut set = MaybeUninit::uninit();
        let mut old = MaybeUninit::uninit();
        // SAFETY: sigemptyset initializes `set` before it is read, and
        // pthread_sigmask initializes `old` when it returns 0.
        unsafe {
            libc::sigemptyset(set.as_mut_ptr());
            libc::sigaddset(set.as_mut_ptr(), libc::SIGPIPE);
            let set = set.assume_init();
            if libc::pthread_sigmask(libc::SIG_BLOCK, &set, old.as_mut_ptr()) != 0 {
                return None;
            }
            let was_blocked = libc::sigismember(old.as_ptr(), libc::SIGPIPE) == 1;
            Some(Self { set, was_blocked, _thread: std::marker::PhantomData })
        }
    }
}

impl Drop for SigpipeGuard {
    fn drop(&mut self) {
        if sigpipe_is_pending() {
            // A zero timeout: another thread may have taken a signal that was
            // sent to the whole process, and this must never wait.
            // SAFETY: both arguments are initialized and outlive the call.
            unsafe {
                let now = libc::timespec { tv_sec: 0, tv_nsec: 0 };
                libc::sigtimedwait(&self.set, std::ptr::null_mut(), &now);
            }
        }
        if !self.was_blocked {
            // SAFETY: `set` is initialized; the old mask is not wanted.
            unsafe {
                libc::pthread_sigmask(libc::SIG_UNBLOCK, &self.set, std::ptr::null_mut());
            }
        }
    }
}

fn sigpipe_is_pending() -> bool {
    let mut pending = MaybeUninit::uninit();
    // SAFETY: sigpending initializes the set when it returns 0.
    unsafe {
        libc::sigpending(pending.as_mut_ptr()) == 0
            && libc::sigismember(pending.as_ptr(), libc::SIGPIPE) == 1
    }
}
