//! A daemon that closes the connection must not kill the application.
//!
//! The shim writes to its socket on the application's thread. Such a write
//! raises SIGPIPE, whose default action ends the process, and an application
//! that is not written in Rust usually keeps that default.

use std::io::{ErrorKind, IoSlice};
use std::mem::zeroed;
use std::ptr::{null, null_mut};

use tokio::net::{UnixListener, UnixStream};

const CHILD: &str = "SIGPIPE_TEST_CHILD";
const NAME: &str = "tests::sigpipe::closed_daemon_connection_does_not_kill_the_application";

/// Writes to a connection that its peer closed, the way the transport does.
/// It connects like the client: Apple systems get SO_NOSIGPIPE only then, not
/// for a socket pair.
fn write_to_closed_peer() -> ErrorKind {
    let dir = tempfile::tempdir().expect("temporary directory");
    let path = dir.path().join("daemon.sock");
    crate::state::runtime().block_on(async {
        let listener = UnixListener::bind(&path).expect("listen");
        let stream = UnixStream::connect(&path).await.expect("connect");
        drop(listener.accept().await.expect("accept"));
        stream.writable().await.expect("writable");
        stream.try_write_vectored(&[IoSlice::new(b"x")]).expect_err("the peer is gone").kind()
    })
}

/// Whether SIGPIPE is (blocked, pending) for this thread.
fn sigpipe_state() -> (bool, bool) {
    // SAFETY: both calls only write the two local signal sets.
    unsafe {
        let (mut mask, mut pending) = (zeroed(), zeroed());
        assert_eq!(libc::pthread_sigmask(libc::SIG_BLOCK, null(), &mut mask), 0);
        assert_eq!(libc::sigpending(&mut pending), 0);
        (
            libc::sigismember(&mask, libc::SIGPIPE) == 1,
            libc::sigismember(&pending, libc::SIGPIPE) == 1,
        )
    }
}

/// Runs itself again in a child: the signal action belongs to the process.
#[test]
fn closed_daemon_connection_does_not_kill_the_application() {
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args(["--exact", NAME, "--nocapture"])
            .env(CHILD, "1")
            .output()
            .expect("run the child");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{}\n{stdout}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    // SAFETY: restores the default action, with which a C program starts.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    assert_eq!(write_to_closed_peer(), ErrorKind::BrokenPipe);
    assert_eq!(sigpipe_state(), (false, false), "the application's mask must be restored");

    // SAFETY: the signal set is a local that sigemptyset initializes.
    unsafe {
        let mut set = zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGPIPE);
        assert_eq!(libc::pthread_sigmask(libc::SIG_BLOCK, &set, null_mut()), 0);
    }
    assert_eq!(write_to_closed_peer(), ErrorKind::BrokenPipe);
    assert_eq!(sigpipe_state(), (true, false), "the shim must take back its own signal");

    // SAFETY: the signal is blocked, so it only becomes pending.
    assert_eq!(unsafe { libc::raise(libc::SIGPIPE) }, 0);
    assert_eq!(write_to_closed_peer(), ErrorKind::BrokenPipe);
    assert_eq!(sigpipe_state(), (true, true), "the application's own signal must stay");
}
