//! Reads the head of an HTTP/1.1 request for the daemon's small local sockets.

use std::io;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};

/// Plenty for the few header lines that a local client sends.
const MAX_HEAD: usize = 8 * 1024;
/// For the whole head, so that a slow client cannot hold its connection.
const READ_TIMEOUT: Duration = Duration::from_secs(2);

/// Returns the request line. Waits for the blank line that ends the head,
/// because the head may arrive in several pieces, and answering earlier breaks
/// the connection for a client that is still writing.
///
/// A client that stops after the request line is still answered: at the end of
/// its input, or when the time or the size limit is reached.
pub(super) async fn read_request_line(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<String> {
    let mut head = Vec::with_capacity(1024);
    let whole_head = async {
        let mut limited = stream.take(MAX_HEAD as u64);
        while !is_complete(&head) {
            if limited.read_buf(&mut head).await? == 0 {
                break;
            }
        }
        Ok::<_, io::Error>(())
    };
    let in_time = match tokio::time::timeout(READ_TIMEOUT, whole_head).await {
        Ok(result) => result.map(|()| true)?,
        Err(_) => false,
    };
    if !in_time && !head.contains(&b'\n') {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "request read timeout"));
    }
    Ok(String::from_utf8_lossy(&head).lines().next().unwrap_or("").to_string())
}

fn is_complete(head: &[u8]) -> bool {
    head.windows(4).any(|end| end == b"\r\n\r\n") || head.windows(2).any(|end| end == b"\n\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    /// Sends `pieces` one second apart if `slow`, then closes or stays silent.
    async fn read(pieces: &[&[u8]], slow: bool, close: bool) -> io::Result<String> {
        let (mut client, mut daemon) = tokio::io::duplex(64);
        let pieces: Vec<Vec<u8>> = pieces.iter().map(|piece| piece.to_vec()).collect();
        let writer = tokio::spawn(async move {
            for piece in pieces {
                if client.write_all(&piece).await.is_err() {
                    return;
                }
                if slow {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
            if !close {
                std::future::pending::<()>().await;
            }
        });
        let line = read_request_line(&mut daemon).await;
        writer.abort();
        line
    }

    #[tokio::test(start_paused = true)]
    async fn waits_for_the_whole_head() {
        for pieces in [
            &[b"GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n".as_slice()][..],
            &[b"GET", b" /metrics HTTP/1.1\r", b"\nHost: x\r\n\r", b"\n"],
            &[b"GET /metrics HTTP/1.1\n", b"\n"],
        ] {
            assert_eq!(read(pieces, false, false).await.unwrap(), "GET /metrics HTTP/1.1");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn answers_a_client_that_sends_only_the_request_line() {
        for close in [true, false] {
            let line = read(&[b"GET /metrics\r\n"], false, close).await.unwrap();
            assert_eq!(line, "GET /metrics", "close: {close}");
        }
        assert_eq!(read(&[b"GET /metrics"], false, true).await.unwrap(), "GET /metrics");
    }

    #[tokio::test(start_paused = true)]
    async fn slow_and_silent_clients_do_not_hold_the_connection() {
        let start = tokio::time::Instant::now();
        let error = read(&[], false, false).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        // A steady trickle does not extend the time.
        let error = read(&[b"G", b"E", b"T", b" ", b"/"], true, false).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(start.elapsed(), READ_TIMEOUT * 2);
    }

    #[tokio::test(start_paused = true)]
    async fn an_endless_head_is_cut_off() {
        let start = tokio::time::Instant::now();
        let header = [b'a'; 2 * MAX_HEAD];
        let line = read(&[b"GET /metrics HTTP/1.1\r\n", &header], false, false).await.unwrap();
        assert_eq!(line, "GET /metrics HTTP/1.1");
        assert_eq!(start.elapsed(), Duration::ZERO, "the size limit ends the read");
    }
}
