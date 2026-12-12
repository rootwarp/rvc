//! Readiness of a program without `sd_notify` ([`Health`]): `launch` waits for it, and so does
//! `cl-node wait-ready`, the `ExecStartPost=` of `rvc-signer.service`.

use std::time::Duration;

use rustix::process::{test_kill_process, Pid};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};

use crate::units::Health;

/// One check's limit. A program can listen long before it answers.
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
/// The wait between two checks.
const PROBE_INTERVAL: Duration = Duration::from_millis(250);

/// Whether `health` passes now: a 2xx status, then a TCP connection if it asks for one.
async fn passes(health: &Health) -> bool {
    let check = async {
        let mut http = TcpStream::connect(health.http).await?;
        let request = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            health.path, health.http
        );
        http.write_all(request.as_bytes()).await?;
        // `HTTP/1.1 200`: the status is all that counts.
        let mut status = [0u8; 12];
        http.read_exact(&mut status).await?;
        let ok = status.starts_with(b"HTTP/1.") && status[8..10] == *b" 2";
        if let (true, Some(tcp)) = (ok, health.tcp) {
            TcpStream::connect(tcp).await?;
        }
        Ok::<bool, std::io::Error>(ok)
    };
    matches!(timeout(PROBE_TIMEOUT, check).await, Ok(Ok(true)))
}

/// Returns once `health` passes.
pub async fn ready(health: &Health) {
    while !passes(health).await {
        sleep(PROBE_INTERVAL).await;
    }
}

/// `cl-node wait-ready`: `Ok` once `health` passes, `Err` once the process `pid` is gone. The
/// caller bounds the wait (`TimeoutStartSec=`).
pub fn wait_ready(pid: Pid, health: &Health) -> Result<(), String> {
    let gone = async {
        while test_kill_process(pid).is_ok() {
            sleep(PROBE_INTERVAL).await;
        }
    };
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("tokio runtime: {e}"))?
        .block_on(async {
            tokio::select! {
                () = ready(health) => Ok(()),
                () = gone => Err(format!("pid {} exited before it was ready", pid.as_raw_nonzero())),
            }
        })
}
