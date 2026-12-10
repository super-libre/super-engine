// SPDX-License-Identifier: GPL-3.0-only
//! The signals that stop a daemon.

use std::future::Future;
#[cfg(unix)]
use tokio::signal::unix::{Signal, SignalKind};

/// Start watching for SIGINT and SIGTERM, and return a future that completes
/// when either arrives.
///
/// Both, because `systemctl stop` and a plain `kill` send SIGTERM. A daemon
/// that watches only SIGINT (`tokio::signal::ctrl_c`) dies to SIGTERM's
/// default disposition and skips its graceful path. That path is what stops
/// a subprocess backend's `systemd-run --user` unit, which is not a child in
/// the daemon's cgroup, so nothing else reaps it: the backend stays up with
/// its whole model resident until `subprocess::cleanup_orphans` sweeps it at
/// the next start.
///
/// The handlers are installed by this call, not when the future is first
/// polled, so a signal that arrives while the daemon is still starting is
/// caught too. Call it early in `main`, inside the runtime.
///
/// A signal that cannot be watched is logged, and the future waits on the
/// other. It does not panic: it usually runs in a spawned task, where a panic
/// would leave a daemon that can never shut down at all.
#[cfg(unix)]
pub fn signal() -> impl Future<Output = ()> + Send {
    let mut interrupt = watch(SignalKind::interrupt(), "SIGINT");
    let mut terminate = watch(SignalKind::terminate(), "SIGTERM");
    async move {
        tokio::select! {
            () = received(interrupt.as_mut()) => {
                log::info!("Received SIGINT, initiating shutdown...");
            }
            () = received(terminate.as_mut()) => {
                log::info!("Received SIGTERM, initiating shutdown...");
            }
        }
    }
}

#[cfg(unix)]
fn watch(kind: SignalKind, name: &str) -> Option<Signal> {
    tokio::signal::unix::signal(kind)
        .inspect_err(|e| log::error!("cannot listen for {name}: {e}"))
        .ok()
}

/// Completes when `signal` next arrives, and never for a signal that could
/// not be watched.
#[cfg(unix)]
async fn received(signal: Option<&mut Signal>) {
    match signal {
        Some(signal) => {
            signal.recv().await;
        }
        None => std::future::pending().await,
    }
}

/// Start watching for the console events that stop a process on Windows, and
/// return a future that completes when one arrives: Ctrl+C or Ctrl+Break in
/// the daemon's console, its console closing, the user logging off, or the
/// system shutting down. A daemon started with no console gets only the last
/// two.
///
/// As on Unix, the handlers are installed by this call, and one that cannot
/// be installed is logged and never completes.
#[cfg(windows)]
pub fn signal() -> impl Future<Output = ()> + Send {
    use tokio::signal::windows;

    // The five listeners are five types with no trait in common, so a macro
    // rather than a function waits on each.
    macro_rules! received {
        ($listener:expr, $name:literal) => {{
            let listener =
                $listener.inspect_err(|e| log::error!("cannot listen for {}: {e}", $name));
            async move {
                match listener {
                    Ok(mut listener) => {
                        listener.recv().await;
                    }
                    Err(_) => std::future::pending::<()>().await,
                }
            }
        }};
    }

    let ctrl_c = received!(windows::ctrl_c(), "Ctrl+C");
    let ctrl_break = received!(windows::ctrl_break(), "Ctrl+Break");
    let close = received!(windows::ctrl_close(), "the console closing");
    let logoff = received!(windows::ctrl_logoff(), "the user logging off");
    let shutdown = received!(windows::ctrl_shutdown(), "the system shutting down");
    async move {
        tokio::select! {
            () = ctrl_c => log::info!("Received Ctrl+C, initiating shutdown..."),
            () = ctrl_break => log::info!("Received Ctrl+Break, initiating shutdown..."),
            () = close => log::info!("Console closed, initiating shutdown..."),
            () = logoff => log::info!("User logging off, initiating shutdown..."),
            () = shutdown => log::info!("System shutting down, initiating shutdown..."),
        }
    }
}
