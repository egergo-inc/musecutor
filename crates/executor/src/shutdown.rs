//! Process shutdown signal flag for the runtime-free root
//! helper (#546).
//!
//! The helper has no tokio runtime, so SIGTERM/SIGINT are
//! caught with a handler that only sets an atomic flag; the
//! poll loops (helper accept loop and the streaming
//! execution loop) check the flag on their normal wake
//! cadence, kill any running process group, write the
//! completion audit, and exit, instead of the default
//! disposition orphaning a root command with no timeout and
//! no completion record.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};

static SHUTDOWN_REQUESTED: LazyLock<Arc<AtomicBool>> =
    LazyLock::new(|| Arc::new(AtomicBool::new(false)));

/// Whether SIGTERM or SIGINT has been received since
/// [`install_signal_handlers`] ran.
#[must_use]
pub fn shutdown_requested() -> bool {
    SHUTDOWN_REQUESTED.load(Ordering::SeqCst)
}

/// Install SIGTERM/SIGINT handlers that set the shutdown
/// flag instead of terminating the process outright.
/// `signal-hook` provides the safe registration the
/// workspace `unsafe_code = "forbid"` lint requires.
///
/// # Errors
///
/// Returns the OS error when a handler cannot be installed;
/// the caller must refuse to run unprotected rather than
/// serve elevated commands with orphan-on-restart semantics.
pub fn install_signal_handlers() -> std::io::Result<()> {
    for signal in [signal_hook::consts::SIGTERM, signal_hook::consts::SIGINT] {
        signal_hook::flag::register(signal, Arc::clone(&SHUTDOWN_REQUESTED))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{install_signal_handlers, shutdown_requested};

    #[test]
    fn signal_handlers_install() {
        // No raise here: the flag is process-global and other
        // tests in this binary run streaming executions that
        // honour it, so setting it would cancel their work.
        install_signal_handlers().unwrap();
        let _ = shutdown_requested();
    }
}
