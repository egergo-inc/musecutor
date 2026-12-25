//! Generate a Noise static keypair for an executor or coordinator.
//!
//! Usage: `musecutor-channel-keygen <output-dir>` writes
//! `channel-private.key` (0600) and `channel-public.key`, prints
//! the public key hex for pinning. Refuses to overwrite.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::process::ExitCode;

fn write_new(path: &std::path::Path, bytes: &[u8], secret: bool) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    if secret {
        options.mode(0o600);
    }
    options.open(path)?.write_all(bytes)
}

fn main() -> ExitCode {
    if matches!(std::env::args().nth(1).as_deref(), Some("--version" | "-V")) {
        println!(
            "{}",
            musecutor_protocol::version::version_line("musecutor-channel-keygen")
        );
        return ExitCode::SUCCESS;
    }
    let Some(dir) = std::env::args().nth(1) else {
        eprintln!("usage: musecutor-channel-keygen <output-dir>");
        return ExitCode::FAILURE;
    };
    let dir = std::path::PathBuf::from(dir);
    if std::fs::create_dir_all(&dir).is_err() {
        eprintln!("cannot create output directory");
        return ExitCode::FAILURE;
    }
    let Ok((private, public)) = musecutor_protocol::noise_channel::generate_static_keypair() else {
        eprintln!("key generation failed");
        return ExitCode::FAILURE;
    };
    if write_new(&dir.join("channel-private.key"), &private, true).is_err()
        || write_new(&dir.join("channel-public.key"), &public, false).is_err()
    {
        eprintln!("refusing to overwrite or cannot write key files");
        return ExitCode::FAILURE;
    }
    let mut hex = String::new();
    for byte in public {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    println!("channel public key hex: {hex}");
    ExitCode::SUCCESS
}
