//! Generate a Noise static keypair for an executor or coordinator.
//!
//! Usage: `musecutor-channel-keygen <output-dir>` writes
//! `channel-private.key` (0600) and `channel-public.key`, prints
//! the public key hex for pinning. Refuses to overwrite.

use std::process::ExitCode;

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
    // Files are fsynced as written and the directory after the
    // pair (#544): a crash must not leave a zero-filled private
    // key behind. On failure the file this run already wrote is
    // removed, so a partial pair never blocks a retry; a file
    // that existed before is never touched.
    let private_path = dir.join("channel-private.key");
    if musecutor_protocol::key_file::write_new_key_file(&private_path, &private, true).is_err() {
        eprintln!("refusing to overwrite or cannot write key files");
        return ExitCode::FAILURE;
    }
    if musecutor_protocol::key_file::write_new_key_file(
        &dir.join("channel-public.key"),
        &public,
        false,
    )
    .is_err()
        || musecutor_protocol::key_file::sync_directory(&dir).is_err()
    {
        eprintln!("refusing to overwrite or cannot write key files");
        let _ = std::fs::remove_file(&private_path);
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
