//! Generate issuer key material, a master token, and the
//! VAPID private key for web-push.
//!
//! Usage: `musecutor-keygen <output-dir> <kid>` writes
//! `issuer-ed25519.seed`, `issuer-ml-dsa-65.seed` (0600),
//! `issuer-ed25519.pub`, `issuer-ml-dsa-65.pub`,
//! `master-token` (0600), and `vapid-private.key` (0600, raw
//! 32-byte P-256 scalar). Prints the kid, public-key SHA-384
//! fingerprints, the master-token hash hex, and the VAPID
//! public key for server configuration. Private material
//! never reaches the terminal. Refuses to overwrite.

use std::process::ExitCode;

use base64ct::{Base64UrlUnpadded, Encoding};
use sha2::{Digest, Sha384};

fn hex(bytes: &[u8]) -> String {
    let mut out = String::new();
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

const USAGE: &str = "usage: musecutor-keygen <output-dir> <kid>";

fn generate_vapid() -> Option<([u8; 32], String)> {
    musecutor_server::push_subscriptions::VapidKey::generate().ok()
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let positional = match musecutor_protocol::key_file::parse_keygen_args(&argv, 2) {
        Ok(musecutor_protocol::key_file::KeygenArgs::Help) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Ok(musecutor_protocol::key_file::KeygenArgs::Version) => {
            println!(
                "{}",
                musecutor_protocol::version::version_line("musecutor-keygen")
            );
            return ExitCode::SUCCESS;
        }
        Ok(musecutor_protocol::key_file::KeygenArgs::Positional(positional)) => positional,
        Err(reason) => {
            eprintln!("{reason}\n{USAGE}");
            return ExitCode::FAILURE;
        }
    };
    let [dir, kid] = positional.as_slice() else {
        eprintln!("{USAGE}");
        return ExitCode::FAILURE;
    };
    let kid = kid.clone();
    if kid.is_empty() || kid.chars().any(char::is_whitespace) {
        eprintln!("kid must be non-empty without whitespace");
        return ExitCode::FAILURE;
    }
    let dir = std::path::PathBuf::from(dir);
    if std::fs::create_dir_all(&dir).is_err() {
        eprintln!("cannot create output directory");
        return ExitCode::FAILURE;
    }
    let mut ed_seed = [0_u8; 32];
    let mut ml_seed = [0_u8; 32];
    let mut master = [0_u8; 32];
    if getrandom::fill(&mut ed_seed).is_err()
        || getrandom::fill(&mut ml_seed).is_err()
        || getrandom::fill(&mut master).is_err()
    {
        eprintln!("random generation failed");
        return ExitCode::FAILURE;
    }
    let Ok(signing) = musecutor_server::issuer_signing_key(&kid, &ed_seed, &ml_seed) else {
        return ExitCode::FAILURE;
    };
    let verifying = signing.verifying_key();
    let token = Base64UrlUnpadded::encode_string(&master);
    let Some((vapid_private, vapid_public)) = generate_vapid() else {
        eprintln!("random generation failed");
        return ExitCode::FAILURE;
    };
    let files: [(&str, &[u8], bool); 6] = [
        ("issuer-ed25519.seed", &ed_seed, true),
        ("issuer-ml-dsa-65.seed", &ml_seed, true),
        ("issuer-ed25519.pub", verifying.ed25519.as_bytes(), false),
        ("issuer-ml-dsa-65.pub", &verifying.ml_dsa_65.encode(), false),
        ("master-token", token.as_bytes(), true),
        ("vapid-private.key", &vapid_private, true),
    ];
    // Every file is fsynced as written and the directory after
    // the set (#544): a crash must not leave zero-filled seeds
    // behind. On failure the files this run already wrote are
    // removed, so a partial set never blocks a retry; files
    // that existed before are never touched.
    let mut written: Vec<std::path::PathBuf> = Vec::new();
    for (name, bytes, secret) in files {
        let path = dir.join(name);
        if musecutor_protocol::key_file::write_new_key_file(&path, bytes, secret).is_err() {
            eprintln!("refusing to overwrite or cannot write {name}");
            for path in &written {
                let _ = std::fs::remove_file(path);
            }
            return ExitCode::FAILURE;
        }
        written.push(path);
    }
    if musecutor_protocol::key_file::sync_directory(&dir).is_err() {
        eprintln!("cannot fsync output directory");
        for path in &written {
            let _ = std::fs::remove_file(path);
        }
        return ExitCode::FAILURE;
    }
    println!("kid: {kid}");
    println!(
        "issuer-ed25519.pub sha384: {}",
        hex(&Sha384::digest(verifying.ed25519.as_bytes()))
    );
    println!(
        "issuer-ml-dsa-65.pub sha384: {}",
        hex(&Sha384::digest(verifying.ml_dsa_65.encode()))
    );
    println!("master token written to master-token (0600); paste into vault, then delete");
    println!(
        "MUSECUTOR_MASTER_TOKEN_SHA384_HEX={}",
        hex(&Sha384::digest(token.as_bytes()))
    );
    println!(
        "vapid-private.key written (0600); set MUSECUTOR_VAPID_PRIVATE_KEY_FILE to it \
         and MUSECUTOR_VAPID_SUBJECT to a mailto:/https: contact URI to enable web-push"
    );
    println!("vapid public key: {vapid_public}");
    ExitCode::SUCCESS
}
