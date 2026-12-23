//! Generate issuer key material and a master token.
//!
//! Usage: `musecutor-keygen <output-dir>` writes `issuer-ed25519.seed`,
//! `issuer-ml-dsa-65.seed` (0600), `issuer-ed25519.pub`,
//! `issuer-ml-dsa-65.pub`, and prints the master token plus its
//! SHA-384 hex for server configuration. Refuses to overwrite.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::process::ExitCode;

use base64ct::{Base64UrlUnpadded, Encoding};
use sha2::{Digest, Sha384};

fn write_new(path: &std::path::Path, bytes: &[u8], secret: bool) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    if secret {
        options.mode(0o600);
    }
    options.open(path)?.write_all(bytes)
}

fn main() -> ExitCode {
    let Some(dir) = std::env::args().nth(1) else {
        eprintln!("usage: musecutor-keygen <output-dir>");
        return ExitCode::FAILURE;
    };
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
    let Ok(signing) = musecutor_server::issuer_signing_key("issuer-1", &ed_seed, &ml_seed) else {
        return ExitCode::FAILURE;
    };
    let verifying = signing.verifying_key();
    let files: [(&str, &[u8], bool); 4] = [
        ("issuer-ed25519.seed", &ed_seed, true),
        ("issuer-ml-dsa-65.seed", &ml_seed, true),
        ("issuer-ed25519.pub", verifying.ed25519.as_bytes(), false),
        ("issuer-ml-dsa-65.pub", &verifying.ml_dsa_65.encode(), false),
    ];
    for (name, bytes, secret) in files {
        if write_new(&dir.join(name), bytes, secret).is_err() {
            eprintln!("refusing to overwrite or cannot write {name}");
            return ExitCode::FAILURE;
        }
    }
    let token = Base64UrlUnpadded::encode_string(&master);
    let hash = Sha384::digest(token.as_bytes());
    let mut hash_hex = String::new();
    for byte in hash {
        use std::fmt::Write as _;
        let _ = write!(hash_hex, "{byte:02x}");
    }
    println!("master token (store in vault, shown once): {token}");
    println!("MUSECUTOR_MASTER_TOKEN_SHA384_HEX={hash_hex}");
    ExitCode::SUCCESS
}
