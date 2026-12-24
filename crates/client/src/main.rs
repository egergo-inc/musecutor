//! Agent-VM client binary.
//!
//! `musecutor-client start-session <machine> <user> [--sudo] [--ttl SECS]
//! --session-file <path> <purpose...>` creates a session request,
//! polls until approval, denial, or timeout, writes the minted
//! token and the session seeds to the session file (mode `0600`,
//! never overwritten), and prints only non-secret metadata
//! (machine, user, expiry, `jti`) as JSON. Seed material never
//! reaches stdout, stderr, or any log. `run-command` reads the
//! session file back and refuses group/other-readable files.
//! Configuration: `MUSECUTOR_BASE_URL` and `MUSECUTOR_BEARER_TOKEN`
//! from the environment. How the bearer value was obtained is the
//! caller's business; this binary sends it as-is.

use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use musecutor_client::{
    Session, Transport, build_session_request, create_session_file, read_session_file,
    token_metadata, write_session_file,
};

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: musecutor-client start-session <machine> <user> [--sudo] [--ttl SECS] --session-file <path> <purpose...>\n       musecutor-client run-command <session.json> <purpose...> -- <argv...>"
    );
    ExitCode::FAILURE
}

fn run_command(args: &[String]) -> ExitCode {
    // run-command <session.json> <purpose...> -- <argv...>
    let Some(separator) = args.iter().position(|arg| arg == "--") else {
        return usage();
    };
    if separator < 3 || separator + 1 >= args.len() {
        return usage();
    }
    let session_file = match read_session_file(std::path::Path::new(&args[1])) {
        Ok(session_file) => session_file,
        Err(musecutor_client::ClientError::Io) => {
            eprintln!("cannot read session file, or its permissions are too open");
            return ExitCode::FAILURE;
        }
        Err(_) => {
            eprintln!("session file is not a valid session file");
            return ExitCode::FAILURE;
        }
    };
    let Ok(metadata) = token_metadata(&session_file.token) else {
        eprintln!("cannot read token metadata");
        return ExitCode::FAILURE;
    };
    let token = session_file.token.clone();
    let jti = metadata.jti;
    let Ok(session) = session_file.session() else {
        eprintln!("session file seeds are invalid");
        return ExitCode::FAILURE;
    };
    let Ok(base_url) = std::env::var("MUSECUTOR_BASE_URL") else {
        eprintln!("MUSECUTOR_BASE_URL must be set");
        return ExitCode::FAILURE;
    };
    let transport = Transport {
        base_url,
        bearer_token: String::new(),
    };
    let purpose = args[2..separator].join(" ");
    let command = serde_json::json!({
        "argv": args[separator + 1..],
        "cwd": null,
        "env": [],
        "timeout_secs": 120,
    });
    if let Ok(response) = transport.command(&session, &token, &jti, &command, &purpose, now()) {
        println!("{response}");
        ExitCode::SUCCESS
    } else {
        eprintln!("command failed");
        ExitCode::FAILURE
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("run-command") => run_command(&args),
        Some("start-session") if args.len() >= 4 => start_session(&args),
        _ => usage(),
    }
}

fn start_session(args: &[String]) -> ExitCode {
    let machine = &args[1];
    let user = &args[2];
    let mut sudo = false;
    let mut ttl_secs: Option<i64> = None;
    let mut session_file_path: Option<std::path::PathBuf> = None;
    let mut purpose_parts: Vec<&str> = Vec::new();
    let mut rest = args[3..].iter();
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--sudo" => sudo = true,
            "--session-file" => {
                let Some(value) = rest.next() else {
                    return usage();
                };
                if session_file_path.is_some() {
                    return usage();
                }
                session_file_path = Some(std::path::PathBuf::from(value));
            }
            "--ttl" => {
                let Some(value) = rest.next().and_then(|v| v.parse().ok()) else {
                    return usage();
                };
                ttl_secs = Some(value);
            }
            other => purpose_parts.push(other),
        }
    }
    if purpose_parts.is_empty() {
        return usage();
    }
    let Some(session_file_path) = session_file_path else {
        return usage();
    };
    let purpose = purpose_parts.join(" ");
    let (Ok(base_url), Ok(bearer_token)) = (
        std::env::var("MUSECUTOR_BASE_URL"),
        std::env::var("MUSECUTOR_BEARER_TOKEN"),
    ) else {
        eprintln!("MUSECUTOR_BASE_URL and MUSECUTOR_BEARER_TOKEN must be set");
        return ExitCode::FAILURE;
    };
    let transport = Transport {
        base_url,
        bearer_token,
    };
    let Ok(session) = Session::generate() else {
        eprintln!("key generation failed");
        return ExitCode::FAILURE;
    };
    let Ok(request) =
        build_session_request(&session, machine, user, sudo, ttl_secs, &purpose, now())
    else {
        eprintln!("request construction failed");
        return ExitCode::FAILURE;
    };
    // Reserve the 0600 session file before asking for approval, so
    // a taken or unwritable path fails before approval is spent.
    let Ok(session_file) = create_session_file(&session_file_path) else {
        eprintln!("cannot create session file; refusing to overwrite");
        return ExitCode::FAILURE;
    };
    let discard_session_file = |file: std::fs::File| {
        drop(file);
        let _ = std::fs::remove_file(&session_file_path);
    };
    if transport.create_request(&request).is_err() {
        discard_session_file(session_file);
        eprintln!("session request failed");
        return ExitCode::FAILURE;
    }
    poll_for_token(
        &transport,
        &session,
        &purpose,
        session_file,
        &session_file_path,
    )
}

fn poll_for_token(
    transport: &Transport,
    session: &Session,
    purpose: &str,
    mut session_file: std::fs::File,
    session_file_path: &std::path::Path,
) -> ExitCode {
    let discard_session_file = |file: std::fs::File| {
        drop(file);
        let _ = std::fs::remove_file(session_file_path);
    };
    eprintln!("request {} pending approval", session.request_id);
    for _ in 0..60 {
        std::thread::sleep(Duration::from_secs(5));
        if let Ok(outcome) = transport.poll(session, purpose, now()) {
            if let Some(token) = outcome.token {
                if let Ok(metadata) = write_session_file(&mut session_file, session, &token) {
                    // Metadata only: no token, no seeds, ever.
                    println!(
                        "{}",
                        serde_json::to_string(&metadata).unwrap_or_else(|_| "{}".to_owned())
                    );
                    return ExitCode::SUCCESS;
                }
                discard_session_file(session_file);
                eprintln!("cannot write session file");
                return ExitCode::FAILURE;
            }
            let status = outcome
                .request
                .get("status")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("pending");
            if status != "pending" {
                discard_session_file(session_file);
                eprintln!("request {status}");
                return ExitCode::FAILURE;
            }
        } else {
            discard_session_file(session_file);
            eprintln!("poll failed");
            return ExitCode::FAILURE;
        }
    }
    discard_session_file(session_file);
    eprintln!("approval timed out");
    ExitCode::FAILURE
}
