//! Agent-VM client binary.
//!
//! `musecutor-client start-session <machine> <user> [--sudo] [--ttl SECS]
//! <purpose...>` creates a session request, polls until approval,
//! denial, or timeout, and prints the minted token as JSON.
//! Configuration: `MUSECUTOR_BASE_URL` and `MUSECUTOR_BEARER_TOKEN`
//! from the environment. How the bearer value was obtained is the
//! caller's business; this binary sends it as-is.

use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use musecutor_client::{Session, Transport, build_session_request};

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: musecutor-client start-session <machine> <user> [--sudo] [--ttl SECS] <purpose...>\n       musecutor-client run-command <session.json> <purpose...> -- <argv...>"
    );
    ExitCode::FAILURE
}

fn decode_seed(text: &str) -> Option<[u8; 32]> {
    use base64ct::{Base64UrlUnpadded, Encoding};
    Base64UrlUnpadded::decode_vec(text).ok()?.try_into().ok()
}

fn token_jti(token: &str) -> Option<String> {
    use base64ct::{Base64UrlUnpadded, Encoding};
    let value: serde_json::Value = serde_json::from_str(token).ok()?;
    let payload = value.get("payload")?.as_str()?;
    let claims: serde_json::Value =
        serde_json::from_slice(&Base64UrlUnpadded::decode_vec(payload).ok()?).ok()?;
    claims.get("jti")?.as_str().map(str::to_owned)
}

fn run_command(args: &[String]) -> ExitCode {
    // run-command <session.json> <purpose...> -- <argv...>
    let Some(separator) = args.iter().position(|arg| arg == "--") else {
        return usage();
    };
    if separator < 3 || separator + 1 >= args.len() {
        return usage();
    }
    let Ok(text) = std::fs::read_to_string(&args[1]) else {
        eprintln!("cannot read session file");
        return ExitCode::FAILURE;
    };
    let Ok(session_json) = serde_json::from_str::<serde_json::Value>(&text) else {
        eprintln!("session file is not JSON");
        return ExitCode::FAILURE;
    };
    let (Some(request_id), Some(token), Some(ed_seed), Some(ml_seed)) = (
        session_json.get("request_id").and_then(|v| v.as_str()),
        session_json.get("token").and_then(|v| v.as_str()),
        session_json
            .get("ed25519_seed")
            .and_then(|v| v.as_str())
            .and_then(decode_seed),
        session_json
            .get("ml_dsa_65_seed")
            .and_then(|v| v.as_str())
            .and_then(decode_seed),
    ) else {
        eprintln!("session file missing fields");
        return ExitCode::FAILURE;
    };
    let Some(jti) = token_jti(token) else {
        eprintln!("cannot read token jti");
        return ExitCode::FAILURE;
    };
    let Ok(base_url) = std::env::var("MUSECUTOR_BASE_URL") else {
        eprintln!("MUSECUTOR_BASE_URL must be set");
        return ExitCode::FAILURE;
    };
    let session = Session::from_seeds(request_id.to_owned(), ed_seed, ml_seed);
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
    if let Ok(response) = transport.command(&session, token, &jti, &command, &purpose, now()) {
        println!("{response}");
        ExitCode::SUCCESS
    } else {
        eprintln!("command failed");
        ExitCode::FAILURE
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("run-command") {
        return run_command(&args);
    }
    if args.first().map(String::as_str) != Some("start-session") || args.len() < 4 {
        return usage();
    }
    let machine = &args[1];
    let user = &args[2];
    let mut sudo = false;
    let mut ttl_secs: Option<i64> = None;
    let mut purpose_parts: Vec<&str> = Vec::new();
    let mut rest = args[3..].iter();
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--sudo" => sudo = true,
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
    if transport.create_request(&request).is_err() {
        eprintln!("session request failed");
        return ExitCode::FAILURE;
    }
    eprintln!("request {} pending approval", session.request_id);
    for _ in 0..60 {
        std::thread::sleep(Duration::from_secs(5));
        if let Ok(outcome) = transport.poll(&session, &purpose, now()) {
            if let Some(token) = outcome.token {
                println!(
                    "{}",
                    serde_json::json!({
                        "request_id": session.request_id,
                        "token": token,
                    })
                );
                return ExitCode::SUCCESS;
            }
            let status = outcome
                .request
                .get("status")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("pending");
            if status != "pending" {
                eprintln!("request {status}");
                return ExitCode::FAILURE;
            }
        } else {
            eprintln!("poll failed");
            return ExitCode::FAILURE;
        }
    }
    eprintln!("approval timed out");
    ExitCode::FAILURE
}
