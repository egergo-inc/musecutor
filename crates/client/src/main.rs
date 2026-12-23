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
        "usage: musecutor-client start-session <machine> <user> [--sudo] [--ttl SECS] <purpose...>"
    );
    ExitCode::FAILURE
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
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
