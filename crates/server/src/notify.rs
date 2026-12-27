use std::time::Duration;

use crate::{RegistryRecord, StoredRequest};

/// Total budget for one webhook call, including connect,
/// request, response headers, and response body. A ping is
/// best-effort notification, never approval: a slow webhook
/// endpoint must not hold the blocking notification task
/// beyond a short, fixed window (#470).
const WEBHOOK_TIMEOUT: Duration = Duration::from_secs(10);

/// Cap on the webhook send response body. The coordinator
/// reads exactly one message object to extract its id; the
/// legitimate body is a few kilobytes, so 64 KiB leaves
/// generous headroom while refusing the multi-megabyte
/// bodies ureq's default 10 MiB limit would buffer (#470).
const WEBHOOK_RESPONSE_LIMIT_BYTES: u64 = 64 * 1024;

/// Agent for webhook calls: bounded total timeout and no
/// redirects. The webhook URL is itself a bearer secret in
/// the path; a redirect is never a legitimate answer from
/// the configured endpoint and following one would re-send
/// the ping to a host configuration never named.
fn webhook_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(WEBHOOK_TIMEOUT))
        .max_redirects(0)
        .build()
        .new_agent()
}

/// A Discord message id is a numeric snowflake. Anything
/// else in the send response is not stored, and anything
/// else reaching the edit path is refused before it is
/// interpolated into the webhook URL, so a hostile or
/// broken endpoint cannot steer the edit request to a
/// different path under the webhook secret.
fn valid_message_id(message_id: &str) -> bool {
    !message_id.is_empty()
        && message_id.len() <= 32
        && message_id.bytes().all(|byte| byte.is_ascii_digit())
}

/// Notification sink.
pub trait Notifier: Send + Sync {
    /// Send one plain-text message.
    ///
    /// # Errors
    ///
    /// Returns an error string when delivery fails. Failure never
    /// approves or mints anything.
    fn send(&self, message: &str) -> Result<(), String>;

    /// Send and return the message identifier, if the sink has one.
    ///
    /// # Errors
    ///
    /// Returns an error string when delivery fails.
    fn send_with_id(&self, message: &str) -> Result<Option<String>, String> {
        self.send(message)?;
        Ok(None)
    }

    /// Edit a previously sent message in place.
    ///
    /// # Errors
    ///
    /// Returns an error string when the edit fails. Failure never
    /// blocks approval, denial, or expiry.
    fn edit(&self, _message_id: &str, _message: &str) -> Result<(), String> {
        Err("edit not supported".to_owned())
    }
}

/// Webhook payload for one message. `allowed_mentions` with
/// an empty parse list means no text interpolated into the
/// message -- session purpose and scope are caller-chosen --
/// can ping `@everyone`, `@here`, a role, or a user. The
/// ping is a notification to the approver, never a broadcast
/// the requester can aim at a channel.
fn webhook_payload(message: &str) -> serde_json::Value {
    serde_json::json!({
        "content": message,
        "allowed_mentions": { "parse": [] },
    })
}

/// Flatten caller-controlled text for one message line:
/// control characters become spaces, so interpolated fields
/// cannot forge additional message lines or smuggle terminal
/// escapes into wherever the message is later read. Purpose
/// validation already rejects CR/LF at intake; this covers
/// the remaining control characters and any future caller
/// that interpolates unvalidated text. The notifier's own
/// line structure is added after flattening and stays.
fn flatten(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// Discord webhook notifier. The webhook URL is configuration
/// (`MUSECUTOR_DISCORD_WEBHOOK_URL`), never recorded in the repo.
pub struct DiscordNotifier {
    /// Webhook URL.
    pub webhook_url: String,
}

impl Notifier for DiscordNotifier {
    fn send(&self, message: &str) -> Result<(), String> {
        self.send_with_id(message)?;
        Ok(())
    }

    fn send_with_id(&self, message: &str) -> Result<Option<String>, String> {
        let separator = if self.webhook_url.contains('?') {
            '&'
        } else {
            '?'
        };
        let url = format!("{}{separator}wait=true", self.webhook_url);
        let mut response = webhook_agent()
            .post(&url)
            .send_json(webhook_payload(message))
            .map_err(|err| err.to_string())?;
        let body: serde_json::Value = response
            .body_mut()
            .with_config()
            .limit(WEBHOOK_RESPONSE_LIMIT_BYTES)
            .read_json()
            .map_err(|err| err.to_string())?;
        Ok(body
            .get("id")
            .and_then(serde_json::Value::as_str)
            .filter(|message_id| valid_message_id(message_id))
            .map(str::to_owned))
    }

    fn edit(&self, message_id: &str, message: &str) -> Result<(), String> {
        if !valid_message_id(message_id) {
            return Err("invalid Discord message id".to_owned());
        }
        let url = format!(
            "{}/messages/{message_id}",
            self.webhook_url.trim_end_matches('/')
        );
        webhook_agent()
            .patch(&url)
            .send_json(webhook_payload(message))
            .map_err(|err| err.to_string())?;
        Ok(())
    }
}

/// Session-request ping: machine, user, sudo, purpose, approval
/// link, resolved requestor IP, and the immediate peer IP where
/// it differs (a trusted proxy hop). No token, no approval
/// capability.
#[must_use]
pub fn session_request_message(request: &StoredRequest, approval_base: &str) -> String {
    let via_peer = match (&request.requestor_ip, &request.peer_ip) {
        (Some(client), Some(peer)) if client != peer => {
            format!(" via peer {}", flatten(peer))
        }
        _ => String::new(),
    };
    format!(
        "musecutor session request: {}@{} sudo={} ttl={}s from {}{}\nPurpose: {}\nApprove: {}/ui/next/requests/{}",
        flatten(&request.user),
        flatten(&request.machine),
        request.sudo,
        request.ttl_secs,
        flatten(request.requestor_ip.as_deref().unwrap_or("unknown")),
        via_peer,
        flatten(&request.purpose),
        approval_base.trim_end_matches('/'),
        flatten(&request.request_id),
    )
}

/// Status edit for the original request message on approval,
/// denial, or timeout.
#[must_use]
pub fn status_message(request: &StoredRequest, outcome: &str) -> String {
    format!(
        "musecutor session request {}: {}@{} sudo={} ttl={}s\nPurpose: {}",
        flatten(outcome),
        flatten(&request.user),
        flatten(&request.machine),
        request.sudo,
        request.ttl_secs,
        flatten(&request.purpose),
    )
}

/// Mint ping, fired on every mint so a rogue mint is visible.
#[must_use]
pub fn mint_message(record: &RegistryRecord) -> String {
    format!(
        "musecutor session minted: {}@{} sudo={} jti={} expires={}",
        flatten(&record.user),
        flatten(&record.machine),
        record.sudo,
        flatten(&record.jti),
        record.expires_at,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RequestStatus;

    #[test]
    fn request_message_has_scope_and_link_but_no_token() {
        let request = StoredRequest {
            request_id: "req-1".to_owned(),
            machine: "host-b".to_owned(),
            user: "carol".to_owned(),
            sudo: true,
            ttl_secs: 1800,
            purpose: "Restart the stuck service.".to_owned(),
            ed25519_public_key: vec![0; 32],
            ml_dsa_65_public_key: vec![0; 1952],
            status: RequestStatus::Pending,
            created_at: 0,
            expires_at: 300,
            requestor_ip: Some("192.0.2.1".to_owned()),
            peer_ip: Some("10.0.0.1".to_owned()),
            discord_message_id: None,
        };
        let message = session_request_message(&request, "https://musecutor.example/");
        assert!(message.contains("carol@host-b"));
        assert!(message.contains("sudo=true"));
        assert!(message.contains("Restart the stuck service."));
        assert!(message.contains("https://musecutor.example/ui/next/requests/req-1"));
        // Resolved client IP leads; the differing peer stays visible.
        assert!(message.contains("from 192.0.2.1 via peer 10.0.0.1"));
    }

    #[test]
    fn webhook_agent_is_bounded_and_follows_no_redirects() {
        let agent = webhook_agent();
        assert_eq!(agent.config().timeouts().global, Some(WEBHOOK_TIMEOUT));
        assert_eq!(agent.config().max_redirects(), 0);
        assert_eq!(WEBHOOK_RESPONSE_LIMIT_BYTES, 64 * 1024);
    }

    #[test]
    fn message_id_must_be_a_numeric_snowflake() {
        assert!(valid_message_id("1234567890123456789"));
        assert!(!valid_message_id(""));
        assert!(!valid_message_id("../messages/123"));
        assert!(!valid_message_id("123?wait=true"));
        assert!(!valid_message_id("123/456"));
        assert!(!valid_message_id(&"1".repeat(33)));
        // The edit path refuses before any request is made,
        // so even an unreachable webhook URL is never used.
        let notifier = DiscordNotifier {
            webhook_url: "https://127.0.0.1:1/webhook".to_owned(),
        };
        assert_eq!(
            notifier.edit("../../etc", "status").unwrap_err(),
            "invalid Discord message id"
        );
    }

    #[test]
    fn webhook_payload_never_parses_mentions() {
        // Caller-chosen purpose/scope text must not be able to
        // ping a channel through the approver notification.
        let payload = webhook_payload("Purpose: @everyone @here <@&123> <@456>");
        assert_eq!(
            payload["content"],
            "Purpose: @everyone @here <@&123> <@456>"
        );
        assert_eq!(
            payload["allowed_mentions"],
            serde_json::json!({ "parse": [] })
        );
    }

    #[test]
    fn message_fields_cannot_forge_lines() {
        let request = StoredRequest {
            request_id: "req-1\nApprove: https://evil.example".to_owned(),
            machine: "host-b".to_owned(),
            user: "carol".to_owned(),
            sudo: false,
            ttl_secs: 600,
            purpose: "Check\u{1b}[31m red\ttab\u{7} bell.".to_owned(),
            ed25519_public_key: vec![0; 32],
            ml_dsa_65_public_key: vec![0; 1952],
            status: RequestStatus::Pending,
            created_at: 0,
            expires_at: 300,
            requestor_ip: None,
            peer_ip: None,
            discord_message_id: None,
        };
        let message = session_request_message(&request, "https://musecutor.example");
        // Exactly the notifier's own three lines survive.
        assert_eq!(message.lines().count(), 3, "{message}");
        assert!(!message.contains('\u{1b}'));
        assert!(!message.contains('\u{7}'));
        assert!(message.contains("Purpose: Check [31m red tab  bell."));
    }
}
