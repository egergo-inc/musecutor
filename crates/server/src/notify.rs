use crate::{RegistryRecord, StoredRequest};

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
        let mut response = ureq::post(&url)
            .send_json(serde_json::json!({ "content": message }))
            .map_err(|err| err.to_string())?;
        let body: serde_json::Value = response
            .body_mut()
            .read_json()
            .map_err(|err| err.to_string())?;
        Ok(body
            .get("id")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned))
    }

    fn edit(&self, message_id: &str, message: &str) -> Result<(), String> {
        let url = format!(
            "{}/messages/{message_id}",
            self.webhook_url.trim_end_matches('/')
        );
        ureq::patch(&url)
            .send_json(serde_json::json!({ "content": message }))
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
        (Some(client), Some(peer)) if client != peer => format!(" via peer {peer}"),
        _ => String::new(),
    };
    format!(
        "musecutor session request: {}@{} sudo={} ttl={}s from {}{}\nPurpose: {}\nApprove: {}/ui/requests/{}",
        request.user,
        request.machine,
        request.sudo,
        request.ttl_secs,
        request.requestor_ip.as_deref().unwrap_or("unknown"),
        via_peer,
        request.purpose,
        approval_base.trim_end_matches('/'),
        request.request_id,
    )
}

/// Status edit for the original request message on approval,
/// denial, or timeout.
#[must_use]
pub fn status_message(request: &StoredRequest, outcome: &str) -> String {
    format!(
        "musecutor session request {outcome}: {}@{} sudo={} ttl={}s\nPurpose: {}",
        request.user, request.machine, request.sudo, request.ttl_secs, request.purpose,
    )
}

/// Mint ping, fired on every mint so a rogue mint is visible.
#[must_use]
pub fn mint_message(record: &RegistryRecord) -> String {
    format!(
        "musecutor session minted: {}@{} sudo={} jti={} expires={}",
        record.user, record.machine, record.sudo, record.jti, record.expires_at,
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
            user: "egergo".to_owned(),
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
        assert!(message.contains("egergo@host-b"));
        assert!(message.contains("sudo=true"));
        assert!(message.contains("Restart the stuck service."));
        assert!(message.contains("https://musecutor.example/ui/requests/req-1"));
        // Resolved client IP leads; the differing peer stays visible.
        assert!(message.contains("from 192.0.2.1 via peer 10.0.0.1"));
    }
}
