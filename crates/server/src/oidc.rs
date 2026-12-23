use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;

use base64ct::{Base64UrlUnpadded, Encoding};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::ui::Principal;

/// OIDC client configuration. The client secret is configuration,
/// never recorded in the repo.
#[derive(Clone, Debug)]
pub struct OidcConfig {
    /// Issuer base URL, e.g. `https://idp.example.com`.
    pub issuer: String,
    /// Client identifier registered with the provider.
    pub client_id: String,
    /// Redirect URI registered with the provider.
    pub redirect_uri: String,
    /// ACR value requesting fresh two-factor authentication, when
    /// the provider supports one (provider-specific string).
    pub two_factor_acr: Option<String>,
}

/// One in-flight authorization request.
#[derive(Clone, Debug)]
pub struct AuthRequest {
    /// CSRF state value to compare on callback.
    pub state: String,
    /// Nonce to compare in the ID token.
    pub nonce: String,
    /// PKCE code verifier, sent only to the token endpoint.
    pub code_verifier: String,
    /// Authorization URL to redirect the browser to.
    pub authorize_url: String,
}

fn random_token() -> Result<String, String> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes).map_err(|err| err.to_string())?;
    Ok(Base64UrlUnpadded::encode_string(&bytes))
}

fn url_encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(char::from(byte));
            }
            _ => {
                let _ = write!(out, "%{byte:02X}");
            }
        }
    }
    out
}

/// Start an authorization-code flow with PKCE S256.
///
/// `fresh_second_factor` adds `prompt=login` and `acr_values`
/// requesting two-factor authentication, for sudo approval.
///
/// # Errors
///
/// Returns an error string if the OS RNG fails.
pub fn begin_auth(config: &OidcConfig, fresh_second_factor: bool) -> Result<AuthRequest, String> {
    let state = random_token()?;
    let nonce = random_token()?;
    let code_verifier = random_token()?;
    let challenge = Base64UrlUnpadded::encode_string(&Sha256::digest(code_verifier.as_bytes()));
    let mut url = format!(
        "{}/api/oidc/authorization?response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
        config.issuer.trim_end_matches('/'),
        url_encode(&config.client_id),
        url_encode(&config.redirect_uri),
        url_encode("openid profile groups"),
        url_encode(&state),
        url_encode(&nonce),
        url_encode(&challenge),
    );
    if fresh_second_factor {
        url.push_str("&prompt=login");
        if let Some(acr) = &config.two_factor_acr {
            url.push_str("&acr_values=");
            url.push_str(&url_encode(acr));
        }
    }
    Ok(AuthRequest {
        state,
        nonce,
        code_verifier,
        authorize_url: url,
    })
}

/// Discover provider metadata and build the authorization URL
/// through the `openidconnect` crate: discovery, PKCE, state, and
/// nonce come from the library. Blocking; call on a blocking
/// thread. Token exchange and JWKS verification use the same
/// client in the callback route (#9).
///
/// # Errors
///
/// Returns an error string on discovery or configuration failure.
pub fn library_authorize_url(
    config: &OidcConfig,
    client_secret: &str,
    fresh_second_factor: bool,
) -> Result<AuthRequest, String> {
    use openidconnect::core::{CoreAuthenticationFlow, CoreClient, CoreProviderMetadata};
    use openidconnect::{
        ClientId, ClientSecret, CsrfToken, IssuerUrl, Nonce, PkceCodeChallenge, RedirectUrl, Scope,
    };

    let http_client = openidconnect::ureq::AgentBuilder::new()
        .redirects(0)
        .build();
    let metadata = CoreProviderMetadata::discover(
        &IssuerUrl::new(config.issuer.clone()).map_err(|err| err.to_string())?,
        &http_client,
    )
    .map_err(|err| err.to_string())?;
    let client = CoreClient::from_provider_metadata(
        metadata,
        ClientId::new(config.client_id.clone()),
        Some(ClientSecret::new(client_secret.to_owned())),
    )
    .set_redirect_uri(
        RedirectUrl::new(config.redirect_uri.clone()).map_err(|err| err.to_string())?,
    );
    let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
    let mut request = client
        .authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            CsrfToken::new_random,
            Nonce::new_random,
        )
        .add_scope(Scope::new("profile".to_owned()))
        .add_scope(Scope::new("groups".to_owned()))
        .set_pkce_challenge(pkce_challenge);
    if fresh_second_factor {
        request = request.add_extra_param("prompt", "login");
        if let Some(acr) = &config.two_factor_acr {
            request = request.add_extra_param("acr_values", acr.as_str());
        }
    }
    let (url, csrf_token, nonce) = request.url();
    Ok(AuthRequest {
        state: csrf_token.secret().clone(),
        nonce: nonce.secret().clone(),
        code_verifier: pkce_verifier.secret().clone(),
        authorize_url: url.to_string(),
    })
}

/// In-flight authorization requests keyed by `state`, with expiry.
/// Callback consumes an entry exactly once.
#[derive(Default)]
pub struct PendingAuths {
    entries: HashMap<String, (AuthRequest, i64)>,
}

impl PendingAuths {
    /// Store one in-flight request, expiring after 10 minutes.
    pub fn insert(&mut self, request: AuthRequest, now: i64) {
        self.entries.retain(|_, (_, expires_at)| *expires_at > now);
        self.entries
            .insert(request.state.clone(), (request, now + 600));
    }

    /// Consume the request for `state` if present and unexpired.
    pub fn take(&mut self, state: &str, now: i64) -> Option<AuthRequest> {
        let (request, expires_at) = self.entries.remove(state)?;
        (expires_at > now).then_some(request)
    }
}

/// Provider-specific additional ID-token claims.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct ProviderClaims {
    /// Group memberships.
    pub groups: Option<Vec<String>>,
    /// Authentication methods references.
    pub amr: Option<Vec<String>>,
}

impl openidconnect::AdditionalClaims for ProviderClaims {}

/// Exchange an authorization code, verify the ID token against
/// provider JWKS through the `openidconnect` crate, and map claims
/// to a principal. Blocking; call on a blocking thread.
///
/// # Errors
///
/// Returns an error string on discovery, exchange, or verification
/// failure.
pub fn exchange_code(
    config: &OidcConfig,
    client_secret: &str,
    pending: &AuthRequest,
    code: &str,
) -> Result<Principal, String> {
    use openidconnect::core::{
        CoreAuthDisplay, CoreAuthPrompt, CoreErrorResponseType, CoreGenderClaim, CoreJsonWebKey,
        CoreJweContentEncryptionAlgorithm, CoreProviderMetadata, CoreRevocableToken,
        CoreRevocationErrorResponse, CoreTokenIntrospectionResponse, CoreTokenType,
    };
    use openidconnect::{
        AuthorizationCode, Client, ClientId, ClientSecret, IssuerUrl, Nonce, PkceCodeVerifier,
        RedirectUrl, StandardErrorResponse,
    };

    type ProviderClient = Client<
        ProviderClaims,
        CoreAuthDisplay,
        CoreGenderClaim,
        CoreJweContentEncryptionAlgorithm,
        CoreJsonWebKey,
        CoreAuthPrompt,
        StandardErrorResponse<CoreErrorResponseType>,
        openidconnect::StandardTokenResponse<
            openidconnect::IdTokenFields<
                ProviderClaims,
                openidconnect::EmptyExtraTokenFields,
                CoreGenderClaim,
                CoreJweContentEncryptionAlgorithm,
                openidconnect::core::CoreJwsSigningAlgorithm,
            >,
            CoreTokenType,
        >,
        CoreTokenIntrospectionResponse,
        CoreRevocableToken,
        CoreRevocationErrorResponse,
        openidconnect::EndpointSet,
        openidconnect::EndpointNotSet,
        openidconnect::EndpointNotSet,
        openidconnect::EndpointNotSet,
        openidconnect::EndpointMaybeSet,
        openidconnect::EndpointMaybeSet,
    >;

    let http_client = openidconnect::ureq::AgentBuilder::new()
        .redirects(0)
        .build();
    let metadata = CoreProviderMetadata::discover(
        &IssuerUrl::new(config.issuer.clone()).map_err(|err| err.to_string())?,
        &http_client,
    )
    .map_err(|err| err.to_string())?;
    let client = ProviderClient::from_provider_metadata(
        metadata,
        ClientId::new(config.client_id.clone()),
        Some(ClientSecret::new(client_secret.to_owned())),
    )
    .set_redirect_uri(
        RedirectUrl::new(config.redirect_uri.clone()).map_err(|err| err.to_string())?,
    );
    let token_response = client
        .exchange_code(AuthorizationCode::new(code.to_owned()))
        .map_err(|err| err.to_string())?
        .set_pkce_verifier(PkceCodeVerifier::new(pending.code_verifier.clone()))
        .request(&http_client)
        .map_err(|err| err.to_string())?;
    let id_token = token_response
        .extra_fields()
        .id_token()
        .ok_or_else(|| "no id token".to_owned())?;
    let claims = id_token
        .claims(
            &client.id_token_verifier(),
            &Nonce::new(pending.nonce.clone()),
        )
        .map_err(|err| err.to_string())?;
    let additional = claims.additional_claims();
    Ok(Principal {
        subject: claims.subject().to_string(),
        groups: additional
            .groups
            .clone()
            .unwrap_or_default()
            .into_iter()
            .collect(),
        auth_time: claims.auth_time().map_or(0, |time| time.timestamp()),
        amr: additional
            .amr
            .clone()
            .unwrap_or_default()
            .into_iter()
            .collect(),
    })
}

/// ID-token claims this server consumes.
#[derive(Clone, Debug, Deserialize)]
pub struct IdTokenClaims {
    /// Subject.
    pub sub: String,
    /// Audience; must contain the client identifier.
    pub aud: serde_json::Value,
    /// Issuer; must equal the configured issuer.
    pub iss: String,
    /// Expiry, Unix seconds.
    pub exp: i64,
    /// Nonce echoed from the authorization request.
    pub nonce: Option<String>,
    /// Authentication time, Unix seconds.
    pub auth_time: Option<i64>,
    /// Authentication methods references.
    pub amr: Option<Vec<String>>,
    /// Group memberships.
    pub groups: Option<Vec<String>>,
}

/// Validate claims and map them to a UI principal.
///
/// Signature verification happens before this is called; this
/// checks issuer, audience, expiry, and nonce, then maps
/// subject, groups, `auth_time`, and `amr`.
///
/// # Errors
///
/// Returns an error string naming the failed check.
pub fn principal_from_claims(
    config: &OidcConfig,
    claims: &IdTokenClaims,
    expected_nonce: &str,
    now: i64,
) -> Result<Principal, String> {
    if claims.iss.trim_end_matches('/') != config.issuer.trim_end_matches('/') {
        return Err("issuer mismatch".to_owned());
    }
    let audience_ok = match &claims.aud {
        serde_json::Value::String(aud) => aud == &config.client_id,
        serde_json::Value::Array(auds) => auds
            .iter()
            .any(|aud| aud.as_str() == Some(&config.client_id)),
        _ => false,
    };
    if !audience_ok {
        return Err("audience mismatch".to_owned());
    }
    if now >= claims.exp {
        return Err("id token expired".to_owned());
    }
    if claims.nonce.as_deref() != Some(expected_nonce) {
        return Err("nonce mismatch".to_owned());
    }
    Ok(Principal {
        subject: claims.sub.clone(),
        groups: claims
            .groups
            .clone()
            .unwrap_or_default()
            .into_iter()
            .collect::<HashSet<_>>(),
        auth_time: claims.auth_time.unwrap_or(0),
        amr: claims
            .amr
            .clone()
            .unwrap_or_default()
            .into_iter()
            .collect::<HashSet<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> OidcConfig {
        OidcConfig {
            issuer: "https://idp.example".to_owned(),
            client_id: "musecutor".to_owned(),
            redirect_uri: "https://musecutor.example/ui/callback".to_owned(),
            two_factor_acr: Some("urn:example:level:two_factor".to_owned()),
        }
    }

    #[test]
    fn authorize_url_carries_pkce_state_and_nonce() {
        let auth = begin_auth(&config(), true).unwrap();
        assert!(auth.authorize_url.contains("code_challenge_method=S256"));
        assert!(
            auth.authorize_url
                .contains(&format!("state={}", auth.state))
        );
        assert!(
            auth.authorize_url
                .contains(&format!("nonce={}", auth.nonce))
        );
        assert!(auth.authorize_url.contains("prompt=login"));
        assert!(!auth.authorize_url.contains(&auth.code_verifier));
    }

    #[test]
    fn claims_map_to_principal_and_reject_bad_nonce() {
        let claims = IdTokenClaims {
            sub: "egergo".to_owned(),
            aud: serde_json::json!("musecutor"),
            iss: "https://idp.example".to_owned(),
            exp: 1_800_000_900,
            nonce: Some("n-1".to_owned()),
            auth_time: Some(1_800_000_000),
            amr: Some(vec!["totp".to_owned()]),
            groups: Some(vec!["admins".to_owned()]),
        };
        let principal = principal_from_claims(&config(), &claims, "n-1", 1_800_000_100).unwrap();
        assert_eq!(principal.subject, "egergo");
        assert!(principal.groups.contains("admins"));
        assert!(principal_from_claims(&config(), &claims, "other", 1_800_000_100).is_err());
    }
}
