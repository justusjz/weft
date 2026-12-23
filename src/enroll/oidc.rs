//! Signing users in with OpenID Connect, for the reference server: the
//! authorization code flow with PKCE, the server as a confidential client.
//!
//! The server takes the user's identity from the userinfo endpoint, with
//! the access token it got from the token endpoint itself, over TLS. The ID
//! token isn't needed then (OpenID Connect Core 3.1.3.7 lets TLS stand in
//! for its signature when it comes straight from the token endpoint), so
//! there is no JWT code here. Some providers (e.g. Microsoft Entra) put
//! groups only into the ID token: with them, `groups_claim` finds nothing.
//!
//! The refresh token (with `offline_access`) lets the server check now and
//! then that the user may still be in the network: a refresh the provider
//! refuses, or a user who no longer passes `allowed_groups` and
//! `allowed_domains`, has to sign in again.
//!
//! All of this runs outside the thread that owns the server's state: in
//! the HTTP connection's thread, and in the checker thread.

use std::{io, path::PathBuf};

use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use ureq::Agent;
use zeroize::Zeroizing;

use crate::weft_enroll::text::escaped;
use crate::{
    enroll::{
        message::{percent_decode, percent_encode, valid_https},
        server::User,
    },
    node::files,
};

/// `[oidc]` in the reference server's configuration.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OidcConfig {
    /// The provider's issuer URL; its discovery document is at
    /// `<issuer>/.well-known/openid-configuration`.
    pub issuer: String,
    pub client_id: String,
    /// The client secret (in the database's configuration).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    /// A file with the client secret (first line): in a configuration
    /// file to import (see `settings`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret_file: Option<PathBuf>,
    #[serde(default = "default_scopes")]
    pub scopes: Vec<String>,
    /// The userinfo claim with the user's groups.
    #[serde(default = "default_groups_claim")]
    pub groups_claim: String,
    /// Who may sign in: members of one of these groups (any user if empty).
    #[serde(default)]
    pub allowed_groups: Vec<String>,
    /// Who may sign in: users with a verified email address in one of
    /// these domains (any if empty).
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    /// The provider's groups that go into the devices' certificates (none
    /// if empty): the firewall rules' groups.
    #[serde(default)]
    pub groups: Vec<String>,
    /// How often each user is checked with the provider.
    #[serde(default = "default_check_interval")]
    pub check_interval: String,
}

impl Default for OidcConfig {
    /// Empty, with the defaults of the optional settings.
    fn default() -> OidcConfig {
        OidcConfig {
            issuer: String::new(),
            client_id: String::new(),
            client_secret: None,
            client_secret_file: None,
            scopes: default_scopes(),
            groups_claim: default_groups_claim(),
            allowed_groups: Vec::new(),
            allowed_domains: Vec::new(),
            groups: Vec::new(),
            check_interval: default_check_interval(),
        }
    }
}

impl OidcConfig {
    /// What can be checked without asking the provider: Err with what's
    /// wrong.
    pub fn check(&self) -> Result<(), String> {
        if !valid_url(&self.issuer) {
            return Err(format!(
                "issuer {:?}: must be an https URL (http only for loopback addresses)",
                self.issuer
            ));
        }
        let plain = |text: &str| {
            !text.is_empty() && text.len() <= 512 && !text.chars().any(char::is_control)
        };
        if !plain(&self.client_id) {
            return Err("the client ID: not empty, no control characters".into());
        }
        if let Some(secret) = &self.client_secret
            && !plain(secret)
        {
            return Err("the client secret: not empty, no control characters".into());
        }
        if !plain(&self.groups_claim) {
            return Err("the groups claim: not empty, no control characters".into());
        }
        let lists = [&self.allowed_groups, &self.allowed_domains, &self.groups];
        if lists
            .iter()
            .any(|list| list.len() > 64 || list.iter().any(|item| !plain(item)))
        {
            return Err("groups and domains: at most 64, no control characters".into());
        }
        let interval = crate::node::cli::parse_duration(&self.check_interval)
            .map_err(|e| format!("the check interval: {e}"))?;
        if interval < 60 {
            return Err("the check interval: at least a minute".into());
        }
        Ok(())
    }
}

fn default_scopes() -> Vec<String> {
    ["openid", "email", "profile", "offline_access"]
        .map(String::from)
        .into()
}

fn default_groups_claim() -> String {
    "groups".into()
}

fn default_check_interval() -> String {
    "1h".into()
}

/// A provider, from its discovery document.
pub struct Provider {
    client_id: String,
    secret: Zeroizing<String>,
    authorization: String,
    token: String,
    userinfo: String,
    scopes: Vec<String>,
    groups_claim: String,
    allowed_groups: Vec<String>,
    allowed_domains: Vec<String>,
    groups: Vec<String>,
    agent: Agent,
}

/// Tokens from the token endpoint.
pub struct Tokens {
    pub access: Zeroizing<String>,
    pub refresh: Option<Zeroizing<String>>,
}

/// What the provider says about a user.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct UserInfo {
    pub sub: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub name: Option<String>,
    pub groups: Vec<String>,
}

/// Why a refresh failed.
#[derive(Debug, PartialEq, Eq)]
pub enum RefreshError {
    /// The provider refused it: the user has to sign in again.
    Refused(String),
    /// The provider couldn't be asked: try again later.
    Unavailable(String),
}

/// Whether `url` is an https URL, or http to a loopback address (tests).
fn valid_url(url: &str) -> bool {
    valid_https(url)
}

fn text(value: &Value, key: &str) -> Option<String> {
    value.get(key)?.as_str().map(str::to_owned)
}

/// The client secret in `path` (its first line).
pub fn client_secret(path: &std::path::Path) -> io::Result<Zeroizing<String>> {
    files::warn_if_exposed_path(path);
    let secret = files::read_secret(path)?;
    Ok(Zeroizing::new(
        secret.lines().next().unwrap_or_default().trim().to_owned(),
    ))
}

impl Provider {
    /// Fetch the provider's discovery document.
    pub fn discover(config: &OidcConfig, roots: &[Vec<u8>]) -> io::Result<Provider> {
        let invalid = |e: String| io::Error::new(io::ErrorKind::InvalidData, format!("oidc: {e}"));
        if !valid_url(&config.issuer) {
            return Err(invalid(format!(
                "issuer {:?}: must be an https URL (http only for loopback addresses)",
                config.issuer
            )));
        }
        let secret = match (&config.client_secret, &config.client_secret_file) {
            (Some(secret), _) => Zeroizing::new(secret.trim().to_owned()),
            (None, Some(path)) => client_secret(path)?,
            (None, None) => Zeroizing::new(String::new()),
        };
        if secret.is_empty() {
            return Err(invalid("no client secret".into()));
        }
        let agent = crate::enroll::https::agent(roots, None);
        let url = format!(
            "{}/.well-known/openid-configuration",
            config.issuer.trim_end_matches('/')
        );
        let document = get_json(&agent, &url, None).map_err(invalid)?;
        // the document must be the issuer's own
        if text(&document, "issuer").as_deref() != Some(config.issuer.as_str()) {
            return Err(invalid(format!(
                "the discovery document is for issuer {:?}, not {:?}",
                text(&document, "issuer").unwrap_or_default(),
                config.issuer
            )));
        }
        let endpoint = |key: &str| {
            text(&document, key)
                .filter(|url| valid_url(url))
                .ok_or_else(|| invalid(format!("the discovery document has no valid {key}")))
        };
        Ok(Provider {
            client_id: config.client_id.clone(),
            secret,
            authorization: endpoint("authorization_endpoint")?,
            token: endpoint("token_endpoint")?,
            userinfo: endpoint("userinfo_endpoint")?,
            scopes: config.scopes.clone(),
            groups_claim: config.groups_claim.clone(),
            allowed_groups: config.allowed_groups.clone(),
            allowed_domains: config
                .allowed_domains
                .iter()
                .map(|d| d.to_ascii_lowercase())
                .collect(),
            groups: config.groups.clone(),
            agent,
        })
    }

    /// Where to send the browser: the provider's sign-in, which returns to
    /// `redirect` with a code and `state`.
    pub fn authorize_url(&self, redirect: &str, state: &str, challenge: &str) -> String {
        let separator = if self.authorization.contains('?') {
            '&'
        } else {
            '?'
        };
        format!(
            "{}{separator}response_type=code&client_id={}&redirect_uri={}&scope={}&state={}\
             &code_challenge={}&code_challenge_method=S256",
            self.authorization,
            percent_encode(&self.client_id),
            percent_encode(redirect),
            percent_encode(&self.scopes.join(" ")),
            percent_encode(state),
            percent_encode(challenge),
        )
    }

    /// Exchange the code from the redirect for tokens.
    pub fn exchange(&self, code: &str, verifier: &str, redirect: &str) -> Result<Tokens, String> {
        let form = format!(
            "grant_type=authorization_code&code={}&redirect_uri={}&code_verifier={}",
            percent_encode(code),
            percent_encode(redirect),
            percent_encode(verifier)
        );
        let (status, answer) = self.token_request(&form)?;
        if status != 200 {
            return Err(token_error(&answer));
        }
        tokens(&answer).ok_or_else(|| "the token endpoint's answer has no access token".into())
    }

    /// Get a new access token (and maybe refresh token) with a refresh
    /// token.
    pub fn refresh(&self, refresh: &str) -> Result<Tokens, RefreshError> {
        let form = format!(
            "grant_type=refresh_token&refresh_token={}",
            percent_encode(refresh)
        );
        let (status, answer) = self
            .token_request(&form)
            .map_err(RefreshError::Unavailable)?;
        match status {
            200 => tokens(&answer).ok_or_else(|| {
                RefreshError::Unavailable("the token endpoint's answer has no access token".into())
            }),
            // RFC 6749 5.2: a refused grant
            400 | 401 => Err(RefreshError::Refused(token_error(&answer))),
            _ => Err(RefreshError::Unavailable(format!("HTTP status {status}"))),
        }
    }

    /// The token endpoint, with the client's credentials (HTTP Basic, the
    /// default of RFC 6749 2.3.1, with the parts form-encoded).
    fn token_request(&self, form: &str) -> Result<(u16, Value), String> {
        let credentials = Zeroizing::new(format!(
            "{}:{}",
            percent_encode(&self.client_id),
            percent_encode(&self.secret)
        ));
        let basic = Zeroizing::new(format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(credentials.as_bytes())
        ));
        let mut response = self
            .agent
            .post(&self.token)
            .header("Authorization", basic.as_str())
            .header("Accept", "application/json")
            .content_type("application/x-www-form-urlencoded")
            .send(form)
            .map_err(|e| format!("{}: {e}", self.token))?;
        let status = response.status().as_u16();
        let body = response
            .body_mut()
            .with_config()
            .limit(MAX_JSON)
            .read_to_vec()
            .map_err(|e| format!("{}: {e}", self.token))?;
        let value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        Ok((status, value))
    }

    /// The user, from the userinfo endpoint.
    pub fn userinfo(&self, access: &str) -> Result<UserInfo, String> {
        let value = get_json(&self.agent, &self.userinfo, Some(access))?;
        parse_userinfo(&value, &self.groups_claim)
            .ok_or_else(|| "the userinfo answer has no subject".into())
    }

    /// Whether `info` may sign in, and as which user: an error says why
    /// not, for the user.
    pub fn admit(&self, info: &UserInfo) -> Result<User, String> {
        if !self.allowed_groups.is_empty()
            && !info.groups.iter().any(|g| self.allowed_groups.contains(g))
        {
            return Err("you aren't in a group that may join this network".into());
        }
        if !self.allowed_domains.is_empty() {
            let domain = info
                .email
                .as_deref()
                .filter(|_| info.email_verified)
                .and_then(|email| email.rsplit_once('@'))
                .map(|(_, domain)| domain.to_ascii_lowercase());
            if !domain.is_some_and(|d| self.allowed_domains.contains(&d)) {
                return Err(
                    "your account's email address (verified) isn't in a domain that may join \
                     this network"
                        .into(),
                );
            }
        }
        // it's in the audit log, notices and pages: one line, as shown
        let shown = |text: &String| -> Option<String> {
            let text: String = text.chars().filter(|&c| !escaped(c)).take(128).collect();
            Some(text.trim().to_owned()).filter(|t| !t.is_empty())
        };
        Ok(User {
            id: info.sub.clone(),
            // what devices are named after: an address the user may type
            // in themselves at some providers only when nothing better
            display: info
                .email
                .as_ref()
                .filter(|_| info.email_verified)
                .and_then(shown)
                .or_else(|| info.name.as_ref().and_then(shown))
                .or_else(|| info.email.as_ref().and_then(shown))
                .or_else(|| shown(&info.sub))
                .unwrap_or_else(|| "?".into()),
            groups: info
                .groups
                .iter()
                .filter(|g| self.groups.contains(g))
                .cloned()
                .collect(),
        })
    }
}

/// Largest JSON answer taken from the provider.
const MAX_JSON: u64 = 1 << 20;

fn get_json(agent: &Agent, url: &str, bearer: Option<&str>) -> Result<Value, String> {
    let mut request = agent.get(url).header("Accept", "application/json");
    let authorization;
    if let Some(token) = bearer {
        authorization = Zeroizing::new(format!("Bearer {token}"));
        request = request.header("Authorization", authorization.as_str());
    }
    let mut response = request.call().map_err(|e| format!("{url}: {e}"))?;
    if response.status() != 200 {
        return Err(format!("{url}: HTTP status {}", response.status()));
    }
    let body = response
        .body_mut()
        .with_config()
        .limit(MAX_JSON)
        .read_to_vec()
        .map_err(|e| format!("{url}: {e}"))?;
    serde_json::from_slice(&body).map_err(|e| format!("{url}: {e}"))
}

fn tokens(answer: &Value) -> Option<Tokens> {
    Some(Tokens {
        access: Zeroizing::new(text(answer, "access_token")?),
        refresh: text(answer, "refresh_token").map(Zeroizing::new),
    })
}

/// The error of a token endpoint's answer (RFC 6749 5.2), for the log.
fn token_error(answer: &Value) -> String {
    match (text(answer, "error"), text(answer, "error_description")) {
        (Some(error), Some(description)) => format!("{error}: {description}"),
        (Some(error), None) => error,
        _ => "the token endpoint refused".into(),
    }
}

fn parse_userinfo(value: &Value, groups_claim: &str) -> Option<UserInfo> {
    let groups = match value.get(groups_claim) {
        Some(Value::Array(groups)) => groups
            .iter()
            .filter_map(|g| g.as_str().map(str::to_owned))
            .collect(),
        Some(Value::String(group)) => vec![group.clone()],
        _ => Vec::new(),
    };
    Some(UserInfo {
        sub: text(value, "sub").filter(|s| !s.is_empty())?,
        email: text(value, "email"),
        // some providers send it as a string
        email_verified: matches!(value.get("email_verified"), Some(Value::Bool(true)))
            || text(value, "email_verified").as_deref() == Some("true"),
        name: text(value, "name"),
        groups,
    })
}

/// A PKCE verifier and its S256 challenge (RFC 7636).
pub fn pkce() -> (Zeroizing<String>, String) {
    let mut bytes = [0; 32];
    aws_lc_rs::rand::fill(&mut bytes).expect("system randomness unavailable");
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let verifier = Zeroizing::new(engine.encode(bytes));
    let challenge = engine.encode(aws_lc_rs::digest::digest(
        &aws_lc_rs::digest::SHA256,
        verifier.as_bytes(),
    ));
    (verifier, challenge)
}

/// The value of `name` in a URL's query string.
pub fn query_param(target: &str, name: &str) -> Option<String> {
    let (_, query) = target.split_once('?')?;
    query
        .split('&')
        .filter_map(|pair| pair.split_once('=').or(Some((pair, ""))))
        .find(|(key, _)| *key == name)
        .and_then(|(_, value)| percent_decode(value))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn provider(allowed_groups: &[&str], allowed_domains: &[&str], groups: &[&str]) -> Provider {
        let list = |l: &[&str]| l.iter().map(|s| s.to_string()).collect();
        Provider {
            client_id: "weft".into(),
            secret: Zeroizing::new("secret".into()),
            authorization: "https://idp.example/auth?tenant=x".into(),
            token: "https://idp.example/token".into(),
            userinfo: "https://idp.example/userinfo".into(),
            scopes: default_scopes(),
            groups_claim: "groups".into(),
            allowed_groups: list(allowed_groups),
            allowed_domains: list(allowed_domains),
            groups: list(groups),
            agent: crate::enroll::https::agent(&[], None),
        }
    }

    fn alice() -> UserInfo {
        UserInfo {
            sub: "123".into(),
            email: Some("alice@Example.com".into()),
            email_verified: true,
            name: Some("Alice".into()),
            groups: vec!["staff".into(), "everyone".into()],
        }
    }

    #[test]
    fn admits_by_groups_and_domains() {
        let user = provider(&[], &[], &["staff"]).admit(&alice()).unwrap();
        assert_eq!(user.id, "123");
        assert_eq!(user.display, "alice@Example.com");
        // only the listed groups go into certificates
        assert_eq!(user.groups, ["staff"]);
        assert!(provider(&["admins"], &[], &[]).admit(&alice()).is_err());
        assert!(provider(&["everyone"], &[], &[]).admit(&alice()).is_ok());
        assert!(provider(&[], &["example.com"], &[]).admit(&alice()).is_ok());
        assert!(
            provider(&[], &["example.org"], &[])
                .admit(&alice())
                .is_err()
        );
        let unverified = UserInfo {
            email_verified: false,
            ..alice()
        };
        assert!(
            provider(&[], &["example.com"], &[])
                .admit(&unverified)
                .is_err()
        );
    }

    #[test]
    fn parses_userinfo() {
        let value: Value = serde_json::from_str(
            r#"{"sub":"123","email":"a@b.c","email_verified":"true","roles":"staff"}"#,
        )
        .unwrap();
        let info = parse_userinfo(&value, "roles").unwrap();
        assert!(info.email_verified);
        assert_eq!(info.groups, ["staff"]);
        assert!(parse_userinfo(&serde_json::json!({"email": "a@b.c"}), "groups").is_none());
    }

    #[test]
    fn builds_the_authorization_url() {
        let url =
            provider(&[], &[], &[]).authorize_url("https://weft.example/oidc/callback", "s1", "c1");
        assert!(url.starts_with("https://idp.example/auth?tenant=x&response_type=code"));
        assert!(url.contains("&redirect_uri=https%3A%2F%2Fweft.example%2Foidc%2Fcallback"));
        assert!(url.contains("&scope=openid%20email%20profile%20offline_access"));
        assert!(url.contains("&code_challenge=c1&code_challenge_method=S256"));
    }

    #[test]
    fn pkce_and_queries() {
        let (verifier, challenge) = pkce();
        assert_eq!(verifier.len(), 43);
        let expected = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, verifier.as_bytes()),
        );
        assert_eq!(challenge, expected);
        let target = "/oidc/callback?state=abc&code=x%2By&error";
        assert_eq!(query_param(target, "code").as_deref(), Some("x+y"));
        assert_eq!(query_param(target, "state").as_deref(), Some("abc"));
        assert_eq!(query_param(target, "error").as_deref(), Some(""));
        assert_eq!(query_param(target, "nope"), None);
    }
}
