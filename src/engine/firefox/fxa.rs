//! Firefox Accounts client: enough of Mozilla's FxA protocol to sign in with an email + password,
//! answer the email confirmation code, and mint/refresh the OAuth token that Guardian (the VPN API)
//! accepts. Same client ID and scope Firefox's own built-in VPN uses, so this shows up in the account's
//! "connected services" as an ordinary VPN session.
//!
//! What this does NOT do, unlike the full Firefox VPN client: solve Fastly's anti-bot challenge (HTTP 406).
//! On a network where that challenge fires, sign-in and token refresh fail outright; retry later or from a
//! normal browser network. There is also no login-by-link or TOTP/unblock-code support: only the common
//! "password, then an emailed code" path.

use super::super::opera::tls;
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use serde_json::Value;
use sha2::Sha256;
use std::time::{SystemTime, UNIX_EPOCH};

pub const FXA_HOST: &str = "api.accounts.firefox.com";
const FXA_BASE: &str = "https://api.accounts.firefox.com/v1";
/// Firefox's separate OAuth server: `POST /v1/token` is where a refresh token is exchanged for a new access token.
pub const OAUTH_HOST: &str = "oauth.accounts.firefox.com";
const CLIENT_ID: &str = "5882386c6d801776"; // Firefox's own built-in-VPN OAuth client id
const SCOPE: &str = "profile https://identity.mozilla.com/apps/vpn";
const PROTO: &str = "identity.mozilla.com/picl/v1/";

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hkdf_expand(key: &[u8], salt: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let hk = hkdf::Hkdf::<Sha256>::new(Some(salt), key);
    let mut out = vec![0u8; len];
    hk.expand(info, &mut out).expect("hkdf length");
    out
}

/// `authPW`: PBKDF2(password) then HKDF-expanded, exactly as Firefox derives it before ever sending
/// anything resembling the plaintext password.
fn derive_auth_pw(email: &str, password: &str) -> [u8; 32] {
    let salt = format!("{PROTO}quickStretch:{email}");
    let mut stretched = [0u8; 32];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), salt.as_bytes(), 1000, &mut stretched);
    let out = hkdf_expand(&stretched, &[0u8], format!("{PROTO}authPW").as_bytes(), 32);
    let mut a = [0u8; 32];
    a.copy_from_slice(&out);
    a
}

/// HAWK id + key derived from a session token, for a given context (e.g. `"sessionToken"`).
fn derive_hawk(token_hex: &str, context: &str) -> Result<(String, Vec<u8>), String> {
    let token = (0..token_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&token_hex[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect::<Result<Vec<u8>, String>>()?;
    let out = hkdf_expand(&token, &[], format!("{PROTO}{context}").as_bytes(), 96);
    Ok((hex(&out[..32]), out[32..64].to_vec()))
}

fn hawk_header(method: &str, url: &str, id: &str, key: &[u8], payload: &str) -> Result<String, String> {
    let (path_and_query, host, port) = split_url(url)?;
    let nonce = {
        let mut b = [0u8; 6];
        getrandom::getrandom(&mut b).map_err(|e| e.to_string())?;
        hex(&b)
    };
    let ts = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|e| e.to_string())?.as_secs();

    let payload_hash = if payload.is_empty() {
        String::new()
    } else {
        use sha2::Digest;
        let mut h = sha2::Sha256::new();
        h.update(b"hawk.1.payload\napplication/json\n");
        h.update(payload.as_bytes());
        h.update(b"\n");
        hex(&h.finalize())
    };

    let normalized = format!(
        "hawk.1.header\n{ts}\n{nonce}\n{}\n{path_and_query}\n{host}\n{port}\n{payload_hash}\n\n",
        method.to_ascii_uppercase()
    );
    let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|e| e.to_string())?;
    mac.update(normalized.as_bytes());
    let mac_str = hex(&mac.finalize().into_bytes());

    let mut header = format!(r#"Hawk id="{id}", ts="{ts}", nonce="{nonce}", mac="{mac_str}""#);
    if !payload_hash.is_empty() {
        header.push_str(&format!(r#", hash="{payload_hash}""#));
    }
    Ok(header)
}

fn split_url(url: &str) -> Result<(String, String, u16), String> {
    let rest = url.strip_prefix("https://").ok_or("only https:// urls are signed")?;
    let (host, path) = rest.split_once('/').ok_or("url has no path")?;
    Ok((format!("/{path}"), host.to_string(), 443))
}

/// One POST to a JSON endpoint of `host`, with an optional `Authorization` header (Bearer or Hawk).
/// `path` is the full path including `/v1`. `upstream`: a local Tor SOCKS port to dial through.
async fn post_to(host: &str, path: &str, body: &Value, auth: Option<&str>, upstream: Option<u16>) -> Result<(u16, Value), String> {
    let body_str = body.to_string();
    let secs = if upstream.is_some() { 30 } else { 20 };
    let addr = resolve(host, upstream).await?;
    let mut s = tls::connect_via(upstream, addr, tls::std_config(), name(host)?, secs).await?;
    let mut headers: Vec<(&str, String)> = vec![("Content-Type", "application/json".into())];
    if let Some(a) = auth {
        headers.push(("Authorization", a.to_string()));
    }
    let resp = tls::http(&mut s, host, "POST", path, &headers, body_str.as_bytes()).await?;
    let v: Value = serde_json::from_slice(&resp.body).unwrap_or(Value::Null);
    Ok((resp.status, v))
}

/// One POST to an FxA auth-server endpoint. `path` is relative to `/v1` (e.g. `/account/login`): the `/v1` prefix
/// has to be on the wire, and it is also part of what the HAWK signature covers (see the callers).
async fn post(path: &str, body: &Value, auth: Option<&str>, upstream: Option<u16>) -> Result<(u16, Value), String> {
    post_to(FXA_HOST, &format!("/v1{path}"), body, auth, upstream).await
}

/// Plain system DNS normally; with a Tor `upstream` the system resolver may itself be censored, so the
/// name is looked up over DNS-over-HTTPS through Tor instead (Cloudflare, by IP, same as the Opera engine).
async fn resolve(host: &str, upstream: Option<u16>) -> Result<std::net::SocketAddr, String> {
    let Some(port) = upstream else {
        return tokio::net::lookup_host((host, 443))
            .await
            .map_err(|e| e.to_string())?
            .next()
            .ok_or_else(|| format!("{host}: no address"));
    };
    let cf: std::net::IpAddr = "1.1.1.1".parse().unwrap();
    let mut s =
        tls::connect_via(Some(port), std::net::SocketAddr::new(cf, 443), tls::std_config(), name("cloudflare-dns.com")?, 25).await?;
    let path = format!("/dns-query?name={host}&type=A");
    let h = [("Accept", "application/dns-json".to_string())];
    let r = tls::http(&mut s, "cloudflare-dns.com", "GET", &path, &h, &[]).await?;
    let v: Value = serde_json::from_slice(&r.body).map_err(|e| e.to_string())?;
    let ip = v["Answer"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|a| a["type"].as_i64() == Some(1))
        .find_map(|a| a["data"].as_str())
        .ok_or_else(|| format!("{host}: DNS-over-HTTPS returned no address"))?;
    Ok(std::net::SocketAddr::new(ip.parse().map_err(|_| "bad DoH answer".to_string())?, 443))
}

fn name(host: &str) -> Result<rustls::pki_types::ServerName<'static>, String> {
    rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|e| e.to_string())
}

fn api_err(status: u16, v: &Value) -> String {
    let errno = v.get("errno").and_then(Value::as_i64).unwrap_or(0);
    let message = v.get("message").and_then(Value::as_str).unwrap_or("");
    format!("FxA error (HTTP {status}, errno {errno}): {message}")
}

pub struct LoginResult {
    pub session_token: String,
    pub verified: bool,
}

/// `POST /account/login`: signs in with email + password. `verified: false` means FxA is emailing a
/// confirmation code; call `verify_session_code` with it next.
pub async fn login(email: &str, password: &str, upstream: Option<u16>) -> Result<LoginResult, String> {
    let mut email = email.to_string();
    let mut retried_case = false;
    let mut plain = false;
    loop {
        let auth_pw = derive_auth_pw(&email, password);
        let mut body = serde_json::json!({ "email": email, "authPW": hex(&auth_pw) });
        if !plain {
            body["verificationMethod"] = Value::from("email-2fa");
        }
        let (status, v) = post("/account/login", &body, None, upstream).await?;
        if status == 200 {
            return Ok(LoginResult {
                session_token: v["sessionToken"].as_str().unwrap_or_default().to_string(),
                verified: v["verified"].as_bool().unwrap_or(false),
            });
        }
        let errno = v.get("errno").and_then(Value::as_i64).unwrap_or(0);
        // errno 120: the account exists under a different letter case; FxA tells which one, sign in with that.
        if errno == 120 && !retried_case {
            if let Some(canon) = v.pointer("/email").and_then(Value::as_str).or_else(|| v.pointer("/info").and_then(Value::as_str)) {
                email = canon.to_string();
                retried_case = true;
                continue;
            }
        }
        // A server that doesn't know verificationMethod answers "invalid parameter" (errno 107): retry plain.
        if errno == 107 && !plain {
            plain = true;
            continue;
        }
        return Err(api_err(status, &v));
    }
}

/// `POST /session/verify_code`: the code FxA emailed after `login`.
pub async fn verify_session_code(session_token: &str, code: &str, upstream: Option<u16>) -> Result<(), String> {
    let (id, key) = derive_hawk(session_token, "sessionToken")?;
    let body = serde_json::json!({ "code": code.trim() });
    let url = format!("{FXA_BASE}/session/verify_code");
    let auth = hawk_header("POST", &url, &id, &key, &body.to_string())?;
    let (status, v) = post("/session/verify_code", &body, Some(&auth), upstream).await?;
    if status != 200 {
        return Err(api_err(status, &v));
    }
    Ok(())
}

pub struct TokenResult {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in: i64,
}

/// `POST /oauth/token` with the session's HAWK credential: issues the offline OAuth token Guardian accepts.
pub async fn oauth_token(session_token: &str, upstream: Option<u16>) -> Result<TokenResult, String> {
    let (id, key) = derive_hawk(session_token, "sessionToken")?;
    let body = serde_json::json!({
        "client_id": CLIENT_ID,
        "grant_type": "fxa-credentials",
        "scope": SCOPE,
        "access_type": "offline",
    });
    let url = format!("{FXA_BASE}/oauth/token");
    let auth = hawk_header("POST", &url, &id, &key, &body.to_string())?;
    let (status, v) = post("/oauth/token", &body, Some(&auth), upstream).await?;
    if status != 200 {
        return Err(api_err(status, &v));
    }
    let access_token = v["access_token"].as_str().unwrap_or_default().to_string();
    let refresh_token = v["refresh_token"].as_str().unwrap_or_default().to_string();
    if access_token.is_empty() || refresh_token.is_empty() {
        return Err("OAuth sign-in response is missing account tokens".into());
    }
    Ok(TokenResult { access_token, refresh_token, expires_in: v["expires_in"].as_i64().unwrap_or(43200) })
}

/// `POST /oauth/token` with `grant_type=refresh_token`: mints a fresh access token. FxA may omit a new
/// refresh token, in which case the old one is still good.
pub async fn refresh_token(refresh_token: &str, upstream: Option<u16>) -> Result<TokenResult, String> {
    let body = serde_json::json!({
        "client_id": CLIENT_ID,
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
        "scope": SCOPE,
    });
    // Firefox's OAuth server first; if it can't be reached or doesn't take it, the auth server's own /v1/oauth/token.
    let (status, v) = match post_to(OAUTH_HOST, "/v1/token", &body, None, upstream).await {
        Ok((200, v)) => (200, v),
        _ => post("/oauth/token", &body, None, upstream).await?,
    };
    if status != 200 {
        return Err(api_err(status, &v));
    }
    let access_token = v["access_token"].as_str().unwrap_or_default().to_string();
    let got_refresh = v["refresh_token"].as_str().unwrap_or_default().to_string();
    if access_token.is_empty() {
        return Err("OAuth refresh response is missing an access token".into());
    }
    Ok(TokenResult {
        access_token,
        refresh_token: if got_refresh.is_empty() { refresh_token.to_string() } else { got_refresh },
        expires_in: v["expires_in"].as_i64().unwrap_or(43200),
    })
}
