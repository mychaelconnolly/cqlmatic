//! The only network-capable boundary. No generic authenticated endpoint is public.
use crate::{
    contracts::{Cloud, Diagnostic, EnvironmentId, falcon_cid, same_account},
    environment::{normalize_request_time, parse_time, validate_identity},
    sha256_hex, storage,
};
use reqwest::{
    Method, Url,
    blocking::{Client, Response},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json, value::RawValue};
use std::{
    collections::BTreeMap,
    io::Read,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use time::{
    OffsetDateTime, PrimitiveDateTime,
    format_description::{StaticFormatDescription, well_known::Rfc3339},
};

mod parser_key;
pub use parser_key::ParserKeyStore;

pub static CANCELLED: AtomicBool = AtomicBool::new(false);
const MAX_CREDENTIAL_BYTES: u64 = 16_384;
const MAX_RESPONSE: u64 = 8_388_608;
const HTTP_DATE_FORMAT: StaticFormatDescription = time::macros::format_description!(
    "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT"
);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credentials {
    client_id: String,
    client_secret: String,
    #[serde(default)]
    member_cid: Option<String>,
    #[serde(default)]
    base_url: Option<String>,
}
impl Credentials {
    pub fn parser_key(
        client_id: String,
        client_secret: String,
        cloud: Cloud,
    ) -> Result<Self, Diagnostic> {
        let credentials = Self {
            client_id,
            client_secret,
            base_url: Some(api_base_url(cloud).into()),
            member_cid: None,
        };
        credentials.check_present()?;
        Ok(credentials)
    }

    pub fn load(path: Option<&Path>, identity: &EnvironmentId) -> Result<Self, Diagnostic> {
        let credentials = Self::read(path)?;
        credentials.validate_for(identity)?;
        Ok(credentials)
    }
    pub fn identity(
        path: Option<&Path>,
        cloud: Cloud,
        view: String,
    ) -> Result<EnvironmentId, Diagnostic> {
        let credentials = Self::read(path)?;
        let identity = EnvironmentId {
            cloud,
            tenant: credentials.account_binding(cloud),
            view,
        };
        credentials.validate_for(&identity)?;
        Ok(identity)
    }
    fn read(path: Option<&Path>) -> Result<Self, Diagnostic> {
        let credentials = if let Some(path) = path {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let meta = std::fs::symlink_metadata(path).map_err(|_| {
                    Diagnostic::error("AUTH_FILE", "Cannot inspect credential file.")
                })?;
                if meta.permissions().mode() & 0o077 != 0 {
                    return Err(Diagnostic::error(
                        "AUTH_PERMISSIONS",
                        "Credential file must have mode 0600 (or stricter).",
                    ));
                }
            }
            // Same code on every platform: on Unix the metadata check above already reports AUTH_FILE.
            let raw = storage::read_bytes(path, MAX_CREDENTIAL_BYTES).map_err(|d| {
                if d.code == "LOCAL_IO" {
                    Diagnostic::error("AUTH_FILE", "Cannot read credential file.")
                } else {
                    d
                }
            })?;
            Self::from_bytes(storage::text_input(&raw)?)?
        } else {
            Self{client_id:std::env::var("FALCON_CLIENT_ID").map_err(|_|Diagnostic::error("AUTH_MISSING","Set FALCON_CLIENT_ID/FALCON_CLIENT_SECRET or use a protected credential file."))?,client_secret:std::env::var("FALCON_CLIENT_SECRET").map_err(|_|Diagnostic::error("AUTH_MISSING","FALCON_CLIENT_SECRET is missing."))?,member_cid:std::env::var("FALCON_MEMBER_CID").ok(),base_url:std::env::var("FALCON_BASE_URL").ok()}
        };
        credentials.check_present()?;
        Ok(credentials)
    }
    fn check_present(&self) -> Result<(), Diagnostic> {
        if self.client_id.trim().is_empty() || self.client_secret.trim().is_empty() {
            return Err(Diagnostic::error(
                "AUTH_MISSING",
                "Credentials cannot be empty.",
            ));
        }
        Ok(())
    }
    fn validate_for(&self, identity: &EnvironmentId) -> Result<(), Diagnostic> {
        validate_identity(identity)?;
        if identity.tenant.starts_with("api-client:") {
            if self.account_binding(identity.cloud) != identity.tenant {
                return Err(Diagnostic::error(
                    "AUTH_ACCOUNT",
                    "Credentials do not match this API-client account fingerprint.",
                ));
            }
        } else if self
            .member_cid
            .as_ref()
            .is_some_and(|cid| !same_account(cid, &identity.tenant))
        {
            return Err(Diagnostic::error(
                "AUTH_TENANT",
                "member_cid conflicts with the explicit environment tenant.",
            ));
        }
        if self
            .base_url
            .as_ref()
            .is_some_and(|s| cloud_for_url(s) != Some(identity.cloud))
        {
            return Err(Diagnostic::error(
                "AUTH_CLOUD",
                "Credential base_url conflicts with the explicit cloud or is not an approved HTTPS cloud endpoint.",
            ));
        }
        Ok(())
    }
    pub fn account_binding(&self, cloud: Cloud) -> String {
        let data = serde_json::to_vec(&(cloud, &self.client_id, &self.member_cid))
            .expect("credential metadata serializes");
        format!("api-client:{}", sha256_hex(&data))
    }
    fn from_bytes(raw: &[u8]) -> Result<Self, Diagnostic> {
        let text = std::str::from_utf8(raw)
            .map_err(|_| Diagnostic::error("AUTH_FILE", "Credential file must be UTF-8."))?;
        if text.trim_start().starts_with('{') {
            return serde_json::from_str(text).map_err(|_| {
                Diagnostic::error(
                    "AUTH_FILE",
                    "Credential JSON has invalid or unknown fields.",
                )
            });
        }
        let mut fields = std::collections::BTreeMap::new();
        let mut pending: Option<String> = None;
        for line in text
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('#'))
        {
            if let Some(key) = pending.take() {
                if fields
                    .insert(key, line.trim_matches(['\"', '\'']).to_string())
                    .is_some()
                {
                    return Err(Diagnostic::error(
                        "AUTH_FILE",
                        "Duplicate credential field.",
                    ));
                }
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .or_else(|| line.split_once(':'))
                .map(|(a, b)| (a, b.trim()))
                .unwrap_or((line, ""));
            let normalized = key
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .flat_map(char::to_lowercase)
                .collect::<String>();
            let key = match normalized.as_str() {
                "clientid" | "falconclientid" => "client_id",
                "clientsecret" | "falconclientsecret" => "client_secret",
                "baseurl" | "falconbaseurl" => "base_url",
                "membercid" | "falconmembercid" => "member_cid",
                _ => {
                    return Err(Diagnostic::error(
                        "AUTH_FILE",
                        "Unrecognized credential label; use client_id, client_secret, base_url and optional member_cid.",
                    ));
                }
            };
            if value.is_empty() {
                pending = Some(key.into());
            } else if fields
                .insert(key.into(), value.trim_matches(['\"', '\'']).into())
                .is_some()
            {
                return Err(Diagnostic::error(
                    "AUTH_FILE",
                    "Duplicate credential field.",
                ));
            }
        }
        if pending.is_some() {
            return Err(Diagnostic::error(
                "AUTH_FILE",
                "A credential label is missing its value.",
            ));
        }
        let client_id = fields
            .remove("client_id")
            .ok_or_else(|| Diagnostic::error("AUTH_FILE", "client_id is missing."))?;
        let client_secret = fields
            .remove("client_secret")
            .ok_or_else(|| Diagnostic::error("AUTH_FILE", "client_secret is missing."))?;
        Ok(Self {
            client_id,
            client_secret,
            base_url: fields.remove("base_url"),
            member_cid: fields.remove("member_cid"),
        })
    }
}
pub fn api_base_url(cloud: Cloud) -> &'static str {
    cloud.api_base_url()
}

pub fn cloud_for_url(s: &str) -> Option<Cloud> {
    let u = Url::parse(s).ok()?;
    if u.scheme() != "https"
        || !u.username().is_empty()
        || u.password().is_some()
        || u.port().is_some_and(|p| p != 443)
        || u.query().is_some()
        || u.fragment().is_some()
        || !matches!(u.path(), "" | "/")
    {
        return None;
    }
    let host = u.host_str()?;
    Cloud::ALL
        .iter()
        .copied()
        .find(|cloud| api_base_url(*cloud).strip_prefix("https://") == Some(host))
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DispatchPhase {
    /// Attempt reserved locally before the search start request has a known outcome.
    Reserved,
    /// Failed before the search POST was sent (for example OAuth failure, no connection or local
    /// preflight).
    PrePostFailed,
    /// Search POST returned a definite non-start rejection status.
    StartRejected,
    /// Search POST outcome is uncertain without a usable job ID.
    StartAmbiguous,
    /// Search POST returned a usable API job ID.
    JobStarted,
}

pub fn classify_start_error(diagnostic: &Diagnostic) -> DispatchPhase {
    match diagnostic.code.as_str() {
        "HTTP_START_AMBIGUOUS" | "HTTP_TRANSPORT" | "HTTP_STATUS" => DispatchPhase::StartAmbiguous,
        "HTTP_START_REJECTED" => DispatchPhase::StartRejected,
        _ => DispatchPhase::PrePostFailed,
    }
}

pub(crate) fn resolved_start_error_phase(
    reported: Option<DispatchPhase>,
    diagnostic: &Diagnostic,
) -> DispatchPhase {
    let classified = classify_start_error(diagnostic);
    if classified == DispatchPhase::StartAmbiguous
        || matches!(
            reported,
            Some(DispatchPhase::StartAmbiguous | DispatchPhase::Reserved)
        )
    {
        return DispatchPhase::StartAmbiguous;
    }
    match reported {
        Some(DispatchPhase::PrePostFailed) => DispatchPhase::PrePostFailed,
        Some(DispatchPhase::StartRejected) => DispatchPhase::StartRejected,
        _ => classified,
    }
}

pub struct FalconClient {
    http: Client,
    base: Url,
    credentials: Credentials,
    token: Option<(String, Instant)>,
    last_start_phase: Option<DispatchPhase>,
    last_http_status: Option<u16>,
    last_oauth_retry_after: Option<Duration>,
    audit_correlation: bool,
    next_audit_key: Option<String>,
    active_audit_key: Option<String>,
}
fn transport_reason(error: &reqwest::Error) -> &'static str {
    if error.is_timeout() {
        "timeout"
    } else if error.is_connect() {
        "connection failed"
    } else {
        "HTTP transport failed"
    }
}
fn transport(stage: &str, error: reqwest::Error) -> Diagnostic {
    Diagnostic::error(
        "HTTP_TRANSPORT",
        format!(
            "{stage}: {}. Authentication payloads are withheld.",
            transport_reason(&error)
        ),
    )
}
fn auth_transport(error: reqwest::Error) -> Diagnostic {
    Diagnostic::error(
        "AUTH_TRANSPORT",
        format!(
            "OAuth: {}. Authentication payloads are withheld.",
            transport_reason(&error)
        ),
    )
}
fn remaining(deadline: Instant) -> Result<Duration, Diagnostic> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .map(|d| d.min(Duration::from_secs(15)))
        .ok_or_else(|| Diagnostic::error("HTTP_DEADLINE", "Operation deadline expired."))
}
fn epoch_millis(s: &str) -> Result<i64, Diagnostic> {
    let date = parse_time(s)?;
    if date.unix_timestamp_nanos() % 1_000_000 != 0 {
        return Err(Diagnostic::error(
            "SEARCH_TIME_PRECISION",
            "Search windows support whole milliseconds; sub-millisecond boundaries are not rounded silently.",
        ));
    }
    i64::try_from(date.unix_timestamp_nanos() / 1_000_000).map_err(|_| {
        Diagnostic::error(
            "SEARCH_TIME_RANGE",
            "Timestamp exceeds the API millisecond range.",
        )
    })
}
struct RetryAfter {
    delay: Duration,
    reset: Option<OffsetDateTime>,
}

impl RetryAfter {
    fn reset_advice(&self) -> String {
        self.reset
            .and_then(|reset| reset.format(&Rfc3339).ok())
            .map_or_else(String::new, |reset| format!(" Retry at or after {reset}."))
    }
}

fn response_retry_after(response: &Response) -> Result<Option<RetryAfter>, Diagnostic> {
    let standard = response.headers().get("Retry-After");
    if let Some(value) = standard.and_then(|value| value.to_str().ok()) {
        return Ok(Some(RetryAfter {
            delay: standard_retry_after(value, OffsetDateTime::now_utc())?,
            reset: None,
        }));
    }
    if standard.is_some() || response.status() != reqwest::StatusCode::TOO_MANY_REQUESTS {
        return Ok(None);
    }
    let now = response
        .headers()
        .get("Date")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| parse_http_date(value).ok())
        .unwrap_or_else(OffsetDateTime::now_utc);
    let reset = response
        .headers()
        .get("X-RateLimit-RetryAfter")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse().ok())
        .and_then(|seconds| OffsetDateTime::from_unix_timestamp(seconds).ok())
        .filter(|reset| *reset > now);
    Ok(reset.map(|reset| RetryAfter {
        delay: (reset - now).unsigned_abs(),
        reset: Some(reset),
    }))
}

fn parse_http_date(value: &str) -> Result<OffsetDateTime, time::error::Parse> {
    PrimitiveDateTime::parse(value, HTTP_DATE_FORMAT).map(PrimitiveDateTime::assume_utc)
}

fn standard_retry_after(value: &str, now: OffsetDateTime) -> Result<Duration, Diagnostic> {
    if let Ok(seconds) = value.parse::<u64>() {
        return Ok(Duration::from_secs(seconds));
    }
    let date = parse_http_date(value).map_err(|_| {
        Diagnostic::error(
            "HTTP_RETRY_AFTER",
            "Unrecognized Retry-After value; no early retry was attempted.",
        )
    })?;
    Ok((date - now).try_into().unwrap_or(Duration::ZERO))
}
fn response_json(response: Response) -> Result<Value, Diagnostic> {
    let content_length = response.content_length();
    response_body(response, content_length, ResponseKind::Other)
}
/// Whether this status proves that no search was started. Others, such as 408 or 500, can come
/// after the provider accepted it.
pub(crate) fn refuses_start(status: u16) -> bool {
    matches!(status, 400 | 401 | 403 | 404 | 405 | 413 | 415 | 422 | 429)
}
fn http_status_error(method: &Method, status: reqwest::StatusCode, detail: &str) -> Diagnostic {
    let code = if *method == Method::POST {
        if refuses_start(status.as_u16()) {
            "HTTP_START_REJECTED"
        } else {
            "HTTP_START_AMBIGUOUS"
        }
    } else {
        "HTTP_STATUS"
    };
    Diagnostic::error(
        code,
        format!("API returned HTTP {}. {}", status.as_u16(), detail),
    )
}
enum ResponseKind {
    Start,
    Other,
}

fn response_body<T: DeserializeOwned>(
    mut body: impl Read,
    content_length: Option<u64>,
    kind: ResponseKind,
) -> Result<T, Diagnostic> {
    let parsed = (|| {
        if content_length.is_some_and(|n| n > MAX_RESPONSE) {
            return Err(Diagnostic::error(
                "HTTP_RESPONSE_LIMIT",
                "Response exceeds the 8 MiB budget.",
            ));
        }
        let mut bytes = Vec::new();
        Read::by_ref(&mut body)
            .take(MAX_RESPONSE + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| {
                Diagnostic::error("HTTP_RESPONSE", "Cannot read the complete HTTP response.")
            })?;
        if bytes.len() as u64 > MAX_RESPONSE {
            return Err(Diagnostic::error(
                "HTTP_RESPONSE_LIMIT",
                "Response exceeds the byte budget.",
            ));
        }
        serde_json::from_slice(&bytes)
            .map_err(|_| Diagnostic::error("HTTP_RESPONSE", "Expected a complete JSON response."))
    })();
    parsed.map_err(|diagnostic: Diagnostic| {
        if matches!(kind, ResponseKind::Start) {
            Diagnostic::error("HTTP_START_AMBIGUOUS", format!("Start returned a successful HTTP status but its response was unreadable ({}); a job may exist and the start was not retried.",diagnostic.code))
        } else {diagnostic}
    })
}

/// Whether a proxy or a portal replied, and not the API.
fn is_web_page(response: reqwest::blocking::Response) -> bool {
    let html = response
        .headers()
        .get("Content-Type")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|kind| kind.to_ascii_lowercase().contains("html"));
    let mut start = Vec::new();
    let _ = response.take(1024).read_to_end(&mut start);
    html || String::from_utf8_lossy(&start)
        .trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
        .starts_with('<')
}

impl FalconClient {
    pub fn new(identity: &EnvironmentId, mut credentials: Credentials) -> Result<Self, Diagnostic> {
        credentials.validate_for(identity)?;
        if falcon_cid(&identity.tenant).is_some()
            && let Some(member) = credentials.member_cid.as_deref().and_then(falcon_cid)
        {
            credentials.member_cid = Some(member.to_ascii_lowercase());
        }
        let base = api_base_url(identity.cloud);
        let http = Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(15))
            .user_agent(concat!("cqlmatic/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|_| {
                Diagnostic::error(
                    "HTTP_CONFIGURATION",
                    "Cannot initialize the verified TLS client.",
                )
            })?;
        Ok(Self {
            http,
            base: Url::parse(base).expect("fixed cloud URL"),
            credentials,
            token: None,
            last_start_phase: None,
            last_http_status: None,
            last_oauth_retry_after: None,
            audit_correlation: true,
            next_audit_key: None,
            active_audit_key: None,
        })
    }
    #[cfg(test)]
    fn new_for_test(base: Url, credentials: Credentials, timeout: Duration) -> Self {
        let http = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(timeout)
            .timeout(timeout)
            .user_agent(concat!("cqlmatic/", env!("CARGO_PKG_VERSION")))
            .build()
            .expect("test HTTP client builds");
        Self {
            http,
            base,
            credentials,
            token: None,
            last_start_phase: None,
            last_http_status: None,
            last_oauth_retry_after: None,
            audit_correlation: true,
            next_audit_key: None,
            active_audit_key: None,
        }
    }
    /// Prefix saved query jobs with an opaque audit comment.
    pub fn enable_audit_correlation(&mut self) {
        self.audit_correlation = true;
    }

    pub fn disable_audit_correlation(&mut self) {
        self.audit_correlation = false;
        self.next_audit_key = None;
    }

    fn token(&mut self, deadline: Instant) -> Result<String, Diagnostic> {
        if let Some((token, expires)) = &self.token
            && *expires > Instant::now() + Duration::from_secs(15)
        {
            return Ok(token.clone());
        }
        let url = self.base.join("oauth2/token").expect("fixed endpoint");
        let mut form = vec![
            ("client_id", self.credentials.client_id.as_str()),
            ("client_secret", self.credentials.client_secret.as_str()),
        ];
        if let Some(cid) = &self.credentials.member_cid {
            form.push(("member_cid", cid));
        }
        let response = self
            .http
            .post(url)
            .timeout(remaining(deadline)?)
            .form(&form)
            .send()
            .map_err(auth_transport)?;
        if !response.status().is_success() {
            self.last_http_status = Some(response.status().as_u16());
            let retry = response_retry_after(&response).ok().flatten();
            self.last_oauth_retry_after = retry.as_ref().map(|retry| retry.delay);
            let status = response.status().as_u16();
            let advice = match status {
                429 | 500..=599 => {
                    "The sign-in service is busy or not available. It did not refuse the credentials. Try again later. A discovery run with a --state file continues with --resume and keeps its answers. One without that file needs a new --receipt path. Run any other command again as it is."
                }
                _ => "Verify region, credentials, and scopes locally.",
            };
            return Err(Diagnostic::error(
                "AUTH_REJECTED",
                format!(
                    "OAuth returned HTTP {status}. {advice}{}",
                    retry
                        .as_ref()
                        .map_or_else(String::new, RetryAfter::reset_advice)
                ),
            ));
        }
        let value = response_json(response).map_err(|d| {
            Diagnostic::error(
                "AUTH_RESPONSE",
                format!("OAuth response was unreadable ({}).", d.code),
            )
        })?;
        let token = value
            .get("access_token")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                Diagnostic::error("AUTH_RESPONSE", "OAuth response did not contain a token.")
            })?
            .to_string();
        let ttl = value
            .get("expires_in")
            .and_then(Value::as_u64)
            .unwrap_or(60)
            .min(86_400);
        self.token = Some((token.clone(), Instant::now() + Duration::from_secs(ttl)));
        Ok(token)
    }
    fn endpoint(&self, parts: &[&str]) -> Url {
        let mut url = self.base.clone();
        {
            let mut path = url.path_segments_mut().expect("fixed hierarchical URL");
            path.clear();
            for p in parts {
                path.push(p);
            }
        }
        url
    }
    fn request<T: DeserializeOwned>(
        &mut self,
        method: Method,
        url: Url,
        body: Option<&Value>,
        deadline: Instant,
        retry_get: bool,
    ) -> Result<T, Diagnostic> {
        self.last_http_status = None;
        self.last_oauth_retry_after = None;
        let mut retry = 0;
        let mut reauthenticated = false;
        loop {
            // A start that got a 401 was sent, whatever happens to the next one.
            let not_started = if reauthenticated {
                DispatchPhase::StartRejected
            } else {
                DispatchPhase::PrePostFailed
            };
            let token = match self.token(deadline) {
                Ok(token) => token,
                Err(diagnostic) => {
                    if method == Method::POST {
                        self.last_start_phase = Some(not_started);
                    }
                    return Err(diagnostic);
                }
            };
            let timeout = match remaining(deadline) {
                Ok(timeout) => timeout,
                Err(diagnostic) => {
                    if method == Method::POST {
                        self.last_start_phase = Some(not_started);
                    }
                    return Err(diagnostic);
                }
            };
            let mut request = self
                .http
                .request(method.clone(), url.clone())
                .timeout(timeout)
                .bearer_auth(token);
            if let Some(body) = body {
                request = request.json(body);
            }
            let response = request.send();
            match response {
                Err(e) => {
                    if retry_get && retry < 2 && (e.is_timeout() || e.is_connect()) {
                        retry += 1;
                        wait(Duration::from_millis(250 * retry), deadline)?;
                        continue;
                    }
                    if method == Method::POST && e.is_connect() {
                        // The request is written only after the connection is open. The next try
                        // signs in first, and that waits for the end of an outage.
                        self.token = None;
                        self.last_start_phase = Some(not_started);
                        return Err(Diagnostic::error(
                            "HTTP_CONNECT",
                            format!("Search start: {}.", transport_reason(&e)),
                        ));
                    }
                    if method == Method::POST {
                        self.last_start_phase = Some(DispatchPhase::StartAmbiguous);
                    }
                    return Err(transport(
                        if method == Method::POST {
                            "Start request failed; outcome may be ambiguous and was not retried"
                        } else {
                            "API request"
                        },
                        e,
                    ));
                }
                Ok(response) => {
                    let status = response.status();
                    self.last_http_status = Some(status.as_u16());
                    if status.as_u16() == 401 && !reauthenticated {
                        self.token = None;
                        reauthenticated = true;
                        continue;
                    }
                    if retry_get
                        && retry < 2
                        && (status.as_u16() == 429 || status.is_server_error())
                    {
                        retry += 1;
                        let after = response_retry_after(&response)?;
                        let delay = after
                            .as_ref()
                            .map_or(Duration::from_millis(250 * retry), |after| after.delay);
                        if let Err(mut diagnostic) = wait(delay, deadline) {
                            if diagnostic.code == "HTTP_DEADLINE"
                                && let Some(after) = after
                            {
                                diagnostic.message.push_str(&after.reset_advice());
                                if let Some(seconds) = response
                                    .headers()
                                    .get("Retry-After")
                                    .and_then(|value| value.to_str().ok())
                                    .and_then(|value| value.parse::<u64>().ok())
                                {
                                    diagnostic.message.push_str(&format!(
                                        " The server asked for a wait of {seconds} seconds. If this is LogScale before 1.270, it may have sent milliseconds in Retry-After, so try the command again."
                                    ));
                                }
                            }
                            return Err(diagnostic);
                        }
                        continue;
                    }
                    if method == Method::DELETE {
                        let retry_after = response_retry_after(&response)
                            .ok()
                            .flatten()
                            .map(|after| after.delay);
                        return serde_json::from_value(json!({
                            "status": status.as_u16(), "retry_after": retry_after,
                            "page": status.as_u16() == 200 && is_web_page(response),
                        }))
                        .map_err(|_| {
                            Diagnostic::error(
                                "HTTP_RESPONSE",
                                "Cannot decode deletion confirmation.",
                            )
                        });
                    }
                    if !status.is_success() {
                        let retry_advice = if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
                            response_retry_after(&response)
                                .ok()
                                .flatten()
                                .map_or_else(String::new, |after| after.reset_advice())
                        } else {
                            String::new()
                        };
                        let detail = response_json(response)
                            .ok()
                            .map(|v| {
                                let mut messages = Vec::new();
                                if let Some(errors) = v.get("errors").and_then(Value::as_array) {
                                    for e in errors.iter().take(3) {
                                        if let Some(s) = e.get("message").and_then(Value::as_str) {
                                            messages.push(s.to_string());
                                        }
                                    }
                                }
                                if messages.is_empty()
                                    && let Some(s) = v.get("message").and_then(Value::as_str)
                                {
                                    messages.push(s.into());
                                }
                                if let Some(key) = &self.active_audit_key {
                                    for message in &mut messages {
                                        if let Some(safe) = redact_audit_echo(message, key) {
                                            *message = safe;
                                        }
                                    }
                                }
                                let mut text = messages.join("; ");
                                for secret in [
                                    Some(self.credentials.client_id.as_str()),
                                    Some(self.credentials.client_secret.as_str()),
                                    self.token.as_ref().map(|t| t.0.as_str()),
                                ]
                                .into_iter()
                                .flatten()
                                {
                                    if !secret.is_empty() {
                                        text = text.replace(secret, "[redacted]");
                                    }
                                }
                                text.chars()
                                    .filter(|c| !c.is_control())
                                    .take(1024)
                                    .collect::<String>()
                            })
                            .unwrap_or_default();
                        let mut diagnostic = http_status_error(&method, status, &detail);
                        diagnostic.message.push_str(&retry_advice);
                        if method == Method::POST {
                            self.last_start_phase =
                                Some(if diagnostic.code == "HTTP_START_REJECTED" {
                                    DispatchPhase::StartRejected
                                } else {
                                    DispatchPhase::StartAmbiguous
                                });
                        }
                        return Err(diagnostic);
                    }
                    let content_length = response.content_length();
                    let kind = if method == Method::POST {
                        ResponseKind::Start
                    } else {
                        ResponseKind::Other
                    };
                    let parsed = response_body(response, content_length, kind);
                    if parsed.is_err() && method == Method::POST {
                        self.last_start_phase = Some(DispatchPhase::StartAmbiguous);
                    }
                    return parsed;
                }
            }
        }
    }
    pub fn list_parsers(
        &mut self,
        offset: u32,
        limit: u32,
        deadline: Instant,
    ) -> Result<Value, Diagnostic> {
        self.parser_page(offset, limit, false, deadline)
    }
    pub fn parser_page(
        &mut self,
        offset: u32,
        limit: u32,
        pending_updates: bool,
        deadline: Instant,
    ) -> Result<Value, Diagnostic> {
        if limit == 0 || limit > 100 || offset > 9999 {
            return Err(Diagnostic::error(
                "PARSER_BUDGET",
                "Use limit 1..100 and offset at most 9999.",
            ));
        }
        let mut url = self.endpoint(&["ngsiem-content", "queries", "parsers", "v1"]);
        url.query_pairs_mut()
            .append_pair("limit", &limit.to_string())
            .append_pair("offset", &offset.to_string())
            .append_pair("repository", "parsers-repository");
        if pending_updates {
            url.query_pairs_mut()
                .append_pair("update_available", "true");
        }
        self.request(Method::GET, url, None, deadline, true)
    }
    pub fn parser(
        &mut self,
        id: &str,
        template: bool,
        deadline: Instant,
    ) -> Result<Value, Diagnostic> {
        self.request(
            Method::GET,
            self.parser_url(id, template)?,
            None,
            deadline,
            true,
        )
    }
    /// HTTP status of the answer to the last request. None when no answer came.
    pub fn last_http_status(&self) -> Option<u16> {
        self.last_http_status
    }
    pub fn raw_parser(&mut self, id: &str, deadline: Instant) -> Result<Box<RawValue>, Diagnostic> {
        self.request(
            Method::GET,
            self.parser_url(id, false)?,
            None,
            deadline,
            true,
        )
    }
    fn parser_url(&self, id: &str, template: bool) -> Result<Url, Diagnostic> {
        if id.is_empty() || id.len() > 256 || id.chars().any(char::is_control) {
            return Err(Diagnostic::error(
                "PARSER_ID",
                "Supply a bounded parser ID.",
            ));
        }
        let mut url = self.endpoint(&[
            "ngsiem-content",
            "entities",
            if template {
                "parsers-template"
            } else {
                "parsers"
            },
            "v1",
        ]);
        url.query_pairs_mut()
            .append_pair("ids", id)
            .append_pair("repository", "parsers-repository");
        Ok(url)
    }
}
pub trait SearchBackend {
    /// Opt in to an opaque correlation key for the next saved native dispatch.
    fn stage_audit_key(&mut self, _key: &str) -> bool {
        false
    }
    /// Comes before every search, and can stop it. Its time does not count for the search.
    fn prepare(
        &mut self,
        _view: &str,
        _query: &str,
        _start: &str,
        _end: &str,
    ) -> Result<(), Diagnostic> {
        Ok(())
    }
    /// Signs in once, if that is due.
    fn sign_in(&mut self) -> Result<(), SignInFailure> {
        Ok(())
    }
    fn start(
        &mut self,
        view: &str,
        query: &str,
        start: &str,
        end: &str,
        deadline: Instant,
    ) -> Result<String, Diagnostic>;
    fn poll(&mut self, view: &str, job: &str, deadline: Instant) -> Result<Value, Diagnostic>;
    fn stop(&mut self, view: &str, job: &str, deadline: Instant) -> Result<(), Diagnostic>;
    fn try_stop(&mut self, view: &str, job: &str, deadline: Instant) -> Result<(), CleanupFailure> {
        self.stop(view, job, deadline).map_err(CleanupFailure::from)
    }
    fn cleanup_now(&self) -> Instant {
        Instant::now()
    }
    fn wait_for_cleanup_retry(
        &mut self,
        delay: Duration,
        deadline: Instant,
    ) -> Result<(), Diagnostic> {
        wait(delay, deadline)
    }
    fn cleanup_wall_time(&self) -> time::OffsetDateTime {
        time::OffsetDateTime::now_utc()
    }
    fn wait_for_cleanup_until(&mut self, deadline: Instant) -> Result<(), Diagnostic> {
        wait_until(deadline)
    }
    fn delegated_lifecycle(&self) -> bool {
        false
    }
    fn observed_at(&self, _job: &str) -> Option<String> {
        None
    }
    /// Hands over a finished answer before its job is deleted.
    fn answered(&mut self, _receipt: &JobReceipt) {}
    /// Time spent on deletions so far. It does not use up the time limit.
    fn cleanup_time(&self) -> Duration {
        Duration::ZERO
    }
    fn checkpoint(
        &mut self,
        _view: &str,
        _receipt: &JobReceipt,
        _retrieved_at: &str,
    ) -> Result<(), Diagnostic> {
        Ok(())
    }
    fn start_dispatch_phase(&self) -> Option<DispatchPhase> {
        None
    }
    fn search_failure_can_pass(&self, diagnostic: &Diagnostic) -> bool {
        transient_search_error(diagnostic)
    }
}

fn transient_search_error(diagnostic: &Diagnostic) -> bool {
    matches!(
        diagnostic.code.as_str(),
        "AUTH_REJECTED"
            | "AUTH_RESPONSE"
            | "AUTH_TRANSPORT"
            | "HTTP_CONNECT"
            | "HTTP_TRANSPORT"
            | "HTTP_DEADLINE"
            | "HTTP_RETRY_AFTER"
            | "SEARCH_DEADLINE"
    )
}
const AUDIT_MARKER: &str = "cqlmatic-attempt";

pub(crate) fn audit_query(query: &str, key: &str) -> Result<String, Diagnostic> {
    if key.len() != 64
        || !key
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(Diagnostic::error(
            "AUDIT_KEY",
            "Audit correlation keys must contain exactly 64 lowercase hexadecimal characters.",
        ));
    }
    Ok(format!("// {AUDIT_MARKER} {key}\n{query}"))
}

fn redact_audit_echo(text: &str, key: &str) -> Option<String> {
    if text.len() < AUDIT_MARKER.len() {
        return None;
    }
    let clean: String = text.chars().filter(|c| !c.is_control()).collect();
    let lower = clean.to_ascii_lowercase();
    let mut safe = String::new();
    let mut end = 0;
    for (start, matched) in lower.match_indices(AUDIT_MARKER) {
        if start < end {
            continue;
        }
        safe.push_str(&clean[end..start]);
        safe.push_str("[redacted]");
        end = start + matched.len();
        let rest = &clean[end..];
        let digits = rest.trim_start_matches(' ');
        let count = digits.bytes().take_while(u8::is_ascii_hexdigit).count();
        if count != 0 {
            end += rest.len() - digits.len() + count;
        }
    }
    if end != 0 {
        safe.push_str(&clean[end..]);
    } else if lower.contains(key) {
        safe = clean;
    } else {
        return None;
    }
    let lower = safe.to_ascii_lowercase();
    for (start, matched) in lower.rmatch_indices(key) {
        safe.replace_range(start..start + matched.len(), "[redacted]");
    }
    Some(safe)
}

fn redact_audit_snapshot(value: &mut Value, key: &str) {
    match value {
        Value::String(text) => {
            if let Some(safe) = redact_audit_echo(text, key) {
                *text = safe;
            }
        }
        Value::Array(values) => {
            for value in values {
                redact_audit_snapshot(value, key);
            }
        }
        Value::Object(object) => {
            object.retain(|name, _| redact_audit_echo(name, key).is_none());
            for value in object.values_mut() {
                redact_audit_snapshot(value, key);
            }
        }
        _ => {}
    }
}

fn job_body(query: &str, start: i64, end: i64) -> Value {
    json!({"queryString":query,"start":start,"end":end,"isLive":false,"allowEventSkipping":false,"useIngestTime":false,"timeZone":"UTC"})
}

impl SearchBackend for FalconClient {
    fn stage_audit_key(&mut self, key: &str) -> bool {
        if self.audit_correlation {
            self.next_audit_key = Some(key.into());
        }
        self.audit_correlation
    }

    fn sign_in(&mut self) -> Result<(), SignInFailure> {
        self.last_start_phase = Some(DispatchPhase::PrePostFailed);
        self.last_http_status = None;
        self.last_oauth_retry_after = None;
        let deadline = Instant::now() + Duration::from_secs(15);
        self.token(deadline).map(drop).map_err(|diagnostic| {
            let failure = CleanupFailure {
                code: diagnostic.code.clone(),
                http_status: self.last_http_status,
                retry_after: self.last_oauth_retry_after,
            };
            SignInFailure {
                diagnostic: Box::new(diagnostic),
                retry_after: failure
                    .retryable()
                    .then(|| failure.retry_after.unwrap_or_default()),
            }
        })
    }

    fn start(
        &mut self,
        view: &str,
        query: &str,
        start: &str,
        end: &str,
        deadline: Instant,
    ) -> Result<String, Diagnostic> {
        self.last_start_phase = None;
        self.last_http_status = None;
        self.active_audit_key = self.next_audit_key.take();
        let wire_query = match &self.active_audit_key {
            Some(key) => match audit_query(query, key) {
                Ok(query) => Some(query),
                Err(diagnostic) => {
                    self.last_start_phase = Some(DispatchPhase::PrePostFailed);
                    return Err(diagnostic);
                }
            },
            None => None,
        };
        let url = self.endpoint(&["humio", "api", "v1", "repositories", view, "queryjobs"]);
        let start_ms = match epoch_millis(start) {
            Ok(ms) => ms,
            Err(d) => {
                self.last_start_phase = Some(DispatchPhase::PrePostFailed);
                return Err(d);
            }
        };
        let end_ms = match epoch_millis(end) {
            Ok(ms) => ms,
            Err(d) => {
                self.last_start_phase = Some(DispatchPhase::PrePostFailed);
                return Err(d);
            }
        };
        let body = job_body(wire_query.as_deref().unwrap_or(query), start_ms, end_ms);
        let value: Value = self.request(Method::POST, url, Some(&body), deadline, false)?;
        match value
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control))
            .map(str::to_string)
        {
            Some(job_id) => {
                self.last_start_phase = Some(DispatchPhase::JobStarted);
                Ok(job_id)
            }
            None => {
                self.last_start_phase = Some(DispatchPhase::StartAmbiguous);
                Err(Diagnostic::error(
                    "HTTP_START_AMBIGUOUS",
                    "Start response did not contain a usable job ID; the start was not retried.",
                ))
            }
        }
    }
    fn poll(&mut self, view: &str, job: &str, deadline: Instant) -> Result<Value, Diagnostic> {
        let url = self.endpoint(&["humio", "api", "v1", "repositories", view, "queryjobs", job]);
        let mut snapshot = self.request(Method::GET, url, None, deadline, true)?;
        if let Some(key) = &self.active_audit_key {
            redact_audit_snapshot(&mut snapshot, key);
        }
        Ok(snapshot)
    }
    fn stop(&mut self, view: &str, job: &str, deadline: Instant) -> Result<(), Diagnostic> {
        self.try_stop(view, job, deadline)
            .map_err(|failure| Diagnostic::error(&failure.code, failure.reason()))
    }

    fn try_stop(&mut self, view: &str, job: &str, deadline: Instant) -> Result<(), CleanupFailure> {
        let url = self.endpoint(&["humio", "api", "v1", "repositories", view, "queryjobs", job]);
        let response = match self.request(Method::DELETE, url, None, deadline, false) {
            Ok(response) => response,
            Err(diagnostic) if diagnostic.code == "AUTH_REJECTED" => {
                return Err(CleanupFailure {
                    code: diagnostic.code,
                    http_status: self.last_http_status,
                    retry_after: self.last_oauth_retry_after,
                });
            }
            Err(diagnostic) => return Err(diagnostic.into()),
        };
        deletion_result(response)
    }
    fn start_dispatch_phase(&self) -> Option<DispatchPhase> {
        self.last_start_phase
    }
    fn search_failure_can_pass(&self, diagnostic: &Diagnostic) -> bool {
        transient_search_error(diagnostic)
            || match diagnostic.code.as_str() {
                "HTTP_START_REJECTED" => matches!(self.last_http_status, Some(401 | 403 | 429)),
                "HTTP_STATUS" => matches!(
                    self.last_http_status,
                    Some(300..=399 | 401 | 403 | 404 | 408 | 429 | 500..=599)
                ),
                // Something between here and the API replied, or the reply broke off.
                "HTTP_RESPONSE" => true,
                _ => false,
            }
    }
}

#[derive(Debug)]
pub struct SignInFailure {
    pub diagnostic: Box<Diagnostic>,
    /// The least time until another try. `None` if another try fails the same way.
    pub retry_after: Option<Duration>,
}

#[derive(Debug)]
pub struct CleanupFailure {
    pub code: String,
    pub http_status: Option<u16>,
    retry_after: Option<Duration>,
}

impl CleanupFailure {
    pub fn from_http_status(status: u16) -> Self {
        Self {
            code: "HTTP_CLEANUP".into(),
            http_status: Some(status),
            retry_after: None,
        }
    }

    fn retryable(&self) -> bool {
        matches!(self.code.as_str(), "HTTP_TRANSPORT" | "AUTH_TRANSPORT")
            || (self.code == "HTTP_CLEANUP"
                && matches!(self.http_status, Some(202 | 429 | 500..=599)))
            || (self.code == "AUTH_REJECTED" && matches!(self.http_status, Some(429 | 500..=599)))
    }

    pub(crate) fn reason(&self) -> String {
        cleanup_failure_reason(&self.code, self.http_status)
    }
}

impl From<Diagnostic> for CleanupFailure {
    fn from(diagnostic: Diagnostic) -> Self {
        Self {
            code: diagnostic.code,
            http_status: None,
            retry_after: None,
        }
    }
}

pub(crate) fn cleanup_failure_reason(code: &str, status: Option<u16>) -> String {
    let http = status.map_or_else(String::new, |status| format!(", HTTP {status}"));
    let action = match (code, status) {
        ("AUTH_REJECTED", Some(429 | 500..=599)) => {
            " The sign-in service is busy or not available. It did not refuse the credentials."
        }
        ("AUTH_REJECTED", _) => " Check region, credentials, and scopes.",
        (_, Some(401)) => " Check the Falcon credentials.",
        (_, Some(403)) => " Check permission to stop jobs in this repository.",
        (_, Some(202)) => " The API accepted deletion and has yet to confirm it.",
        (_, Some(200)) => " A web page came back instead of a reply of the API. Check the proxy.",
        _ => "",
    };
    format!("The API did not confirm job deletion ({code}{http}).{action}")
}

pub(crate) const CLEANUP_WINDOW: Duration = Duration::from_secs(120);
pub(crate) const FIRST_CLEANUP_WAIT: Duration = Duration::from_secs(1);

pub(crate) fn next_cleanup_wait(delay: Duration) -> Duration {
    (delay * 2).min(Duration::from_secs(15))
}

pub(crate) fn retry_cleanup(
    backend: &mut impl SearchBackend,
    view: &str,
    job: &str,
    mut record_try: impl FnMut(Option<&CleanupFailure>),
) -> bool {
    let mut now = backend.cleanup_now();
    let deadline = now + CLEANUP_WINDOW;
    let mut backoff = FIRST_CLEANUP_WAIT;
    loop {
        let result = backend.try_stop(view, job, (now + Duration::from_secs(5)).min(deadline));
        record_try(result.as_ref().err());
        let Err(failure) = result else { return true };
        if !failure.retryable() || CANCELLED.load(Ordering::Relaxed) {
            return false;
        }
        let delay = backoff.max(failure.retry_after.unwrap_or_default());
        if backend.wait_for_cleanup_retry(delay, deadline).is_err() {
            return false;
        }
        now = backend.cleanup_now();
        if now >= deadline || CANCELLED.load(Ordering::Relaxed) {
            return false;
        }
        backoff = next_cleanup_wait(backoff);
    }
}

/// Signs in, and waits at most this long for the end of an outage.
pub(crate) fn retry_sign_in(
    backend: &mut impl SearchBackend,
    window: Duration,
) -> Result<(), Diagnostic> {
    let deadline = backend.cleanup_now() + window;
    let mut backoff = FIRST_CLEANUP_WAIT;
    loop {
        let Err(failure) = backend.sign_in() else {
            return Ok(());
        };
        let again = failure.retry_after.is_some_and(|least| {
            !CANCELLED.load(Ordering::Relaxed)
                && backend
                    .wait_for_cleanup_retry(backoff.max(least), deadline)
                    .is_ok()
                && !CANCELLED.load(Ordering::Relaxed)
        });
        if !again {
            return Err(*failure.diagnostic);
        }
        backoff = next_cleanup_wait(backoff);
    }
}

fn wait(duration: Duration, deadline: Instant) -> Result<(), Diagnostic> {
    let end = Instant::now().checked_add(duration).ok_or_else(|| {
        Diagnostic::error("HTTP_DEADLINE", "Retry interval exceeds the deadline.")
    })?;
    if end > deadline {
        return Err(Diagnostic::error(
            "HTTP_DEADLINE",
            "Required polling or retry delay exceeds the deadline.",
        ));
    }
    wait_until(end)
}

fn wait_until(end: Instant) -> Result<(), Diagnostic> {
    while Instant::now() < end {
        if CANCELLED.load(Ordering::Relaxed) {
            return Err(Diagnostic::error("CANCELLED", "Operation cancelled."));
        }
        std::thread::sleep(
            end.saturating_duration_since(Instant::now())
                .min(Duration::from_millis(50)),
        );
    }
    Ok(())
}
#[derive(Debug, Clone)]
pub struct JobPolicy {
    pub timeout: Duration,
    pub poll_interval: Duration,
    pub max_polls: u32,
}
impl Default for JobPolicy {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(180),
            poll_interval: Duration::from_millis(500),
            max_polls: 360,
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobReceipt {
    pub query: String,
    pub start: String,
    pub end: String,
    pub job_id: Option<String>,
    pub completion: String,
    pub cleanup: String,
    pub polls: u32,
    pub events: Vec<Value>,
    pub metadata: Option<Value>,
    #[serde(default)]
    pub issues: BTreeMap<String, Value>,
    pub diagnostic: Option<Diagnostic>,
}
impl JobReceipt {
    pub fn cleanup_complete(&self) -> bool {
        match self.cleanup.as_str() {
            "confirmed" | "delegated" => self.job_id.is_some(),
            "not-started" => self.job_id.is_none() && self.completion != "complete",
            _ => false,
        }
    }
}

/// Recheck an API-owned completed result without consulting its original job or process.
pub(crate) fn validate_complete_native_receipt(receipt: &JobReceipt) -> Result<(), Diagnostic> {
    let metadata = receipt.metadata.as_ref().filter(|value| value.is_object());
    if receipt.completion != "complete"
        || receipt.cleanup != "confirmed"
        || receipt.job_id.as_ref().is_none_or(|job| {
            job.is_empty() || job.len() > 256 || job.chars().any(char::is_control)
        })
        || receipt.polls == 0
        || receipt.polls > 360
        || receipt.diagnostic.is_some()
        || !receipt.issues.is_empty()
        || receipt.events.len() > crate::discovery::row_limit(&receipt.query)
        || receipt.events.iter().any(|event| !event.is_object())
        || metadata.is_none_or(|metadata| {
            flagged(metadata)
                || nonempty(metadata.get("errors"))
                || metadata.pointer("/filterQuery/isLive").is_some_and(truth)
        })
    {
        return Err(Diagnostic::error(
            "DISCOVERY_EVIDENCE",
            "Native capture is incomplete or has unconfirmed cleanup.",
        ));
    }
    Ok(())
}

/// Say what the provider reported about a result, in its own words, and for which search.
fn unusable_result(code: &str, reason: &str, receipt: &JobReceipt) -> Diagnostic {
    fn text(value: &Value) -> String {
        match value {
            Value::String(text) => text.clone(),
            Value::Array(values) => values.iter().map(text).collect::<Vec<_>>().join("; "),
            Value::Object(fields) => fields
                .get("message")
                .map_or_else(|| value.to_string(), text),
            _ => value.to_string(),
        }
    }
    let short = |text: &str, most: usize| {
        let clean: String = text.chars().filter(|c| !c.is_control()).collect();
        if clean.chars().count() > most {
            format!("{}...", clean.chars().take(most).collect::<String>())
        } else {
            clean
        }
    };
    let mut issues: Vec<_> = receipt.issues.iter().collect();
    // What the provider wrote comes before what it only marked.
    issues.sort_by_key(|(kind, _)| match kind.rsplit('.').next() {
        Some("errors") => 0,
        Some("warnings") => 1,
        _ => 2,
    });
    let issues: Vec<_> = issues
        .into_iter()
        .take(3)
        .map(|(kind, value)| format!("{}: {}", short(kind, 60), short(&text(value), 150)))
        .collect();
    Diagnostic::error(
        code,
        format!(
            "{reason} ({}). Search: {}",
            issues.join("; "),
            short(&receipt.query, 200)
        ),
    )
}

pub fn run_job(
    backend: &mut impl SearchBackend,
    view: &str,
    query: &str,
    start: &str,
    end: &str,
    policy: &JobPolicy,
) -> JobReceipt {
    run_job_with_bounds(backend, view, query, start, end, policy, true)
}

pub(crate) fn run_job_with_bounds(
    backend: &mut impl SearchBackend,
    view: &str,
    query: &str,
    start: &str,
    end: &str,
    policy: &JobPolicy,
    normalize: bool,
) -> JobReceipt {
    let mut receipt = JobReceipt {
        query: query.into(),
        start: start.into(),
        end: end.into(),
        job_id: None,
        completion: "error".into(),
        cleanup: "not-started".into(),
        polls: 0,
        events: vec![],
        metadata: None,
        issues: BTreeMap::new(),
        diagnostic: None,
    };
    let action = (|| {
        // Discovery has already validated the bounds, and replay uses their exact bytes.
        if normalize {
            receipt.start = normalize_request_time(start)?;
            receipt.end = normalize_request_time(end)?;
        }
        let from = parse_time(start)?;
        let to = parse_time(end)?;
        if from >= to {
            return Err(Diagnostic::error(
                "SEARCH_WINDOW",
                "Use increasing absolute RFC 3339 timestamps with explicit offsets.",
            ));
        }
        if policy.timeout.is_zero()
            || policy.timeout > Duration::from_secs(600)
            || policy.max_polls == 0
            || policy.max_polls > 1200
        {
            return Err(Diagnostic::error(
                "SEARCH_BUDGET",
                "Job timeout must be 1..600 seconds and polls 1..1200.",
            ));
        }
        backend.prepare(view, query, &receipt.start, &receipt.end)?;
        if CANCELLED.load(Ordering::Relaxed) {
            return Err(Diagnostic::error(
                "CANCELLED",
                "Operation cancelled before start.",
            ));
        }
        let deadline = Instant::now() + policy.timeout;
        let job = backend.start(view, query, &receipt.start, &receipt.end, deadline)?;
        receipt.job_id = Some(job.clone());
        receipt.cleanup = "pending".into();
        for _ in 0..policy.max_polls {
            remaining(deadline)?;
            if CANCELLED.load(Ordering::Relaxed) {
                return Err(Diagnostic::error("CANCELLED", "Operation cancelled."));
            }
            let mut snapshot = backend.poll(view, &job, deadline)?;
            receipt.polls += 1;
            // Retain the latest nonempty issues per origin without accumulating poll snapshots.
            for (key, value) in [
                ("warnings", snapshot.get("warnings")),
                ("errors", snapshot.get("errors")),
                ("metaData.warnings", snapshot.pointer("/metaData/warnings")),
                ("metaData.errors", snapshot.pointer("/metaData/errors")),
            ] {
                if nonempty(value) {
                    receipt
                        .issues
                        .insert(key.into(), value.expect("nonempty").clone());
                }
            }
            if let Some(meta) = snapshot.get("metaData").filter(|m| m.is_object()) {
                receipt.metadata = Some(meta.clone());
            }
            let done = snapshot
                .get("done")
                .and_then(Value::as_bool)
                .ok_or_else(|| {
                    Diagnostic::error(
                        "SEARCH_RESPONSE",
                        "Poll response must include a boolean done field.",
                    )
                })?;
            let cancelled = snapshot
                .get("cancelled")
                .and_then(Value::as_bool)
                .ok_or_else(|| {
                    Diagnostic::error(
                        "SEARCH_RESPONSE",
                        "Poll response must include a boolean cancelled field.",
                    )
                })?;
            for (prefix, value) in [
                ("", Some(&snapshot)),
                ("metaData.", snapshot.get("metaData")),
            ] {
                if let Some(value) = value {
                    for (key, flag) in flagged_values(value) {
                        if !done && key.ends_with("hasMoreEvents") {
                            continue;
                        }
                        receipt
                            .issues
                            .insert(format!("{prefix}{key}"), flag.clone());
                    }
                    if let Some(live) = value
                        .pointer("/filterQuery/isLive")
                        .filter(|value| truth(value))
                    {
                        receipt
                            .issues
                            .insert(format!("{prefix}filterQuery.isLive"), live.clone());
                    }
                }
            }
            if cancelled {
                return Err(Diagnostic::error(
                    "SEARCH_CANCELLED",
                    "Backend cancelled the job; results are inconclusive.",
                ));
            }
            if receipt.issues.contains_key("errors")
                || receipt.issues.contains_key("metaData.errors")
            {
                return Err(unusable_result(
                    "SEARCH_ERRORS",
                    "The search reported errors, so its result is not used",
                    &receipt,
                ));
            }
            if done {
                snapshot
                    .get("metaData")
                    .filter(|m| m.is_object())
                    .ok_or_else(|| {
                        Diagnostic::error("SEARCH_RESPONSE", "Completion metadata is missing.")
                    })?;
                if !receipt.issues.is_empty() {
                    return Err(unusable_result(
                        "SEARCH_INCOMPLETE",
                        "The search result may be incomplete, so it is not used",
                        &receipt,
                    ));
                }
                let events = snapshot
                    .get_mut("events")
                    .and_then(Value::as_array_mut)
                    .ok_or_else(|| {
                        Diagnostic::error(
                            "SEARCH_RESPONSE",
                            "Completed response has no events array.",
                        )
                    })?;
                if events.len() > crate::discovery::row_limit(query)
                    || events.iter().any(|e| !e.is_object())
                {
                    return Err(Diagnostic::error(
                        "SEARCH_ROW_LIMIT",
                        "Result shape or row count exceeds the evidence budget.",
                    ));
                }
                receipt.events = std::mem::take(events);
                if !normalize && query.contains("#repo.cid") {
                    crate::discovery::mask_owners(&mut receipt.events);
                }
                receipt.completion = "complete".into();
                return Ok(());
            }
            wait(policy.poll_interval, deadline)?;
        }
        Err(Diagnostic::error(
            "SEARCH_DEADLINE",
            "Polling budget exhausted; results are inconclusive.",
        ))
    })();
    if let Err(d) = action {
        receipt.completion = if d.code.contains("DEADLINE") {
            "timeout"
        } else if d.code == "CANCELLED" {
            "cancelled"
        } else {
            "error"
        }
        .into();
        receipt.diagnostic = Some(d);
    }
    if receipt.completion == "complete" {
        backend.answered(&receipt);
    }
    if let Some(job) = &receipt.job_id {
        receipt.cleanup = if backend.delegated_lifecycle() {
            "delegated"
        } else if backend
            .stop(view, job, Instant::now() + Duration::from_secs(5))
            .is_ok()
        {
            "confirmed"
        } else {
            "unconfirmed"
        }
        .into();
    } else if receipt.diagnostic.as_ref().is_some_and(|d| {
        resolved_start_error_phase(backend.start_dispatch_phase(), d)
            == DispatchPhase::StartAmbiguous
    }) {
        receipt.cleanup = "unknown-job".into();
    }
    receipt
}

#[derive(Deserialize)]
struct DeleteResponse {
    status: u16,
    retry_after: Option<Duration>,
    page: bool,
}

fn deletion_result(response: DeleteResponse) -> Result<(), CleanupFailure> {
    if matches!(response.status, 200 | 204 | 404) && !response.page {
        return Ok(());
    }
    let mut failure = CleanupFailure::from_http_status(response.status);
    if failure.retryable() {
        failure.retry_after = response.retry_after;
    }
    Err(failure)
}
fn truth(v: &Value) -> bool {
    v == &Value::Bool(true) || v.as_str().is_some_and(|s| s.eq_ignore_ascii_case("true"))
}
pub(crate) fn incomplete_flag(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        // Floating flags may already have underflowed to zero during JSON parsing.
        Value::Number(n) => n.as_i64() != Some(0) && n.as_u64() != Some(0),
        Value::String(s) => !s.is_empty(),
        Value::Array(values) => !values.is_empty(),
        Value::Object(values) => !values.is_empty(),
    }
}
fn nonempty(v: Option<&Value>) -> bool {
    v.is_some_and(|v| match v {
        Value::Null => false,
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
        Value::String(s) => !s.is_empty(),
        Value::Bool(b) => *b,
        _ => true,
    })
}
const COMPLETENESS_FLAGS: [&str; 8] = [
    "hasMoreEvents",
    "truncated",
    "partial",
    "limitReached",
    "eventsSkipped",
    "skippedEvents",
    "timedOut",
    "warnings",
];
pub(crate) fn is_completeness_flag(key: &str) -> bool {
    COMPLETENESS_FLAGS.contains(&key)
}
fn flagged_values(v: &Value) -> impl Iterator<Item = (String, &Value)> {
    COMPLETENESS_FLAGS
        .into_iter()
        .flat_map(move |key| {
            [
                (key.to_string(), v.get(key)),
                (
                    format!("extraData.{key}"),
                    v.get("extraData").and_then(|extra| extra.get(key)),
                ),
            ]
        })
        .filter_map(|(key, value)| {
            value
                .filter(|value| incomplete_flag(value))
                .map(|value| (key, value))
        })
}
pub(crate) fn flagged(v: &Value) -> bool {
    flagged_values(v).next().is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TruncatedBody;
    impl Read for TruncatedBody {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof))
        }
    }

    #[test]
    fn native_parser_detail_response_keeps_exact_number_tokens() {
        let input = br#"{"resources":[{"revision":9007199254740993.0}]}"#;
        let raw: Box<RawValue> =
            response_body(&input[..], Some(input.len() as u64), ResponseKind::Other).unwrap();
        assert_eq!(raw.get().as_bytes(), input);
    }

    #[test]
    fn saved_job_audit_comment_leaves_the_request_fields_unchanged() {
        let query = "#repo=example | count()";
        let plain = job_body(query, 100, 200);
        let key = "a".repeat(64);
        let mut tagged = job_body(&audit_query(query, &key).unwrap(), 100, 200);
        assert!(plain.get("extraLogFields").is_none());
        assert!(tagged.get("extraLogFields").is_none());
        assert_eq!(
            tagged["queryString"],
            format!("// cqlmatic-attempt {key}\n{query}")
        );
        tagged["queryString"] = json!(query);
        assert_eq!(tagged, plain);
    }

    #[test]
    fn saved_start_prefix_is_exact_and_used_once_on_the_wire() {
        use std::io::Write;
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let server = std::thread::spawn(move || {
            let mut bodies = Vec::new();
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(10)))
                    .unwrap();
                let mut request = Vec::new();
                let (body_start, body_len) =
                    loop {
                        let mut byte = [0];
                        stream.read_exact(&mut byte).unwrap();
                        request.push(byte[0]);
                        if request.ends_with(b"\r\n\r\n") {
                            let head = String::from_utf8(request.clone()).unwrap();
                            assert!(head.starts_with(
                                "POST /humio/api/v1/repositories/search-all/queryjobs "
                            ));
                            let len = head
                                .lines()
                                .find_map(|line| {
                                    let (name, value) = line.split_once(':')?;
                                    name.eq_ignore_ascii_case("content-length")
                                        .then(|| value.trim().parse::<usize>().unwrap())
                                })
                                .unwrap();
                            break (request.len(), len);
                        }
                    };
                request.resize(body_start + body_len, 0);
                stream.read_exact(&mut request[body_start..]).unwrap();
                bodies.push(serde_json::from_slice::<Value>(&request[body_start..]).unwrap());
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\n{\"id\":\"job\"}").unwrap();
            }
            bodies
        });
        let key = "0123456789abcdef".repeat(4);
        let query = "#repo=example | count()";
        let identity = EnvironmentId {
            cloud: Cloud::Us1,
            tenant: "0".repeat(32),
            view: "search-all".into(),
        };
        let make_client = || {
            let mut client = FalconClient::new(&identity, test_credentials()).unwrap();
            client.http = FalconClient::new_for_test(
                base.clone(),
                test_credentials(),
                Duration::from_secs(10),
            )
            .http;
            client.base = base.clone();
            client
        };
        let mut client = make_client();
        client.token = Some((
            "synthetic-token".into(),
            Instant::now() + Duration::from_secs(3600),
        ));
        assert!(client.stage_audit_key(&key));
        for _ in 0..2 {
            client
                .start(
                    "search-all",
                    query,
                    "2026-01-01T00:00:00Z",
                    "2026-01-01T00:01:00Z",
                    Instant::now() + Duration::from_secs(10),
                )
                .unwrap();
        }
        let mut plain = make_client();
        plain.token = Some((
            "synthetic-token".into(),
            Instant::now() + Duration::from_secs(3600),
        ));
        plain.disable_audit_correlation();
        assert!(!plain.stage_audit_key(&key));
        plain
            .start(
                "search-all",
                query,
                "2026-01-01T00:00:00Z",
                "2026-01-01T00:01:00Z",
                Instant::now() + Duration::from_secs(10),
            )
            .unwrap();
        let bodies = server.join().unwrap();
        assert_eq!(
            bodies[0]["queryString"],
            format!("// cqlmatic-attempt {key}\n{query}")
        );
        assert_eq!(bodies[1]["queryString"], query);
        assert_eq!(bodies[2], bodies[1]);
        assert!(
            bodies
                .iter()
                .all(|body| body.get("extraLogFields").is_none())
        );
    }

    #[test]
    fn parser_list_filters_only_the_pending_update_request() {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let server = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(10)))
                    .unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                requests.push(line);
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                        break;
                    }
                }
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    )
                    .unwrap();
            }
            requests
        });
        let mut client =
            FalconClient::new_for_test(base, test_credentials(), Duration::from_secs(10));
        let deadline = Instant::now() + Duration::from_secs(10);
        client.token = Some((
            "synthetic-token".into(),
            Instant::now() + Duration::from_secs(3600),
        ));
        client.list_parsers(0, 100, deadline).unwrap();
        client.parser_page(100, 100, true, deadline).unwrap();
        let requests = server.join().unwrap();
        assert_eq!(
            requests,
            [
                "GET /ngsiem-content/queries/parsers/v1?limit=100&offset=0&repository=parsers-repository HTTP/1.1\r\n",
                "GET /ngsiem-content/queries/parsers/v1?limit=100&offset=100&repository=parsers-repository&update_available=true HTTP/1.1\r\n",
            ]
        );
    }

    #[test]
    fn a_failed_parser_read_tells_a_refusal_from_a_missing_answer() {
        use std::io::Write;
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            stream
                .write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                )
                .unwrap();
        });
        let mut client =
            FalconClient::new_for_test(base, test_credentials(), Duration::from_secs(10));
        client.token = Some((
            "synthetic-token".into(),
            Instant::now() + Duration::from_secs(3600),
        ));
        let mut read = || {
            let deadline = Instant::now() + Duration::from_secs(10);
            client.raw_parser("example-parser", deadline).unwrap_err();
            client.last_http_status()
        };
        assert_eq!(read(), Some(404));
        server.join().unwrap();
        assert_eq!(read(), None);
    }

    #[test]
    fn invalid_audit_keys_fail_before_any_post_and_are_consumed() {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let base = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        for key in [
            "".into(),
            "a".repeat(63),
            "a".repeat(65),
            "A".repeat(64),
            format!("{}\ncount()", "a".repeat(64)),
            "é".repeat(32),
            "g".repeat(64),
        ] {
            let mut client = FalconClient::new_for_test(
                base.clone(),
                test_credentials(),
                Duration::from_secs(2),
            );
            client.enable_audit_correlation();
            assert!(client.stage_audit_key(&key));
            let diagnostic = client
                .start(
                    "search-all",
                    "count()",
                    "2026-01-01T00:00:00Z",
                    "2026-01-01T00:01:00Z",
                    Instant::now() + Duration::from_secs(2),
                )
                .unwrap_err();
            assert_eq!(diagnostic.code, "AUDIT_KEY");
            assert_eq!(
                client.start_dispatch_phase(),
                Some(DispatchPhase::PrePostFailed)
            );
            assert!(client.next_audit_key.is_none());
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
        }
    }

    #[test]
    fn provider_rejection_keeps_reason_and_removes_audit_echo() {
        let key = "0123456789abcdef".repeat(4);
        let (base, _, handle) = run_loopback_mock(vec![MockReply::Json(
            400,
            json!({"errors":[
                {"message":format!("Unknown function in \"// cqlmatic-attempt {key}\\nexample()\" (synthetic-token)")},
                {"message":format!("CQLMATIC-AT\u{0000}TEMPT BADc0de. // cqlmatic-attempt{}", "F".repeat(71))},
                {"message":"Check the function name."}
            ]}),
        )]);
        let mut client =
            FalconClient::new_for_test(base, test_credentials(), Duration::from_secs(2));
        client.token = Some((
            "synthetic-token".into(),
            Instant::now() + Duration::from_secs(3600),
        ));
        client.enable_audit_correlation();
        assert!(client.stage_audit_key(&key));
        let diagnostic = client
            .start(
                "search-all",
                "example()",
                "2026-01-01T00:00:00Z",
                "2026-01-01T00:01:00Z",
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap_err();
        handle.join().unwrap();
        assert_eq!(diagnostic.code, "HTTP_START_REJECTED");
        assert!(
            diagnostic.message.contains("Unknown function"),
            "{}",
            diagnostic.message
        );
        assert!(diagnostic.message.contains("Check the function name."));
        for private in [
            &key,
            "badc0de",
            "ffffff",
            "synthetic-token",
            "cqlmatic-attempt",
        ] {
            assert!(
                !diagnostic.message.to_ascii_lowercase().contains(private),
                "{}",
                diagnostic.message
            );
        }
    }

    #[test]
    fn native_receipt_keeps_the_logical_query_when_poll_metadata_echoes_the_tag() {
        let key = "a".repeat(64);
        let query = "count()";
        let (base, _, handle) = run_loopback_mock(vec![
            MockReply::Json(200, json!({"id":"example-job"})),
            MockReply::Json(
                200,
                json!({"done":true,"cancelled":false,"events":[{"events":5}],"metaData":{"filterQuery":{"queryString": audit_query(query, &key).unwrap(), "isLive":false}}}),
            ),
            MockReply::Raw(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"),
        ]);
        let mut client =
            FalconClient::new_for_test(base, test_credentials(), Duration::from_secs(2));
        client.token = Some((
            "synthetic-token".into(),
            Instant::now() + Duration::from_secs(3600),
        ));
        client.enable_audit_correlation();
        assert!(client.stage_audit_key(&key));
        let receipt = run_job(
            &mut client,
            "search-all",
            query,
            "2026-01-01T00:00:00Z",
            "2026-01-01T00:01:00Z",
            &JobPolicy::default(),
        );
        assert_eq!(
            (receipt.completion.as_str(), receipt.cleanup.as_str()),
            ("complete", "confirmed")
        );
        assert_eq!(receipt.query, query);
        assert_eq!(receipt.events, [json!({"events":5})]);
        assert!(!serde_json::to_string(&receipt).unwrap().contains(&key));
        handle.join().unwrap();
    }

    #[test]
    fn accepted_start_body_failures_are_ambiguous_but_preflight_parsing_is_not() {
        let bodies: Vec<(Box<dyn Read>, Option<u64>, &str)> = vec![
            (
                Box::new(std::io::Cursor::new(b"{")),
                Some(1),
                "HTTP_RESPONSE",
            ),
            (
                Box::new(std::io::Cursor::new(b"{\"id\":\"").chain(TruncatedBody)),
                Some(100),
                "HTTP_RESPONSE",
            ),
            (
                Box::new(std::io::empty()),
                Some(MAX_RESPONSE + 1),
                "HTTP_RESPONSE_LIMIT",
            ),
            (Box::new(std::io::repeat(b' ')), None, "HTTP_RESPONSE_LIMIT"),
        ];
        for (body, length, cause) in bodies {
            let diagnostic = response_body::<Value>(body, length, ResponseKind::Start).unwrap_err();
            assert_eq!(diagnostic.code, "HTTP_START_AMBIGUOUS");
            assert!(diagnostic.message.contains(cause));
        }
        assert_eq!(
            response_body::<Value>(std::io::Cursor::new(b"{"), Some(1), ResponseKind::Other)
                .unwrap_err()
                .code,
            "HTTP_RESPONSE"
        );
        assert_eq!(
            response_body::<Value>(
                std::io::empty(),
                Some(MAX_RESPONSE + 1),
                ResponseKind::Other
            )
            .unwrap_err()
            .code,
            "HTTP_RESPONSE_LIMIT"
        );
        assert_eq!(
            response_body::<Value>(TruncatedBody, None, ResponseKind::Other)
                .unwrap_err()
                .code,
            "HTTP_RESPONSE"
        );
    }

    #[test]
    fn start_statuses_require_definite_rejection_before_claiming_no_job() {
        for status in [408, 499, 500, 501, 502, 503, 504, 599] {
            let status = reqwest::StatusCode::from_u16(status).unwrap();
            assert_eq!(
                http_status_error(&Method::POST, status, "").code,
                "HTTP_START_AMBIGUOUS"
            );
            assert_eq!(
                http_status_error(&Method::GET, status, "").code,
                "HTTP_STATUS"
            );
        }
        for status in [400, 401, 403, 404, 405, 413, 415, 422, 429] {
            let status = reqwest::StatusCode::from_u16(status).unwrap();
            assert_eq!(
                http_status_error(&Method::POST, status, "").code,
                "HTTP_START_REJECTED"
            );
        }
    }

    #[test]
    fn ambiguous_start_failures_block_retry_while_definite_rejections_remain_terminal() {
        struct RejectedStart {
            diagnostic: Diagnostic,
            starts: usize,
        }
        impl SearchBackend for RejectedStart {
            fn start(
                &mut self,
                _: &str,
                _: &str,
                _: &str,
                _: &str,
                _: Instant,
            ) -> Result<String, Diagnostic> {
                self.starts += 1;
                Err(self.diagnostic.clone())
            }
            fn poll(&mut self, _: &str, _: &str, _: Instant) -> Result<Value, Diagnostic> {
                panic!("An unknown job cannot be polled")
            }
            fn stop(&mut self, _: &str, _: &str, _: Instant) -> Result<(), Diagnostic> {
                panic!("An unknown job cannot be stopped")
            }
            fn wait_for_cleanup_until(&mut self, _: Instant) -> Result<(), Diagnostic> {
                Err(Diagnostic::error("CANCELLED", "Synthetic interruption"))
            }
        }
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let mut diagnostics = vec![
            response_body::<Value>(std::io::Cursor::new(b"{"), Some(1), ResponseKind::Start)
                .unwrap_err(),
            response_body::<Value>(
                std::io::Cursor::new(b"{\"id\":\"").chain(TruncatedBody),
                Some(100),
                ResponseKind::Start,
            )
            .unwrap_err(),
            response_body::<Value>(
                std::io::empty(),
                Some(MAX_RESPONSE + 1),
                ResponseKind::Start,
            )
            .unwrap_err(),
        ];
        for status in [400, 401, 403, 408, 500, 502, 503, 504] {
            diagnostics.push(http_status_error(
                &Method::POST,
                reqwest::StatusCode::from_u16(status).unwrap(),
                "",
            ));
        }
        diagnostics.push(Diagnostic::error(
            "HTTP_STATUS",
            "Unclassified start status",
        ));
        for diagnostic in diagnostics {
            let rejected = diagnostic.code == "HTTP_START_REJECTED";
            let mut backend = RejectedStart {
                diagnostic,
                starts: 0,
            };
            let receipt = run_job(
                &mut backend,
                "search-all",
                "count()",
                "2026-01-01T00:00:00Z",
                "2026-01-01T00:01:00Z",
                &JobPolicy::default(),
            );
            assert_eq!(
                receipt.cleanup,
                if rejected {
                    "not-started"
                } else {
                    "unknown-job"
                }
            );
            assert_eq!(receipt.cleanup_complete(), rejected);
            let directory = std::env::temp_dir().join(format!(
                "cqlmatic-rejected-start-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let state = directory.join("state.json");
            let request =
                serde_json::from_str(include_str!("../examples/mcp/discover.request.json"))
                    .unwrap();
            crate::mcp::init_resumable(
                request,
                &state,
                &directory.join("pack.json"),
                &directory.join("receipt.json"),
                crate::mcp::Transport::Native,
            )
            .unwrap();
            assert_eq!(
                crate::mcp::run_native(&state, &mut backend).unwrap().status,
                if rejected {
                    "failed"
                } else {
                    "cleanup-pending"
                }
            );
            assert_eq!(
                crate::mcp::has_in_flight(&crate::mcp::inspect_state(&state).unwrap()),
                !rejected
            );
            if rejected {
                assert_eq!(crate::mcp::resume(&state).unwrap().status, "failed");
            } else {
                assert!(crate::mcp::resume(&state).is_err());
            }
            let recovery = crate::mcp::recover_native_cleanup(&state, &mut backend);
            if rejected {
                assert_eq!(recovery.unwrap_err().code, "DISCOVERY_PHASE");
            } else {
                assert_eq!(recovery.unwrap().status, "cleanup-pending");
            }
            assert_eq!(backend.starts, 2);
            assert!(!directory.join("pack.json").exists());
            std::fs::remove_dir_all(directory).unwrap();
        }
    }
    #[test]
    fn asynchronous_deletion_does_not_confirm_cleanup() {
        for (status, confirmed) in [
            (202, false),
            (200, true),
            (204, true),
            (404, true),
            (500, false),
        ] {
            assert_eq!(
                deletion_result(DeleteResponse {
                    status,
                    retry_after: None,
                    page: false,
                })
                .is_ok(),
                confirmed
            );
        }
    }

    #[test]
    fn native_delete_classifies_failures_and_keeps_retry_after_without_provider_text() {
        let (base, requests, handle) = run_loopback_mock(vec![
            MockReply::Raw(b"HTTP/1.1 202 Accepted\r\nRetry-After: 7\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
            MockReply::Raw(b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 9\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
            MockReply::Json(503, json!({"message":"Synthetic private query echo"})),
            MockReply::Json(403, json!({"message":"Synthetic private query echo"})),
            MockReply::Json(401, json!({})),
            MockReply::Json(200, json!({"access_token":"new-synthetic-token","expires_in":3600})),
            MockReply::Json(404, json!({})),
        ]);
        let mut client =
            FalconClient::new_for_test(base, test_credentials(), Duration::from_secs(2));
        client.token = Some((
            "synthetic-token".into(),
            Instant::now() + Duration::from_secs(3600),
        ));
        let deadline = || Instant::now() + Duration::from_secs(2);
        for (status, retry_after, retryable) in [
            (202, Some(7), true),
            (429, Some(9), true),
            (503, None, true),
            (403, None, false),
        ] {
            let failure = client
                .try_stop("search-all", "example-job", deadline())
                .unwrap_err();
            assert_eq!(failure.http_status, Some(status));
            assert_eq!(failure.retry_after, retry_after.map(Duration::from_secs));
            assert_eq!(failure.retryable(), retryable);
            assert!(!failure.reason().contains("private query"));
        }
        client
            .try_stop("search-all", "example-job", deadline())
            .unwrap();
        handle.join().unwrap();
        let requests = requests.lock().unwrap();
        assert_eq!(requests[5], "POST /oauth2/token HTTP/1.1");
        for request in requests
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != 5)
            .map(|(_, request)| request)
        {
            assert_eq!(
                request,
                "DELETE /humio/api/v1/repositories/search-all/queryjobs/example-job HTTP/1.1"
            );
        }
    }

    #[test]
    fn rate_limited_poll_reports_the_reset_when_it_exceeds_the_deadline() {
        let reset = time::OffsetDateTime::now_utc() + time::Duration::hours(1);
        let (base, requests, server) = run_loopback_mock(vec![MockReply::Retry(
            429,
            reset.unix_timestamp().to_string(),
            String::new(),
        )]);
        let mut client =
            FalconClient::new_for_test(base, test_credentials(), Duration::from_secs(10));
        client.token = Some((
            "synthetic-token".into(),
            Instant::now() + Duration::from_secs(3600),
        ));
        let failure = client
            .poll(
                "search-all",
                "example-job",
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap_err();
        server.join().unwrap();
        assert_eq!(requests.lock().unwrap().len(), 1);
        assert_eq!(failure.code, "HTTP_DEADLINE");
        assert!(
            failure.message.contains(
                &reset
                    .format(&time::format_description::well_known::Rfc3339)
                    .unwrap()[..19]
            )
        );
    }

    #[test]
    fn rate_limited_poll_waits_for_the_provider_reset() {
        let reset = time::OffsetDateTime::now_utc().unix_timestamp() + 2;
        let (base, requests, server) = run_loopback_mock(vec![
            MockReply::Retry(429, reset.to_string(), "Date: invalid\r\n".into()),
            MockReply::Json(200, json!({"done":true})),
        ]);
        let mut client =
            FalconClient::new_for_test(base, test_credentials(), Duration::from_secs(10));
        client.token = Some((
            "synthetic-token".into(),
            Instant::now() + Duration::from_secs(3600),
        ));
        let snapshot = client
            .poll(
                "search-all",
                "example-job",
                Instant::now() + Duration::from_secs(10),
            )
            .unwrap();
        server.join().unwrap();
        assert_eq!(snapshot["done"], true);
        assert_eq!(requests.lock().unwrap().len(), 2);
        assert!(time::OffsetDateTime::now_utc().unix_timestamp() >= reset);
    }

    #[test]
    fn rate_limit_reset_is_a_fallback_for_429_only() {
        let future = (time::OffsetDateTime::now_utc().unix_timestamp() + 3600).to_string();
        let (base, requests, server) = run_loopback_mock(vec![
            MockReply::Retry(429, future.clone(), "Retry-After: 0\r\n".into()),
            MockReply::Json(200, json!({})),
            MockReply::Retry(429, "yesterday".into(), String::new()),
            MockReply::Json(200, json!({})),
            MockReply::Retry(429, "1".into(), String::new()),
            MockReply::Json(200, json!({})),
            MockReply::Retry(503, future, String::new()),
            MockReply::Json(200, json!({})),
        ]);
        let mut client =
            FalconClient::new_for_test(base, test_credentials(), Duration::from_secs(10));
        client.token = Some((
            "synthetic-token".into(),
            Instant::now() + Duration::from_secs(3600),
        ));
        for _ in 0..4 {
            client
                .poll(
                    "search-all",
                    "example-job",
                    Instant::now() + Duration::from_secs(10),
                )
                .unwrap();
        }
        server.join().unwrap();
        assert_eq!(requests.lock().unwrap().len(), 8);
    }

    #[test]
    fn only_an_over_budget_numeric_retry_after_reports_seconds_and_the_unit_caveat() {
        let future = time::OffsetDateTime::now_utc() + time::Duration::hours(1);
        let date = future.format(HTTP_DATE_FORMAT).unwrap();
        let (base, requests, server) = run_loopback_mock(vec![
            MockReply::Retry(429, "1".into(), "Retry-After: 1500\r\n".into()),
            MockReply::Retry(429, "1".into(), format!("Retry-After: {date}\r\n")),
            MockReply::Retry(429, future.unix_timestamp().to_string(), String::new()),
            MockReply::Retry(429, "1".into(), "Retry-After: 0\r\n".into()),
            MockReply::Json(200, json!({})),
        ]);
        let mut client =
            FalconClient::new_for_test(base, test_credentials(), Duration::from_secs(10));
        client.token = Some((
            "synthetic-token".into(),
            Instant::now() + Duration::from_secs(3600),
        ));
        for (reports_seconds, reports_reset) in [(true, false), (false, false), (false, true)] {
            let failure = client
                .poll(
                    "search-all",
                    "example-job",
                    Instant::now() + Duration::from_secs(5),
                )
                .unwrap_err();
            assert_eq!(failure.code, "HTTP_DEADLINE");
            assert_eq!(
                failure.message.contains("1500 seconds"),
                reports_seconds,
                "{failure:?}"
            );
            assert_eq!(
                failure.message.contains("LogScale before 1.270"),
                reports_seconds,
                "{failure:?}"
            );
            assert_eq!(
                failure.message.contains("Retry at or after"),
                reports_reset,
                "{failure:?}"
            );
        }
        client
            .poll(
                "search-all",
                "example-job",
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap();
        server.join().unwrap();
        assert_eq!(requests.lock().unwrap().len(), 5);
    }

    #[test]
    fn rate_limit_reset_reaches_sign_in_and_cleanup_backoff() {
        let reset = (time::OffsetDateTime::now_utc().unix_timestamp() + 3600).to_string();
        let (base, _, server) = run_loopback_mock(vec![
            MockReply::Retry(429, reset.clone(), String::new()),
            MockReply::Retry(429, reset, String::new()),
        ]);
        let mut client =
            FalconClient::new_for_test(base, test_credentials(), Duration::from_secs(10));
        let failure = client.sign_in().unwrap_err();
        assert!(failure.retry_after.unwrap() > CLEANUP_WINDOW);
        assert!(failure.diagnostic.message.contains("Retry at or after"));
        client.token = Some((
            "synthetic-token".into(),
            Instant::now() + Duration::from_secs(3600),
        ));
        let failure = client
            .try_stop(
                "search-all",
                "example-job",
                Instant::now() + Duration::from_secs(10),
            )
            .unwrap_err();
        assert!(failure.retry_after.unwrap() > CLEANUP_WINDOW);
        server.join().unwrap();
    }

    #[test]
    fn cleanup_retries_oauth_and_honors_only_valid_retry_delays() {
        struct CleanupClient {
            client: FalconClient,
            now: Instant,
            waits: Vec<Duration>,
        }
        impl SearchBackend for CleanupClient {
            fn start(
                &mut self,
                _: &str,
                _: &str,
                _: &str,
                _: &str,
                _: Instant,
            ) -> Result<String, Diagnostic> {
                unreachable!()
            }
            fn poll(&mut self, _: &str, _: &str, _: Instant) -> Result<Value, Diagnostic> {
                unreachable!()
            }
            fn stop(&mut self, _: &str, _: &str, _: Instant) -> Result<(), Diagnostic> {
                unreachable!()
            }
            fn try_stop(
                &mut self,
                view: &str,
                job: &str,
                _: Instant,
            ) -> Result<(), CleanupFailure> {
                self.client
                    .try_stop(view, job, Instant::now() + Duration::from_secs(10))
            }
            fn cleanup_now(&self) -> Instant {
                self.now
            }
            fn wait_for_cleanup_retry(
                &mut self,
                delay: Duration,
                _: Instant,
            ) -> Result<(), Diagnostic> {
                self.waits.push(delay);
                self.now += delay;
                Ok(())
            }
        }
        let (base, paths, server) = run_loopback_mock(vec![
            MockReply::DropConnection,
            MockReply::Raw(b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 9\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
            MockReply::Json(503, json!({})),
            MockReply::Json(200, json!({"access_token":"synthetic-token","expires_in":3600})),
            MockReply::Raw(b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: soon\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
            MockReply::Json(404, json!({})),
        ]);
        let mut backend = CleanupClient {
            client: FalconClient::new_for_test(base, test_credentials(), Duration::from_secs(10)),
            now: Instant::now(),
            waits: vec![],
        };
        let mut failures = Vec::new();
        assert!(retry_cleanup(
            &mut backend,
            "search-all",
            "example-job",
            |failure| {
                failures.push(failure.map(|f| (f.code.clone(), f.http_status)));
            }
        ));
        assert_eq!(backend.waits, [1, 9, 4, 8].map(Duration::from_secs));
        assert_eq!(
            failures,
            [
                Some(("AUTH_TRANSPORT".into(), None)),
                Some(("AUTH_REJECTED".into(), Some(429))),
                Some(("AUTH_REJECTED".into(), Some(503))),
                Some(("HTTP_CLEANUP".into(), Some(503))),
                None,
            ]
        );
        server.join().unwrap();
        assert_eq!(paths.lock().unwrap().len(), 6);

        let (base, _, server) = run_loopback_mock(vec![MockReply::Json(403, json!({}))]);
        let mut client =
            FalconClient::new_for_test(base, test_credentials(), Duration::from_secs(10));
        let failure = client
            .try_stop(
                "search-all",
                "example-job",
                Instant::now() + Duration::from_secs(10),
            )
            .unwrap_err();
        assert_eq!(failure.http_status, Some(403));
        assert!(!failure.retryable());
        assert!(
            failure
                .reason()
                .contains("Check region, credentials, and scopes")
        );
        server.join().unwrap();
    }

    #[test]
    fn terminal_replies_keep_their_classification() {
        let status = |status| MockReply::Json(status, json!({}));
        let broken_off = MockReply::Raw(
            b"HTTP/1.1 200 OK\r\nContent-Length: 40\r\nConnection: close\r\n\r\n{\"done\":",
        );
        let unreadable =
            MockReply::Raw(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\n{");
        let empty =
            MockReply::Raw(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        let redirect = MockReply::Raw(
            b"HTTP/1.1 302 Found\r\nLocation: https://proxy.example/sign-in\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        let too_large = MockReply::Raw(
            b"HTTP/1.1 200 OK\r\nContent-Length: 9000000\r\nConnection: close\r\n\r\n",
        );
        for (name, reply, code, retryable) in [
            ("start 400", status(400), "HTTP_START_REJECTED", false),
            ("start 403", status(403), "HTTP_START_REJECTED", true),
            ("start 429", status(429), "HTTP_START_REJECTED", true),
            ("poll 400", status(400), "HTTP_STATUS", false),
            ("poll 403", status(403), "HTTP_STATUS", true),
            ("poll 404", status(404), "HTTP_STATUS", true),
            ("poll 408", status(408), "HTTP_STATUS", true),
            ("poll broken off", broken_off, "HTTP_RESPONSE", true),
            ("poll unreadable", unreadable, "HTTP_RESPONSE", true),
            ("poll empty", empty, "HTTP_RESPONSE", true),
            ("poll redirect", redirect, "HTTP_STATUS", true),
            ("poll too large", too_large, "HTTP_RESPONSE_LIMIT", false),
        ] {
            let (base, paths, server) = run_loopback_mock(vec![reply]);
            let mut client =
                FalconClient::new_for_test(base, test_credentials(), Duration::from_secs(10));
            client.token = Some((
                "synthetic-token".into(),
                Instant::now() + Duration::from_secs(3600),
            ));
            let deadline = Instant::now() + Duration::from_secs(10);
            let failure = if name.starts_with("start") {
                let (from, to) = ("2026-01-01T00:00:00Z", "2026-01-01T00:01:00Z");
                client
                    .start("search-all", "count()", from, to, deadline)
                    .err()
            } else {
                client.poll("search-all", "example-job", deadline).err()
            };
            let failure = failure.expect(name);
            assert_eq!(failure.code, code, "{name}");
            assert_eq!(
                client.search_failure_can_pass(&failure),
                retryable,
                "{name}"
            );
            server.join().unwrap();
            assert_eq!(paths.lock().unwrap().len(), 1);
        }
    }

    #[test]
    fn saved_polls_retry_transient_errors_before_the_run_pauses() {
        let done = json!({"done":true,"cancelled":false,"metaData":{},"events":[]});
        let client = |base| {
            let mut client =
                FalconClient::new_for_test(base, test_credentials(), Duration::from_secs(4));
            client.token = Some((
                "synthetic-token".into(),
                Instant::now() + Duration::from_secs(3600),
            ));
            client
        };
        let poll = |client: &mut FalconClient| {
            client.poll(
                "search-all",
                "example-job",
                Instant::now() + Duration::from_secs(4),
            )
        };
        for status in [429, 503] {
            let (base, paths, server) = run_loopback_mock(vec![
                MockReply::Json(status, json!({})),
                MockReply::Json(200, done.clone()),
            ]);
            assert_eq!(poll(&mut client(base)).unwrap(), done, "{status}");
            server.join().unwrap();
            assert_eq!(paths.lock().unwrap().len(), 2);

            let (base, paths, server) =
                run_loopback_mock((0..3).map(|_| MockReply::Json(status, json!({}))).collect());
            let mut client = client(base);
            let failure = poll(&mut client).unwrap_err();
            assert_eq!(failure.code, "HTTP_STATUS");
            assert!(client.search_failure_can_pass(&failure), "{status}");
            assert_eq!(paths.lock().unwrap().len(), 3, "{status}");
            server.join().unwrap();
        }

        for (status, response, succeeded) in [(200, done.clone(), true), (401, json!({}), false)] {
            let (base, paths, server) = run_loopback_mock(vec![
                MockReply::Json(401, json!({})),
                MockReply::Json(
                    200,
                    json!({"access_token":"renewed-token","expires_in":3600}),
                ),
                MockReply::Json(status, response),
            ]);
            let mut client = client(base);
            let result = poll(&mut client);
            if succeeded {
                assert_eq!(result.unwrap(), done);
            } else {
                let failure = result.unwrap_err();
                assert_eq!(failure.code, "HTTP_STATUS");
                assert!(client.search_failure_can_pass(&failure));
            }
            let paths = paths.lock().unwrap();
            assert_eq!(paths.len(), 3);
            assert_eq!(paths[1], "POST /oauth2/token HTTP/1.1");
            server.join().unwrap();
        }
    }

    #[test]
    fn native_poll_recovers_if_the_connection_is_refused_once() {
        use std::{io::Write, net::TcpListener};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let base = Url::parse(&format!("http://{address}/")).unwrap();
        let mut client =
            FalconClient::new_for_test(base, test_credentials(), Duration::from_secs(4));
        client.token = Some((
            "synthetic-token".into(),
            Instant::now() + Duration::from_secs(3600),
        ));
        let server = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(125));
            let listener = TcpListener::bind(address).unwrap();
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut buffer = [0; 4096];
            assert!(stream.read(&mut buffer).unwrap() > 0);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                .unwrap();
        });
        let start = Instant::now();
        assert_eq!(
            client
                .poll("search-all", "example-job", start + Duration::from_secs(30))
                .unwrap(),
            json!({})
        );
        assert!(start.elapsed() >= Duration::from_millis(250));
        server.join().unwrap();

        let start = Instant::now();
        let failure = client
            .poll("search-all", "example-job", start + Duration::from_secs(30))
            .unwrap_err();
        assert_eq!(failure.code, "HTTP_TRANSPORT");
        assert!(client.search_failure_can_pass(&failure));
        assert!(start.elapsed() >= Duration::from_millis(750));
    }
    struct Fake {
        snapshots: std::collections::VecDeque<Value>,
        starts: u32,
        stops: u32,
        start_error: bool,
    }
    impl SearchBackend for Fake {
        fn start(
            &mut self,
            _: &str,
            _: &str,
            _: &str,
            _: &str,
            _: Instant,
        ) -> Result<String, Diagnostic> {
            self.starts += 1;
            if self.start_error {
                Err(Diagnostic::error("HTTP_START_AMBIGUOUS", "lost response"))
            } else {
                Ok("job".into())
            }
        }
        fn poll(&mut self, _: &str, _: &str, _: Instant) -> Result<Value, Diagnostic> {
            self.snapshots
                .pop_front()
                .ok_or_else(|| Diagnostic::error("TEST", "no poll"))
        }
        fn stop(&mut self, _: &str, _: &str, _: Instant) -> Result<(), Diagnostic> {
            self.stops += 1;
            Ok(())
        }
    }
    fn run(f: &mut Fake) -> JobReceipt {
        run_query(f, "count()")
    }
    fn run_query(f: &mut Fake, query: &str) -> JobReceipt {
        run_job(
            f,
            "search-all",
            query,
            "2026-01-01T00:00:00Z",
            "2026-01-01T00:01:00Z",
            &JobPolicy {
                timeout: Duration::from_secs(1),
                poll_interval: Duration::ZERO,
                max_polls: 4,
            },
        )
    }
    #[test]
    fn snapshots_are_not_summed_and_cleanup_is_bounded() {
        let mut f = Fake {
            snapshots: vec![
                json!({"done":false,"cancelled":false,"events":[{"n":1}]}),
                json!({"done":true,"cancelled":false,"metaData":{},"events":[{"n":2}]}),
            ]
            .into(),
            starts: 0,
            stops: 0,
            start_error: false,
        };
        let r = run(&mut f);
        assert_eq!(r.events, json!([{"n":2}]).as_array().unwrap().clone());
        assert_eq!(f.stops, 1);
        assert_eq!(r.completion, "complete");
        assert_eq!(r.cleanup, "confirmed");
        assert!(r.cleanup_complete());
        assert!(!f.delegated_lifecycle());
        let mut credentials =
            Credentials::from_bytes(b"client_id=fixture\nclient_secret=fixture").unwrap();
        credentials.base_url = None;
        let identity = EnvironmentId {
            cloud: Cloud::Us1,
            tenant: "0".repeat(32),
            view: "search-all".into(),
        };
        let client = FalconClient::new(&identity, credentials).unwrap();
        assert!(!client.delegated_lifecycle());
    }
    #[test]
    fn only_a_field_listing_may_return_10000_rows_or_more() {
        let listing = "#type = \"wide\" | fieldset() | head(20000)";
        for (query, rows, accepted) in [
            (listing, 10_000, true),
            (listing, 20_000, true),
            (listing, 20_001, false),
            ("#type = \"wide\" | fieldset()", 9_999, true),
            ("#type = \"wide\" | fieldset()", 10_000, false),
            ("count()", 9_999, true),
            ("count()", 10_000, false),
        ] {
            let events = vec![json!({"field":"user"}); rows];
            let mut f = Fake {
                snapshots: vec![
                    json!({"done":true,"cancelled":false,"metaData":{},"events":events}),
                ]
                .into(),
                starts: 0,
                stops: 0,
                start_error: false,
            };
            let mut receipt = run_query(&mut f, query);
            let code = receipt.diagnostic.as_ref().map(|d| d.code.as_str());
            assert_eq!(
                (receipt.completion.as_str(), code),
                if accepted {
                    ("complete", None)
                } else {
                    ("error", Some("SEARCH_ROW_LIMIT"))
                },
                "{query}: {rows}"
            );
            // A saved result is read with the same limit.
            receipt.completion = "complete".into();
            receipt.diagnostic = None;
            receipt.events = events;
            assert_eq!(
                validate_complete_native_receipt(&receipt).is_ok(),
                accepted,
                "{query}: {rows}"
            );
        }
    }
    #[test]
    fn cancellation_warning_and_truncation_are_not_zero_counts() {
        for extra in [
            json!({"cancelled":true}),
            json!({"warnings":["memory limit"]}),
            json!({"metaData":{"extraData":{"hasMoreEvents":"true"}}}),
            json!({"metaData":{"extraData":{"eventsSkipped":3}}}),
            json!({"metaData":{"partial":"unknown"}}),
        ] {
            let mut v = json!({"done":true,"cancelled":false,"metaData":{},"events":[]});
            for (k, x) in extra.as_object().unwrap() {
                v[k] = x.clone();
            }
            let mut f = Fake {
                snapshots: vec![v].into(),
                starts: 0,
                stops: 0,
                start_error: false,
            };
            assert_ne!(run(&mut f).completion, "complete");
            assert_eq!(f.stops, 1);
        }
    }
    #[test]
    fn ambiguous_start_is_never_retried() {
        let mut f = Fake {
            snapshots: Default::default(),
            starts: 0,
            stops: 0,
            start_error: true,
        };
        let r = run(&mut f);
        assert_eq!(f.starts, 1);
        assert_eq!(f.stops, 0);
        assert_eq!(r.cleanup, "unknown-job");
        assert!(!r.cleanup_complete());
    }
    #[test]
    fn transient_warnings_and_poll_errors_retain_their_evidence() {
        for (snapshots, key, code) in [
            (
                vec![
                    json!({"done":false,"cancelled":false,"warnings":["memory"],"metaData":{}}),
                    json!({"done":true,"cancelled":false,"metaData":{},"events":[]}),
                ],
                "warnings",
                "SEARCH_INCOMPLETE",
            ),
            (
                vec![
                    json!({"done":false,"cancelled":false,"metaData":{"errors":[{"message":"bad argument"}]}}),
                ],
                "metaData.errors",
                "SEARCH_ERRORS",
            ),
        ] {
            let mut backend = Fake {
                snapshots: snapshots.into(),
                starts: 0,
                stops: 0,
                start_error: false,
            };
            let receipt = run(&mut backend);
            assert_eq!(receipt.completion, "error");
            assert_eq!(receipt.cleanup, "confirmed");
            assert_eq!(receipt.diagnostic.as_ref().unwrap().code, code);
            assert!(!receipt.issues[key].is_null());
            let mut old = serde_json::to_value(receipt).unwrap();
            old.as_object_mut().unwrap().remove("issues");
            assert!(
                serde_json::from_value::<JobReceipt>(old)
                    .unwrap()
                    .issues
                    .is_empty()
            );
        }
    }
    #[test]
    fn absolute_times_and_retry_after_are_not_relative_guesses() {
        assert_eq!(epoch_millis("1970-01-01T00:00:01.123Z").unwrap(), 1123);
        assert!(epoch_millis("2026-10-29T00:00:00.000001Z").is_err());
        let now = time::macros::datetime!(2026-10-29 00:00 UTC);
        assert_eq!(
            standard_retry_after("3", now).unwrap(),
            Duration::from_secs(3)
        );
        assert_eq!(
            standard_retry_after("Thu, 29 Oct 2026 00:00:07 GMT", now).unwrap(),
            Duration::from_secs(7)
        );
        assert_eq!(
            standard_retry_after("Wed, 28 Oct 2026 23:59:59 GMT", now).unwrap(),
            Duration::ZERO
        );
        assert!(standard_retry_after("eventually", now).is_err());
    }
    #[test]
    fn credentials_and_clouds_have_explicit_boundaries() {
        let credentials = Credentials::from_bytes(b"client_id\nexample\nclient_secret\nnot-a-secret\nbase_url\nhttps://api.us-2.crowdstrike.com\n").unwrap();
        assert_ne!(
            credentials.account_binding(Cloud::Us1),
            credentials.account_binding(Cloud::Us2)
        );
        assert!(Credentials::from_bytes(b"client_id=a\nclient_id=b\nclient_secret=c").is_err());
        assert_eq!(
            cloud_for_url("https://api.us-2.crowdstrike.com/"),
            Some(Cloud::Us2)
        );
        for url in [
            "http://api.crowdstrike.com",
            "https://api.crowdstrike.com.evil.example",
            "https://example@api.crowdstrike.com",
            "https://api.crowdstrike.com/path",
            "https://api.crowdstrike.com/?x=y",
        ] {
            assert_eq!(cloud_for_url(url), None);
        }
    }

    enum MockReply {
        DropConnection,
        Raw(&'static [u8]),
        Json(u16, Value),
        Retry(u16, String, String),
    }

    fn run_loopback_mock(
        replies: Vec<MockReply>,
    ) -> (
        Url,
        std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        std::thread::JoinHandle<()>,
    ) {
        use std::io::Write;
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let paths = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = paths.clone();
        let handle = std::thread::spawn(move || {
            for reply in replies {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]);
                if let Some(first_line) = head.lines().next() {
                    recorded.lock().unwrap().push(first_line.to_string());
                }
                match reply {
                    MockReply::DropConnection => {
                        let _ = stream.shutdown(std::net::Shutdown::Both);
                    }
                    MockReply::Json(status, value) => {
                        let body = value.to_string();
                        let response = format!(
                            "HTTP/1.1 {status} Mock\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(response.as_bytes());
                        let _ = stream.flush();
                    }
                    MockReply::Raw(bytes) => {
                        let _ = stream.write_all(bytes);
                        let _ = stream.flush();
                    }
                    MockReply::Retry(status, reset, extra_headers) => {
                        let _ = write!(
                            stream,
                            "HTTP/1.1 {status} Mock\r\nX-RateLimit-RetryAfter: {reset}\r\n{extra_headers}Content-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                    }
                }
            }
        });
        let base = Url::parse(&format!("http://{addr}/")).unwrap();
        (base, paths, handle)
    }

    fn test_credentials() -> Credentials {
        Credentials::from_bytes(b"client_id=synthetic-id\nclient_secret=synthetic-secret").unwrap()
    }

    /// The API client with a server that is gone after the first search. Without this server, the
    /// token expires after each search.
    struct Outage {
        client: FalconClient,
        server: Option<std::thread::JoinHandle<()>>,
        waits: Vec<Duration>,
        expiry_clock: Option<Instant>,
    }
    impl SearchBackend for Outage {
        fn sign_in(&mut self) -> Result<(), SignInFailure> {
            self.client.sign_in()
        }
        fn start(
            &mut self,
            view: &str,
            query: &str,
            start: &str,
            end: &str,
            deadline: Instant,
        ) -> Result<String, Diagnostic> {
            self.client.start(view, query, start, end, deadline)
        }
        fn poll(&mut self, view: &str, job: &str, deadline: Instant) -> Result<Value, Diagnostic> {
            self.client.poll(view, job, deadline)
        }
        fn stop(&mut self, view: &str, job: &str, deadline: Instant) -> Result<(), Diagnostic> {
            self.try_stop(view, job, deadline)
                .map_err(|failure| Diagnostic::error(&failure.code, failure.reason()))
        }
        fn try_stop(
            &mut self,
            view: &str,
            job: &str,
            deadline: Instant,
        ) -> Result<(), CleanupFailure> {
            let stopped = self.client.try_stop(view, job, deadline);
            if let Some(server) = self.server.take() {
                server.join().unwrap();
            } else {
                self.client.token = None;
            }
            stopped
        }
        fn wait_for_cleanup_retry(
            &mut self,
            delay: Duration,
            _: Instant,
        ) -> Result<(), Diagnostic> {
            self.waits.push(delay);
            Ok(())
        }
        fn cleanup_now(&self) -> Instant {
            self.expiry_clock.unwrap_or_else(Instant::now)
        }
        fn wait_for_cleanup_until(&mut self, deadline: Instant) -> Result<(), Diagnostic> {
            let now = self.expiry_clock.expect("expiry test clock");
            self.waits.push(deadline.duration_since(now));
            self.expiry_clock = Some(deadline);
            Ok(())
        }
        fn start_dispatch_phase(&self) -> Option<DispatchPhase> {
            self.client.start_dispatch_phase()
        }
        fn search_failure_can_pass(&self, diagnostic: &Diagnostic) -> bool {
            self.client.search_failure_can_pass(diagnostic)
        }
    }

    /// The replies to a sign-in and to one search.
    fn one_search() -> Vec<MockReply> {
        let token = json!({"access_token": "synthetic-token", "expires_in": 3600});
        let done = json!({"done": true, "cancelled": false, "metaData": {},
            "events": [{"events": "10"}]});
        vec![
            MockReply::Json(200, token),
            MockReply::Json(200, json!({"id": "example-job"})),
            MockReply::Json(200, done),
            MockReply::Json(200, json!({})),
        ]
    }

    /// A run over two sources in a folder of its own.
    fn run_over_two_sources(
        name: &str,
        max_queries: u32,
    ) -> (std::path::PathBuf, std::path::PathBuf) {
        let folder = std::env::temp_dir().join(format!("cqlmatic-{name}-{}", std::process::id()));
        std::fs::create_dir(&folder).unwrap();
        let request = serde_json::from_value(json!({
            "schema_version": 1, "depth": "sources-only", "max_queries": max_queries, "max_seconds": 120,
            "environment": {"cloud": "us1", "tenant": "0".repeat(32), "view": "search-all"},
            "start": "2026-01-01T00:00:00Z", "end": "2026-01-01T01:00:00Z",
            "sources": [{"repo": "one"}, {"repo": "two"}],
        }))
        .unwrap();
        let [state, pack, receipt] = ["state", "pack", "receipt"].map(|x| folder.join(x));
        let native = crate::mcp::Transport::Native;
        crate::mcp::init_resumable(request, &state, &pack, &receipt, native).unwrap();
        (folder, state)
    }

    #[test]
    fn us3_native_discovery_finishes_with_a_cloud_bound_pack() {
        let folder =
            std::env::temp_dir().join(format!("cqlmatic-us3-native-{}", std::process::id()));
        std::fs::create_dir(&folder).unwrap();
        let request: crate::discovery::DiscoverRequest = serde_json::from_value(json!({
            "schema_version":1, "depth":"sources-only", "max_queries":1, "max_seconds":60,
            "environment":{"cloud":"us3", "tenant":"0".repeat(32), "view":"search-all"},
            "start":"2026-01-01T00:00:00Z", "end":"2026-01-01T01:00:00Z",
            "sources":[{"repo":"synthetic-logs"}]
        }))
        .unwrap();
        let credentials = Credentials::parser_key(
            "synthetic-id".into(),
            "synthetic-secret".into(),
            request.environment.cloud,
        )
        .unwrap();
        let client = FalconClient::new(&request.environment, credentials).unwrap();
        assert_eq!(client.base.as_str(), "https://api.us-3.crowdstrike.com/");

        let environment = request.environment.clone();
        let [state, pack, receipt] = ["state", "pack", "receipt"].map(|name| folder.join(name));
        crate::mcp::init_resumable(
            request,
            &state,
            &pack,
            &receipt,
            crate::mcp::Transport::Native,
        )
        .unwrap();
        let (base, requests, server) = run_loopback_mock(one_search());
        let mut client =
            FalconClient::new_for_test(base, test_credentials(), Duration::from_secs(5));
        let step = crate::mcp::run_native(&state, &mut client).unwrap();
        assert_eq!((step.status, step.answered), ("complete", 1), "{step:?}");
        assert_eq!(
            crate::storage::read_pack(&pack).unwrap().environment,
            environment
        );
        server.join().unwrap();
        assert_eq!(requests.lock().unwrap().len(), 4);
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn rate_limit_reset_with_server_clock_ahead_finishes_saved_run() {
        let server_now = OffsetDateTime::now_utc() + time::Duration::seconds(180);
        let server_date = server_now.format(HTTP_DATE_FORMAT).unwrap();
        let (folder, state) = run_over_two_sources("server-clock-ahead", 2);
        let mut replies = one_search();
        replies.extend(one_search().into_iter().skip(1));
        replies.insert(
            5,
            MockReply::Retry(
                429,
                (server_now.unix_timestamp() + 1).to_string(),
                format!("Date: {server_date}\r\n"),
            ),
        );
        let (base, requests, server) = run_loopback_mock(replies);
        let mut client =
            FalconClient::new_for_test(base, test_credentials(), Duration::from_secs(5));
        let started = Instant::now();
        let step = crate::mcp::run_native(&state, &mut client).unwrap();
        std::fs::remove_dir_all(folder).unwrap();
        assert_eq!((step.status, step.answered), ("complete", 2), "{step:?}");
        server.join().unwrap();
        assert_eq!(requests.lock().unwrap().len(), 8);
        assert!(started.elapsed() >= Duration::from_secs(1));
    }

    #[test]
    fn a_refused_connection_for_a_new_search_pauses_the_run_and_the_next_command_finishes_it() {
        let (folder, state) = run_over_two_sources("refused-connection", 2);
        let client =
            |base| FalconClient::new_for_test(base, test_credentials(), Duration::from_secs(5));
        let (base, _, server) = run_loopback_mock(one_search());
        let mut backend = Outage {
            client: client(base),
            server: Some(server),
            waits: vec![],
            expiry_clock: None,
        };
        // Nothing listens any more when the second search starts.
        let step = crate::mcp::run_native(&state, &mut backend).unwrap();
        let said = json!(step);
        assert_eq!((step.status, step.answered), ("paused", 1), "{said}");
        assert_eq!(step.diagnostics[0].code, "HTTP_CONNECT", "{said}");
        assert_eq!(said["cost"]["searches"]["used"], 1, "{said}");
        let saved = crate::mcp::inspect_state(&state).unwrap();
        assert!(!crate::mcp::has_in_flight(&saved));

        crate::mcp::resume(&state).unwrap();
        let (base, _, server) = run_loopback_mock(one_search());
        backend.client = client(base);
        let step = crate::mcp::run_native(&state, &mut backend).unwrap();
        server.join().unwrap();
        assert_eq!(
            (step.status, step.answered),
            ("complete", 2),
            "{}",
            json!(step)
        );
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn a_run_signs_in_again_until_a_short_outage_is_over() {
        let (folder, state) = run_over_two_sources("short-outage", 2);
        let mut replies = one_search();
        replies.push(MockReply::DropConnection);
        replies.push(MockReply::Raw(b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 9\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"));
        replies.push(MockReply::Json(503, json!({})));
        replies.extend(one_search());
        let (base, paths, server) = run_loopback_mock(replies);
        let mut backend = Outage {
            client: FalconClient::new_for_test(base, test_credentials(), Duration::from_secs(5)),
            server: None,
            waits: vec![],
            expiry_clock: None,
        };
        let step = crate::mcp::run_native(&state, &mut backend).unwrap();
        server.join().unwrap();
        assert_eq!(
            (step.status, step.answered),
            ("complete", 2),
            "{}",
            json!(step)
        );
        assert_eq!(backend.waits, [1, 9, 4].map(Duration::from_secs));
        let paths = paths.lock().unwrap();
        let sign_ins = paths.iter().filter(|x| x.contains("/oauth2/token")).count();
        assert_eq!((paths.len(), sign_ins), (11, 5));
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// The search was sent and refused, whatever happens to the sign-in after that.
    #[test]
    fn a_refused_search_counts_even_if_the_next_sign_in_fails() {
        let (folder, state) = run_over_two_sources("refused-search", 3);
        let mut replies = one_search();
        replies.extend(one_search().into_iter().take(1));
        replies.push(MockReply::Json(401, json!({})));
        replies.push(MockReply::DropConnection);
        let (base, paths, server) = run_loopback_mock(replies);
        let client =
            |base| FalconClient::new_for_test(base, test_credentials(), Duration::from_secs(5));
        let mut backend = Outage {
            client: client(base),
            server: None,
            waits: vec![],
            expiry_clock: None,
        };
        let step = crate::mcp::run_native(&state, &mut backend).unwrap();
        server.join().unwrap();
        let said = json!(step);
        assert_eq!((step.status, step.answered), ("paused", 1), "{said}");
        assert_eq!(step.diagnostics[0].code, "AUTH_TRANSPORT", "{said}");
        assert_eq!(said["cost"]["searches"]["used"], 2, "{said}");
        assert!(!said.to_string().contains("No search was sent"), "{said}");
        let starts = |path: &&String| path.ends_with("/queryjobs HTTP/1.1");
        assert_eq!(paths.lock().unwrap().iter().filter(starts).count(), 2);

        crate::mcp::resume(&state).unwrap();
        let (base, _, server) = run_loopback_mock(one_search());
        backend.client = client(base);
        let step = crate::mcp::run_native(&state, &mut backend).unwrap();
        server.join().unwrap();
        let said = json!(step);
        assert_eq!((step.status, step.answered), ("complete", 2), "{said}");
        assert_eq!(said["cost"]["searches"]["used"], 3, "{said}");
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// A proxy that wants a sign-in, or a gateway without an answer, says nothing about the search.
    #[test]
    fn a_page_instead_of_an_answer_pauses_the_run_while_searches_are_left() {
        let page = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 20\r\nConnection: close\r\n\r\n<html>Sign in</html>";
        for (name, max_queries, goes_on) in [("page", 3, true), ("last-page", 2, false)] {
            let (folder, state) = run_over_two_sources(name, max_queries);
            let mut replies = one_search();
            replies.extend(one_search());
            replies[6] = MockReply::Raw(page.as_bytes());
            let (base, _, server) = run_loopback_mock(replies);
            let mut backend = Outage {
                client: FalconClient::new_for_test(
                    base,
                    test_credentials(),
                    Duration::from_secs(5),
                ),
                server: None,
                waits: vec![],
                expiry_clock: None,
            };
            let step = crate::mcp::run_native(&state, &mut backend).unwrap();
            server.join().unwrap();
            let said = json!(step);
            assert_eq!(step.answered, 1, "{said}");
            assert_eq!(said["cost"]["searches"]["used"], 2, "{said}");
            assert_eq!(step.diagnostics[0].code, "HTTP_RESPONSE", "{said}");
            assert_eq!(
                step.status,
                if goes_on { "paused" } else { "failed" },
                "{said}"
            );
            if goes_on {
                crate::mcp::resume(&state).unwrap();
                let (base, _, server) = run_loopback_mock(one_search());
                backend.client =
                    FalconClient::new_for_test(base, test_credentials(), Duration::from_secs(5));
                let step = crate::mcp::run_native(&state, &mut backend).unwrap();
                server.join().unwrap();
                assert_eq!((step.status, step.answered), ("complete", 2));
            }
            std::fs::remove_dir_all(folder).unwrap();
        }
    }

    /// A page from a proxy says nothing about the job. The run keeps the job on record, and the
    /// next command deletes it before it sends another search.
    #[test]
    fn a_page_instead_of_the_reply_to_a_deletion_leaves_the_job_on_record() {
        let page = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 20\r\nConnection: close\r\n\r\n<html>Sign in</html>";
        let (folder, state) = run_over_two_sources("page-for-deletion", 3);
        let mut replies = one_search();
        replies.extend(one_search());
        replies[6] = MockReply::Raw(page);
        replies[7] = MockReply::Raw(page);
        let (base, _, server) = run_loopback_mock(replies);
        let client =
            |base| FalconClient::new_for_test(base, test_credentials(), Duration::from_secs(5));
        let mut backend = Outage {
            client: client(base),
            server: None,
            waits: vec![],
            expiry_clock: None,
        };
        let step = crate::mcp::run_native(&state, &mut backend).unwrap();
        server.join().unwrap();
        let said = json!(step);
        assert_eq!(
            (step.status, step.answered),
            ("cleanup-pending", 1),
            "{said}"
        );
        assert!(said.to_string().contains("web page"), "{said}");
        assert!(backend.waits.is_empty(), "{said}");

        let mut replies = one_search();
        replies.truncate(1);
        replies.push(MockReply::Json(200, json!({})));
        let (base, paths, server) = run_loopback_mock(replies);
        backend.client = client(base);
        let step = crate::mcp::recover_native_cleanup(&state, &mut backend).unwrap();
        server.join().unwrap();
        assert_eq!(step.status, "paused", "{}", json!(step));
        assert!(paths.lock().unwrap()[1].starts_with("DELETE "));

        crate::mcp::resume(&state).unwrap();
        let (base, _, server) = run_loopback_mock(one_search());
        backend.client = client(base);
        let step = crate::mcp::run_native(&state, &mut backend).unwrap();
        server.join().unwrap();
        assert_eq!((step.status, step.answered), ("complete", 2));
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn only_a_reply_of_the_api_confirms_a_deletion() {
        for (reply, confirmed) in [
            (
                "200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: 0\r\n\r\n",
                false,
            ),
            (
                "200 OK\r\nContent-Length: 27\r\n\r\n\u{feff}\r\n <!DOCTYPE html><html>",
                false,
            ),
            ("200 OK\r\nContent-Length: 0\r\n\r\n", true),
            (
                "200 OK\r\nContent-Type: application/json\r\nContent-Length: 9\r\n\r\n{\"a\":\"<\"}",
                true,
            ),
            ("204 No Content\r\n\r\n", true),
            (
                "404 Not Found\r\nContent-Type: text/html\r\nContent-Length: 6\r\n\r\n<html>",
                true,
            ),
        ] {
            let raw: &'static str = format!("HTTP/1.1 {reply}").leak();
            let (base, _, server) = run_loopback_mock(vec![MockReply::Raw(raw.as_bytes())]);
            let mut client =
                FalconClient::new_for_test(base, test_credentials(), Duration::from_secs(5));
            let expires = Instant::now() + Duration::from_secs(3600);
            client.token = Some(("synthetic-token".into(), expires));
            let deadline = Instant::now() + Duration::from_secs(5);
            let result = client.try_stop("synthetic_view", "example-job", deadline);
            server.join().unwrap();
            assert_eq!(result.is_ok(), confirmed, "{reply}");
            if let Err(failure) = result {
                assert_eq!(
                    (failure.http_status, failure.retryable()),
                    (Some(200), false)
                );
                assert!(failure.reason().contains("proxy"), "{}", failure.reason());
            }
        }
    }

    #[test]
    fn a_refused_sign_in_is_not_tried_again() {
        for status in [400, 401, 403] {
            let (base, _, server) = run_loopback_mock(vec![MockReply::Json(status, json!({}))]);
            let mut client =
                FalconClient::new_for_test(base, test_credentials(), Duration::from_secs(5));
            let failure = client.sign_in().unwrap_err();
            server.join().unwrap();
            assert_eq!(failure.diagnostic.code, "AUTH_REJECTED");
            assert_eq!(failure.retry_after, None, "{status}");
        }
    }

    #[test]
    fn only_a_refused_sign_in_sends_the_user_to_the_credentials() {
        let deadline = || Instant::now() + Duration::from_secs(5);
        for (status, refused) in [
            (400, true),
            (401, true),
            (403, true),
            (404, true),
            (429, false),
            (500, false),
            (502, false),
            (503, false),
            (504, false),
        ] {
            let reply = || MockReply::Json(status, json!({}));
            let (base, _, server) = run_loopback_mock(vec![reply(), reply()]);
            let mut client =
                FalconClient::new_for_test(base, test_credentials(), Duration::from_secs(5));
            let sign_in = client.sign_in().unwrap_err().diagnostic;
            let cleanup = client
                .try_stop("synthetic_view", "example-job", deadline())
                .unwrap_err();
            server.join().unwrap();
            assert_eq!(sign_in.code, "AUTH_REJECTED");
            assert_eq!(cleanup.code, "AUTH_REJECTED");
            for text in [sign_in.message.clone(), cleanup.reason()] {
                assert!(text.contains(&format!("HTTP {status}")), "{text}");
                assert_eq!(text.contains("region, credentials, and scopes"), refused);
                assert_eq!(text.contains("did not refuse the credentials"), !refused);
            }
            // The same discovery command would be refused: its state or its receipt exists by now.
            for way_on in [
                "Try again later",
                "discovery run with a --state file continues with --resume",
                "new --receipt path",
                "any other command again as it is",
            ] {
                assert_eq!(sign_in.message.contains(way_on), !refused, "{sign_in:?}");
            }
        }
    }

    #[test]
    fn oauth_transport_and_decode_failures_before_post_confirm_non_start_with_zero_job_posts() {
        let cases: Vec<(&str, MockReply, &str)> = vec![
            ("oauth-drop", MockReply::DropConnection, "AUTH_TRANSPORT"),
            (
                "oauth-bad-json",
                MockReply::Raw(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1\r\nConnection: close\r\n\r\n{",
                ),
                "AUTH_RESPONSE",
            ),
            (
                "oauth-truncated",
                MockReply::Raw(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 40\r\nConnection: close\r\n\r\n{\"access_token\":\"abc",
                ),
                "AUTH_RESPONSE",
            ),
            (
                "oauth-missing-token",
                MockReply::Raw(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{\"expires_in\":60}",
                ),
                "AUTH_RESPONSE",
            ),
            (
                "oauth-rejected",
                MockReply::Raw(
                    b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                ),
                "AUTH_REJECTED",
            ),
        ];
        for (name, reply, expected_code) in cases {
            let (base, paths, handle) = run_loopback_mock(vec![reply]);
            let mut client =
                FalconClient::new_for_test(base, test_credentials(), Duration::from_secs(2));
            let receipt = run_job(
                &mut client,
                "search-all",
                "count()",
                "2026-01-01T00:00:00Z",
                "2026-01-01T00:01:00Z",
                &JobPolicy {
                    timeout: Duration::from_secs(2),
                    poll_interval: Duration::ZERO,
                    max_polls: 2,
                },
            );
            handle.join().unwrap();
            let recorded = paths.lock().unwrap();
            assert_eq!(recorded.len(), 1, "{name}: {recorded:?}");
            assert!(
                recorded[0].starts_with("POST /oauth2/token "),
                "{name}: {recorded:?}"
            );
            assert!(
                !recorded.iter().any(|line| line.contains("/queryjobs")),
                "{name}: zero queryjobs POSTs expected, got {recorded:?}"
            );
            assert_eq!(
                client.start_dispatch_phase(),
                Some(DispatchPhase::PrePostFailed),
                "{name}"
            );
            assert_eq!(
                receipt.diagnostic.as_ref().unwrap().code,
                expected_code,
                "{name}"
            );
            assert_eq!(receipt.cleanup, "not-started", "{name}");
            assert!(receipt.cleanup_complete(), "{name}");
            assert!(receipt.job_id.is_none(), "{name}");
        }
    }

    #[test]
    fn reauth_oauth_failure_after_401_post_rejection_remains_confirmed_non_start() {
        let token_ok = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 42\r\nConnection: close\r\n\r\n{\"access_token\":\"tok-1\",\"expires_in\":3600}";
        let post_401 =
            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
        for (name, reauth_reply, expected_code) in [
            ("reauth-drop", MockReply::DropConnection, "AUTH_TRANSPORT"),
            (
                "reauth-bad-json",
                MockReply::Raw(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1\r\nConnection: close\r\n\r\n{",
                ),
                "AUTH_RESPONSE",
            ),
        ] {
            let (base, paths, handle) = run_loopback_mock(vec![
                MockReply::Raw(token_ok),
                MockReply::Raw(post_401),
                reauth_reply,
            ]);
            let mut client =
                FalconClient::new_for_test(base, test_credentials(), Duration::from_secs(2));
            let receipt = run_job(
                &mut client,
                "search-all",
                "count()",
                "2026-01-01T00:00:00Z",
                "2026-01-01T00:01:00Z",
                &JobPolicy {
                    timeout: Duration::from_secs(2),
                    poll_interval: Duration::ZERO,
                    max_polls: 2,
                },
            );
            handle.join().unwrap();
            let recorded = paths.lock().unwrap();
            assert_eq!(recorded.len(), 3, "{name}: {recorded:?}");
            assert_eq!(
                recorded.iter().filter(|l| l.contains("/queryjobs")).count(),
                1,
                "{name}: only the 401-rejected POST may occur"
            );
            assert_eq!(
                client.start_dispatch_phase(),
                Some(DispatchPhase::StartRejected),
                "{name}"
            );
            assert_eq!(
                receipt.diagnostic.as_ref().unwrap().code,
                expected_code,
                "{name}"
            );
            assert_eq!(receipt.cleanup, "not-started", "{name}");
            assert!(receipt.cleanup_complete(), "{name}");
        }
    }

    #[test]
    fn post_rejection_and_lost_post_response_keep_exact_dispatch_phases_without_retry() {
        let token_ok = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 42\r\nConnection: close\r\n\r\n{\"access_token\":\"tok-1\",\"expires_in\":3600}";
        let cases: Vec<(&str, MockReply, DispatchPhase, &str, &str, bool)> = vec![
            (
                "post-400",
                MockReply::Raw(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                ),
                DispatchPhase::StartRejected,
                "HTTP_START_REJECTED",
                "not-started",
                true,
            ),
            (
                "post-dropped",
                MockReply::DropConnection,
                DispatchPhase::StartAmbiguous,
                "HTTP_TRANSPORT",
                "unknown-job",
                false,
            ),
            (
                "post-504",
                MockReply::Raw(
                    b"HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                ),
                DispatchPhase::StartAmbiguous,
                "HTTP_START_AMBIGUOUS",
                "unknown-job",
                false,
            ),
            (
                "post-200-truncated",
                MockReply::Raw(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 32\r\nConnection: close\r\n\r\n{\"id\":\"cut",
                ),
                DispatchPhase::StartAmbiguous,
                "HTTP_START_AMBIGUOUS",
                "unknown-job",
                false,
            ),
            (
                "post-200-no-id",
                MockReply::Raw(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                ),
                DispatchPhase::StartAmbiguous,
                "HTTP_START_AMBIGUOUS",
                "unknown-job",
                false,
            ),
        ];
        for (name, post_reply, expected_phase, expected_code, expected_cleanup, complete) in cases {
            let (base, paths, handle) =
                run_loopback_mock(vec![MockReply::Raw(token_ok), post_reply]);
            let mut client =
                FalconClient::new_for_test(base, test_credentials(), Duration::from_secs(2));
            let receipt = run_job(
                &mut client,
                "search-all",
                "count()",
                "2026-01-01T00:00:00Z",
                "2026-01-01T00:01:00Z",
                &JobPolicy {
                    timeout: Duration::from_secs(2),
                    poll_interval: Duration::ZERO,
                    max_polls: 2,
                },
            );
            handle.join().unwrap();
            let recorded = paths.lock().unwrap();
            assert_eq!(recorded.len(), 2, "{name}: {recorded:?}");
            assert!(
                recorded[1].starts_with("POST /humio/api/v1/repositories/search-all/queryjobs "),
                "{name}: {recorded:?}"
            );
            assert_eq!(
                client.start_dispatch_phase(),
                Some(expected_phase),
                "{name}"
            );
            assert_eq!(
                receipt.diagnostic.as_ref().unwrap().code,
                expected_code,
                "{name}"
            );
            assert_eq!(receipt.cleanup, expected_cleanup, "{name}");
            assert_eq!(receipt.cleanup_complete(), complete, "{name}");
        }
    }
    #[test]
    fn saved_native_http_start_losses_expire_without_sending_again() {
        for (name, reply, code) in [
            ("drop", MockReply::DropConnection, "HTTP_TRANSPORT"),
            ("gateway", MockReply::Json(504, json!({})), "HTTP_START_AMBIGUOUS"),
            ("cut", MockReply::Raw(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 32\r\nConnection: close\r\n\r\n{\"id\":\"cut"), "HTTP_START_AMBIGUOUS"),
        ] {
            let (folder, state) = run_over_two_sources(&format!("start-expiry-{name}"), 4);
            let token = json!({"access_token":"synthetic-token","expires_in":3600});
            let (base, requests, server) = run_loopback_mock(vec![MockReply::Json(200, token), reply]);
            let mut backend = Outage {
                client: FalconClient::new_for_test(base, test_credentials(), Duration::from_secs(2)),
                server: None,
                waits: vec![],
                expiry_clock: Some(Instant::now()),
            };
            let step = crate::mcp::run_native(&state, &mut backend).unwrap();
            server.join().unwrap();
            assert_eq!(step.status, "paused", "{name}: {step:?}");
            assert_eq!(step.diagnostics[0].code, code, "{name}: {step:?}");
            assert_eq!(step.cost.searches.used, 1);
            assert_eq!(backend.waits, [Duration::from_secs(120)]);
            let recorded = requests.lock().unwrap();
            assert_eq!(recorded.len(), 2, "{name}: {recorded:?}");
            assert!(recorded[1].starts_with("POST /humio/api/v1/repositories/search-all/queryjobs "));
            let status = crate::mcp::native_cleanup_status(&state).unwrap();
            assert_eq!(status["settled_attempts"][0]["outcome"], "start-expired");
            std::fs::remove_dir_all(folder).unwrap();
        }
    }
}
