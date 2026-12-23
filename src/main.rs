mod challenge;

use anyhow::{Context, Result, bail};
use axum::{
    Form, Router,
    extract::{DefaultBodyLimit, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware,
    response::{Html, IntoResponse, Response},
    routing::get,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use challenge::Provider;
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    env, fs,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::{net::TcpListener, sync::Semaphore};
use url::Url;

const CHALLENGE: &str = "/_ech_gate/challenge";
const CALLBACK: &str = "/_ech_gate/callback";
const CLIENT: &str = "/_ech_gate/client";
const CLIENT_SESSION: &str = "/_ech_gate/session";
const FLOW_COOKIE: &str = "__Host-ech_gate_flow";
const SESSION_COOKIE: &str = "__Host-ech_gate";
const CLIENT_COOKIE: &str = "__Host-ech_gate_client";
const VERIFIED_COOKIE: &str = "__Host-ech_gate_verified";
const VERIFIED_CLIENT_COOKIE: &str = "__Host-ech_gate_verified_client";
const FLOW_TTL: u64 = 300;
const SESSION_TTL: u64 = 1800;
const CLIENT_CODE_TTL: u64 = 60;
const MAX_GRANTS: usize = 16384;
const MAX_CLIENT_CODES_PER_SESSION: usize = 32;
const BAD_REQUEST: GateError = (StatusCode::BAD_REQUEST, "Invalid access request.");
const FORBIDDEN: GateError = (
    StatusCode::FORBIDDEN,
    "Access verification failed. Open the site to retry.",
);
const UNAVAILABLE: GateError = (
    StatusCode::SERVICE_UNAVAILABLE,
    "Access verification is temporarily unavailable.",
);

type GateError = (StatusCode, &'static str);
type GateResult<T> = std::result::Result<T, GateError>;

struct Gate {
    hostnames: HashSet<String>,
    key: hmac::Key,
    random: SystemRandom,
    provider: Provider,
    verification_slots: Semaphore,
    grants: Mutex<Grants>,
}

#[derive(Default)]
struct Grants {
    pending: HashMap<String, Grant>,
    used_tokens: HashMap<[u8; 32], u64>,
    client_codes: HashMap<String, ClientCode>,
}

struct Grant {
    flow: Flow,
    verification: Verification,
}

#[derive(Serialize, Deserialize)]
struct Verification {
    hostname: String,
    nonce: String,
    expires: u64,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
struct Flow {
    origin: String,
    hostname: String,
    nonce: String,
    expires: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    client: Option<Client>,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
struct Client {
    audience: String,
    frontend: String,
    channel: String,
    #[serde(default)]
    embedded: bool,
}

#[derive(Serialize, Deserialize)]
struct ClientSession {
    origin: String,
    audience: String,
    frontend: String,
    expires: u64,
    #[serde(default)]
    hostname: String,
    #[serde(default)]
    nonce: String,
}

struct ClientCode {
    session: ClientSession,
    expires: u64,
}

#[derive(Serialize, Deserialize)]
struct ReturnTarget {
    flow: Flow,
    path: String,
}

#[derive(Serialize, Deserialize)]
struct Session {
    origin: String,
    nonce: String,
    expires: u64,
    #[serde(default)]
    hostname: String,
}

#[derive(Deserialize)]
struct ChallengeQuery {
    state: String,
}

#[derive(Deserialize)]
struct VerifyForm {
    state: String,
    response: String,
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: String,
}

#[derive(Deserialize)]
struct ClientQuery {
    frontend: String,
    channel: String,
    #[serde(default)]
    embedded: bool,
}

#[derive(Deserialize)]
struct ClientForm {
    code: Option<String>,
    target: Option<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let bind = env::var("ECH_GATE_BIND")
        .as_deref()
        .unwrap_or("127.0.0.1")
        .parse::<IpAddr>()?;
    let port = env::var("ECH_GATE_PORT")
        .as_deref()
        .unwrap_or("8080")
        .parse::<u16>()?;
    let hostnames = env::var("ECH_GATE_HOSTNAMES")
        .or_else(|_| env::var("ECH_GATE_HOSTNAME"))
        .context("ECH_GATE_HOSTNAMES or ECH_GATE_HOSTNAME is required")?
        .split(',')
        .map(str::trim)
        .map(|hostname| match url::Host::parse(hostname) {
            Ok(url::Host::Domain(host)) if host == hostname && host.contains('.') => Ok(host),
            _ => bail!("each verification hostname must be a fully qualified domain name"),
        })
        .collect::<Result<_>>()?;
    let mut key = [0; 32];
    hex::decode_to_slice(read_secret("ECH_GATE_SIGNING_KEY")?, &mut key)
        .context("ECH_GATE_SIGNING_KEY must be 32 bytes encoded as hex")?;
    let provider = Provider::from_env()?;
    let listener = TcpListener::bind((bind, port)).await?;
    let gate = Arc::new(Gate {
        hostnames,
        key: hmac::Key::new(hmac::HMAC_SHA256, &key),
        random: SystemRandom::new(),
        provider,
        verification_slots: Semaphore::new(32),
        grants: Mutex::new(Grants::default()),
    });
    let router = Router::new()
        .route("/healthz", get(|| async { StatusCode::NO_CONTENT }))
        .route("/authorize", get(authorize))
        .route(CHALLENGE, get(challenge).post(verify))
        .route(CALLBACK, get(callback))
        .route(CLIENT, get(client_challenge))
        .route(CLIENT_SESSION, get(check_client).post(client_session))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(middleware::map_response(private_response))
        .with_state(gate);
    println!("ech-gate: http://{}", listener.local_addr()?);
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

fn read_secret(name: &str) -> Result<String> {
    let file = format!("{name}_FILE");
    let value = match env::var_os(&file) {
        Some(path) => fs::read_to_string(path).with_context(|| format!("read {file}"))?,
        None => env::var(name).with_context(|| format!("{name} or {file} is required"))?,
    };
    Ok(value.trim().to_owned())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = signal(SignalKind::terminate()).expect("register SIGTERM handler");
        tokio::select! {
            _ = terminate.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

impl Gate {
    fn random_id(&self) -> GateResult<String> {
        let mut bytes = [0; 24];
        self.random.fill(&mut bytes).map_err(|_| UNAVAILABLE)?;
        Ok(URL_SAFE_NO_PAD.encode(bytes))
    }

    fn seal<T: Serialize>(&self, purpose: &str, value: &T) -> GateResult<String> {
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(value).map_err(|_| UNAVAILABLE)?);
        let message = format!("{purpose}.{payload}");
        let signature = URL_SAFE_NO_PAD.encode(hmac::sign(&self.key, message.as_bytes()));
        Ok(format!("{payload}.{signature}"))
    }

    fn open<T: DeserializeOwned>(&self, purpose: &str, value: &str) -> Option<T> {
        let (payload, signature) = value.split_once('.')?;
        let signature = URL_SAFE_NO_PAD.decode(signature).ok()?;
        hmac::verify(
            &self.key,
            format!("{purpose}.{payload}").as_bytes(),
            &signature,
        )
        .ok()?;
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()
    }

    fn flow(&self, encoded: &str) -> GateResult<Flow> {
        self.open::<Flow>("flow", encoded)
            .filter(|flow| flow.expires > now())
            .ok_or(FORBIDDEN)
    }

    fn verification_hostname(&self, headers: &HeaderMap) -> GateResult<&str> {
        let hostname = match field(headers, "x-ech-gate-verification-host") {
            Some(hostname) => self.hostnames.get(hostname),
            None if self.hostnames.len() == 1 => self.hostnames.iter().next(),
            None => None,
        };
        hostname.map(String::as_str).ok_or(BAD_REQUEST)
    }

    fn challenge_origin(&self, headers: &HeaderMap, flow: &Flow) -> GateResult<()> {
        if self.verification_hostname(headers)? != flow.hostname
            || origin(headers)? != format!("https://{}", flow.hostname)
        {
            return Err(FORBIDDEN);
        }
        Ok(())
    }

    fn matches_hostname(&self, headers: &HeaderMap, hostname: &str) -> bool {
        hostname.is_empty() || self.verification_hostname(headers) == Ok(hostname)
    }

    fn session(&self, headers: &HeaderMap, origin: &str) -> Option<Session> {
        let session = self.open::<Session>("session", field(headers, "x-ech-gate-session")?)?;
        (session.origin == origin
            && session.expires > now()
            && self.matches_hostname(headers, &session.hostname))
        .then_some(session)
    }

    fn issue_client_code(&self, session: ClientSession) -> GateResult<String> {
        let now = now();
        let mut grants = self.grants.lock().map_err(|_| UNAVAILABLE)?;
        grants.client_codes.retain(|_, value| value.expires > now);
        let mut pending = 0;
        for (code, entry) in &grants.client_codes {
            if entry.session.nonce == session.nonce {
                if entry.session.origin == session.origin
                    && entry.session.frontend == session.frontend
                    && entry.session.audience == session.audience
                    && entry.session.hostname == session.hostname
                {
                    return Ok(code.clone());
                }
                pending += 1;
            }
        }
        if grants.client_codes.len() >= MAX_GRANTS || pending >= MAX_CLIENT_CODES_PER_SESSION {
            return Err(UNAVAILABLE);
        }
        let code = self.random_id()?;
        grants.client_codes.insert(
            code.clone(),
            ClientCode {
                expires: session.expires.min(now.saturating_add(CLIENT_CODE_TTL)),
                session,
            },
        );
        Ok(code)
    }
}

async fn authorize(State(gate): State<Arc<Gate>>, headers: HeaderMap) -> GateResult<Response> {
    let origin = origin(&headers)?;
    if gate.session(&headers, &origin).is_some() {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    if let Some(session) = field(&headers, "x-ech-gate-client-session")
        .and_then(|value| gate.open::<ClientSession>("client-session", value))
        && session.origin == origin
        && valid_client(&gate, &headers, &session)
        && match field(&headers, "origin") {
            Some(frontend) => frontend == session.frontend,
            None => matches!(field(&headers, "x-ech-gate-method"), Some("GET" | "HEAD")),
        }
    {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    if field(&headers, "x-ech-gate-method") != Some("GET")
        || field(&headers, "x-ech-gate-mode").is_some_and(|mode| mode != "navigate")
    {
        return Err(FORBIDDEN);
    }
    let path = field(&headers, "x-ech-gate-path").ok_or(BAD_REQUEST)?;
    if !path.starts_with('/')
        || path.starts_with("//")
        || path.len() > 2048
        || path.contains(['\\', '#'])
        || path.parse::<http::uri::PathAndQuery>().is_err()
    {
        return Err(BAD_REQUEST);
    }
    begin_challenge(
        &gate,
        origin,
        gate.verification_hostname(&headers)?,
        path,
        None,
    )
}

async fn client_challenge(
    State(gate): State<Arc<Gate>>,
    headers: HeaderMap,
    Query(query): Query<ClientQuery>,
) -> GateResult<Response> {
    if !valid_origin(&query.frontend)
        || query.channel.len() != 36
        || !query
            .channel
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
        || field(&headers, "sec-fetch-mode").is_some_and(|mode| mode != "navigate")
    {
        return Err(BAD_REQUEST);
    }
    let audience = field(&headers, "x-ech-gate-audience").ok_or(BAD_REQUEST)?;
    let client = Client {
        audience: audience.into(),
        frontend: query.frontend,
        channel: query.channel,
        embedded: query.embedded,
    };
    begin_challenge(
        &gate,
        origin(&headers)?,
        gate.verification_hostname(&headers)?,
        "/",
        Some(client),
    )
}

fn begin_challenge(
    gate: &Gate,
    origin: String,
    hostname: &str,
    path: &str,
    client: Option<Client>,
) -> GateResult<Response> {
    let flow = Flow {
        origin,
        hostname: hostname.into(),
        nonce: gate.random_id()?,
        expires: now().saturating_add(FLOW_TTL),
        client,
    };
    let state = gate.seal("flow", &flow)?;
    let mut response = redirect(&format!("https://{hostname}{CHALLENGE}?state={state}"))?;
    if embedded_frontend(&flow).is_some() {
        return Ok(response);
    }
    let target = gate.seal(
        "return",
        &ReturnTarget {
            flow,
            path: path.into(),
        },
    )?;
    if target.len() > 3600 {
        return Err(BAD_REQUEST);
    }
    set_cookie(&mut response, FLOW_COOKIE, &target, FLOW_TTL)?;
    Ok(response)
}

fn embedded_frontend(flow: &Flow) -> Option<&str> {
    flow.client
        .as_ref()
        .filter(|client| client.embedded)
        .map(|client| client.frontend.as_str())
}

async fn challenge(
    State(gate): State<Arc<Gate>>,
    headers: HeaderMap,
    Query(query): Query<ChallengeQuery>,
) -> GateResult<Response> {
    let flow = gate.flow(&query.state)?;
    gate.challenge_origin(&headers, &flow)?;
    let cookie = if embedded_frontend(&flow).is_some() {
        "x-ech-gate-verified-client"
    } else {
        "x-ech-gate-verified"
    };
    if let Some(verification) =
        field(&headers, cookie).and_then(|value| gate.open::<Verification>("verification", value))
        && verification.hostname == flow.hostname
        && verification.expires > now()
    {
        return finish_challenge(&gate, flow, verification, None);
    }
    let frontend = embedded_frontend(&flow);
    let nonce = gate.random_id()?;
    let widget = gate
        .provider
        .widget(&flow.nonce, &nonce, frontend.is_some());
    let client = serde_json::to_string(
        &flow
            .client
            .as_ref()
            .filter(|client| client.embedded)
            .map(|client| (&client.frontend, &client.channel)),
    )
    .map_err(|_| UNAVAILABLE)?;
    let state = query.state;
    let markup = widget.markup;
    let heading = if frontend.is_some() {
        ""
    } else {
        "<h1>Verify access</h1>"
    };
    let mut response = Html(format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Verify access</title>
<style nonce="{nonce}">
:root {{ color-scheme: light dark; font: 16px system-ui, sans-serif; }}
body {{ margin: 0; background: transparent; }}
form {{ display: grid; gap: .75rem; justify-items: start; }}
</style>
<script nonce="{nonce}">
const client = {client};
function echGateNotify(status) {{
    if (client) {{
        const [frontend, channel] = client;
        window.parent.postMessage({{ status, channel }}, frontend);
    }}
}}
function echGateInteraction() {{
    echGateNotify("interactive");
}}
function echGateFailed() {{
    document.getElementById("challenge-error").hidden = false;
    echGateNotify("error");
}}
function echGateSolved(token) {{
    const form = document.getElementById("challenge-form");
    form.elements.namedItem("response").value = token;
    form.submit();
}}
document.addEventListener("error", event => {{
    if (event.target.id === "challenge-api") echGateFailed();
}}, true);
</script>
</head>
<body>
<main>
{heading}
<p id="challenge-error" role="alert" hidden>Access verification could not start. Reload the page to retry.</p>
<form id="challenge-form" action="{CHALLENGE}" method="post">
<input type="hidden" name="state" value="{state}">
<input type="hidden" name="response">
{markup}
</form>
</main>
</body>
</html>"#
    ))
    .into_response();
    response.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_str(&format!(
            "{}; style-src 'nonce-{nonce}'; form-action 'self'; frame-ancestors {}",
            widget.content_security_policy,
            frontend.unwrap_or("'none'")
        ))
        .map_err(|_| UNAVAILABLE)?,
    );
    Ok(response)
}

async fn verify(
    State(gate): State<Arc<Gate>>,
    headers: HeaderMap,
    Form(form): Form<VerifyForm>,
) -> GateResult<Response> {
    let flow = gate.flow(&form.state)?;
    gate.challenge_origin(&headers, &flow)?;
    if form.response.is_empty() {
        return Err(BAD_REQUEST);
    }
    let _slot = gate
        .verification_slots
        .try_acquire()
        .map_err(|_| UNAVAILABLE)?;
    if !gate
        .provider
        .verify(&form.response, &flow.hostname, &flow.nonce)
        .await?
    {
        return Err(FORBIDDEN);
    }
    let verification = Verification {
        hostname: flow.hostname.clone(),
        nonce: flow.nonce.clone(),
        expires: now().saturating_add(SESSION_TTL),
    };
    let token = Sha256::digest(form.response.as_bytes()).into();
    finish_challenge(&gate, flow, verification, Some(token))
}

fn finish_challenge(
    gate: &Gate,
    flow: Flow,
    verification: Verification,
    token: Option<[u8; 32]>,
) -> GateResult<Response> {
    let code = gate.random_id()?;
    let callback = format!("{}{CALLBACK}?code={code}", flow.origin);
    let destination = serde_json::to_string(&callback).map_err(|_| UNAVAILABLE)?;
    let frontend = embedded_frontend(&flow);
    let mut response =
        script_response(gate, frontend, &format!("location.replace({destination});"))?;
    let now = now();
    let mut grants = gate.grants.lock().map_err(|_| UNAVAILABLE)?;
    grants
        .pending
        .retain(|_, grant| grant.flow.expires > now && grant.verification.expires > now);
    if flow.expires <= now || verification.expires <= now {
        return Err(FORBIDDEN);
    }
    if grants.pending.len() >= MAX_GRANTS {
        return Err(UNAVAILABLE);
    }
    if let Some(token) = token {
        grants.used_tokens.retain(|_, expiry| *expiry > now);
        if grants.used_tokens.contains_key(&token) {
            return Err(FORBIDDEN);
        }
        if grants.used_tokens.len() >= MAX_GRANTS {
            return Err(UNAVAILABLE);
        }
        let value = gate.seal("verification", &verification)?;
        let age = verification.expires - now;
        if frontend.is_some() {
            set_partitioned_cookie(&mut response, VERIFIED_CLIENT_COOKIE, &value, age)?;
        } else {
            set_cookie(&mut response, VERIFIED_COOKIE, &value, age)?;
        }
        grants
            .used_tokens
            .insert(token, now.saturating_add(FLOW_TTL));
    }
    grants.pending.insert(code, Grant { flow, verification });
    Ok(response)
}

async fn callback(
    State(gate): State<Arc<Gate>>,
    headers: HeaderMap,
    Query(query): Query<CallbackQuery>,
) -> GateResult<Response> {
    let origin = origin(&headers)?;
    let hostname = gate.verification_hostname(&headers)?;
    let target = field(&headers, "x-ech-gate-flow")
        .and_then(|value| gate.open::<ReturnTarget>("return", value));
    let now = now();
    let Grant { flow, verification } = {
        let mut grants = gate.grants.lock().map_err(|_| UNAVAILABLE)?;
        let grant = grants.pending.get(&query.code).ok_or(FORBIDDEN)?;
        let flow = &grant.flow;
        if flow.expires <= now
            || grant.verification.expires <= now
            || flow.origin != origin
            || flow.hostname != hostname
            || (embedded_frontend(flow).is_none()
                && target.as_ref().is_none_or(|target| flow != &target.flow))
            || flow.client.as_ref().is_some_and(|client| {
                field(&headers, "x-ech-gate-audience") != Some(client.audience.as_str())
            })
        {
            return Err(FORBIDDEN);
        }
        grants.pending.remove(&query.code).ok_or(FORBIDDEN)?
    };
    let mut response = if let Some(client) = &flow.client {
        client_callback(&gate, client, &origin, &verification)?
    } else {
        redirect(&target.ok_or(FORBIDDEN)?.path)?
    };
    if embedded_frontend(&flow).is_some() {
        return Ok(response);
    }
    let age = verification.expires - now;
    let session = gate.seal(
        "session",
        &Session {
            origin,
            nonce: verification.nonce,
            expires: verification.expires,
            hostname: verification.hostname,
        },
    )?;
    set_cookie(&mut response, SESSION_COOKIE, &session, age)?;
    set_cookie(&mut response, FLOW_COOKIE, "", 0)?;
    Ok(response)
}

fn client_callback(
    gate: &Gate,
    client: &Client,
    origin: &str,
    verification: &Verification,
) -> GateResult<Response> {
    let code = gate.issue_client_code(ClientSession {
        origin: origin.into(),
        audience: client.audience.clone(),
        frontend: client.frontend.clone(),
        expires: verification.expires,
        hostname: verification.hostname.clone(),
        nonce: verification.nonce.clone(),
    })?;
    if client.embedded {
        let frontend = serde_json::to_string(&client.frontend).map_err(|_| UNAVAILABLE)?;
        let channel = &client.channel;
        script_response(
            gate,
            Some(&client.frontend),
            &format!(
                r#"window.parent.postMessage({{channel:"{channel}",code:"{code}"}},{frontend});"#
            ),
        )
    } else {
        redirect(&format!(
            "{}/#ech-gate={}&code={code}",
            client.frontend, client.channel
        ))
    }
}

fn script_response(gate: &Gate, frontend: Option<&str>, script: &str) -> GateResult<Response> {
    let nonce = gate.random_id()?;
    let mut response = Html(format!(
        r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Access verified</title></head>
<body><script nonce="{nonce}">{script}</script></body>
</html>"#
    ))
    .into_response();
    response.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_str(&format!(
            "default-src 'none'; script-src 'nonce-{nonce}'; base-uri 'none'; frame-ancestors {}",
            frontend.unwrap_or("'none'")
        ))
        .map_err(|_| UNAVAILABLE)?,
    );
    Ok(response)
}

async fn client_session(
    State(gate): State<Arc<Gate>>,
    headers: HeaderMap,
    Form(form): Form<ClientForm>,
) -> Response {
    let reply = match (form.code, form.target) {
        (Some(code), None) => redeem_client_code(&gate, &headers, &code),
        (None, Some(target)) => transfer_client_session(&gate, &headers, target),
        _ => Err(BAD_REQUEST),
    };
    client_response(&headers, reply)
}

fn redeem_client_code(gate: &Gate, headers: &HeaderMap, code: &str) -> GateResult<Response> {
    let origin = origin(headers)?;
    let mut grants = gate.grants.lock().map_err(|_| UNAVAILABLE)?;
    let entry = grants.client_codes.get(code).ok_or(FORBIDDEN)?;
    let session = &entry.session;
    if entry.expires <= now()
        || origin != session.origin
        || !valid_client(gate, headers, session)
        || field(headers, "origin") != Some(session.frontend.as_str())
    {
        return Err(FORBIDDEN);
    }
    let age = session.expires.saturating_sub(now());
    let cookie = gate.seal("client-session", session)?;
    grants.client_codes.remove(code);
    let mut response = StatusCode::NO_CONTENT.into_response();
    set_partitioned_cookie(&mut response, CLIENT_COOKIE, &cookie, age)?;
    Ok(response)
}

fn transfer_client_session(
    gate: &Gate,
    headers: &HeaderMap,
    target: String,
) -> GateResult<Response> {
    if !target.starts_with("https://")
        || !valid_origin(&target)
        || Url::parse(&target).is_ok_and(|url| url.port().is_some())
    {
        return Err(BAD_REQUEST);
    }
    let mut session = authenticated_client(gate, headers)
        .or_else(|_| client_from_navigation_session(gate, headers))?;
    if field(headers, "origin") != Some(session.frontend.as_str()) || target == session.origin {
        return Err(FORBIDDEN);
    }
    session.origin = target;
    Ok(gate.issue_client_code(session)?.into_response())
}

fn client_from_navigation_session(gate: &Gate, headers: &HeaderMap) -> GateResult<ClientSession> {
    let origin = origin(headers)?;
    if field(headers, "origin") != Some(origin.as_str()) {
        return Err(FORBIDDEN);
    }
    let session = gate
        .session(headers, &origin)
        .filter(|session| !session.hostname.is_empty())
        .ok_or(FORBIDDEN)?;
    Ok(ClientSession {
        origin: origin.clone(),
        audience: field(headers, "x-ech-gate-audience")
            .ok_or(BAD_REQUEST)?
            .into(),
        frontend: origin,
        expires: session.expires,
        hostname: session.hostname,
        nonce: session.nonce,
    })
}

async fn check_client(State(gate): State<Arc<Gate>>, headers: HeaderMap) -> Response {
    let reply =
        authenticated_client(&gate, &headers).map(|_| StatusCode::NO_CONTENT.into_response());
    client_response(&headers, reply)
}

fn authenticated_client(gate: &Gate, headers: &HeaderMap) -> GateResult<ClientSession> {
    let origin = origin(headers)?;
    let cookie = field(headers, "x-ech-gate-client-session").ok_or(FORBIDDEN)?;
    let mut session = gate
        .open::<ClientSession>("client-session", cookie)
        .ok_or(FORBIDDEN)?;
    if origin != session.origin || !valid_client(gate, headers, &session) {
        return Err(FORBIDDEN);
    }
    if session.nonce.is_empty() {
        session.nonce = URL_SAFE_NO_PAD.encode(Sha256::digest(cookie));
    }
    Ok(session)
}

fn valid_client(gate: &Gate, headers: &HeaderMap, session: &ClientSession) -> bool {
    session.expires > now()
        && gate.matches_hostname(headers, &session.hostname)
        && field(headers, "x-ech-gate-audience") == Some(session.audience.as_str())
        && field(headers, "origin").is_none_or(|value| value == session.frontend)
}

fn client_response(headers: &HeaderMap, reply: GateResult<Response>) -> Response {
    let mut response = reply.into_response();
    if let Some(frontend) = field(headers, "origin").filter(|value| valid_origin(value)) {
        response.headers_mut().insert(
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            HeaderValue::from_str(frontend).expect("validated origin"),
        );
        response.headers_mut().insert(
            header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
            HeaderValue::from_static("true"),
        );
        response
            .headers_mut()
            .insert(header::VARY, HeaderValue::from_static("Origin"));
    }
    response
}

fn valid_origin(value: &str) -> bool {
    value.len() <= 512
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'/' | b'.' | b'-' | b'[' | b']')
        })
        && Url::parse(value).is_ok_and(|url| {
            url.origin().ascii_serialization() == value
                && (url.scheme() == "https"
                    || url.scheme() == "http"
                        && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")))
        })
}

fn field<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name)?.to_str().ok()
}

fn origin(headers: &HeaderMap) -> GateResult<String> {
    let host = field(headers, "x-ech-gate-host").ok_or(BAD_REQUEST)?;
    if host.contains(['@', '/', '\\', '?', '#', '%', ','])
        || host
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
    {
        return Err(BAD_REQUEST);
    }
    let url = Url::parse(&format!("https://{host}")).map_err(|_| BAD_REQUEST)?;
    let origin = url.origin().ascii_serialization();
    if url.port().is_some() || !valid_origin(&origin) {
        return Err(BAD_REQUEST);
    }
    Ok(origin)
}

fn redirect(location: &str) -> GateResult<Response> {
    let mut response = StatusCode::SEE_OTHER.into_response();
    response.headers_mut().insert(
        header::LOCATION,
        HeaderValue::from_str(location).map_err(|_| BAD_REQUEST)?,
    );
    Ok(response)
}

fn set_cookie(response: &mut Response, name: &str, value: &str, age: u64) -> GateResult<()> {
    let cookie = format!("{name}={value}; Path=/; Max-Age={age}; Secure; HttpOnly; SameSite=Lax");
    response.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).map_err(|_| UNAVAILABLE)?,
    );
    Ok(())
}

fn set_partitioned_cookie(
    response: &mut Response,
    name: &str,
    value: &str,
    age: u64,
) -> GateResult<()> {
    let cookie = format!(
        "{name}={value}; Path=/; Max-Age={age}; Secure; HttpOnly; SameSite=None; Partitioned"
    );
    response.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).map_err(|_| UNAVAILABLE)?,
    );
    Ok(())
}

async fn private_response(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
