mod adaptive;
mod challenge;

use adaptive::{AdaptiveChallenges, AdaptiveConfig};
use anyhow::{Context, Result, bail};
use axum::{
    Form, Router,
    extract::{DefaultBodyLimit, Query, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use challenge::{Provider, Round, providers_from_env};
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
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{net::TcpListener, sync::Semaphore};
use url::Url;

const CHALLENGE: &str = "/_ech_gate/challenge";
const CALLBACK: &str = "/_ech_gate/callback";
const CLIENT: &str = "/_ech_gate/client";
const CLIENT_SESSION: &str = "/_ech_gate/session";
const FLOW_TTL: u64 = 300;
const CLIENT_CODE_TTL: u64 = 60;
const MAX_GRANTS: usize = 16384;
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
    providers: Vec<Arc<Provider>>,
    verification_slots: Semaphore,
    grants: Mutex<Grants>,
}

#[derive(Default)]
struct Grants {
    pending: HashMap<String, Grant>,
    used_tokens: HashMap<[u8; 32], u64>,
    client_codes: HashMap<String, ClientCode>,
    progress: HashMap<String, Progress>,
    adaptive: HashMap<String, AdaptiveChallenges>,
}

#[derive(Clone, PartialEq, Eq)]
struct Step {
    index: usize,
    nonce: String,
}

struct Progress {
    step: Option<Step>,
    expires: u64,
    rounds: usize,
}

struct Grant {
    state: String,
    flow_expires: u64,
    expires: u64,
}

#[derive(Serialize, Deserialize)]
struct Flow {
    origin: String,
    hostname: String,
    nonce: String,
    expires: u64,
    client: Client,
}

#[derive(Serialize, Deserialize)]
struct Client {
    audience: String,
    frontend: String,
    channel: String,
    binding: String,
}

#[derive(Serialize, Deserialize)]
struct Access {
    audience: String,
    frontend: String,
    hostname: String,
    nonce: String,
    expires: u64,
    binding: String,
}

struct ClientCode {
    origin: String,
    token: String,
    expires: u64,
}

#[derive(Serialize)]
struct AccessResponse {
    token: String,
    expires: u64,
}

#[derive(Deserialize)]
struct ChallengeQuery {
    state: Option<String>,
    asset: Option<String>,
}

#[derive(Deserialize)]
struct VerifyForm {
    state: String,
    step: Option<String>,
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
    binding: String,
}

#[derive(Deserialize)]
struct ClientForm {
    code: String,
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
        .collect::<Result<HashSet<_>>>()?;
    let mut key = [0; 32];
    hex::decode_to_slice(read_secret("ECH_GATE_SIGNING_KEY")?, &mut key)
        .context("ECH_GATE_SIGNING_KEY must be 32 bytes encoded as hex")?;
    let providers = providers_from_env()?;
    let mut grants = Grants::default();
    if let Some(config) = AdaptiveConfig::from_env()? {
        let started = Instant::now();
        for hostname in &hostnames {
            grants.adaptive.insert(
                hostname.clone(),
                AdaptiveChallenges::new(config, providers.len(), started),
            );
        }
    }
    let listener = TcpListener::bind((bind, port)).await?;
    let gate = Arc::new(Gate {
        hostnames,
        key: hmac::Key::new(hmac::HMAC_SHA256, &key),
        random: SystemRandom::new(),
        providers,
        verification_slots: Semaphore::new(32),
        grants: Mutex::new(grants),
    });
    let router = Router::new()
        .route("/healthz", get(|| async { StatusCode::NO_CONTENT }))
        .route("/authorize", get(authorize))
        .route(CHALLENGE, get(challenge).post(verify))
        .route(CALLBACK, get(callback))
        .route(CLIENT, get(client_challenge))
        .route(CLIENT_SESSION, post(client_session))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(middleware::map_response(private_response))
        .layer(middleware::from_fn(log_verification_response))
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
    fn provider(&self, step: &Step) -> &Provider {
        &self.providers[step.index % self.providers.len()]
    }

    fn random_id(&self) -> GateResult<String> {
        let mut bytes = [0; 24];
        self.random.fill(&mut bytes).map_err(|_| UNAVAILABLE)?;
        Ok(URL_SAFE_NO_PAD.encode(bytes))
    }

    fn seal<T: Serialize>(
        &self,
        purpose: &str,
        value: &T,
        client_ip: IpAddr,
    ) -> GateResult<String> {
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(value).map_err(|_| UNAVAILABLE)?);
        let message = format!("{purpose}.{payload}.{client_ip}");
        let signature = URL_SAFE_NO_PAD.encode(hmac::sign(&self.key, message.as_bytes()));
        Ok(format!("{payload}.{signature}"))
    }

    fn open<T: DeserializeOwned>(
        &self,
        purpose: &str,
        value: &str,
        client_ip: IpAddr,
    ) -> Option<T> {
        let (payload, signature) = value.split_once('.')?;
        let signature = URL_SAFE_NO_PAD.decode(signature).ok()?;
        hmac::verify(
            &self.key,
            format!("{purpose}.{payload}.{client_ip}").as_bytes(),
            &signature,
        )
        .ok()?;
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()
    }

    fn flow(&self, encoded: &str, client_ip: IpAddr) -> GateResult<Flow> {
        self.open::<Flow>("flow", encoded, client_ip)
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

    fn issue_client_code(
        &self,
        origin: String,
        access: Access,
        client_ip: IpAddr,
    ) -> GateResult<String> {
        let token = self.seal("request-access", &access, client_ip)?;
        let now = now();
        let mut grants = self.grants.lock().map_err(|_| UNAVAILABLE)?;
        grants.client_codes.retain(|_, entry| entry.expires > now);
        if grants.client_codes.len() >= MAX_GRANTS {
            return Err(UNAVAILABLE);
        }
        let code = self.random_id()?;
        grants.client_codes.insert(
            code.clone(),
            ClientCode {
                expires: access.expires.min(now.saturating_add(CLIENT_CODE_TTL)),
                origin,
                token,
            },
        );
        Ok(code)
    }
}

impl Grants {
    fn step(&self, flow: &Flow) -> GateResult<Step> {
        match self.progress.get(&flow.nonce) {
            Some(progress) => progress.step.clone().ok_or(FORBIDDEN),
            None => Ok(Step {
                index: 0,
                nonce: flow.nonce.clone(),
            }),
        }
    }

    fn check_step(&self, flow: &Flow, step: &Step, now: u64) -> GateResult<()> {
        if flow.expires <= now || self.step(flow)? != *step {
            return Err(FORBIDDEN);
        }
        Ok(())
    }

    fn advance(
        &mut self,
        gate: &Gate,
        flow: &Flow,
        step: &Step,
        state: String,
        token: [u8; 32],
    ) -> GateResult<Response> {
        let now = now();
        self.check_step(flow, step, now)?;
        self.used_tokens.retain(|_, expires| *expires > now);
        self.progress.retain(|_, progress| progress.expires > now);
        if self.used_tokens.contains_key(&token) {
            return Err(FORBIDDEN);
        }
        if self.used_tokens.len() >= MAX_GRANTS
            || self.progress.len() >= MAX_GRANTS && !self.progress.contains_key(&flow.nonce)
        {
            return Err(UNAVAILABLE);
        }
        let instant = Instant::now();
        let rounds = if step.index == 0 {
            self.adaptive
                .get_mut(&flow.hostname)
                .map_or(gate.providers.len(), |adaptive| {
                    adaptive.rounds(&flow.hostname, instant)
                })
        } else {
            self.progress.get(&flow.nonce).ok_or(FORBIDDEN)?.rounds
        };
        let (next, response) = if step.index + 1 < rounds {
            let next = Step {
                index: step.index + 1,
                nonce: gate.random_id()?,
            };
            (Some(next), redirect(&format!("{CHALLENGE}?state={state}"))?)
        } else {
            (None, finish_challenge(gate, self, flow, state, now)?)
        };
        self.used_tokens.insert(token, now.saturating_add(FLOW_TTL));
        self.progress.insert(
            flow.nonce.clone(),
            Progress {
                step: next,
                expires: flow.expires,
                rounds,
            },
        );
        if step.index == 0
            && let Some(adaptive) = self.adaptive.get_mut(&flow.hostname)
        {
            adaptive.record_start(&flow.hostname, instant);
        }
        Ok(response)
    }
}

async fn authorize(State(gate): State<Arc<Gate>>, headers: HeaderMap) -> GateResult<Response> {
    let token = field(&headers, "authorization")
        .and_then(|value| value.strip_prefix("EchGate "))
        .ok_or(FORBIDDEN)?;
    let access = gate
        .open::<Access>("request-access", token, client_ip(&headers)?)
        .ok_or(FORBIDDEN)?;
    let request_origin = origin(&headers)?;
    let frontend = field(&headers, "origin").unwrap_or(&request_origin);
    if frontend != access.frontend || !valid_access(&gate, &headers, &access) {
        return Err(FORBIDDEN);
    }
    let verification = format!("{}:{}:{}", access.nonce, access.expires, access.binding);
    let mut response = StatusCode::NO_CONTENT.into_response();
    response.headers_mut().insert(
        "x-ech-gate-verification",
        HeaderValue::from_str(&verification).map_err(|_| UNAVAILABLE)?,
    );
    Ok(response)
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
        || query.binding.is_empty()
        || query.binding.len() > 128
        || !query
            .binding
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        || field(&headers, "sec-fetch-mode").is_some_and(|mode| mode != "navigate")
    {
        return Err(BAD_REQUEST);
    }
    let audience = field(&headers, "x-ech-gate-audience").ok_or(BAD_REQUEST)?;
    let hostname = gate.verification_hostname(&headers)?;
    let flow = Flow {
        origin: origin(&headers)?,
        hostname: hostname.into(),
        nonce: gate.random_id()?,
        expires: now().saturating_add(FLOW_TTL),
        client: Client {
            audience: audience.into(),
            frontend: query.frontend,
            channel: query.channel,
            binding: query.binding,
        },
    };
    let state = gate.seal("flow", &flow, client_ip(&headers)?)?;
    redirect(&format!("https://{hostname}{CHALLENGE}?state={state}"))
}

async fn challenge(
    State(gate): State<Arc<Gate>>,
    headers: HeaderMap,
    Query(query): Query<ChallengeQuery>,
) -> GateResult<Response> {
    if let Some(asset) = query.asset.as_deref() {
        gate.verification_hostname(&headers)?;
        for provider in &gate.providers {
            if let Some(script) = provider.script(asset).await? {
                return Ok((
                    [
                        (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
                        (header::CACHE_CONTROL, "public, max-age=31536000, immutable"),
                    ],
                    script,
                )
                    .into_response());
            }
        }
        return Err(FORBIDDEN);
    }
    let state = query.state.ok_or(BAD_REQUEST)?;
    let client_ip = client_ip(&headers)?;
    let flow = gate.flow(&state, client_ip)?;
    gate.challenge_origin(&headers, &flow)?;
    let step = gate.grants.lock().map_err(|_| UNAVAILABLE)?.step(&flow)?;
    let provider = gate.provider(&step);
    let frontend = &flow.client.frontend;
    let nonce = gate.random_id()?;
    let round = Round {
        gate: &gate,
        hostname: &flow.hostname,
        nonce: &step.nonce,
        client_ip,
    };
    let widget = provider.widget(&round, &nonce, true).await?;
    let client =
        serde_json::to_string(&(frontend, &flow.client.channel)).map_err(|_| UNAVAILABLE)?;
    let markup = widget.markup;
    let step_nonce = step.nonce;
    let mut response = Html(format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Verify access</title>
<style nonce="{nonce}">
:root {{ color-scheme: light dark; font: 16px system-ui, sans-serif; background: transparent; scrollbar-width: none; }}
:root::-webkit-scrollbar {{ display: none; }}
body {{ margin: 0; background: transparent; }}
main {{ display: grid; min-height: 100dvh; gap: .75rem; align-content: center; justify-items: center; }}
</style>
<script nonce="{nonce}">
const client = {client};
let submitting = false;
function echGateNotify(status, reason) {{
    const [frontend, channel] = client;
    window.parent.postMessage({{ status, reason, channel }}, frontend);
}}
function echGateInteraction() {{
    echGateNotify("interactive");
}}
function echGateFailed(reason) {{
    document.getElementById("challenge-error").hidden = false;
    echGateNotify("error", reason === "script" ? reason : undefined);
}}
function echGateSolved(token) {{
    if (submitting) return;
    submitting = true;
    const form = document.getElementById("challenge-form");
    form.elements.namedItem("response").value = token;
    echGateNotify("connecting");
    form.submit();
}}
document.addEventListener("error", event => {{
    if (event.target.id === "challenge-api") echGateFailed("script");
}}, true);
document.addEventListener("load", event => {{
    if (event.target.id === "challenge-api") echGateNotify("initializing");
}}, true);
document.addEventListener("click", event => {{
    if (event.isTrusted && event.target === document.getElementById("challenge-page")) {{
        echGateNotify("dismiss");
    }}
}});
echGateNotify("loading");
</script>
</head>
<body>
<main id="challenge-page">
<p id="challenge-error" role="alert" hidden>Access verification could not start. Reload the page to retry.</p>
<form id="challenge-form" action="{CHALLENGE}" method="post" hidden>
<input type="hidden" name="state" value="{state}">
<input type="hidden" name="step" value="{step_nonce}">
<input type="hidden" name="response">
</form>
{markup}
</main>
</body>
</html>"#
    ))
    .into_response();
    response.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_str(&format!(
            "{}; form-action 'self'; frame-ancestors {}",
            widget.content_security_policy, frontend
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
    let client_ip = client_ip(&headers)?;
    let flow = gate.flow(&form.state, client_ip)?;
    gate.challenge_origin(&headers, &flow)?;
    let response = form.response.trim();
    if response.is_empty() {
        return Err(BAD_REQUEST);
    }
    let step = gate.grants.lock().map_err(|_| UNAVAILABLE)?.step(&flow)?;
    if form.step.as_deref().unwrap_or(&flow.nonce) != step.nonce {
        return Err(FORBIDDEN);
    }
    let provider = gate.provider(&step);
    let round = Round {
        gate: &gate,
        hostname: &flow.hostname,
        nonce: &step.nonce,
        client_ip,
    };
    let slot = gate
        .verification_slots
        .try_acquire()
        .map_err(|_| UNAVAILABLE)?;
    let accepted = provider.verify(&round, response).await?;
    drop(slot);
    if accepted {
        let token = Sha256::digest(response.as_bytes()).into();
        return gate
            .grants
            .lock()
            .map_err(|_| UNAVAILABLE)?
            .advance(&gate, &flow, &step, form.state, token);
    }

    let mut grants = gate.grants.lock().map_err(|_| UNAVAILABLE)?;
    let instant = now();
    grants.check_step(&flow, &step, instant)?;
    let requires_new_step = provider.requires_new_step_on_retry();
    if !requires_new_step && gate.providers.len() == 1 && grants.adaptive.is_empty() {
        return Err(FORBIDDEN);
    }
    let response = redirect(&format!("{CHALLENGE}?state={}", form.state))?;
    if let Some(progress) = grants.progress.get_mut(&flow.nonce) {
        progress.step = Some(Step {
            index: 0,
            nonce: gate.random_id()?,
        });
    } else if requires_new_step {
        grants
            .progress
            .retain(|_, progress| progress.expires > instant);
        if grants.progress.len() >= MAX_GRANTS {
            return Err(UNAVAILABLE);
        }
        grants.progress.insert(
            flow.nonce,
            Progress {
                step: Some(Step {
                    index: 0,
                    nonce: gate.random_id()?,
                }),
                expires: flow.expires,
                rounds: gate.providers.len(),
            },
        );
    }
    Ok(response)
}

fn finish_challenge(
    gate: &Gate,
    grants: &mut Grants,
    flow: &Flow,
    state: String,
    now: u64,
) -> GateResult<Response> {
    let code = gate.random_id()?;
    let callback = format!("{}{CALLBACK}?code={code}", flow.origin);
    let destination = serde_json::to_string(&callback).map_err(|_| UNAVAILABLE)?;
    let response = script_response(
        gate,
        &flow.client.frontend,
        &format!("location.replace({destination});"),
    )?;
    grants.pending.retain(|_, grant| grant.flow_expires > now);
    if grants.pending.len() >= MAX_GRANTS {
        return Err(UNAVAILABLE);
    }
    grants.pending.insert(
        code,
        Grant {
            state,
            flow_expires: flow.expires,
            expires: now.saturating_add(FLOW_TTL),
        },
    );
    Ok(response)
}

async fn callback(
    State(gate): State<Arc<Gate>>,
    headers: HeaderMap,
    Query(query): Query<CallbackQuery>,
) -> GateResult<Response> {
    let origin = origin(&headers)?;
    let hostname = gate.verification_hostname(&headers)?;
    let client_ip = client_ip(&headers)?;
    let (flow, expires) = {
        let mut grants = gate.grants.lock().map_err(|_| UNAVAILABLE)?;
        let grant = grants.pending.get(&query.code).ok_or(FORBIDDEN)?;
        let flow = gate.flow(&grant.state, client_ip)?;
        if flow.origin != origin
            || flow.hostname != hostname
            || field(&headers, "x-ech-gate-audience") != Some(flow.client.audience.as_str())
        {
            return Err(FORBIDDEN);
        }
        (
            flow,
            grants.pending.remove(&query.code).ok_or(FORBIDDEN)?.expires,
        )
    };
    let client = flow.client;
    let code = gate.issue_client_code(
        origin,
        Access {
            audience: client.audience,
            frontend: client.frontend.clone(),
            hostname: flow.hostname,
            nonce: flow.nonce,
            expires,
            binding: client.binding,
        },
        client_ip,
    )?;
    let frontend = serde_json::to_string(&client.frontend).map_err(|_| UNAVAILABLE)?;
    let channel = client.channel;
    script_response(
        &gate,
        &client.frontend,
        &format!(r#"window.parent.postMessage({{channel:"{channel}",code:"{code}"}},{frontend});"#),
    )
}

fn script_response(gate: &Gate, frontend: &str, script: &str) -> GateResult<Response> {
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
            frontend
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
    client_response(&headers, redeem_client_code(&gate, &headers, &form.code))
}

fn redeem_client_code(gate: &Gate, headers: &HeaderMap, code: &str) -> GateResult<Response> {
    let origin = origin(headers)?;
    let client_ip = client_ip(headers)?;
    let mut grants = gate.grants.lock().map_err(|_| UNAVAILABLE)?;
    let entry = grants.client_codes.get(code).ok_or(FORBIDDEN)?;
    let access = gate
        .open::<Access>("request-access", &entry.token, client_ip)
        .ok_or(FORBIDDEN)?;
    if entry.expires <= now()
        || origin != entry.origin
        || !valid_access(gate, headers, &access)
        || field(headers, "origin") != Some(access.frontend.as_str())
    {
        return Err(FORBIDDEN);
    }
    let reply = AccessResponse {
        token: entry.token.clone(),
        expires: access.expires,
    };
    let body = serde_json::to_string(&reply).map_err(|_| UNAVAILABLE)?;
    grants.client_codes.remove(code);
    Ok(([(header::CONTENT_TYPE, "application/json")], body).into_response())
}

fn valid_access(gate: &Gate, headers: &HeaderMap, access: &Access) -> bool {
    access.expires > now()
        && gate.verification_hostname(headers) == Ok(access.hostname.as_str())
        && field(headers, "x-ech-gate-audience") == Some(access.audience.as_str())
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

fn client_ip(headers: &HeaderMap) -> GateResult<IpAddr> {
    field(headers, "x-ech-gate-client-ip")
        .and_then(|value| value.parse::<IpAddr>().ok())
        .map(|ip| ip.to_canonical())
        .ok_or(BAD_REQUEST)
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

async fn log_verification_response(request: Request, next: Next) -> Response {
    let path = match request.uri().path() {
        CLIENT => CLIENT,
        CHALLENGE => CHALLENGE,
        _ => return next.run(request).await,
    };
    let response = next.run(request).await;
    println!("{path} {}", response.status().as_u16());
    response
}

async fn private_response(mut response: Response) -> Response {
    response
        .headers_mut()
        .entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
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
