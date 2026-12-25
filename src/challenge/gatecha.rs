use std::{env, fs, path::PathBuf, time::Duration};

use anyhow::{Context, Result, bail};
use axum::body::Bytes;
use base64::{Engine, engine::general_purpose::STANDARD};
use reqwest::{Method, RequestBuilder, header};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{OnceCell, Semaphore};
use url::Url;

use super::{Round, Widget};
use crate::{BAD_REQUEST, CHALLENGE, FORBIDDEN, GateResult, UNAVAILABLE, read_secret};

const SCRIPT: &str = "altcha-3.9.0.js";
const HIS_SCRIPT: &str = "gatecha-his-0.14.3.js";
const PROOF_PURPOSE: &str = "gatecha-widget";

#[derive(Deserialize)]
struct Answer {
    proof: String,
    #[serde(flatten)]
    verification: VerifyRequest,
}

#[derive(Deserialize, Serialize)]
struct VerifyRequest {
    payload: String,
    his_signals: InteractionSignals,
}

#[derive(Deserialize, Serialize)]
struct InteractionSignals {
    duration_ms: u64,
    time_to_first_ms: i64,
    pointer_events: u64,
    pointer_distance: f64,
    scrolls: u64,
    touches: u64,
    keydowns: u64,
    key_interval_stdev_ms: f64,
}

#[derive(Deserialize)]
struct Payload {
    challenge: String,
}

#[derive(Deserialize)]
struct Verification {
    ok: bool,
}

pub(crate) struct Gatecha {
    url: Url,
    api_key: String,
    client: reqwest::Client,
    script: Bytes,
    his_script: OnceCell<Bytes>,
    challenge_slots: Semaphore,
}

impl Gatecha {
    pub(crate) fn from_env() -> Result<Self> {
        let url = Url::parse(
            &env::var("ECH_GATE_GATECHA_URL").context("ECH_GATE_GATECHA_URL is required")?,
        )?;
        if !matches!(url.scheme(), "http" | "https")
            || url.host().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
        {
            bail!("ECH_GATE_GATECHA_URL must be an HTTP origin");
        }
        let api_key = read_secret("ECH_GATE_GATECHA_API_KEY")?;
        if !api_key.strip_prefix("gk_").is_some_and(|key| {
            !key.is_empty()
                && key
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        }) {
            bail!("invalid GateCHA API key");
        }
        let script_path = env::var_os("ECH_GATE_GATECHA_SCRIPT_FILE")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/usr/local/share/ech-gate/altcha.js"));
        let script = fs::read(&script_path).context("read ALTCHA widget")?.into();
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("initialize GateCHA client")?;
        Ok(Self {
            url,
            api_key,
            client,
            script,
            his_script: OnceCell::new(),
            challenge_slots: Semaphore::new(32),
        })
    }

    pub(crate) async fn script(&self, name: &str) -> GateResult<Option<Bytes>> {
        match name {
            SCRIPT => Ok(Some(self.script.clone())),
            HIS_SCRIPT => {
                let script = self
                    .his_script
                    .get_or_try_init(|| async {
                        let url = self
                            .url
                            .join("/api/public/his.js")
                            .map_err(|_| UNAVAILABLE)?;
                        self.client
                            .get(url)
                            .send()
                            .await
                            .and_then(reqwest::Response::error_for_status)
                            .map_err(|_| UNAVAILABLE)?
                            .bytes()
                            .await
                            .map_err(|_| UNAVAILABLE)
                    })
                    .await?;
                Ok(Some(script.clone()))
            }
            _ => Ok(None),
        }
    }

    fn request(&self, method: Method, path: &str, round: &Round<'_>) -> GateResult<RequestBuilder> {
        let url = self.url.join(path).map_err(|_| UNAVAILABLE)?;
        Ok(self
            .client
            .request(method, url)
            .bearer_auth(&self.api_key)
            .header(header::ORIGIN, format!("https://{}", round.hostname))
            .header("x-real-ip", round.client_ip.to_string()))
    }

    pub(crate) async fn widget(&self, round: &Round<'_>, script_nonce: &str) -> GateResult<Widget> {
        let _slot = self
            .challenge_slots
            .try_acquire()
            .map_err(|_| UNAVAILABLE)?;
        let configuration = self
            .request(Method::GET, "/api/v1/challenge", round)?
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|_| UNAVAILABLE)?
            .json::<Value>()
            .await
            .map_err(|_| UNAVAILABLE)?;
        let challenge = configuration
            .get("challenge")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty() && value.len() <= 128)
            .ok_or(UNAVAILABLE)?;
        let proof = round.seal(PROOF_PURPOSE, challenge)?;
        let configuration = configuration
            .to_string()
            .replace('&', "&amp;")
            .replace('"', "&quot;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        Ok(Widget {
            markup: format!(
                r#"<altcha-widget id="gatecha" challenge="{configuration}" auto="off"></altcha-widget>
<script nonce="{script_nonce}">
const widget = document.getElementById("gatecha");
const form = document.getElementById("challenge-form");
form.append(widget);
form.hidden = false;
widget.addEventListener("load", () => {{
    if (globalThis.gatechaHIS) echGateInteraction();
    else echGateFailed();
}}, {{ once: true }});
widget.addEventListener("verified", event => {{
    echGateSolved(JSON.stringify({{
        proof: "{proof}",
        payload: event.detail.payload,
        his_signals: globalThis.gatechaHIS.signals(),
    }}));
}});
widget.addEventListener("statechange", event => {{
    if (event.detail.state === "error" || event.detail.state === "expired") echGateFailed();
}});
</script>
<script defer src="{CHALLENGE}?asset={HIS_SCRIPT}"></script>
<script id="challenge-api" type="module" src="{CHALLENGE}?asset={SCRIPT}"></script>"#
            ),
            content_security_policy: format!(
                "default-src 'none'; script-src 'nonce-{script_nonce}' 'self'; style-src 'unsafe-inline'; worker-src blob:; base-uri 'none'"
            ),
        })
    }

    pub(crate) async fn verify(&self, round: &Round<'_>, response: &str) -> GateResult<bool> {
        let answer = serde_json::from_str::<Answer>(response).map_err(|_| BAD_REQUEST)?;
        if answer.proof.len() > 512 || answer.verification.payload.len() > 4096 {
            return Err(BAD_REQUEST);
        }
        let challenge = round.open(PROOF_PURPOSE, &answer.proof).ok_or(FORBIDDEN)?;
        let bytes = STANDARD
            .decode(&answer.verification.payload)
            .map_err(|_| BAD_REQUEST)?;
        let payload = serde_json::from_slice::<Payload>(&bytes).map_err(|_| BAD_REQUEST)?;
        if payload.challenge != challenge {
            return Ok(false);
        }
        let verification = self
            .request(Method::POST, "/api/v1/verify", round)?
            .json(&answer.verification)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|_| UNAVAILABLE)?
            .json::<Verification>()
            .await
            .map_err(|_| UNAVAILABLE)?;
        Ok(verification.ok)
    }
}
