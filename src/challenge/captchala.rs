use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::json;
use tokio::sync::OnceCell;

use super::{Round, Widget};
use crate::{FLOW_TTL, FORBIDDEN, GateResult, MAX_GRANTS, UNAVAILABLE, now, read_secret};

const API: &str = "https://verify.captcha.la";
const ACTION: &str = "ech_ingress";
const SOURCES: &str = "https://*.captcha.la https://*.captchala.com https://*.captcha-cdn.net";
const FAILED: &str = "captchala-failed";

#[derive(Deserialize)]
struct ApiResponse<T> {
    code: i32,
    data: Option<T>,
}

#[derive(Deserialize)]
struct IssuedToken {
    server_token: String,
}

#[derive(Deserialize)]
struct Verification {
    valid: bool,
    uid: Option<String>,
    #[serde(default)]
    test: bool,
}

struct Challenge {
    expires: u64,
    token: Arc<OnceCell<String>>,
    submitted: bool,
}

pub(crate) struct CaptchaLa {
    app_key: String,
    app_secret: String,
    client: reqwest::Client,
    challenges: Mutex<HashMap<String, Challenge>>,
}

impl CaptchaLa {
    pub(crate) fn from_env() -> Result<Self> {
        let app_key = read_secret("ECH_GATE_CAPTCHALA_APP_KEY")?;
        let app_secret = read_secret("ECH_GATE_CAPTCHALA_APP_SECRET")?;
        if app_key.is_empty()
            || !app_key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            || app_secret.is_empty()
        {
            bail!("invalid CaptchaLa credentials");
        }
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("initialize CaptchaLa client")?;
        Ok(Self {
            app_key,
            app_secret,
            client,
            challenges: Mutex::default(),
        })
    }

    fn request(&self, path: &str) -> reqwest::RequestBuilder {
        self.client
            .post(format!("{API}{path}"))
            .header("x-app-key", self.app_key.as_str())
            .header("x-app-secret", self.app_secret.as_str())
    }

    async fn result<T: DeserializeOwned>(request: reqwest::RequestBuilder) -> GateResult<T> {
        let response = request
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|_| UNAVAILABLE)?
            .json::<ApiResponse<T>>()
            .await
            .map_err(|_| UNAVAILABLE)?;
        if response.code != 0 {
            return Err(UNAVAILABLE);
        }
        response.data.ok_or(UNAVAILABLE)
    }

    fn challenge(&self, nonce: &str) -> GateResult<Arc<OnceCell<String>>> {
        let now = now();
        let mut challenges = self.challenges.lock().map_err(|_| UNAVAILABLE)?;
        if let Some(challenge) = challenges.get(nonce).filter(|entry| entry.expires > now) {
            if challenge.submitted {
                return Err(FORBIDDEN);
            }
            return Ok(Arc::clone(&challenge.token));
        }
        challenges.retain(|_, entry| entry.expires > now);
        if challenges.len() >= MAX_GRANTS {
            return Err(UNAVAILABLE);
        }
        let token = Arc::new(OnceCell::new());
        challenges.insert(
            nonce.to_owned(),
            Challenge {
                expires: now.saturating_add(FLOW_TTL),
                token: Arc::clone(&token),
                submitted: false,
            },
        );
        Ok(token)
    }

    async fn issue(&self, round: &Round<'_>) -> GateResult<String> {
        let _slot = round
            .gate
            .verification_slots
            .try_acquire()
            .map_err(|_| UNAVAILABLE)?;
        let issued =
            Self::result::<IssuedToken>(self.request("/v1/server/challenge/issue").form(&[
                ("action", ACTION),
                ("ttl", &FLOW_TTL.to_string()),
                ("max_uses", "1"),
                ("bind_uid", round.nonce),
            ]))
            .await?;
        if !issued.server_token.starts_with("sct_") {
            return Err(UNAVAILABLE);
        }
        Ok(issued.server_token)
    }

    pub(crate) async fn widget(
        &self,
        round: &Round<'_>,
        script_nonce: &str,
        compact: bool,
    ) -> GateResult<Widget> {
        let challenge = self.challenge(round.nonce)?;
        let token = challenge.get_or_try_init(|| self.issue(round)).await?;
        let token = serde_json::to_string(token)
            .map_err(|_| UNAVAILABLE)?
            .replace('<', "\\u003c");
        let app_key = &self.app_key;
        let size = if compact { "compact" } else { "normal" };
        Ok(Widget {
            markup: format!(
                r##"<style nonce="{script_nonce}">#captchala {{ width: min(360px, 100vw); }}</style>
<div id="captchala"></div>
<script id="challenge-api" src="https://cdn.captcha-cdn.net/captchala-loader.js"></script>
<script nonce="{script_nonce}">
if (typeof loadCaptchala !== "function") {{
    echGateFailed("script");
}} else {{
    loadCaptchala(() => {{
        Captchala.init({{
            appKey: "{app_key}",
            product: "embed",
            size: "{size}",
            action: "{ACTION}",
            serverToken: {token},
            retry: "never",
            refreshExpired: "never",
            maxBusinessRefreshes: 0,
            offlineFallback: false,
            showRetry: false
        }})
        .onSuccess(result => {{
            if (result.token?.startsWith("pt_")) echGateSolved(result.token);
            else echGateFailed();
        }})
        .onError((message, detail) => {{
            if (detail?.errorClass === "business" || detail?.class === "business") echGateSolved("{FAILED}");
            else echGateFailed();
        }})
        .appendTo("#captchala");
        echGateInteraction();
    }}, () => echGateFailed("script"));
}}
</script>"##
            ),
            content_security_policy: format!(
                "default-src 'none'; script-src 'nonce-{script_nonce}' {SOURCES}; frame-src {SOURCES}; style-src 'unsafe-inline' {SOURCES}; connect-src {SOURCES}; img-src data: blob: {SOURCES}; media-src data: blob: {SOURCES}; worker-src blob: {SOURCES}; base-uri 'none'"
            ),
        })
    }

    pub(crate) async fn verify(&self, round: &Round<'_>, response: &str) -> GateResult<bool> {
        {
            let mut challenges = self.challenges.lock().map_err(|_| UNAVAILABLE)?;
            let challenge = challenges
                .get_mut(round.nonce)
                .filter(|entry| {
                    !entry.submitted && entry.expires > now() && entry.token.get().is_some()
                })
                .ok_or(FORBIDDEN)?;
            challenge.submitted = true;
        }

        if !response.starts_with("pt_") || response.starts_with("pt_test_") {
            return Ok(false);
        }
        let verification =
            Self::result::<Verification>(self.request("/v1/validate").json(&json!({
                "pass_token": response,
                "expected_action": ACTION,
                "expected_hostname": round.hostname,
            })))
            .await?;
        Ok(verification.valid
            && !verification.test
            && verification.uid.as_deref() == Some(round.nonce))
    }
}
