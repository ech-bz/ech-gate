use std::{net::IpAddr, time::Duration};

use anyhow::{Context, Result, bail};
use serde::Deserialize;

use super::Widget;
use crate::{BAD_REQUEST, GateResult, UNAVAILABLE, read_secret};

const ACTION: &str = "ech_ingress";

#[derive(Deserialize)]
struct Verification {
    success: bool,
    hostname: Option<String>,
    action: Option<String>,
    cdata: Option<String>,
}

pub(crate) struct Turnstile {
    site_key: String,
    secret_key: String,
    client: reqwest::Client,
}

impl Turnstile {
    pub(crate) fn from_env() -> Result<Self> {
        let site_key = read_secret("ECH_GATE_TURNSTILE_SITE_KEY")?;
        let secret_key = read_secret("ECH_GATE_TURNSTILE_SECRET_KEY")?;
        if site_key.is_empty()
            || !site_key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            || secret_key.is_empty()
        {
            bail!("invalid Turnstile credentials");
        }
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("initialize Turnstile Siteverify client")?;
        Ok(Self {
            site_key,
            secret_key,
            client,
        })
    }

    pub(crate) fn widget(&self, nonce: &str, script_nonce: &str, compact: bool) -> Widget {
        let site_key = &self.site_key;
        let size = if compact { "compact" } else { "normal" };
        Widget {
            markup: format!(
                r#"<div class="cf-turnstile" data-sitekey="{site_key}" data-action="{ACTION}" data-cdata="{nonce}" data-size="{size}" data-appearance="interaction-only" data-response-field="false" data-callback="echGateSolved" data-before-interactive-callback="echGateInteraction" data-unsupported-callback="echGateFailed"></div>
<script id="challenge-api" src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>"#
            ),
            content_security_policy: format!(
                "default-src 'none'; script-src 'nonce-{script_nonce}' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; style-src 'nonce-{script_nonce}'; base-uri 'none'"
            ),
        }
    }

    pub(crate) async fn verify(
        &self,
        response: &str,
        hostname: &str,
        nonce: &str,
        client_ip: IpAddr,
    ) -> GateResult<bool> {
        if response.len() > 2048 {
            return Err(BAD_REQUEST);
        }
        let verification = self
            .client
            .post("https://challenges.cloudflare.com/turnstile/v0/siteverify")
            .form(&[
                ("secret", self.secret_key.as_str()),
                ("response", response),
                ("remoteip", &client_ip.to_string()),
            ])
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|_| UNAVAILABLE)?
            .json::<Verification>()
            .await
            .map_err(|_| UNAVAILABLE)?;
        Ok(verification.success
            && verification.hostname.as_deref() == Some(hostname)
            && verification.action.as_deref() == Some(ACTION)
            && verification.cdata.as_deref() == Some(nonce))
    }
}
