use std::{net::IpAddr, time::Duration};

use anyhow::{Context, Result, bail};
use serde::Deserialize;

use super::Widget;
use crate::{GateResult, UNAVAILABLE, read_secret};

const SOURCES: &str = "https://hcaptcha.com https://*.hcaptcha.com";

#[derive(Deserialize)]
struct Verification {
    success: bool,
}

pub(crate) struct HCaptcha {
    site_key: String,
    secret_key: String,
    client: reqwest::Client,
}

impl HCaptcha {
    pub(crate) fn from_env() -> Result<Self> {
        let site_key = read_secret("ECH_GATE_HCAPTCHA_SITE_KEY")?;
        let secret_key = read_secret("ECH_GATE_HCAPTCHA_SECRET_KEY")?;
        if site_key.is_empty()
            || !site_key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            || secret_key.is_empty()
        {
            bail!("invalid hCaptcha credentials");
        }
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("initialize hCaptcha Siteverify client")?;
        Ok(Self {
            site_key,
            secret_key,
            client,
        })
    }

    pub(crate) fn widget(&self, script_nonce: &str, compact: bool) -> Widget {
        let site_key = &self.site_key;
        let size = if compact { "compact" } else { "normal" };
        Widget {
            markup: format!(
                r#"<div class="h-captcha" data-sitekey="{site_key}" data-size="{size}" data-callback="echGateSolved" data-error-callback="echGateFailed"></div>
<script id="challenge-api" src="https://js.hcaptcha.com/1/api.js?onload=echGateInteraction&amp;recaptchacompat=off" async defer></script>"#
            ),
            content_security_policy: format!(
                "default-src 'none'; script-src 'nonce-{script_nonce}' {SOURCES}; frame-src {SOURCES}; style-src 'nonce-{script_nonce}' {SOURCES}; connect-src {SOURCES}; base-uri 'none'"
            ),
        }
    }

    pub(crate) async fn verify(&self, response: &str, client_ip: IpAddr) -> GateResult<bool> {
        let verification = self
            .client
            .post("https://api.hcaptcha.com/siteverify")
            .form(&[
                ("secret", self.secret_key.as_str()),
                ("sitekey", self.site_key.as_str()),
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
        Ok(verification.success)
    }
}
