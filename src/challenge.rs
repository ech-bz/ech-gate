mod hcaptcha;
mod turnstile;

use std::{env, net::IpAddr};

use anyhow::{Context, Result, bail};
use hcaptcha::HCaptcha;
use turnstile::Turnstile;

use crate::GateResult;

pub(crate) enum Provider {
    Turnstile(Turnstile),
    HCaptcha(HCaptcha),
}

pub(crate) struct Widget {
    pub(crate) markup: String,
    pub(crate) content_security_policy: String,
}

impl Provider {
    pub(crate) fn from_env() -> Result<Self> {
        let name = env::var("ECH_GATE_PROVIDER").context("ECH_GATE_PROVIDER is required")?;
        match name.as_str() {
            "turnstile" => Ok(Self::Turnstile(Turnstile::from_env()?)),
            "hcaptcha" => Ok(Self::HCaptcha(HCaptcha::from_env()?)),
            _ => bail!("unsupported ECH_GATE_PROVIDER: {name}"),
        }
    }

    pub(crate) fn widget(&self, nonce: &str, script_nonce: &str, compact: bool) -> Widget {
        match self {
            Self::Turnstile(provider) => provider.widget(nonce, script_nonce, compact),
            Self::HCaptcha(provider) => provider.widget(script_nonce, compact),
        }
    }

    pub(crate) async fn verify(
        &self,
        response: &str,
        hostname: &str,
        nonce: &str,
        client_ip: IpAddr,
    ) -> GateResult<bool> {
        match self {
            Self::Turnstile(provider) => {
                provider.verify(response, hostname, nonce, client_ip).await
            }
            Self::HCaptcha(provider) => provider.verify(response, client_ip).await,
        }
    }
}
