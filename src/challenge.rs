mod captchala;
mod gatecha;
mod hcaptcha;
mod turnstile;

use std::{
    collections::HashMap,
    env::{self, VarError},
    net::IpAddr,
    sync::Arc,
};

use anyhow::{Context, Result, bail};
use axum::body::Bytes;
use captchala::CaptchaLa;
use gatecha::Gatecha;
use hcaptcha::HCaptcha;
use turnstile::Turnstile;

use crate::{Gate, GateResult};

pub(crate) enum Provider {
    CaptchaLa(CaptchaLa),
    Gatecha(Gatecha),
    Turnstile(Turnstile),
    HCaptcha(HCaptcha),
}

pub(crate) struct Widget {
    pub(crate) markup: String,
    pub(crate) content_security_policy: String,
}

pub(crate) struct Round<'a> {
    pub(crate) gate: &'a Gate,
    pub(crate) hostname: &'a str,
    pub(crate) nonce: &'a str,
    pub(crate) client_ip: IpAddr,
}

impl Round<'_> {
    pub(crate) fn seal(&self, purpose: &str, value: &str) -> GateResult<String> {
        self.gate
            .seal(purpose, &(self.nonce, value), self.client_ip)
    }

    pub(crate) fn open(&self, purpose: &str, proof: &str) -> Option<String> {
        self.gate
            .open::<(String, String)>(purpose, proof, self.client_ip)
            .filter(|(nonce, _)| nonce == self.nonce)
            .map(|(_, value)| value)
    }
}

pub(crate) fn providers_from_env() -> Result<Vec<Arc<Provider>>> {
    let order = match env::var("ECH_GATE_PROVIDERS") {
        Ok(order) => order,
        Err(VarError::NotPresent) => {
            let name = env::var("ECH_GATE_PROVIDER")
                .context("ECH_GATE_PROVIDERS or ECH_GATE_PROVIDER is required")?;
            return Ok(vec![Arc::new(Provider::from_name(&name)?)]);
        }
        Err(error) => return Err(error).context("read ECH_GATE_PROVIDERS"),
    };
    let mut loaded = HashMap::new();
    order
        .split(',')
        .map(str::trim)
        .map(|name| {
            if name.is_empty() {
                bail!("ECH_GATE_PROVIDERS must list a provider at every step");
            }
            if let Some(provider) = loaded.get(name) {
                return Ok(Arc::clone(provider));
            }
            let provider = Arc::new(Provider::from_name(name)?);
            loaded.insert(name, Arc::clone(&provider));
            Ok(provider)
        })
        .collect()
}

impl Provider {
    fn from_name(name: &str) -> Result<Self> {
        match name {
            "captchala" => Ok(Self::CaptchaLa(CaptchaLa::from_env()?)),
            "gatecha" => Ok(Self::Gatecha(Gatecha::from_env()?)),
            "turnstile" => Ok(Self::Turnstile(Turnstile::from_env()?)),
            "hcaptcha" => Ok(Self::HCaptcha(HCaptcha::from_env()?)),
            _ => bail!("unsupported challenge provider: {name}"),
        }
    }

    pub(crate) fn requires_new_step_on_retry(&self) -> bool {
        matches!(self, Self::CaptchaLa(_))
    }

    pub(crate) async fn script(&self, name: &str) -> GateResult<Option<Bytes>> {
        match self {
            Self::Gatecha(provider) => provider.script(name).await,
            _ => Ok(None),
        }
    }

    pub(crate) async fn widget(
        &self,
        round: &Round<'_>,
        script_nonce: &str,
        compact: bool,
    ) -> GateResult<Widget> {
        match self {
            Self::CaptchaLa(provider) => provider.widget(round, script_nonce, compact).await,
            Self::Gatecha(provider) => provider.widget(round, script_nonce).await,
            Self::Turnstile(provider) => Ok(provider.widget(round.nonce, script_nonce, compact)),
            Self::HCaptcha(provider) => Ok(provider.widget(script_nonce, compact)),
        }
    }

    pub(crate) async fn verify(&self, round: &Round<'_>, response: &str) -> GateResult<bool> {
        match self {
            Self::CaptchaLa(provider) => provider.verify(round, response).await,
            Self::Gatecha(provider) => provider.verify(round, response).await,
            Self::Turnstile(provider) => {
                provider
                    .verify(response, round.hostname, round.nonce, round.client_ip)
                    .await
            }
            Self::HCaptcha(provider) => provider.verify(response, round.client_ip).await,
        }
    }
}
