mod hcaptcha;
mod turnstile;

use std::{
    collections::HashMap,
    env::{self, VarError},
    net::IpAddr,
    sync::Arc,
};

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
            "turnstile" => Ok(Self::Turnstile(Turnstile::from_env()?)),
            "hcaptcha" => Ok(Self::HCaptcha(HCaptcha::from_env()?)),
            _ => bail!("unsupported challenge provider: {name}"),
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
