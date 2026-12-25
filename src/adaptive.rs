use std::{
    collections::VecDeque,
    env,
    str::FromStr,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, ensure};

#[derive(Clone, Copy)]
pub(crate) struct AdaptiveConfig {
    min_rounds: usize,
    max_rounds: usize,
    start_threshold: usize,
    window: Duration,
    decay_seconds: u64,
}

impl AdaptiveConfig {
    pub(crate) fn from_env() -> Result<Option<Self>> {
        if !env_or("ECH_GATE_ADAPTIVE", false)? {
            return Ok(None);
        }
        let min_rounds = env_or("ECH_GATE_ADAPTIVE_MIN_ROUNDS", 1)?;
        let max_rounds = env_or("ECH_GATE_ADAPTIVE_MAX_ROUNDS", 10)?;
        let start_threshold = env_or("ECH_GATE_ADAPTIVE_START_THRESHOLD", 10)?;
        let window_seconds = env_or("ECH_GATE_ADAPTIVE_WINDOW_SECS", 60)?;
        let decay_seconds = env_or("ECH_GATE_ADAPTIVE_DECAY_SECS", 300)?;
        ensure!(
            min_rounds > 0,
            "ECH_GATE_ADAPTIVE_MIN_ROUNDS must be positive"
        );
        ensure!(
            max_rounds >= min_rounds,
            "ECH_GATE_ADAPTIVE_MAX_ROUNDS must be at least ECH_GATE_ADAPTIVE_MIN_ROUNDS"
        );
        ensure!(
            start_threshold > 0,
            "ECH_GATE_ADAPTIVE_START_THRESHOLD must be positive"
        );
        ensure!(
            window_seconds > 0,
            "ECH_GATE_ADAPTIVE_WINDOW_SECS must be positive"
        );
        ensure!(
            decay_seconds > 0,
            "ECH_GATE_ADAPTIVE_DECAY_SECS must be positive"
        );
        Ok(Some(Self {
            min_rounds,
            max_rounds,
            start_threshold,
            window: Duration::from_secs(window_seconds),
            decay_seconds,
        }))
    }
}

fn env_or<T: FromStr>(name: &str, default: T) -> Result<T> {
    match env::var(name) {
        Ok(value) => value
            .parse()
            .map_err(|_| anyhow!("invalid value for {name}")),
        Err(env::VarError::NotPresent) => Ok(default),
        Err(error) => Err(error).with_context(|| format!("read {name}")),
    }
}

pub(crate) struct AdaptiveChallenges {
    config: AdaptiveConfig,
    rounds: usize,
    starts: VecDeque<Instant>,
    starts_since_increase: usize,
    quiet_since: Instant,
}

impl AdaptiveChallenges {
    pub(crate) fn new(config: AdaptiveConfig, rounds: usize, now: Instant) -> Self {
        Self {
            config,
            rounds: rounds.clamp(config.min_rounds, config.max_rounds),
            starts: VecDeque::new(),
            starts_since_increase: 0,
            quiet_since: now,
        }
    }

    pub(crate) fn rounds(&mut self, hostname: &str, now: Instant) -> usize {
        let periods = now.duration_since(self.quiet_since).as_secs() / self.config.decay_seconds;
        let reduction = periods.min((self.rounds - self.config.min_rounds) as u64);
        if reduction != 0 {
            self.rounds -= reduction as usize;
            self.quiet_since += Duration::from_secs(self.config.decay_seconds * reduction);
            println!("ech-gate: {hostname} captcha rounds={}", self.rounds);
        }
        self.rounds
    }

    pub(crate) fn record_start(&mut self, hostname: &str, now: Instant) {
        let threshold = self.config.start_threshold;
        while self
            .starts
            .front()
            .is_some_and(|start| now.duration_since(*start) >= self.config.window)
        {
            self.starts.pop_front();
        }
        if self.starts.len() == threshold {
            self.starts.pop_front();
        }
        self.starts.push_back(now);
        self.starts_since_increase = self.starts_since_increase.saturating_add(1).min(threshold);
        if self.starts.len() < threshold {
            return;
        }
        self.quiet_since = now;
        if self.starts_since_increase < threshold {
            return;
        }
        self.starts_since_increase = 0;
        if self.rounds < self.config.max_rounds {
            self.rounds += 1;
            println!(
                "ech-gate: {hostname} captcha rounds={} starts={threshold}",
                self.rounds
            );
        }
    }
}
