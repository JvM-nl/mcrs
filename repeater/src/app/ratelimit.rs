//! Load-based hop limit for floods (`ratelimit.flood.*`).
//!
//! Once a minute the repeater compares the airtime of everything it has
//! received (`rx_airtime_ms`, which already exists) with the time that has
//! passed. That is the load on the channel, and it is measured also while the
//! limit is off, so that `get` can show it. When the load is above the
//! configured percentage, the limit is switched on for five minutes, and every
//! further overshoot starts the five minutes again. While the limit is on, a
//! flood that already travelled `max_hops` hops or more is not forwarded. Only
//! forwarding changes; the protocol and packets addressed to this node are not
//! affected.
//!
//! The state is a few integers: nothing is allocated, nothing is written to
//! flash and no floating point is used. The limiter sits in a `RefCell` in the
//! application context, so callers must keep their borrow short and free of
//! `.await`.

/// How often the load is measured.
const SAMPLE_MS: u64 = 60_000;
/// How long the limit stays on after the load was last above the threshold.
pub const HOLD_MS: u64 = 300_000;
/// Highest accepted hop value (the largest path with 1-byte hashes is 64 hops).
pub const MAX_HOPS: u8 = 63;
/// Range of the load threshold. It is kept narrow on purpose: a very low or
/// very high value would switch the limit on all the time or never.
pub const MIN_LOAD_PERCENT: u8 = 2;
pub const MAX_LOAD_PERCENT: u8 = 20;

/// Settings of the limit. The defaults are: off, 18 % and 12 hops.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FloodRateLimit {
    pub enabled: bool,
    /// Threshold: percentage of the channel time that is heard as busy.
    pub load_percent: u8,
    /// Floods with this many hops or more are not forwarded while limiting.
    pub max_hops: u8,
}

impl FloodRateLimit {
    pub const DEFAULT: Self = Self {
        enabled: false,
        load_percent: 18,
        max_hops: 12,
    };

    /// Applies `set ratelimit.flood`: a percentage also switches it on.
    pub fn with_load(mut self, setting: LoadSetting) -> Self {
        match setting {
            LoadSetting::On => self.enabled = true,
            LoadSetting::Off => self.enabled = false,
            LoadSetting::Percent(percent) => {
                self.load_percent = percent;
                self.enabled = true;
            }
        }
        self
    }
}

impl Default for FloodRateLimit {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadSetting {
    On,
    Off,
    Percent(u8),
}

/// Parses `on`, `off` or a percentage from 2 to 20.
pub fn parse_load(input: &str) -> Option<LoadSetting> {
    match input.trim() {
        "on" => Some(LoadSetting::On),
        "off" => Some(LoadSetting::Off),
        other => parse_percent(other).map(LoadSetting::Percent),
    }
}

/// Parses a percentage from 2 to 20.
pub fn parse_percent(input: &str) -> Option<u8> {
    let percent = input.trim().parse::<u8>().ok()?;
    (MIN_LOAD_PERCENT..=MAX_LOAD_PERCENT)
        .contains(&percent)
        .then_some(percent)
}

/// Parses a hop limit from 1 to 63.
pub fn parse_hops(input: &str) -> Option<u8> {
    let hops = input.trim().parse::<u8>().ok()?;
    (1..=MAX_HOPS).contains(&hops).then_some(hops)
}

/// What to do with one flood, and whether the limit switched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub forward: bool,
    /// `Some(true)` when the limit just switched on, `Some(false)` when off.
    pub transition: Option<bool>,
}

#[derive(Default)]
pub struct FloodLimiter {
    /// Time and `rx_airtime_ms` of the last sample.
    baseline: Option<(u64, u32)>,
    /// Load of the last sample, in tenths of a percent (`None` before the first).
    load_tenths: Option<u16>,
    /// The limit is on while the current time is before this (0 = never).
    limited_until_ms: u64,
    /// Last state that was reported through [`Verdict::transition`].
    reported_on: bool,
    dropped: u32,
}

impl FloodLimiter {
    pub fn is_active(&self, now_ms: u64) -> bool {
        self.limited_until_ms > now_ms
    }

    pub fn remaining_ms(&self, now_ms: u64) -> u64 {
        self.limited_until_ms.saturating_sub(now_ms)
    }

    /// Load over the last minute, in tenths of a percent (221 means 22.1 %).
    /// `None` until the first sample has been taken.
    pub fn load_tenths(&self) -> Option<u16> {
        self.load_tenths
    }

    /// Number of flood copies not forwarded because of the limit.
    pub fn dropped(&self) -> u32 {
        self.dropped
    }

    /// Takes a new sample when a minute has passed. `rx_airtime_ms` is the
    /// running total of received airtime; the difference between two samples
    /// is the airtime heard in between.
    pub fn refresh(&mut self, now_ms: u64, rx_airtime_ms: u32, limit: FloodRateLimit) {
        let Some((sampled_at, sampled_total)) = self.baseline else {
            self.baseline = Some((now_ms, rx_airtime_ms));
            return;
        };
        let elapsed = now_ms.saturating_sub(sampled_at);
        if elapsed < SAMPLE_MS {
            return;
        }
        let heard = u64::from(rx_airtime_ms.wrapping_sub(sampled_total));
        let tenths = (heard * 1000 / elapsed).min(1000);
        let tenths = u16::try_from(tenths).unwrap_or(1000);
        self.load_tenths = Some(tenths);
        self.baseline = Some((now_ms, rx_airtime_ms));
        if limit.enabled && tenths > u16::from(limit.load_percent) * 10 {
            self.limited_until_ms = now_ms.saturating_add(HOLD_MS);
        }
    }

    /// Decides whether a flood with `hop_count` hops may be forwarded.
    pub fn observe(
        &mut self,
        now_ms: u64,
        rx_airtime_ms: u32,
        hop_count: usize,
        limit: FloodRateLimit,
    ) -> Verdict {
        if !limit.enabled {
            // Switched off: nothing is limited, but the load keeps being measured.
            self.limited_until_ms = 0;
            self.refresh(now_ms, rx_airtime_ms, limit);
            let transition = self.reported_on.then_some(false);
            self.reported_on = false;
            return Verdict {
                forward: true,
                transition,
            };
        }

        self.refresh(now_ms, rx_airtime_ms, limit);
        let active = self.is_active(now_ms);
        let transition = (active != self.reported_on).then_some(active);
        self.reported_on = active;

        let forward = !(active && hop_count >= usize::from(limit.max_hops));
        if !forward {
            self.dropped = self.dropped.saturating_add(1);
        }
        Verdict {
            forward,
            transition,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limit(load_percent: u8, max_hops: u8) -> FloodRateLimit {
        FloodRateLimit {
            enabled: true,
            load_percent,
            max_hops,
        }
    }

    #[test]
    fn defaults_are_off_18_percent_12_hops() {
        let default = FloodRateLimit::default();
        assert!(!default.enabled);
        assert_eq!(default.load_percent, 18);
        assert_eq!(default.max_hops, 12);
    }

    #[test]
    fn parses_load_settings() {
        assert_eq!(parse_load("on"), Some(LoadSetting::On));
        assert_eq!(parse_load("off"), Some(LoadSetting::Off));
        assert_eq!(parse_load(" 15 "), Some(LoadSetting::Percent(15)));
        assert_eq!(parse_load("2"), Some(LoadSetting::Percent(2)));
        assert_eq!(parse_load("20"), Some(LoadSetting::Percent(20)));
        for invalid in ["", "0", "1", "21", "100", "-1", "abc", "1.5"] {
            assert_eq!(parse_load(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn parses_hops() {
        assert_eq!(parse_hops("12"), Some(12));
        assert_eq!(parse_hops("63"), Some(63));
        for invalid in ["", "0", "64", "abc"] {
            assert_eq!(parse_hops(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn load_on_off_and_percent_keep_the_other_values() {
        let start = FloodRateLimit::default();
        let on = start.with_load(LoadSetting::On);
        assert!(on.enabled);
        assert_eq!((on.load_percent, on.max_hops), (18, 12));

        let percent = start.with_load(LoadSetting::Percent(15));
        assert!(percent.enabled);
        assert_eq!((percent.load_percent, percent.max_hops), (15, 12));

        let mut custom = percent;
        custom.max_hops = 8;
        let off = custom.with_load(LoadSetting::Off);
        assert!(!off.enabled);
        assert_eq!((off.load_percent, off.max_hops), (15, 8));
    }

    #[test]
    fn measures_the_load_once_a_minute() {
        let limit = limit(18, 12);
        let mut limiter = FloodLimiter::default();
        // The first call only takes the baseline.
        assert!(limiter.observe(0, 0, 20, limit).forward);
        assert_eq!(limiter.load_tenths(), None);
        // Too early for a new sample.
        assert!(limiter.observe(30_000, 5_000, 20, limit).forward);
        assert_eq!(limiter.load_tenths(), None);
        // 6 s heard in 60 s is 10 %, which is below 18 %.
        let verdict = limiter.observe(60_000, 6_000, 20, limit);
        assert_eq!(limiter.load_tenths(), Some(100));
        assert!(verdict.forward);
        assert!(!limiter.is_active(60_000));
    }

    #[test]
    fn switches_on_above_the_threshold_and_back_off_after_the_timer() {
        let limit = limit(18, 12);
        let mut limiter = FloodLimiter::default();
        limiter.observe(0, 0, 0, limit);

        // 13.26 s heard in 60 s is 22.1 %: the limit switches on.
        let verdict = limiter.observe(60_000, 13_260, 12, limit);
        assert_eq!(limiter.load_tenths(), Some(221));
        assert_eq!(
            verdict,
            Verdict {
                forward: false,
                transition: Some(true)
            }
        );
        // Floods with fewer hops than the limit are still forwarded.
        assert!(limiter.observe(61_000, 13_260, 11, limit).forward);
        assert!(!limiter.observe(62_000, 13_260, 20, limit).forward);
        assert_eq!(limiter.dropped(), 2);
        assert_eq!(limiter.remaining_ms(60_000), HOLD_MS);

        // Quiet again, but the timer keeps running.
        assert!(!limiter.observe(120_000, 14_260, 12, limit).forward);

        // Busy again at 180 s: the timer starts over and now ends at 480 s.
        limiter.observe(180_000, 26_260, 0, limit);
        assert_eq!(limiter.remaining_ms(180_000), HOLD_MS);
        assert!(!limiter.observe(420_000, 26_260, 12, limit).forward);

        // The timer ran out: forwarding is normal again, reported once.
        let verdict = limiter.observe(480_000, 26_260, 12, limit);
        assert_eq!(
            verdict,
            Verdict {
                forward: true,
                transition: Some(false)
            }
        );
        assert!(!limiter.is_active(480_000));
    }

    #[test]
    fn the_airtime_total_may_wrap() {
        let limit = limit(18, 12);
        let mut limiter = FloodLimiter::default();
        limiter.observe(0, u32::MAX - 5_000, 0, limit);
        limiter.observe(60_000, 8_000, 0, limit);
        // 13.001 s heard: 21.6 %.
        assert_eq!(limiter.load_tenths(), Some(216));
        assert!(limiter.is_active(60_000));
    }

    #[test]
    fn off_never_limits_and_reports_the_switch_once() {
        let on = limit(18, 12);
        let off = FloodRateLimit {
            enabled: false,
            ..on
        };
        let mut limiter = FloodLimiter::default();
        limiter.observe(0, 0, 0, on);
        limiter.observe(60_000, 30_000, 20, on);
        assert!(limiter.is_active(60_000));

        let verdict = limiter.observe(61_000, 30_000, 20, off);
        assert_eq!(
            verdict,
            Verdict {
                forward: true,
                transition: Some(false)
            }
        );
        assert_eq!(limiter.observe(62_000, 30_000, 20, off).transition, None);
        assert!(!limiter.is_active(62_000));
    }

    #[test]
    fn the_load_is_measured_while_the_limit_is_off() {
        let off = FloodRateLimit {
            enabled: false,
            ..limit(18, 12)
        };
        let mut limiter = FloodLimiter::default();
        assert!(limiter.observe(0, 0, 20, off).forward);
        // 30 s heard in 60 s is 50 %, far above the threshold, but it is off.
        let verdict = limiter.observe(60_000, 30_000, 20, off);
        assert_eq!(
            verdict,
            Verdict {
                forward: true,
                transition: None
            }
        );
        assert_eq!(limiter.load_tenths(), Some(500));
        assert!(!limiter.is_active(60_000));
    }
}
