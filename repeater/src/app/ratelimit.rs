//! Load-adaptive hop limit for scoped flood channel messages.
//!
//! `ratelimit.flood.scoped <messages per minute>,<hops>` limits how far scoped
//! channel floods are repeated while the mesh is busy. Whenever more than that
//! many unique scoped channel floods have been heard in the last minute, a
//! five minute timer is (re)started. While the timer runs, scoped channel
//! floods that already travelled `hops` hops or more are not forwarded. The
//! limit is lifted when the timer runs out, that is after five minutes without
//! exceeding the rate. There is no second threshold, so it cannot flap faster
//! than once per timer. Only forwarding changes; the protocol and packets
//! addressed to this node are not affected.
//!
//! All state lives in a fixed array in RAM: nothing is allocated and nothing is
//! written to flash. The limiter sits in a `RefCell` in the application
//! context, so callers must keep their borrow short and free of `.await`.

use core::fmt;

/// Length of the sliding window in which unique floods are counted.
const WINDOW_S: u32 = 60;
/// How long the limit stays on after the rate was last exceeded.
pub const HOLD_S: u32 = 300;
/// Remembered floods. Fixed, so memory use is fixed (8 bytes per slot).
const SLOTS: usize = 64;
/// Highest accepted `messages per minute`; must stay below `SLOTS`.
pub const MAX_MESSAGES_PER_MINUTE: u16 = 60;
/// Highest accepted hop value (the largest path with 1-byte hashes is 64 hops).
pub const MAX_HOPS: u8 = 63;

/// Converts uptime in milliseconds to whole seconds, for [`ScopedFloodLimiter`].
pub fn seconds(now_ms: u64) -> u32 {
    u32::try_from(now_ms / 1000).unwrap_or(u32::MAX - 1)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FloodRateLimit {
    pub messages_per_minute: u16,
    pub hops: u8,
}

impl FloodRateLimit {
    /// Parses `<messages per minute>,<hops>`, for example `15,16`.
    pub fn parse(input: &str) -> Option<Self> {
        let (messages, hops) = input.split_once(',')?;
        let messages_per_minute = messages.trim().parse::<u16>().ok()?;
        let hops = hops.trim().parse::<u8>().ok()?;
        if !(1..=MAX_MESSAGES_PER_MINUTE).contains(&messages_per_minute)
            || !(1..=MAX_HOPS).contains(&hops)
        {
            return None;
        }
        Some(Self {
            messages_per_minute,
            hops,
        })
    }
}

impl fmt::Display for FloodRateLimit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{},{}", self.messages_per_minute, self.hops)
    }
}

/// What to do with one scoped flood, and whether the limit switched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub forward: bool,
    /// `Some(true)` when the limit just switched on, `Some(false)` when off.
    pub transition: Option<bool>,
}

/// One remembered flood. `stamp` is the second it was heard plus one, so that
/// zero can mean "empty"; `tag` is the first 4 bytes of its signature. Two
/// different floods with the same tag are counted as one.
#[derive(Clone, Copy)]
struct Slot {
    stamp: u32,
    tag: u32,
}

pub struct ScopedFloodLimiter {
    slots: [Slot; SLOTS],
    /// The limit is on while the current second is before this.
    limited_until_s: Option<u32>,
    /// Last state that was reported through [`Verdict::transition`].
    reported_on: bool,
    dropped: u32,
}

impl Default for ScopedFloodLimiter {
    fn default() -> Self {
        Self {
            slots: [Slot { stamp: 0, tag: 0 }; SLOTS],
            limited_until_s: None,
            reported_on: false,
            dropped: 0,
        }
    }
}

impl ScopedFloodLimiter {
    pub fn is_active(&self, now_s: u32) -> bool {
        self.limited_until_s.is_some_and(|until| now_s < until)
    }

    /// Seconds until the limit lifts if the rate is not exceeded again.
    pub fn remaining_seconds(&self, now_s: u32) -> u32 {
        self.limited_until_s
            .map_or(0, |until| until.saturating_sub(now_s))
    }

    /// Number of scoped floods not forwarded because of this limit.
    pub fn dropped(&self) -> u32 {
        self.dropped
    }

    /// Records one heard scoped flood (identified by its duplicate-detection
    /// signature) and decides whether it may be forwarded. The flood is counted
    /// before the decision, so the measured rate is the load on the channel and
    /// not the rate that is left after filtering.
    pub fn observe(
        &mut self,
        now_ms: u64,
        signature: [u8; 8],
        hop_count: usize,
        limit: Option<FloodRateLimit>,
    ) -> Verdict {
        let now_s = seconds(now_ms);
        let Some(limit) = limit else {
            // Switched off: lift the limit. Old slots expire by themselves.
            self.limited_until_s = None;
            let transition = self.reported_on.then_some(false);
            self.reported_on = false;
            return Verdict {
                forward: true,
                transition,
            };
        };

        // Count the floods heard in the last minute, and remember this one.
        let tag = u32::from_le_bytes([signature[0], signature[1], signature[2], signature[3]]);
        let mut rate = 0usize;
        let mut known = false;
        let mut victim = 0usize;
        let mut victim_rank = u32::MAX;
        for (index, slot) in self.slots.iter().enumerate() {
            let fresh = slot.stamp != 0 && now_s.saturating_sub(slot.stamp - 1) <= WINDOW_S;
            if fresh {
                rate += 1;
                known |= slot.tag == tag;
            }
            // Empty and expired slots are overwritten first, then the oldest.
            let rank = if fresh { slot.stamp } else { 0 };
            if rank < victim_rank {
                victim_rank = rank;
                victim = index;
            }
        }
        if !known {
            self.slots[victim] = Slot {
                stamp: now_s.saturating_add(1),
                tag,
            };
            if victim_rank == 0 {
                rate += 1;
            }
        }

        if rate > usize::from(limit.messages_per_minute) {
            self.limited_until_s = Some(now_s.saturating_add(HOLD_S));
        }
        let active = self.is_active(now_s);
        let transition = (active != self.reported_on).then_some(active);
        self.reported_on = active;

        let forward = !(active && hop_count >= usize::from(limit.hops));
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
    use alloc::format;

    fn sig(n: u8) -> [u8; 8] {
        [n; 8]
    }

    #[test]
    fn parses_messages_and_hops() {
        assert_eq!(
            FloodRateLimit::parse("15,16"),
            Some(FloodRateLimit {
                messages_per_minute: 15,
                hops: 16
            })
        );
        assert_eq!(
            FloodRateLimit::parse(" 15 , 16 "),
            FloodRateLimit::parse("15,16")
        );
        assert!(FloodRateLimit::parse("60,63").is_some());
        for invalid in [
            "", "off", "15", "0,16", "15,0", "61,16", "15,64", "a,b", "15,16,1",
        ] {
            assert_eq!(FloodRateLimit::parse(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn displays_in_the_form_it_is_set() {
        let limit = FloodRateLimit::parse("15,16").unwrap();
        assert_eq!(format!("{limit}"), "15,16");
    }

    #[test]
    fn off_never_limits() {
        let mut limiter = ScopedFloodLimiter::default();
        let verdict = limiter.observe(0, sig(1), 40, None);
        assert_eq!(
            verdict,
            Verdict {
                forward: true,
                transition: None
            }
        );
        assert_eq!(limiter.dropped(), 0);
    }

    #[test]
    fn limits_far_floods_when_busy_and_lifts_after_the_timer() {
        let limit = FloodRateLimit::parse("3,16");
        let mut limiter = ScopedFloodLimiter::default();

        // Three unique floods in a minute is not above the limit.
        for (at, id) in [(0, 1), (100, 2), (200, 3)] {
            let verdict = limiter.observe(at, sig(id), 20, limit);
            assert!(verdict.forward);
            assert_eq!(verdict.transition, None);
        }

        // The fourth unique flood switches the limit on; far floods are dropped.
        let verdict = limiter.observe(1_000, sig(4), 20, limit);
        assert_eq!(
            verdict,
            Verdict {
                forward: false,
                transition: Some(true)
            }
        );
        assert!(limiter.is_active(1));

        // A repeated copy is not counted again; a flood that is not far is kept.
        let verdict = limiter.observe(1_500, sig(4), 20, limit);
        assert_eq!(
            verdict,
            Verdict {
                forward: false,
                transition: None
            }
        );
        assert!(limiter.observe(2_000, sig(5), 15, limit).forward);
        assert_eq!(limiter.dropped(), 2);
        // The timer was last started at second 2 and runs for five minutes.
        assert_eq!(limiter.remaining_seconds(2), HOLD_S);

        // Quiet: the rate is low but the timer is still running.
        assert!(!limiter.observe(70_000, sig(9), 20, limit).forward);
        assert!(!limiter.observe(301_999, sig(10), 20, limit).forward);

        // The timer ran out: the limit lifts and is reported once.
        let verdict = limiter.observe(302_000, sig(11), 20, limit);
        assert_eq!(
            verdict,
            Verdict {
                forward: true,
                transition: Some(false)
            }
        );
        assert!(!limiter.is_active(302));
        assert!(limiter.observe(303_000, sig(12), 20, limit).forward);
    }

    #[test]
    fn exceeding_the_rate_again_restarts_the_timer() {
        let limit = FloodRateLimit::parse("3,16");
        let mut limiter = ScopedFloodLimiter::default();
        for id in 1..=4 {
            limiter.observe(1_000 + u64::from(id), sig(id), 20, limit);
        }
        assert!(limiter.is_active(1));

        // Busy again at 200 s, before the first timer (ends at 301 s) has run out.
        for id in 21..=24 {
            limiter.observe(200_000 + u64::from(id), sig(id), 20, limit);
        }
        // A quiet flood at 400 s is still limited: the timer now ends at 500 s.
        assert!(!limiter.observe(400_000, sig(30), 20, limit).forward);
        assert!(limiter.is_active(400));
        // At 500 s the limit lifts.
        let verdict = limiter.observe(500_000, sig(31), 20, limit);
        assert_eq!(
            verdict,
            Verdict {
                forward: true,
                transition: Some(false)
            }
        );
    }

    #[test]
    fn counting_saturates_without_panicking_when_the_table_is_full() {
        let limit = FloodRateLimit::parse("60,16");
        let mut limiter = ScopedFloodLimiter::default();
        // More unique floods in one second than there are slots.
        for id in 0..100u8 {
            limiter.observe(5_000, [id, 1, 2, 3, 0, 0, 0, 0], 20, limit);
        }
        // The table holds at most 64, which is still above 60.
        assert!(limiter.is_active(5));
    }
}
