//! How long an addition to the registry waits before it goes live.

use anchor_lang::prelude::*;

use crate::error::MolphaError;

/// Ceiling on the admission delay (7 days).
pub const MAX_ADMISSION_DELAY_SECONDS: u32 = 604_800;

/// The admission delay, kept in `RegistryState`. All zero is a delay of 0: a member
/// can be activated in the transaction that registers it.
///
/// The delay limits what a stolen authority key can do, so that key must not be able to switch it
/// off: raising the delay applies at once, lowering it only after the delay in force has passed.
#[derive(
    AnchorSerialize, AnchorDeserialize, Clone, Copy, Debug, Default, PartialEq, Eq, InitSpace,
)]
pub struct AdmissionDelay {
    pub delay_seconds: u32,
    /// A lower delay waiting to apply at `next_effective_at`; only meaningful while that is set.
    pub next_delay_seconds: u32,
    /// Unix seconds; `0` when no change is waiting.
    pub next_effective_at: i64,
}

impl AdmissionDelay {
    /// The delay in force at `now`.
    pub fn current(&self, now: i64) -> u32 {
        if self.next_effective_at != 0 && now >= self.next_effective_at {
            self.next_delay_seconds
        } else {
            self.delay_seconds
        }
    }

    /// Set the delay. Replaces a change that is still waiting; setting the delay already in force
    /// cancels it.
    pub fn set(&mut self, delay_seconds: u32, now: i64) -> Result<()> {
        require!(
            delay_seconds <= MAX_ADMISSION_DELAY_SECONDS,
            MolphaError::InvalidAdmissionDelay
        );
        let current = self.current(now);
        self.delay_seconds = current.max(delay_seconds);
        if delay_seconds < current {
            self.next_delay_seconds = delay_seconds;
            self.next_effective_at = now.saturating_add(i64::from(current));
        } else {
            self.next_delay_seconds = 0;
            self.next_effective_at = 0;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raising_applies_at_once_and_lowering_waits_out_the_delay_in_force() {
        let mut p = AdmissionDelay::default();
        p.set(1_000, 50).unwrap();
        assert_eq!(p.current(50), 1_000);
        p.set(0, 100).unwrap();
        assert_eq!(p.current(1_099), 1_000);
        assert_eq!(p.current(1_100), 0);
    }

    #[test]
    fn a_second_lowering_restarts_the_wait_and_a_raise_cancels_it() {
        let mut p = AdmissionDelay::default();
        p.set(1_000, 0).unwrap();
        p.set(0, 100).unwrap();
        p.set(10, 900).unwrap();
        assert_eq!(p.current(1_100), 1_000);
        assert_eq!(p.current(1_900), 10);

        p.set(500, 1_900).unwrap();
        assert_eq!((p.current(1_900), p.current(i64::MAX)), (500, 500));

        p.set(0, 2_000).unwrap();
        p.set(500, 2_100).unwrap();
        assert_eq!(p.current(i64::MAX), 500);
    }

    #[test]
    fn the_delay_is_capped() {
        assert!(AdmissionDelay::default()
            .set(MAX_ADMISSION_DELAY_SECONDS, 0)
            .is_ok());
        assert!(AdmissionDelay::default()
            .set(MAX_ADMISSION_DELAY_SECONDS + 1, 0)
            .is_err());
    }
}
