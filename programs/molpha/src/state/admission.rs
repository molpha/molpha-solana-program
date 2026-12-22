//! How long an addition to the registry waits before it goes live.

use anchor_lang::prelude::*;
use anchor_lang::system_program;

use crate::error::MolphaError;

/// Ceiling on the admission delay (7 days).
pub const MAX_ADMISSION_DELAY_SECONDS: u32 = 604_800;

/// The admission delay. While the account does not exist the delay is 0, and `register_node`
/// publishes at once.
///
/// The delay limits what a stolen authority key can do, so that key must not be able to switch it
/// off: raising the delay applies at once, lowering it only after the delay in force has passed.
#[account]
#[derive(InitSpace)]
pub struct AdmissionPolicy {
    pub delay_seconds: u32,
    /// A lower delay waiting to apply at `next_effective_at`; only meaningful while that is set.
    pub next_delay_seconds: u32,
    /// Unix seconds; `0` when no change is waiting.
    pub next_effective_at: i64,
    pub bump: u8,
}

impl AdmissionPolicy {
    pub const SEED_PREFIX: &'static [u8] = b"molpha_admission";
    pub const SPACE: usize = 8 + Self::INIT_SPACE;

    /// The delay in force at `now`, read from the policy's PDA. The caller's context checks the
    /// address, so leaving the policy out is not a way to skip the delay.
    pub fn delay_at(account: &AccountInfo<'_>, now: i64) -> Result<u32> {
        if *account.owner == system_program::ID {
            return Ok(0);
        }
        require_keys_eq!(
            *account.owner,
            crate::ID,
            ErrorCode::AccountOwnedByWrongProgram
        );
        let data = account.try_borrow_data()?;
        Ok(Self::try_deserialize(&mut &data[..])?.current(now))
    }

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

/// A registered member waiting out the admission delay. It is in no registry version until
/// `activate_addition`. Closed when the member is activated or cancelled.
#[account]
#[derive(InitSpace)]
pub struct PendingAddition {
    /// The `Node` or `Provider` account.
    pub member: Pubkey,
    /// The x coordinate of its signing key, which this account is keyed by. A key is claimed
    /// once, so there is one per member.
    pub key_x: [u8; 32],
    /// Unix seconds. Fixed at registration: later changes to the delay do not move it.
    pub matures_at: i64,
    /// Paid this account's rent, and gets it back.
    pub payer: Pubkey,
    pub bump: u8,
}

impl PendingAddition {
    pub const SEED_PREFIX: &'static [u8] = b"molpha_pending";
    pub const SPACE: usize = 8 + Self::INIT_SPACE;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> AdmissionPolicy {
        AdmissionPolicy {
            delay_seconds: 0,
            next_delay_seconds: 0,
            next_effective_at: 0,
            bump: 0,
        }
    }

    #[test]
    fn raising_applies_at_once_and_lowering_waits_out_the_delay_in_force() {
        let mut p = policy();
        p.set(1_000, 50).unwrap();
        assert_eq!(p.current(50), 1_000);
        p.set(0, 100).unwrap();
        assert_eq!(p.current(1_099), 1_000);
        assert_eq!(p.current(1_100), 0);
    }

    #[test]
    fn a_second_lowering_restarts_the_wait_and_a_raise_cancels_it() {
        let mut p = policy();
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
        assert!(policy().set(MAX_ADMISSION_DELAY_SECONDS, 0).is_ok());
        assert!(policy().set(MAX_ADMISSION_DELAY_SECONDS + 1, 0).is_err());
    }
}
