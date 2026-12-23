//! Empties the Molpha **dev** deployment so that a new build can start from nothing.
//!
//! A Solana program ID cannot be used again once the program is closed, and the dev ID is compiled
//! into the verifier crate, the SDK and the apps. So a dev redeploy keeps the ID and removes the
//! state instead: the dev program is upgraded to this one, every account it owns is closed, and it
//! is upgraded again to the new Molpha build. `scripts/dev-deploy/` drives it.
//!
//! It never decodes the accounts it closes, so it works whatever layout they were written in. It has
//! no instruction that creates an account, so once the program owns none, it owns none until the next
//! upgrade.
//!
//! Two things keep it harmless anywhere else: it runs only under the dev program ID, and only for
//! that program's upgrade authority, who could replace the program anyway.

use anchor_lang::solana_program::{
    account_info::AccountInfo,
    entrypoint::ProgramResult,
    instruction::{AccountMeta, Instruction},
    program::invoke_signed,
    program_error::ProgramError,
    pubkey::Pubkey,
};

/// The only program ID this program runs under.
pub const DEV_PROGRAM_ID: Pubkey =
    Pubkey::from_str_const("dzemhcTeUnUEhDcyUssWP8GfcMCYwKezVg4U1hvdEJe");

const LOADER_ID: Pubkey = Pubkey::from_str_const("BPFLoaderUpgradeab1e11111111111111111111111");
const TOKEN_PROGRAM_ID: Pubkey =
    Pubkey::from_str_const("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
const SYSTEM_PROGRAM_ID: Pubkey = Pubkey::from_str_const("11111111111111111111111111111111");

/// Seeds of the program's accounts that own token accounts: the protocol config (the treasury) and the
/// registry state (the node deposit vault).
pub const VAULT_OWNER_SEEDS: [&[u8]; 2] = [b"molpha_config", b"molpha_registry"];

/// Close the program-owned accounts after the two fixed ones. The authority receives their rent.
///
/// Accounts: `[signer, writable] authority`, `[] program data`, then `[writable]` accounts to close.
pub const IX_CLOSE: u8 = 0;

/// Move a vault's whole balance to the destination and close the vault.
/// Data: `IX_SWEEP`, then the index of the vault's owner in [`VAULT_OWNER_SEEDS`].
///
/// Accounts: `[signer, writable] authority`, `[] program data`, `[writable] vault`,
/// `[writable] destination`, `[] vault owner`, `[] token program`.
pub const IX_SWEEP: u8 = 1;

/// Errors of this program, as custom program error codes.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WipeError {
    /// It was deployed under another ID than the dev program's.
    NotDevProgram = 1,
    /// The signer is not the program's upgrade authority.
    NotUpgradeAuthority = 2,
    /// An account to close belongs to another program.
    NotOwnedByProgram = 3,
    /// The vault owner is not the address its seeds give.
    WrongVaultOwner = 4,
}

impl From<WipeError> for ProgramError {
    fn from(error: WipeError) -> Self {
        ProgramError::Custom(error as u32)
    }
}

#[cfg(not(feature = "no-entrypoint"))]
anchor_lang::solana_program::entrypoint!(process_instruction);

pub fn process_instruction<'info>(
    program_id: &Pubkey,
    accounts: &[AccountInfo<'info>],
    data: &[u8],
) -> ProgramResult {
    if *program_id != DEV_PROGRAM_ID {
        return Err(WipeError::NotDevProgram.into());
    }
    let [authority, program_data, rest @ ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    require_upgrade_authority(program_id, authority, program_data)?;

    match data {
        [IX_CLOSE] => rest
            .iter()
            .try_for_each(|account| close(program_id, authority, account)),
        [IX_SWEEP, owner] => sweep(program_id, authority, rest, *owner),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

/// `UpgradeableLoaderState::ProgramData` in bincode: u32 tag 3, u64 slot, `Option<Pubkey>`.
fn require_upgrade_authority(
    program_id: &Pubkey,
    authority: &AccountInfo,
    program_data: &AccountInfo,
) -> ProgramResult {
    let (address, _) = Pubkey::find_program_address(&[program_id.as_ref()], &LOADER_ID);
    if *program_data.key != address || *program_data.owner != LOADER_ID {
        return Err(ProgramError::InvalidAccountData);
    }
    let data = program_data.try_borrow_data()?;
    let is_authority = data.get(..4) == Some(&3u32.to_le_bytes())
        && data.get(12) == Some(&1)
        && data.get(13..45) == Some(authority.key.as_ref());
    if !authority.is_signer || !is_authority {
        return Err(WipeError::NotUpgradeAuthority.into());
    }
    Ok(())
}

fn close(program_id: &Pubkey, authority: &AccountInfo, account: &AccountInfo) -> ProgramResult {
    if account.owner != program_id {
        return Err(WipeError::NotOwnedByProgram.into());
    }
    let mut from = account.try_borrow_mut_lamports()?;
    let mut to = authority.try_borrow_mut_lamports()?;
    **to = to
        .checked_add(**from)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    **from = 0;
    drop((from, to));
    // Hand the empty account back to the system program: if anyone tops it up in this same
    // transaction, what survives is a plain wallet and not an account of ours.
    account.resize(0)?;
    account.assign(&SYSTEM_PROGRAM_ID);
    Ok(())
}

fn sweep<'info>(
    program_id: &Pubkey,
    authority: &AccountInfo<'info>,
    accounts: &[AccountInfo<'info>],
    owner_index: u8,
) -> ProgramResult {
    let [vault, destination, owner, token_program] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if *token_program.key != TOKEN_PROGRAM_ID || *vault.owner != TOKEN_PROGRAM_ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    let seed = *VAULT_OWNER_SEEDS
        .get(usize::from(owner_index))
        .ok_or(ProgramError::InvalidInstructionData)?;
    let (address, bump) = Pubkey::find_program_address(&[seed], program_id);
    if *owner.key != address {
        return Err(WipeError::WrongVaultOwner.into());
    }
    // SPL token account: mint (32), owner (32), amount (u64). The token program checks the owner.
    let amount = {
        let data = vault.try_borrow_data()?;
        let bytes = data.get(64..72).ok_or(ProgramError::InvalidAccountData)?;
        u64::from_le_bytes(bytes.try_into().unwrap())
    };
    let signer: &[&[u8]] = &[seed, &[bump]];

    // Token instruction 3 is Transfer, 9 is CloseAccount.
    let mut transfer = vec![3u8];
    transfer.extend_from_slice(&amount.to_le_bytes());
    for (data, to) in [(transfer, destination), (vec![9u8], authority)] {
        invoke_signed(
            &Instruction {
                program_id: TOKEN_PROGRAM_ID,
                accounts: vec![
                    AccountMeta::new(*vault.key, false),
                    AccountMeta::new(*to.key, false),
                    AccountMeta::new_readonly(*owner.key, true),
                ],
                data,
            },
            &[vault.clone(), to.clone(), owner.clone()],
            &[signer],
        )?;
    }
    Ok(())
}
