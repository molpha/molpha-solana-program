//! Creating a program account whose existence depends on state, which `init` cannot express.

use anchor_lang::prelude::*;
use anchor_lang::system_program::{self, Allocate, Assign, CreateAccount, Transfer};

/// Create the PDA `account` with `space` zeroed bytes, owned by this program, with `payer` funding
/// its rent. `seeds` end with the bump.
///
/// Anyone can send lamports to the address ahead of time, and `create_account` refuses an account
/// that holds any. Such an account is allocated and assigned instead, then topped up.
pub fn create_pda<'info>(
    account: &AccountInfo<'info>,
    payer: &AccountInfo<'info>,
    system_program: &AccountInfo<'info>,
    space: usize,
    seeds: &[&[u8]],
) -> Result<()> {
    let signer = &[seeds];
    let program = system_program.key();
    let rent = Rent::get()?.minimum_balance(space);

    if account.lamports() == 0 {
        return system_program::create_account(
            CpiContext::new_with_signer(
                program,
                CreateAccount {
                    from: payer.clone(),
                    to: account.clone(),
                },
                signer,
            ),
            rent,
            space as u64,
            &crate::ID,
        );
    }
    system_program::allocate(
        CpiContext::new_with_signer(
            program,
            Allocate {
                account_to_allocate: account.clone(),
            },
            signer,
        ),
        space as u64,
    )?;
    system_program::assign(
        CpiContext::new_with_signer(
            program,
            Assign {
                account_to_assign: account.clone(),
            },
            signer,
        ),
        &crate::ID,
    )?;
    let missing = rent.saturating_sub(account.lamports());
    if missing == 0 {
        return Ok(());
    }
    system_program::transfer(
        CpiContext::new(
            program,
            Transfer {
                from: payer.clone(),
                to: account.clone(),
            },
        ),
        missing,
    )
}

/// Return to `payer` whatever `account`, owned by this program, holds above the rent of its size.
pub fn settle_rent<'info>(account: &AccountInfo<'info>, payer: &AccountInfo<'info>) -> Result<()> {
    let surplus = account
        .lamports()
        .saturating_sub(Rent::get()?.minimum_balance(account.data_len()));
    if surplus > 0 {
        account.sub_lamports(surplus)?;
        payer.add_lamports(surplus)?;
    }
    Ok(())
}
