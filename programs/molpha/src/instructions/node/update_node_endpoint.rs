//! A member moves where the gateway reaches it: a node its public address, a provider or the Molpha
//! signer its libp2p identity. No registry version: the signing key, which verification uses, does
//! not change.

use anchor_lang::prelude::*;

use crate::{
    error::MolphaError,
    events::{NodeEndpointUpdated, ProviderP2pKeyUpdated},
    state::{Member, MemberEndpoint, MemberKind, MemberStatus},
};

/// `endpoint`'s variant must match the member's kind, as at registration.
pub fn update_node_endpoint(
    ctx: Context<UpdateNodeEndpoint>,
    endpoint: MemberEndpoint,
) -> Result<()> {
    let member = &mut ctx.accounts.member;
    require!(
        endpoint.kind() == member.kind,
        MolphaError::MemberKindMismatch
    );
    endpoint.validate()?;
    let old_p2p_key = member.p2p_key;
    member.set_endpoint(&endpoint);

    if member.kind == MemberKind::Node {
        emit!(NodeEndpointUpdated {
            node: member.key(),
            node_authority: member.authority,
            ip: member.ip,
            port: member.port,
            updated_at: Clock::get()?.unix_timestamp,
        });
    } else {
        emit!(ProviderP2pKeyUpdated {
            provider: member.key(),
            id: member.id,
            old_p2p_key,
            new_p2p_key: member.p2p_key,
        });
    }
    Ok(())
}

#[derive(Accounts)]
pub struct UpdateNodeEndpoint<'info> {
    /// The member's authority.
    pub node_owner: Signer<'info>,

    /// The member that moves.
    #[account(
        mut,
        constraint = member.authority == node_owner.key() @ MolphaError::UnauthorizedNodeAuthority,
        constraint = member.status == MemberStatus::Active @ MolphaError::NodeNotActive,
        seeds = [Member::SEED_PREFIX, member.id.to_le_bytes().as_ref()],
        bump = member.bump,
    )]
    pub member: Box<Account<'info, Member>>,
}
