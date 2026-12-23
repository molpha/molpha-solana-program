//! Runs the built program (`target/deploy/molpha_state_wiper.so`) in LiteSVM.

use anchor_lang::solana_program::{
    instruction::{AccountMeta, Instruction},
    pubkey::Pubkey,
};
use litesvm::LiteSVM;
use molpha_state_wiper::{WipeError, DEV_PROGRAM_ID, IX_CLOSE, IX_SWEEP, VAULT_OWNER_SEEDS};
use solana_account::Account;
use solana_keypair::Keypair;
use solana_message::Message;
use solana_signer::Signer;
use solana_transaction::Transaction;

const LOADER_ID: Pubkey = Pubkey::from_str_const("BPFLoaderUpgradeab1e11111111111111111111111");
const TOKEN_PROGRAM_ID: Pubkey =
    Pubkey::from_str_const("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
const RENT: u64 = 5_000_000;

struct Env {
    svm: LiteSVM,
    authority: Keypair,
    program_id: Pubkey,
    program_data: Pubkey,
}

fn setup(program_id: Pubkey) -> Env {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/target/deploy/molpha_state_wiper.so"
    );
    let elf = std::fs::read(path).expect("build it first: cargo build-sbf in dev/state-wiper");
    let mut svm = LiteSVM::new();
    let authority = Keypair::new();
    svm.airdrop(&authority.pubkey(), 10_000_000_000).unwrap();

    let (program_data, _) = Pubkey::find_program_address(&[program_id.as_ref()], &LOADER_ID);
    let mut data = 3u32.to_le_bytes().to_vec();
    data.extend_from_slice(&0u64.to_le_bytes());
    data.push(1);
    data.extend_from_slice(authority.pubkey().as_ref());
    data.extend_from_slice(&elf);
    let lamports = svm.minimum_balance_for_rent_exemption(data.len());
    svm.set_account(program_data, account(LOADER_ID, data, lamports))
        .unwrap();
    let mut program = 2u32.to_le_bytes().to_vec();
    program.extend_from_slice(program_data.as_ref());
    let mut program = account(LOADER_ID, program, 10_000_000);
    program.executable = true;
    svm.set_account(program_id, program).unwrap();
    svm.warp_to_slot(5);
    Env {
        svm,
        authority,
        program_id,
        program_data,
    }
}

fn account(owner: Pubkey, data: Vec<u8>, lamports: u64) -> Account {
    Account {
        lamports,
        data,
        owner,
        executable: false,
        rent_epoch: 0,
    }
}

impl Env {
    /// A program account of `len` bytes that no layout we know would accept.
    fn state(&mut self, owner: Pubkey, len: usize) -> Pubkey {
        let key = Pubkey::new_unique();
        self.svm
            .set_account(key, account(owner, vec![0xEE; len], RENT))
            .unwrap();
        key
    }

    fn token_account(&mut self, mint: Pubkey, owner: Pubkey, amount: u64) -> Pubkey {
        let mut data = vec![0u8; 165];
        data[..32].copy_from_slice(mint.as_ref());
        data[32..64].copy_from_slice(owner.as_ref());
        data[64..72].copy_from_slice(&amount.to_le_bytes());
        data[108] = 1; // AccountState::Initialized
        let key = Pubkey::new_unique();
        self.svm
            .set_account(key, account(TOKEN_PROGRAM_ID, data, RENT))
            .unwrap();
        key
    }

    fn send(
        &mut self,
        signer: &Keypair,
        data: Vec<u8>,
        rest: Vec<AccountMeta>,
    ) -> Result<(), String> {
        let mut accounts = vec![
            AccountMeta::new(signer.pubkey(), true),
            AccountMeta::new_readonly(self.program_data, false),
        ];
        accounts.extend(rest);
        let ix = Instruction {
            program_id: self.program_id,
            accounts,
            data,
        };
        let tx = Transaction::new(
            &[signer],
            Message::new(&[ix], Some(&signer.pubkey())),
            self.svm.latest_blockhash(),
        );
        self.svm
            .send_transaction(tx)
            .map(|_| ())
            .map_err(|failed| format!("{:?}", failed.err))
    }

    fn close(&mut self, signer: &Keypair, targets: &[Pubkey]) -> Result<(), String> {
        let metas = targets.iter().map(|key| AccountMeta::new(*key, false));
        self.send(signer, vec![IX_CLOSE], metas.collect())
    }

    fn sweep(&mut self, index: u8, vault: Pubkey, to: Pubkey, owner: Pubkey) -> Result<(), String> {
        let authority = self.authority.insecure_clone();
        self.send(
            &authority,
            vec![IX_SWEEP, index],
            vec![
                AccountMeta::new(vault, false),
                AccountMeta::new(to, false),
                AccountMeta::new_readonly(owner, false),
                AccountMeta::new_readonly(TOKEN_PROGRAM_ID, false),
            ],
        )
    }

    fn exists(&self, key: &Pubkey) -> bool {
        self.svm.get_account(key).is_some_and(|a| a.lamports > 0)
    }

    fn tokens(&self, key: &Pubkey) -> u64 {
        let data = self.svm.get_account(key).unwrap().data;
        u64::from_le_bytes(data[64..72].try_into().unwrap())
    }
}

fn assert_error(result: Result<(), String>, error: WipeError) {
    let message = result.expect_err("must fail");
    let code = format!("Custom({})", error as u32);
    assert!(message.contains(&code), "expected {code}, got {message}");
}

#[test]
fn closes_accounts_of_any_layout_and_returns_their_rent() {
    let mut env = setup(DEV_PROGRAM_ID);
    let authority = env.authority.insecure_clone();
    let targets: Vec<_> = [0, 8, 41, 151, 9_384]
        .into_iter()
        .map(|len| env.state(DEV_PROGRAM_ID, len))
        .collect();
    let before = env.svm.get_balance(&authority.pubkey()).unwrap();
    env.close(&authority, &targets).unwrap();
    assert!(targets.iter().all(|key| !env.exists(key)));
    let gained = env.svm.get_balance(&authority.pubkey()).unwrap() - before;
    assert_eq!(gained, 5 * RENT - 5_000, "all the rent, less the fee");
}

#[test]
fn only_the_upgrade_authority_may_wipe() {
    let mut env = setup(DEV_PROGRAM_ID);
    let target = env.state(DEV_PROGRAM_ID, 40);
    let stranger = Keypair::new();
    env.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    assert_error(
        env.close(&stranger, &[target]),
        WipeError::NotUpgradeAuthority,
    );

    // Naming the authority without its signature does not help.
    let ix = Instruction {
        program_id: DEV_PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(env.authority.pubkey(), false),
            AccountMeta::new_readonly(env.program_data, false),
            AccountMeta::new(target, false),
        ],
        data: vec![IX_CLOSE],
    };
    let tx = Transaction::new(
        &[&stranger],
        Message::new(&[ix], Some(&stranger.pubkey())),
        env.svm.latest_blockhash(),
    );
    let failed = env.svm.send_transaction(tx).unwrap_err();
    assert_error(
        Err(format!("{:?}", failed.err)),
        WipeError::NotUpgradeAuthority,
    );

    // Nor does a program data account of another program that the stranger controls.
    let mut forged = env.svm.get_account(&env.program_data).unwrap();
    forged.data[13..45].copy_from_slice(stranger.pubkey().as_ref());
    env.program_data = Pubkey::new_unique();
    env.svm.set_account(env.program_data, forged).unwrap();
    assert!(env.close(&stranger, &[target]).is_err());
    assert!(env.exists(&target));
}

#[test]
fn an_account_of_another_program_stops_the_whole_transaction() {
    let mut env = setup(DEV_PROGRAM_ID);
    let authority = env.authority.insecure_clone();
    let ours = env.state(DEV_PROGRAM_ID, 40);
    let theirs = env.state(Pubkey::new_unique(), 40);
    assert_error(
        env.close(&authority, &[ours, theirs]),
        WipeError::NotOwnedByProgram,
    );
    assert!(env.exists(&ours) && env.exists(&theirs));
}

#[test]
fn refuses_to_run_under_any_other_program_id() {
    let mut env = setup(Pubkey::from_str_const(
        "MoLFzbM2hpKDGRmsbvB4vLdrNLHyZU8TkXQ1izbbtmB",
    ));
    let authority = env.authority.insecure_clone();
    let target = env.state(env.program_id, 40);
    assert_error(env.close(&authority, &[target]), WipeError::NotDevProgram);
    assert!(env.exists(&target));
}

#[test]
fn sweeps_both_vaults_and_closes_them() {
    let mut env = setup(DEV_PROGRAM_ID);
    let mint = Pubkey::new_unique();
    let destination = env.token_account(mint, env.authority.pubkey(), 7);
    for (index, seed) in VAULT_OWNER_SEEDS.iter().enumerate() {
        let (owner, _) = Pubkey::find_program_address(&[seed], &DEV_PROGRAM_ID);
        // The first vault is empty: closing it must work too.
        let vault = env.token_account(mint, owner, 50 * index as u64);
        env.sweep(index as u8, vault, destination, owner).unwrap();
        assert!(!env.exists(&vault));
    }
    assert_eq!(env.tokens(&destination), 57);
}

#[test]
fn a_vault_must_come_with_its_own_owner() {
    let mut env = setup(DEV_PROGRAM_ID);
    let mint = Pubkey::new_unique();
    let destination = env.token_account(mint, env.authority.pubkey(), 0);
    let (config, _) = Pubkey::find_program_address(&[VAULT_OWNER_SEEDS[0]], &DEV_PROGRAM_ID);
    let vault = env.token_account(mint, config, 50);
    assert_error(
        env.sweep(1, vault, destination, config),
        WipeError::WrongVaultOwner,
    );
    // A token account of somebody else: the token program refuses our signature.
    let foreign = env.token_account(mint, Pubkey::new_unique(), 50);
    assert!(env.sweep(0, foreign, destination, config).is_err());
    assert!(env.sweep(2, vault, destination, config).is_err());
    assert_eq!(env.tokens(&vault), 50);
}

#[test]
fn unknown_instructions_are_refused() {
    let mut env = setup(DEV_PROGRAM_ID);
    let authority = env.authority.insecure_clone();
    for data in [vec![], vec![2], vec![IX_CLOSE, 0], vec![IX_SWEEP]] {
        assert!(env.send(&authority, data, vec![]).is_err());
    }
}
