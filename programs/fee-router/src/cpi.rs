//! Hand-rolled Raydium fee-claim CPIs for the Organic Fee-Router.
//!
//! Each Raydium claim path — the three fee streams plus the vault-push
//! platform-fee leg (mechanic iv) — is factored into ONE internal helper that
//! builds the inner Raydium instruction with its PROVEN meta order **explicitly
//! named** (the order is hard-coded here, NOT derived from any struct's field
//! order) and signs it with `invoke_signed` using the fixed Router PDA seed
//! `[b"router", &[bump]]`.
//!
//! Why hand-rolled (NOT `declare_program!` / typed `CpiContext` / Raydium
//! IDLs): two of the three target programs are closed-source (the LP-lock is
//! fully closed; we never want to depend on a Raydium IDL we cannot rebuild).
//! The meta orders + discriminators below are the ground truth proven on the
//! LiteSVM bench against REAL dumped mainnet bytecode (see
//! `an internal file`).
//!
//! Forwarded-signer design (read carefully — this is what lets the re-proof
//! gate reproduce ALL the proven Raydium reject codes UNMASKED through the real
//! Router path):
//!   * The helper ALWAYS signs `invoke_signed` with the Router seed
//!     `[b"router", &[bump]]`.
//!   * The helper marks the FORWARDED signer account (`platform_fee_wallet` /
//!     `fee_nft_owner` / `creator`) `is_signer = true` in the inner meta, but it
//!     does NOT assert that account == the Router PDA. So:
//!       - positive: caller passes forwarded == Router PDA  -> seed-signature is
//!         valid for that key -> CPI succeeds;
//!       - PrivilegeEscalation neg: caller passes forwarded = a DIFFERENT key X
//!         -> the seed signs the Router PDA, NOT X -> X is an unsigned signer ->
//!         the RUNTIME rejects with PrivilegeEscalation;
//!       - identity neg: caller passes forwarded = Router PDA (signs OK) but the
//!         Raydium recipient field is patched to a wrong key -> RAYDIUM's own
//!         guard rejects (6001 / 2015 / 2012).
//!   In production `claim_and_route` (Task 1.2) passes its own `router_pda` as
//!   the forwarded account, so the two coincide; THIS HELPER IS IDENTICAL in
//!   both call sites. That shareability is a hard requirement of Task 1.0.
//!
//! FROZEN SURFACE — the 3 helpers intentionally return `Result<()>`, NOT
//! `Result<u64>`. They do NOT report how much was collected: delta-capture is the
//! CALLER's responsibility. To learn the harvested amount, the caller measures
//! the recipient / creator ATA balance BEFORE and AFTER the call (exactly as the
//! bench driver does with `token_amount(&svm, &ata)` around `send_transaction`).
//! Task 1.2's `claim_and_route` MUST measure around each helper call the same
//! way — do NOT change a helper signature to `-> Result<u64>`. This shared
//! surface is precisely what the re-proof gate exists to LOCK; changing it would
//! break the equivalence the gate proves (and silently desync the bench).
//!
//! NOTE: the forgone LaunchLab bonding-curve `claim_creator_fee` discriminator
//! deliberately does NOT appear anywhere in this program tree — v1 collects the
//! creator fee post-migration via CPMM's `collect_creator_fee` instead. The
//! `no-bonding-disc` regression test enforces its absence (so the byte sequence
//! is intentionally NOT written out here either).

use anchor_lang::prelude::*;
use anchor_lang::solana_program::instruction::{AccountMeta, Instruction};
use anchor_lang::solana_program::program::invoke_signed;

// ---- proven Raydium instruction discriminators (8-byte Anchor disc) ----

/// LaunchLab `claim_platform_fee` discriminator (mechanic i).
pub const CLAIM_PLATFORM_FEE_DISC: [u8; 8] = [156, 39, 208, 135, 76, 237, 61, 72];
/// LP-lock `collect_cp_fees` discriminator (mechanic ii).
pub const COLLECT_CP_FEES_DISC: [u8; 8] = [8, 30, 51, 199, 209, 184, 247, 133];
/// CPMM `collect_creator_fee` discriminator (mechanic iii).
pub const COLLECT_CREATOR_FEE_DISC: [u8; 8] = [20, 22, 86, 123, 198, 28, 219, 132];

// =====================================================================
// (i) LaunchLab claim_platform_fee — 10 inner metas, proven order.
//
//   0 platform_fee_wallet (signer, w)   <- forwarded signer
//   1 authority                (ro)
//   2 pool_state               (w)
//   3 platform_config          (ro)
//   4 quote_vault              (w)
//   5 recipient_token_account  (w)
//   6 quote_mint               (ro)
//   7 token_program            (ro)
//   8 system_program           (ro)
//   9 associated_token_program (ro)
// =====================================================================
#[allow(clippy::too_many_arguments)]
pub fn collect_platform_fee_cpi<'info>(
    launchlab_program: &AccountInfo<'info>,
    platform_fee_wallet: &AccountInfo<'info>,
    authority: &AccountInfo<'info>,
    pool_state: &AccountInfo<'info>,
    platform_config: &AccountInfo<'info>,
    quote_vault: &AccountInfo<'info>,
    recipient_token_account: &AccountInfo<'info>,
    quote_mint: &AccountInfo<'info>,
    token_program: &AccountInfo<'info>,
    system_program: &AccountInfo<'info>,
    associated_token_program: &AccountInfo<'info>,
    signer_seeds: &[&[&[u8]]],
) -> Result<()> {
    let accounts = vec![
        AccountMeta::new(*platform_fee_wallet.key, true), // 0 forwarded signer
        AccountMeta::new_readonly(*authority.key, false), // 1
        AccountMeta::new(*pool_state.key, false),         // 2
        AccountMeta::new_readonly(*platform_config.key, false), // 3
        AccountMeta::new(*quote_vault.key, false),        // 4
        AccountMeta::new(*recipient_token_account.key, false), // 5
        AccountMeta::new_readonly(*quote_mint.key, false), // 6
        AccountMeta::new_readonly(*token_program.key, false), // 7
        AccountMeta::new_readonly(*system_program.key, false), // 8
        AccountMeta::new_readonly(*associated_token_program.key, false), // 9
    ];
    let ix = Instruction {
        program_id: *launchlab_program.key,
        accounts,
        data: CLAIM_PLATFORM_FEE_DISC.to_vec(),
    };
    let infos = [
        platform_fee_wallet.clone(),
        authority.clone(),
        pool_state.clone(),
        platform_config.clone(),
        quote_vault.clone(),
        recipient_token_account.clone(),
        quote_mint.clone(),
        token_program.clone(),
        system_program.clone(),
        associated_token_program.clone(),
        launchlab_program.clone(),
    ];
    invoke_signed(&ix, &infos, signer_seeds)?;
    Ok(())
}

// =====================================================================
// (ii) LP-lock collect_cp_fees — 18 inner metas, proven order. data = disc ++ 0u64.
//
//   0  authority (lock PDA)        (ro)
//   1  fee_nft_owner               (signer, ro)   <- forwarded signer
//   2  fee_nft_account             (ro)
//   3  locked_liquidity            (w)
//   4  cpmm_program                (ro)
//   5  cp_authority                (ro)
//   6  pool_state                  (w)
//   7  lp_mint                     (w)
//   8  recipient_token_0           (w)
//   9  recipient_token_1           (w)
//   10 token_0_vault               (w)
//   11 token_1_vault               (w)
//   12 vault_0_mint                (ro)
//   13 vault_1_mint                (ro)
//   14 locked_lp_vault             (w)
//   15 token_program               (ro)
//   16 token_program_2022          (ro)
//   17 memo_program                (ro)
//
// The writability flags here mirror the proven `LK` table in the driver. The
// `metaorder` order is asserted by construction (named, hard-coded).
// =====================================================================
#[allow(clippy::too_many_arguments)]
pub fn collect_cp_fees_cpi<'info>(
    lock_program: &AccountInfo<'info>,
    authority: &AccountInfo<'info>,
    fee_nft_owner: &AccountInfo<'info>,
    fee_nft_account: &AccountInfo<'info>,
    locked_liquidity: &AccountInfo<'info>,
    cpmm_program: &AccountInfo<'info>,
    cp_authority: &AccountInfo<'info>,
    pool_state: &AccountInfo<'info>,
    lp_mint: &AccountInfo<'info>,
    recipient_token_0: &AccountInfo<'info>,
    recipient_token_1: &AccountInfo<'info>,
    token_0_vault: &AccountInfo<'info>,
    token_1_vault: &AccountInfo<'info>,
    vault_0_mint: &AccountInfo<'info>,
    vault_1_mint: &AccountInfo<'info>,
    locked_lp_vault: &AccountInfo<'info>,
    token_program: &AccountInfo<'info>,
    token_program_2022: &AccountInfo<'info>,
    memo_program: &AccountInfo<'info>,
    signer_seeds: &[&[&[u8]]],
) -> Result<()> {
    let accounts = vec![
        AccountMeta::new_readonly(*authority.key, false),      // 0
        AccountMeta::new_readonly(*fee_nft_owner.key, true),   // 1 forwarded signer
        AccountMeta::new_readonly(*fee_nft_account.key, false), // 2
        AccountMeta::new(*locked_liquidity.key, false),        // 3
        AccountMeta::new_readonly(*cpmm_program.key, false),   // 4
        AccountMeta::new_readonly(*cp_authority.key, false),   // 5
        AccountMeta::new(*pool_state.key, false),              // 6
        AccountMeta::new(*lp_mint.key, false),                 // 7
        AccountMeta::new(*recipient_token_0.key, false),       // 8
        AccountMeta::new(*recipient_token_1.key, false),       // 9
        AccountMeta::new(*token_0_vault.key, false),           // 10
        AccountMeta::new(*token_1_vault.key, false),           // 11
        AccountMeta::new_readonly(*vault_0_mint.key, false),   // 12
        AccountMeta::new_readonly(*vault_1_mint.key, false),   // 13
        AccountMeta::new(*locked_lp_vault.key, false),         // 14
        AccountMeta::new_readonly(*token_program.key, false),  // 15
        AccountMeta::new_readonly(*token_program_2022.key, false), // 16
        AccountMeta::new_readonly(*memo_program.key, false),   // 17
    ];
    // data = discriminator ++ u64(0)  (the proven wire from the driver).
    let mut data = COLLECT_CP_FEES_DISC.to_vec();
    data.extend_from_slice(&0u64.to_le_bytes());
    let ix = Instruction {
        program_id: *lock_program.key,
        accounts,
        data,
    };
    let infos = [
        authority.clone(),
        fee_nft_owner.clone(),
        fee_nft_account.clone(),
        locked_liquidity.clone(),
        cpmm_program.clone(),
        cp_authority.clone(),
        pool_state.clone(),
        lp_mint.clone(),
        recipient_token_0.clone(),
        recipient_token_1.clone(),
        token_0_vault.clone(),
        token_1_vault.clone(),
        vault_0_mint.clone(),
        vault_1_mint.clone(),
        locked_lp_vault.clone(),
        token_program.clone(),
        token_program_2022.clone(),
        memo_program.clone(),
        lock_program.clone(),
    ];
    invoke_signed(&ix, &infos, signer_seeds)?;
    Ok(())
}

// =====================================================================
// (iii) CPMM collect_creator_fee — 15 inner metas, proven order.
//
//   0  creator        (signer, w)   <- forwarded signer
//   1  authority       (ro)
//   2  pool_state      (w)
//   3  amm_config      (ro)
//   4  token_0_vault   (w)
//   5  token_1_vault   (w)
//   6  vault_0_mint    (ro)
//   7  vault_1_mint    (ro)
//   8  creator_token_0 (w)
//   9  creator_token_1 (w)
//   10 token_0_program (ro)
//   11 token_1_program (ro)
//   12 associated_token_program (ro)
//   13 system_program  (ro)
//   14 creator_fee_share (ro, nonsigner; mandatory even if absent)
// =====================================================================
#[allow(clippy::too_many_arguments)]
pub fn collect_creator_fee_cpi<'info>(
    cpmm_program: &AccountInfo<'info>,
    creator: &AccountInfo<'info>,
    authority: &AccountInfo<'info>,
    pool_state: &AccountInfo<'info>,
    amm_config: &AccountInfo<'info>,
    token_0_vault: &AccountInfo<'info>,
    token_1_vault: &AccountInfo<'info>,
    vault_0_mint: &AccountInfo<'info>,
    vault_1_mint: &AccountInfo<'info>,
    creator_token_0: &AccountInfo<'info>,
    creator_token_1: &AccountInfo<'info>,
    token_0_program: &AccountInfo<'info>,
    token_1_program: &AccountInfo<'info>,
    associated_token_program: &AccountInfo<'info>,
    system_program: &AccountInfo<'info>,
    creator_fee_share: &AccountInfo<'info>,
    signer_seeds: &[&[&[u8]]],
) -> Result<()> {
    let accounts = build_creator_fee_metas(
        creator,
        authority,
        pool_state,
        amm_config,
        token_0_vault,
        token_1_vault,
        vault_0_mint,
        vault_1_mint,
        creator_token_0,
        creator_token_1,
        token_0_program,
        token_1_program,
        associated_token_program,
        system_program,
        creator_fee_share,
        /* swap_adjacent = */ false,
    );
    let ix = Instruction {
        program_id: *cpmm_program.key,
        accounts,
        data: COLLECT_CREATOR_FEE_DISC.to_vec(),
    };
    let infos = [
        creator.clone(),
        authority.clone(),
        pool_state.clone(),
        amm_config.clone(),
        token_0_vault.clone(),
        token_1_vault.clone(),
        vault_0_mint.clone(),
        vault_1_mint.clone(),
        creator_token_0.clone(),
        creator_token_1.clone(),
        token_0_program.clone(),
        token_1_program.clone(),
        associated_token_program.clone(),
        system_program.clone(),
        creator_fee_share.clone(),
        cpmm_program.clone(),
    ];
    invoke_signed(&ix, &infos, signer_seeds)?;
    Ok(())
}

/// Build the 15 `collect_creator_fee` metas. When `swap_adjacent` is true, the
/// two vault metas (4 token_0_vault / 5 token_1_vault) are intentionally
/// swapped — the H6 meta-order detector relies on this to prove that a WRONG
/// inner meta order is REJECTED by the CPMM, not silently accepted. This must
/// NEVER be "fixed" to green by reordering; a green permuted call would mean the
/// CPI is order-insensitive, which is the bug the detector guards against.
#[allow(clippy::too_many_arguments)]
fn build_creator_fee_metas(
    creator: &AccountInfo,
    authority: &AccountInfo,
    pool_state: &AccountInfo,
    amm_config: &AccountInfo,
    token_0_vault: &AccountInfo,
    token_1_vault: &AccountInfo,
    vault_0_mint: &AccountInfo,
    vault_1_mint: &AccountInfo,
    creator_token_0: &AccountInfo,
    creator_token_1: &AccountInfo,
    token_0_program: &AccountInfo,
    token_1_program: &AccountInfo,
    associated_token_program: &AccountInfo,
    system_program: &AccountInfo,
    creator_fee_share: &AccountInfo,
    swap_adjacent: bool,
) -> Vec<AccountMeta> {
    // The two vault slots, swapped only for the H6 detector.
    let (slot4, slot5) = if swap_adjacent {
        (
            AccountMeta::new(*token_1_vault.key, false),
            AccountMeta::new(*token_0_vault.key, false),
        )
    } else {
        (
            AccountMeta::new(*token_0_vault.key, false),
            AccountMeta::new(*token_1_vault.key, false),
        )
    };
    vec![
        AccountMeta::new(*creator.key, true), // 0 forwarded signer
        AccountMeta::new_readonly(*authority.key, false), // 1
        AccountMeta::new(*pool_state.key, false), // 2
        AccountMeta::new_readonly(*amm_config.key, false), // 3
        slot4,                                // 4 token_0_vault (or swapped)
        slot5,                                // 5 token_1_vault (or swapped)
        AccountMeta::new_readonly(*vault_0_mint.key, false), // 6
        AccountMeta::new_readonly(*vault_1_mint.key, false), // 7
        AccountMeta::new(*creator_token_0.key, false), // 8
        AccountMeta::new(*creator_token_1.key, false), // 9
        AccountMeta::new_readonly(*token_0_program.key, false), // 10
        AccountMeta::new_readonly(*token_1_program.key, false), // 11
        AccountMeta::new_readonly(*associated_token_program.key, false), // 12
        AccountMeta::new_readonly(*system_program.key, false), // 13
        AccountMeta::new_readonly(*creator_fee_share.key, false), // 14
    ]
}

/// H6 meta-order detector variant of [`collect_creator_fee_cpi`]: identical in
/// every way EXCEPT the two adjacent vault metas (4/5) are swapped before
/// `invoke_signed`. Used ONLY by the cfg-gated `reprove_collect_creator_fee_metaorder`
/// test instruction. A correct CPMM MUST reject the permuted order; if this ever
/// produced the expected positive delta, the order would not matter and the
/// detector would have found a real bug. Compiled only under the reproof-gate
/// feature (it has no production use).
#[cfg(feature = "reproof-gate")]
#[allow(clippy::too_many_arguments)]
pub fn collect_creator_fee_cpi_metaorder<'info>(
    cpmm_program: &AccountInfo<'info>,
    creator: &AccountInfo<'info>,
    authority: &AccountInfo<'info>,
    pool_state: &AccountInfo<'info>,
    amm_config: &AccountInfo<'info>,
    token_0_vault: &AccountInfo<'info>,
    token_1_vault: &AccountInfo<'info>,
    vault_0_mint: &AccountInfo<'info>,
    vault_1_mint: &AccountInfo<'info>,
    creator_token_0: &AccountInfo<'info>,
    creator_token_1: &AccountInfo<'info>,
    token_0_program: &AccountInfo<'info>,
    token_1_program: &AccountInfo<'info>,
    associated_token_program: &AccountInfo<'info>,
    system_program: &AccountInfo<'info>,
    creator_fee_share: &AccountInfo<'info>,
    signer_seeds: &[&[&[u8]]],
) -> Result<()> {
    let accounts = build_creator_fee_metas(
        creator,
        authority,
        pool_state,
        amm_config,
        token_0_vault,
        token_1_vault,
        vault_0_mint,
        vault_1_mint,
        creator_token_0,
        creator_token_1,
        token_0_program,
        token_1_program,
        associated_token_program,
        system_program,
        creator_fee_share,
        /* swap_adjacent = */ true, // INTENTIONAL — H6 detector. Do NOT "fix".
    );
    let ix = Instruction {
        program_id: *cpmm_program.key,
        accounts,
        data: COLLECT_CREATOR_FEE_DISC.to_vec(),
    };
    let infos = [
        creator.clone(),
        authority.clone(),
        pool_state.clone(),
        amm_config.clone(),
        token_0_vault.clone(),
        token_1_vault.clone(),
        vault_0_mint.clone(),
        vault_1_mint.clone(),
        creator_token_0.clone(),
        creator_token_1.clone(),
        token_0_program.clone(),
        token_1_program.clone(),
        associated_token_program.clone(),
        system_program.clone(),
        creator_fee_share.clone(),
        cpmm_program.clone(),
    ];
    invoke_signed(&ix, &infos, signer_seeds)?;
    Ok(())
}

// =====================================================================
// SPL-Token CloseAccount — unwrap a WSOL ATA to native SOL.
//
//   0 account_to_close (w)            <- the WSOL ATA being closed
//   1 destination      (w)            <- custody PDA; receives ALL lamports
//   2 authority        (signer, ro)   <- the WSOL ATA owner = Router PDA
//
// data = single byte 0x09 (TokenInstruction::CloseAccount), no trailing bytes.
// Native (WSOL) accounts may be closed with a non-zero balance; the destination
// receives the wrapped amount PLUS the rent-exempt reserve. The Router PDA is the
// account owner and signs via invoke_signed with [b"router", &[bump]].
// =====================================================================
/// LaunchLab `claim_platform_fee_from_vault` discriminator (mechanic iv).
/// Verified 2026-07-03 against BOTH the published IDL
/// (raydium-io/raydium-idl raydium_launchpad.json) and the SDK builder
/// (raydium-sdk-V2 instrument.ts) — see the [ref] spike findings doc.
pub const CLAIM_PLATFORM_FEE_FROM_VAULT_DISC: [u8; 8] = [117, 241, 198, 168, 248, 218, 80, 29];

// =====================================================================
// (iv) LaunchLab claim_platform_fee_from_vault — 9 inner metas, proven order.
//
//   0 platform_fee_wallet (signer, w)   <- forwarded signer
//   1 fee_vault_authority       (ro)    PDA [b"platform_fee_vault_auth_seed"]
//   2 platform_config           (ro)
//   3 platform_fee_vault        (w)     PDA [b"platform_fee_vault_seed", platform_config, quote_mint]
//   4 recipient_token_account   (w)     ata(platform_fee_wallet, quote_mint)
//   5 quote_mint                (ro)
//   6 token_program             (ro)
//   7 system_program            (ro)
//   8 associated_token_program  (ro)
// =====================================================================
#[allow(clippy::too_many_arguments)]
pub fn claim_platform_fee_from_vault_cpi<'info>(
    launchlab_program: &AccountInfo<'info>,
    platform_fee_wallet: &AccountInfo<'info>,
    fee_vault_authority: &AccountInfo<'info>,
    platform_config: &AccountInfo<'info>,
    platform_fee_vault: &AccountInfo<'info>,
    recipient_token_account: &AccountInfo<'info>,
    quote_mint: &AccountInfo<'info>,
    token_program: &AccountInfo<'info>,
    system_program: &AccountInfo<'info>,
    associated_token_program: &AccountInfo<'info>,
    signer_seeds: &[&[&[u8]]],
) -> Result<()> {
    let accounts = vec![
        AccountMeta::new(*platform_fee_wallet.key, true), // 0 forwarded signer
        AccountMeta::new_readonly(*fee_vault_authority.key, false), // 1
        AccountMeta::new_readonly(*platform_config.key, false), // 2
        AccountMeta::new(*platform_fee_vault.key, false), // 3
        AccountMeta::new(*recipient_token_account.key, false), // 4
        AccountMeta::new_readonly(*quote_mint.key, false), // 5
        AccountMeta::new_readonly(*token_program.key, false), // 6
        AccountMeta::new_readonly(*system_program.key, false), // 7
        AccountMeta::new_readonly(*associated_token_program.key, false), // 8
    ];
    let ix = Instruction {
        program_id: *launchlab_program.key,
        accounts,
        data: CLAIM_PLATFORM_FEE_FROM_VAULT_DISC.to_vec(),
    };
    let infos = [
        platform_fee_wallet.clone(),
        fee_vault_authority.clone(),
        platform_config.clone(),
        platform_fee_vault.clone(),
        recipient_token_account.clone(),
        quote_mint.clone(),
        token_program.clone(),
        system_program.clone(),
        associated_token_program.clone(),
        launchlab_program.clone(),
    ];
    invoke_signed(&ix, &infos, signer_seeds)?;
    Ok(())
}

pub fn close_token_account_cpi<'info>(
    token_program: &AccountInfo<'info>,
    account_to_close: &AccountInfo<'info>,
    destination: &AccountInfo<'info>,
    authority: &AccountInfo<'info>,
    signer_seeds: &[&[&[u8]]],
) -> Result<()> {
    let accounts = vec![
        AccountMeta::new(*account_to_close.key, false), // 0 (w)
        AccountMeta::new(*destination.key, false),      // 1 (w)
        AccountMeta::new_readonly(*authority.key, true), // 2 owner/authority signer
    ];
    let ix = Instruction {
        program_id: *token_program.key,
        accounts,
        data: vec![9u8], // TokenInstruction::CloseAccount
    };
    let infos = [
        account_to_close.clone(),
        destination.clone(),
        authority.clone(),
        token_program.clone(),
    ];
    invoke_signed(&ix, &infos, signer_seeds)?;
    Ok(())
}
