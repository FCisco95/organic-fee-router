//! Coin treasury Phase 1 (fee-router v2): constants, the new-coin split and the
//! shared helpers. The frozen contract is
//! `an internal file`; the spec is
//! `an internal file`.
//!
//! Old coins (MYCEL, OTL, OLT3, OLT4) never reach this module: their route stays
//! in `lib.rs` with its own seeds (`custody`, `settle`, ...) and constants.

use anchor_lang::prelude::*;

use crate::error::FeeRouterError;

// ---- PDA seeds (interface [ref]) ----

/// `CoinRules` PDA seed (`[b"rules", mint]`).
pub const RULES_SEED: &[u8] = b"rules";
/// Coin treasury PDA seed (`[b"coin_treasury", mint]`). System-owned, zero data.
/// NO Phase 1 instruction signs with this seed (a source test enforces it): money
/// can only leave the coin treasury through a future upgrade.
pub const COIN_TREASURY_SEED: &[u8] = b"coin_treasury";
/// Contributor pot PDA seed (`[b"contributor_pot", mint]`).
pub const CONTRIBUTOR_POT_SEED: &[u8] = b"contributor_pot";
/// Creator pending PDA seed (`[b"creator_pending", mint]`).
pub const CREATOR_PENDING_SEED: &[u8] = b"creator_pending";
/// Round custody PDA seed (`[b"round", mint]`): 0 lamports between instructions.
pub const ROUND_SEED: &[u8] = b"round";
/// Platform round custody PDA seed (`[b"platform_round"]`).
pub const PLATFORM_ROUND_SEED: &[u8] = b"platform_round";
/// `PlatformRound` state PDA seed (`[b"platform_round_state"]`).
pub const PLATFORM_ROUND_STATE_SEED: &[u8] = b"platform_round_state";

/// The LaunchLab fee-box seed prefix. Since Raydium's 2026-12-21 upgrade the box is
/// `PDA([b"platform_fee_vault_seed", platform_config, quote_mint])` under LaunchLab;
/// the legacy box without the prefix is refused by LaunchLab and here (6022).
pub const PLATFORM_FEE_VAULT_SEED_PREFIX: &[u8] = b"platform_fee_vault_seed";

/// SPL native mint (WSOL). Every new coin is SOL-quoted.
pub const NATIVE_MINT: Pubkey = pubkey!("So11111111111111111111111111111111111111112");
/// Hyphae program id. Must equal `addresses.hyphaeProgram` in
/// `an internal file` (unit test `canonical_hyphae_program_id`).
pub const HYPHAE_PROGRAM_ID: Pubkey = pubkey!("EAz8WkyUbGqr3ewSLpk94GWEoiWsvMENE5zV7Tvh4d6E");

// ---- Hyphae `Community` layout (lane B, commit 439250498; Hyphae state.rs:6-16) ----

/// Anchor account discriminator of Hyphae's `Community` (sha256("account:Community")[0..8]).
pub const HYPHAE_COMMUNITY_DISC: [u8; 8] = [0xc0, 0x49, 0xd3, 0x9e, 0xb2, 0x51, 0x13, 0x70];
/// `Community.mint` byte range (data includes the discriminator).
pub const HYPHAE_COMMUNITY_MINT_OFF: core::ops::Range<usize> = 8..40;
/// `Community.admin` byte range.
pub const HYPHAE_COMMUNITY_ADMIN_OFF: core::ops::Range<usize> = 40..72;
/// `Community` account size (8 + INIT_SPACE).
pub const HYPHAE_COMMUNITY_LEN: usize = 114;
/// Hyphae vault seed (`[b"vault", community]` under Hyphae).
pub const HYPHAE_VAULT_SEED: &[u8] = b"vault";

// ---- Split and thresholds (interface [ref]) ----

/// Organic share of a new coin's round, FLOOR leg. Locked: written only at creation.
pub const V2_ORGANIC_BPS: u16 = 2_000;
/// Creator share, FLOOR leg. Locked: written only at creation.
pub const V2_CREATOR_BPS: u16 = 2_500;
/// Contributor share, CEIL leg (contributors are never under-paid by rounding).
pub const V2_CONTRIBUTOR_BPS: u16 = 4_000;
/// Coin treasury share: takes the remainder, so the sum is exact.
pub const V2_TREASURY_BPS: u16 = 1_500;
/// The forward share of a claimed fee box (floor), same 25% as [ref].
pub const V2_FORWARD_BPS: u16 = 2_500;
/// How long a coin has to graduate before its contributor pot is Organic's ([ref]; the
/// same 30 days as [ref]'s close). Counted from `CoinRules.created_unix`.
pub const GRADUATION_WINDOW_SECS: i64 = 30 * 24 * 60 * 60;
/// `pay_creator` pays nothing below this (0.001 SOL).
pub const CREATOR_DUST: u64 = 1_000_000;

const BPS_DEN: u128 = 10_000;

/// The lamport-exact four-way split of one round (or one forward credit).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitV2 {
    pub organic: u64,
    pub creator: u64,
    pub contributors: u64,
    pub treasury: u64,
}

/// Split `amount` by the rules card's bps: Organic FLOOR, contributors CEIL,
/// creator FLOOR, coin treasury takes the remainder (spec 4.2 step 6). All products
/// are u128, so nothing overflows; a remainder underflow (only possible with bps
/// that sum past 10000) is `SumMismatch`.
pub fn split_v2(
    amount: u64,
    organic_bps: u16,
    creator_bps: u16,
    contributor_bps: u16,
) -> Result<SplitV2> {
    let v = amount as u128;
    let organic = v * organic_bps as u128 / BPS_DEN;
    let contributors = (v * contributor_bps as u128 + (BPS_DEN - 1)) / BPS_DEN;
    let creator = v * creator_bps as u128 / BPS_DEN;
    let treasury = v
        .checked_sub(organic + contributors + creator)
        .ok_or(FeeRouterError::SumMismatch)?;
    require!(
        organic + contributors + creator + treasury == v,
        FeeRouterError::SumMismatch
    );
    Ok(SplitV2 {
        organic: organic as u64,
        creator: creator as u64,
        contributors: contributors as u64,
        treasury: treasury as u64,
    })
}

/// The creator's share of one round, divided by the creator's own promise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CreatorSplit {
    pub keep: u64,
    pub contributors: u64,
    pub community: u64,
}

/// A promise is two gifts in whole per cent; the creator keeps what is left of 100.
/// Added as u16, so two bytes can never wrap to a small sum.
pub fn require_valid_pledge(contributor_pct: u8, community_pct: u8) -> Result<()> {
    require!(
        contributor_pct as u16 + community_pct as u16 <= 100,
        FeeRouterError::InvalidPledge
    );
    Ok(())
}

/// Divide the creator's share by the card's promise: both gifts FLOOR, the creator keeps the
/// remainder, so the sum is exact. Two zeros are no gift: the creator keeps all.
/// Per cent numbers past 100 underflow the remainder: `SumMismatch`.
pub fn split_creator(share: u64, contributor_pct: u8, community_pct: u8) -> Result<CreatorSplit> {
    let v = share as u128;
    let contributors = v * contributor_pct as u128 / 100;
    let community = v * community_pct as u128 / 100;
    let keep = v
        .checked_sub(contributors + community)
        .ok_or(FeeRouterError::SumMismatch)?;
    Ok(CreatorSplit {
        keep: keep as u64,
        contributors: contributors as u64,
        community: community as u64,
    })
}

/// The forward budget of a platform round: floor(claimed × 25%).
pub fn forward_budget(claimed: u64) -> u64 {
    (claimed as u128 * V2_FORWARD_BPS as u128 / BPS_DEN) as u64
}

/// How much a payout may take from `balance` and still leave `floor` behind.
pub fn above_floor(balance: u64, floor: u64) -> u64 {
    balance.saturating_sub(floor)
}

/// Lamports needed to bring `balance` up to `floor` (0 when already there).
pub fn top_up_needed(balance: u64, floor: u64) -> u64 {
    floor.saturating_sub(balance)
}

/// What the Organic treasury takes in a collect: its split share plus the
/// unattributed SOL. An overflow refuses with `SumMismatch`, never wraps.
pub fn organic_leg(organic: u64, unattributed: u64) -> Result<u64> {
    organic.checked_add(unattributed).ok_or_else(|| FeeRouterError::SumMismatch.into())
}

/// Running total of rent top-ups for the log line. An overflow refuses with
/// `SumMismatch`, never wraps.
pub fn add_funded(funded: u64, step: u64) -> Result<u64> {
    funded.checked_add(step).ok_or_else(|| FeeRouterError::SumMismatch.into())
}

// =====================================================================
// Shared helpers
// =====================================================================

use crate::state::{CoinRegistry, CoinRules, PlatformRound, RouterConfig};
use crate::{
    cpi, ASSOCIATED_TOKEN_PROGRAM_ID, CPMM_PROGRAM_ID, LAUNCHLAB_PROGRAM_ID,
    PLATFORM_FEE_VAULT_AUTH_SEED, ROUTER_CONFIG_SEED, ROUTER_SEED, TOKEN_PROGRAM_ID,
};

/// SPL token account `mint` / `amount` and the account size.
const SPL_MINT: core::ops::Range<usize> = 0..32;
const SPL_AMOUNT: core::ops::Range<usize> = 64..72;
const SPL_ACCOUNT_LEN: usize = 165;
/// CPMM PoolState byte ranges (data includes the discriminator); same proven
/// offsets as `claim_and_route` in lib.rs.
const POOL_AMM_CONFIG: core::ops::Range<usize> = 8..40;
const POOL_CREATOR: core::ops::Range<usize> = 40..72;
/// CPMM PoolState `token_0_mint` / `token_1_mint`, read off the dumped mainnet pool
/// (an internal file…): each equals the `mint` field of the vault the
/// pool names at @72 / @104.
const POOL_TOKEN_0_MINT: core::ops::Range<usize> = 168..200;
const POOL_TOKEN_1_MINT: core::ops::Range<usize> = 200..232;
const POOL_CREATOR_FEES_0: core::ops::Range<usize> = 397..405;
const POOL_CREATOR_FEES_1: core::ops::Range<usize> = 405..413;
/// LaunchLab PlatformConfig.platform_fee_wallet byte range.
const PLATFORM_FEE_WALLET: core::ops::Range<usize> = 16..48;

/// LaunchLab curve PoolState: PDA `[b"pool", base_mint, quote_mint]` under LaunchLab.
/// `status` @17: 0 trading, 1 full and waiting to move, 2 graduated; `migrate_type` @20:
/// 0 the old AMM, 1 the CPMM; `base_mint` @205 as in lib.rs. Read off real mainnet pools made
/// after Raydium's change of 2026-12-21 (an internal file*.json).
pub const LAB_POOL_SEED: &[u8] = b"pool";
const LAB_POOL_STATUS: usize = 17;
const LAB_POOL_MIGRATE_TYPE: usize = 20;
const LAB_POOL_BASE_MINT: core::ops::Range<usize> = 205..237;
/// Tokens for sale and tokens sold on the curve; SOL it raised and the SOL target.
const LAB_POOL_FOR_SALE: core::ops::Range<usize> = 29..37;
const LAB_POOL_SOLD: core::ops::Range<usize> = 53..61;
const LAB_POOL_RAISED: core::ops::Range<usize> = 61..69;
const LAB_POOL_TARGET: core::ops::Range<usize> = 69..77;
const LAB_STATUS_TRADING: u8 = 0;
const LAB_MIGRATE_CPMM: u8 = 1;

/// The 0-byte rent floor, read live from the Rent sysvar (never a constant).
pub fn rent_floor() -> Result<u64> {
    Ok(Rent::get()?.minimum_balance(0))
}

/// Every value-moving instruction refuses while `paused == 1` (6030).
pub fn require_running(cfg: &RouterConfig) -> Result<()> {
    require!(cfg.paused == 0, FeeRouterError::Paused);
    Ok(())
}

fn u64_at(data: &[u8], r: core::ops::Range<usize>) -> u64 {
    u64::from_le_bytes(data[r].try_into().expect("8-byte slice"))
}

/// An SPL token account's amount; 0 when the account is absent or not a token account.
fn spl_amount(ai: &AccountInfo) -> u64 {
    if *ai.owner != TOKEN_PROGRAM_ID {
        return 0;
    }
    match ai.try_borrow_data() {
        Ok(d) if d.len() >= SPL_ACCOUNT_LEN => u64_at(&d, SPL_AMOUNT),
        _ => 0,
    }
}

/// True when `ai` is a live SPL token account (owned by Token, full size).
fn spl_exists(ai: &AccountInfo) -> bool {
    *ai.owner == TOKEN_PROGRAM_ID && ai.data_len() >= SPL_ACCOUNT_LEN
}

fn spl_mint(ai: &AccountInfo) -> Option<Pubkey> {
    let d = ai.try_borrow_data().ok()?;
    if d.len() < SPL_MINT.end {
        return None;
    }
    Some(Pubkey::new_from_array(d[SPL_MINT].try_into().unwrap()))
}

/// `round` must be `cursor + 1` (checked), else 6006: a round number is never
/// repeated or skipped.
pub fn require_next_round(round: u64, cursor: u64) -> Result<()> {
    let next = cursor.checked_add(1).ok_or(error!(FeeRouterError::CursorRegression))?;
    require!(round == next, FeeRouterError::CursorRegression);
    Ok(())
}

/// A CPMM pool's (SOL-side mint, other-side mint) for `sol_leg_index` (0 or 1).
/// The caller has checked the data is at least `POOL_CREATOR_FEES_1.end` long.
pub fn pool_mints(pool_data: &[u8], sol_leg_index: u8) -> (Pubkey, Pubkey) {
    let m0 = Pubkey::new_from_array(pool_data[POOL_TOKEN_0_MINT].try_into().unwrap());
    let m1 = Pubkey::new_from_array(pool_data[POOL_TOKEN_1_MINT].try_into().unwrap());
    if sol_leg_index == 0 {
        (m0, m1)
    } else {
        (m1, m0)
    }
}

/// The Router PDA's associated token account for `mint`.
fn router_ata(router: &Pubkey, mint: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(
        &[router.as_ref(), TOKEN_PROGRAM_ID.as_ref(), mint.as_ref()],
        &ASSOCIATED_TOKEN_PROGRAM_ID,
    )
    .0
}

/// System transfer signed by a program PDA (`signer` = its seeds). A zero amount
/// is skipped.
fn pda_pay<'info>(
    system_program: Pubkey,
    from: AccountInfo<'info>,
    to: AccountInfo<'info>,
    signer: &[&[&[u8]]],
    amount: u64,
) -> Result<()> {
    if amount == 0 {
        return Ok(());
    }
    anchor_lang::system_program::transfer(
        CpiContext::new(system_program, anchor_lang::system_program::Transfer { from, to })
            .with_signer(signer),
        amount,
    )
}

/// Top a home up to the rent floor from a signing payer. Returns what it added.
fn top_up<'info>(
    system_program: Pubkey,
    payer: AccountInfo<'info>,
    home: AccountInfo<'info>,
    floor: u64,
) -> Result<u64> {
    let need = top_up_needed(home.lamports(), floor);
    if need > 0 {
        anchor_lang::system_program::transfer(
            CpiContext::new(system_program, anchor_lang::system_program::Transfer { from: payer, to: home }),
            need,
        )?;
    }
    Ok(need)
}

fn now_unix() -> Result<i64> {
    Ok(Clock::get()?.unix_timestamp)
}

// =====================================================================
// register_coin_v2 (transaction A) and open_coin_accounts
// =====================================================================

/// Accounts for `register_coin_v2`. FIELD ORDER IS THE ABI (interface [ref]).
#[derive(Accounts)]
pub struct RegisterCoinV2<'info> {
    #[account(
        init,
        payer = authority,
        space = 8 + CoinRegistry::LEN,
        seeds = [b"coin", coin_mint.key().as_ref()],
        bump
    )]
    pub registry: Box<Account<'info, CoinRegistry>>,
    #[account(
        init,
        payer = authority,
        space = 8 + CoinRules::LEN,
        seeds = [RULES_SEED, coin_mint.key().as_ref()],
        bump
    )]
    pub coin_rules: Box<Account<'info, CoinRules>>,
    /// The allowlisted registrar: pays every rent and becomes `registry.authority`.
    #[account(mut)]
    pub authority: Signer<'info>,
    /// The launch wallet that signs transaction A: becomes `creator_wallet`.
    pub creator: Signer<'info>,
    /// CHECK: recorded only; it is the PDA seed of the registry and rules card.
    pub coin_mint: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
    #[account(
        seeds = [ROUTER_CONFIG_SEED],
        bump = router_config.bump,
        constraint = router_config.registrar == authority.key()
            @ FeeRouterError::RegistrarNotAllowlisted,
    )]
    pub router_config: Box<Account<'info, RouterConfig>>,
    /// Optional (pass the program id to omit): the address is checked against the
    /// derivation in the handler, then topped up to the rent floor.
    #[account(mut)]
    pub coin_treasury: Option<SystemAccount<'info>>,
    #[account(mut)]
    pub contributor_pot: Option<SystemAccount<'info>>,
    #[account(mut)]
    pub creator_pending: Option<SystemAccount<'info>>,
}

pub fn handle_register_coin_v2(
    ctx: Context<RegisterCoinV2>,
    pool_state: Pubkey,
    platform_config: Pubkey,
    sol_leg_index: u8,
    pledge_contributor_pct: u8,
    pledge_community_pct: u8,
) -> Result<()> {
    require!(
        sol_leg_index == 0 || sol_leg_index == 1,
        FeeRouterError::UnsupportedConfig
    );
    require_valid_pledge(pledge_contributor_pct, pledge_community_pct)?;
    require_running(&ctx.accounts.router_config)?;
    let organic = ctx.accounts.router_config.organic_wallet;
    require_keys_neq!(organic, Pubkey::default(), FeeRouterError::OrganicWalletNotSet);

    let mint = ctx.accounts.coin_mint.key();
    let creator = ctx.accounts.creator.key();
    let (router_pda, _) = Pubkey::find_program_address(&[ROUTER_SEED], &crate::ID);
    let (treasury_pda, t_bump) = Pubkey::find_program_address(&[COIN_TREASURY_SEED, mint.as_ref()], &crate::ID);
    let (pot_pda, p_bump) = Pubkey::find_program_address(&[CONTRIBUTOR_POT_SEED, mint.as_ref()], &crate::ID);
    let (pending_pda, c_bump) = Pubkey::find_program_address(&[CREATOR_PENDING_SEED, mint.as_ref()], &crate::ID);

    let registry = &mut ctx.accounts.registry;
    registry.authority = ctx.accounts.authority.key();
    registry.router_pda = router_pda;
    registry.coin_mint = mint;
    registry.pool_state = pool_state;
    registry.platform_config = platform_config;
    registry.project_mint = mint;
    registry.quote_mint = NATIVE_MINT;
    registry.sol_leg_index = sol_leg_index;
    registry.token_leg_mode = 0;
    registry.token_leg_dest = Pubkey::default();
    registry.treasury = organic;
    registry.disburse_epoch = 0;
    registry.epoch_disbursed = 0;
    registry.last_claim_nonce = 0;
    registry.route_cursor = 0;
    registry.initialized = true;
    registry.bump = ctx.bumps.registry;

    let rules = &mut ctx.accounts.coin_rules;
    rules.version = CoinRules::VERSION;
    rules.bump = ctx.bumps.coin_rules;
    rules.treasury_bump = t_bump;
    rules.pot_bump = p_bump;
    rules.pending_bump = c_bump;
    rules.coin_mint = mint;
    rules.creator_wallet = creator;
    rules.contributor_vault = Pubkey::default();
    rules.organic_bps = V2_ORGANIC_BPS;
    rules.creator_bps = V2_CREATOR_BPS;
    rules.contributor_bps = V2_CONTRIBUTOR_BPS;
    rules.treasury_bps = V2_TREASURY_BPS;
    rules.round_cursor = 0;
    rules.created_unix = now_unix()?;
    rules.last_round_unix = 0;
    rules.to_organic = 0;
    rules.to_creator_pending = 0;
    rules.paid_to_creator = 0;
    rules.to_treasury = 0;
    rules.to_contributor_pot = 0;
    rules.paid_to_contributors = 0;
    rules.unattributed_to_organic = 0;
    rules.last_forward_round = 0;
    rules.pot_to_organic = 0;
    rules.pledge_contributor_pct = pledge_contributor_pct;
    rules.pledge_community_pct = pledge_community_pct;
    rules.creator_to_pot = 0;
    rules.creator_to_treasury = 0;
    rules.reserved = [0u8; 350];

    let floor = rent_floor()?;
    let sys = ctx.accounts.system_program.key();
    let payer = ctx.accounts.authority.to_account_info();
    let mut funded: u64 = 0;
    for (home, expected) in [
        (&ctx.accounts.coin_treasury, treasury_pda),
        (&ctx.accounts.contributor_pot, pot_pda),
        (&ctx.accounts.creator_pending, pending_pda),
    ] {
        if let Some(home) = home {
            require_keys_eq!(home.key(), expected, anchor_lang::error::ErrorCode::ConstraintSeeds);
            funded = add_funded(funded, top_up(sys, payer.clone(), home.to_account_info(), floor)?)?;
        }
    }

    msg!(
        "fee_router: register_coin_v2 mint={} creator={} organic={} funded={}",
        mint,
        creator,
        organic,
        funded
    );
    Ok(())
}

/// Accounts for `open_coin_accounts` (anyone). FIELD ORDER IS THE ABI.
#[derive(Accounts)]
pub struct OpenCoinAccounts<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(seeds = [RULES_SEED, coin_rules.coin_mint.as_ref()], bump = coin_rules.bump)]
    pub coin_rules: Box<Account<'info, CoinRules>>,
    #[account(mut, seeds = [COIN_TREASURY_SEED, coin_rules.coin_mint.as_ref()], bump = coin_rules.treasury_bump)]
    pub coin_treasury: SystemAccount<'info>,
    #[account(mut, seeds = [CONTRIBUTOR_POT_SEED, coin_rules.coin_mint.as_ref()], bump = coin_rules.pot_bump)]
    pub contributor_pot: SystemAccount<'info>,
    #[account(mut, seeds = [CREATOR_PENDING_SEED, coin_rules.coin_mint.as_ref()], bump = coin_rules.pending_bump)]
    pub creator_pending: SystemAccount<'info>,
    pub system_program: Program<'info, System>,
}

pub fn handle_open_coin_accounts(ctx: Context<OpenCoinAccounts>) -> Result<()> {
    let floor = rent_floor()?;
    let a = &ctx.accounts;
    let sys = a.system_program.key();
    let payer = a.payer.to_account_info();
    let mut funded = top_up(sys, payer.clone(), a.coin_treasury.to_account_info(), floor)?;
    funded = add_funded(funded, top_up(sys, payer.clone(), a.contributor_pot.to_account_info(), floor)?)?;
    funded = add_funded(funded, top_up(sys, payer, a.creator_pending.to_account_info(), floor)?)?;
    msg!(
        "fee_router: open_coin_accounts mint={} funded={}",
        a.coin_rules.coin_mint,
        funded
    );
    Ok(())
}

// =====================================================================
// collect_and_split: one round for one new coin
// =====================================================================

/// Accounts for `collect_and_split`. FIELD ORDER IS THE ABI (interface [ref]).
#[derive(Accounts)]
#[instruction(round: u64)]
pub struct CollectAndSplit<'info> {
    #[account(
        seeds = [b"coin", registry.coin_mint.as_ref()],
        bump = registry.bump,
        has_one = router_pda,
        has_one = pool_state,
        has_one = quote_mint,
        has_one = treasury,
    )]
    pub registry: Box<Account<'info, CoinRegistry>>,
    #[account(mut, seeds = [RULES_SEED, registry.coin_mint.as_ref()], bump = coin_rules.bump)]
    pub coin_rules: Box<Account<'info, CoinRules>>,
    /// The crank: must be `router_config.round_signer()` (decisions 10 and 15, 6026).
    pub authority: Signer<'info>,
    #[account(
        seeds = [ROUTER_CONFIG_SEED],
        bump = router_config.bump,
        constraint = router_config.round_signer() == authority.key()
            @ FeeRouterError::RegistrarNotAllowlisted,
    )]
    pub router_config: Box<Account<'info, RouterConfig>>,
    /// CHECK: the global Router PDA (seeds-checked): CPI signer, ATA rent payer,
    /// and where the WSOL account's rent returns.
    #[account(mut, seeds = [ROUTER_SEED], bump)]
    pub router_pda: UncheckedAccount<'info>,
    #[account(mut, seeds = [ROUND_SEED, registry.coin_mint.as_ref()], bump)]
    pub round_custody: SystemAccount<'info>,
    /// Organic: `registry.treasury` (has_one).
    #[account(mut)]
    pub treasury: SystemAccount<'info>,
    #[account(mut, seeds = [CONTRIBUTOR_POT_SEED, registry.coin_mint.as_ref()], bump = coin_rules.pot_bump)]
    pub contributor_pot: SystemAccount<'info>,
    #[account(mut, seeds = [CREATOR_PENDING_SEED, registry.coin_mint.as_ref()], bump = coin_rules.pending_bump)]
    pub creator_pending: SystemAccount<'info>,
    #[account(mut, seeds = [COIN_TREASURY_SEED, registry.coin_mint.as_ref()], bump = coin_rules.treasury_bump)]
    pub coin_treasury: SystemAccount<'info>,
    /// CHECK: CPMM PoolState; owner, pool_creator and amm_config checked in the handler.
    #[account(mut)]
    pub pool_state: UncheckedAccount<'info>,
    /// CHECK: has_one-bound to registry.quote_mint (WSOL for every new coin).
    pub quote_mint: UncheckedAccount<'info>,
    /// CHECK: pinned to CPMM_PROGRAM_ID (6024).
    pub cpmm_program: UncheckedAccount<'info>,
    /// CHECK: bound to pool_state.amm_config @8 (6025).
    pub cpmm_amm_config: UncheckedAccount<'info>,
    /// CHECK: CPMM authority PDA, checked by the CPMM.
    pub cpmm_authority: UncheckedAccount<'info>,
    /// CHECK: checked by the CPMM.
    #[account(mut)]
    pub cpmm_token_0_vault: UncheckedAccount<'info>,
    /// CHECK: checked by the CPMM.
    #[account(mut)]
    pub cpmm_token_1_vault: UncheckedAccount<'info>,
    /// CHECK: checked by the CPMM.
    pub cpmm_vault_0_mint: UncheckedAccount<'info>,
    /// CHECK: checked by the CPMM.
    pub cpmm_vault_1_mint: UncheckedAccount<'info>,
    /// CHECK: Router ATA of vault_0_mint (the SOL-leg one is bound in the handler).
    #[account(mut)]
    pub creator_token_0: UncheckedAccount<'info>,
    /// CHECK: Router ATA of vault_1_mint.
    #[account(mut)]
    pub creator_token_1: UncheckedAccount<'info>,
    /// CHECK: pinned to the SPL Token program (6015).
    pub token_program: UncheckedAccount<'info>,
    /// CHECK: forwarded to the CPMM.
    pub associated_token_program: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
    /// CHECK: canonical CPMM creator-fee share PDA (may be empty), as claim_and_route.
    #[account(
        seeds = [b"creator_fee_share", router_pda.key().as_ref(), cpmm_amm_config.key().as_ref()],
        bump,
        seeds::program = CPMM_PROGRAM_ID
    )]
    pub creator_fee_share: UncheckedAccount<'info>,
}

pub fn handle_collect_and_split(ctx: Context<CollectAndSplit>, round: u64) -> Result<()> {
    let a = &ctx.accounts;
    require_running(&a.router_config)?;
    let router_key = a.router_pda.key();
    let mint = a.registry.coin_mint;

    // ---- gate, all before the CPI (same as claim_and_route leg iii) ----
    require_keys_eq!(a.cpmm_program.key(), CPMM_PROGRAM_ID, FeeRouterError::WrongCpmmProgram);
    {
        let ps = &a.pool_state;
        require_keys_eq!(*ps.owner, CPMM_PROGRAM_ID, FeeRouterError::WrongPoolOwner);
        let data = ps.try_borrow_data()?;
        require!(data.len() >= POOL_CREATOR_FEES_1.end, FeeRouterError::WrongPoolOwner);
        let pc = Pubkey::new_from_array(data[POOL_CREATOR].try_into().unwrap());
        require_keys_eq!(pc, router_key, FeeRouterError::WrongPoolCreator);
        let cfg = Pubkey::new_from_array(data[POOL_AMM_CONFIG].try_into().unwrap());
        require_keys_eq!(cfg, a.cpmm_amm_config.key(), FeeRouterError::WrongCpmmAmmConfig);
        // The registered pool must be this coin's own pool: WSOL on the SOL side,
        // the coin's mint on the other (registration records the pool as a plain key).
        let (sol_mint, coin_mint) = pool_mints(&data, a.registry.sol_leg_index);
        require!(
            sol_mint == a.registry.quote_mint && coin_mint == a.registry.coin_mint,
            FeeRouterError::WrongPoolMint
        );
    }
    require_keys_eq!(a.token_program.key(), TOKEN_PROGRAM_ID, FeeRouterError::WrongTokenProgram);
    let sol_leg_index = a.registry.sol_leg_index;
    let sol_ata = if sol_leg_index == 0 { &a.creator_token_0 } else { &a.creator_token_1 };
    require_keys_eq!(
        sol_ata.key(),
        router_ata(&router_key, &a.registry.quote_mint),
        FeeRouterError::WrongUnwrapAta
    );
    // Review F3: the next round exactly, so a round number can never be skipped.
    require_next_round(round, a.coin_rules.round_cursor)?;
    let floor = rent_floor()?;
    require!(
        a.contributor_pot.lamports() >= floor
            && a.creator_pending.lamports() >= floor
            && a.coin_treasury.lamports() >= floor,
        FeeRouterError::HomeBelowRentFloor
    );

    // ---- pre: anything already waiting is not this round's money ----
    let custody_before = a.round_custody.lamports();
    let pre_wsol = spl_amount(&sol_ata.to_account_info());

    // ---- CPI (iii) collect_creator_fee, skipped when both scalars are 0 ----
    let in_pool_fee = {
        let data = a.pool_state.try_borrow_data()?;
        u64_at(&data, POOL_CREATOR_FEES_0).saturating_add(u64_at(&data, POOL_CREATOR_FEES_1))
    };
    let router_bump = ctx.bumps.router_pda;
    let router_seeds: &[&[&[u8]]] = &[&[ROUTER_SEED, &[router_bump]]];
    let (d0, d1) = if in_pool_fee > 0 {
        let b0 = spl_amount(&a.creator_token_0.to_account_info());
        let b1 = spl_amount(&a.creator_token_1.to_account_info());
        cpi::collect_creator_fee_cpi(
            &a.cpmm_program.to_account_info(),
            &a.router_pda.to_account_info(),
            &a.cpmm_authority.to_account_info(),
            &a.pool_state.to_account_info(),
            &a.cpmm_amm_config.to_account_info(),
            &a.cpmm_token_0_vault.to_account_info(),
            &a.cpmm_token_1_vault.to_account_info(),
            &a.cpmm_vault_0_mint.to_account_info(),
            &a.cpmm_vault_1_mint.to_account_info(),
            &a.creator_token_0.to_account_info(),
            &a.creator_token_1.to_account_info(),
            &a.token_program.to_account_info(),
            &a.token_program.to_account_info(),
            &a.associated_token_program.to_account_info(),
            &a.system_program.to_account_info(),
            &a.creator_fee_share.to_account_info(),
            router_seeds,
        )?;
        (
            spl_amount(&a.creator_token_0.to_account_info()).saturating_sub(b0),
            spl_amount(&a.creator_token_1.to_account_info()).saturating_sub(b1),
        )
    } else {
        (0, 0)
    };
    let (collected, token) = if sol_leg_index == 0 { (d0, d1) } else { (d1, d0) };

    // ---- close the WSOL account into round custody ----
    let sol_ai = sol_ata.to_account_info();
    let rent = if spl_exists(&sol_ai) {
        let amount = spl_amount(&sol_ai);
        let rent = sol_ai.lamports().checked_sub(amount).ok_or(FeeRouterError::SumMismatch)?;
        cpi::close_token_account_cpi(
            &a.token_program.to_account_info(),
            &sol_ai,
            &a.round_custody.to_account_info(),
            &a.router_pda.to_account_info(),
            router_seeds,
        )?;
        rent
    } else {
        0
    };

    // ---- split and pay; custody ends at exactly 0 ----
    let r = &a.coin_rules;
    let split = split_v2(collected, r.organic_bps, r.creator_bps, r.contributor_bps)?;
    // The creator's own share, divided as the creator signed at registration. Only here: a round
    // needs the graduated pool and ends `sweep_ungraduated_pot`, so a gift can never reach Organic.
    let promise = split_creator(split.creator, r.pledge_contributor_pct, r.pledge_community_pct)?;
    let to_pot = split.contributors.checked_add(promise.contributors).ok_or(FeeRouterError::SumMismatch)?;
    let to_treasury = split.treasury.checked_add(promise.community).ok_or(FeeRouterError::SumMismatch)?;
    let unattributed = pre_wsol.checked_add(custody_before).ok_or(FeeRouterError::SumMismatch)?;
    let custody_bump = ctx.bumps.round_custody;
    let custody_seeds: &[&[&[u8]]] = &[&[ROUND_SEED, mint.as_ref(), &[custody_bump]]];
    let sys = a.system_program.key();
    let custody = a.round_custody.to_account_info();
    let to_organic = organic_leg(split.organic, unattributed)?;
    pda_pay(sys, custody.clone(), a.treasury.to_account_info(), custody_seeds, to_organic)?;
    pda_pay(sys, custody.clone(), a.contributor_pot.to_account_info(), custody_seeds, to_pot)?;
    pda_pay(sys, custody.clone(), a.creator_pending.to_account_info(), custody_seeds, promise.keep)?;
    pda_pay(sys, custody.clone(), a.coin_treasury.to_account_info(), custody_seeds, to_treasury)?;
    pda_pay(sys, custody.clone(), a.router_pda.to_account_info(), custody_seeds, rent)?;
    require!(custody.lamports() == 0, FeeRouterError::SumMismatch);

    let now = now_unix()?;
    let rules = &mut ctx.accounts.coin_rules;
    rules.round_cursor = round;
    rules.last_round_unix = now;
    rules.to_organic = rules.to_organic.saturating_add(split.organic);
    rules.to_contributor_pot = rules.to_contributor_pot.saturating_add(to_pot);
    rules.to_creator_pending = rules.to_creator_pending.saturating_add(promise.keep);
    rules.to_treasury = rules.to_treasury.saturating_add(to_treasury);
    rules.creator_to_pot = rules.creator_to_pot.saturating_add(promise.contributors);
    rules.creator_to_treasury = rules.creator_to_treasury.saturating_add(promise.community);
    rules.unattributed_to_organic = rules.unattributed_to_organic.saturating_add(unattributed);

    msg!(
        "fee_router: collect_and_split mint={} round={} collected={} token={} unattributed={} rent={} organic={} creator={} contributors={} treasury={} creator_to_pot={} creator_to_treasury={}",
        mint,
        round,
        collected,
        token,
        unattributed,
        rent,
        split.organic,
        split.creator,
        split.contributors,
        split.treasury,
        promise.contributors,
        promise.community
    );
    Ok(())
}

// =====================================================================
// pay_creator (anyone)
// =====================================================================

/// Accounts for `pay_creator`. FIELD ORDER IS THE ABI.
#[derive(Accounts)]
pub struct PayCreator<'info> {
    #[account(
        mut,
        seeds = [RULES_SEED, coin_rules.coin_mint.as_ref()],
        bump = coin_rules.bump,
        has_one = creator_wallet,
    )]
    pub coin_rules: Box<Account<'info, CoinRules>>,
    #[account(mut, seeds = [CREATOR_PENDING_SEED, coin_rules.coin_mint.as_ref()], bump = coin_rules.pending_bump)]
    pub creator_pending: SystemAccount<'info>,
    /// CHECK: has_one-bound to rules.creator_wallet; only receives lamports.
    /// Not `mut` on purpose (review F4): the runtime makes some keys read-only
    /// (sysvars, program ids), and Anchor's `mut` check would then roll back the
    /// round. The handler pays only a writable, non-executable wallet; builders
    /// still pass it writable.
    pub creator_wallet: UncheckedAccount<'info>,
    #[account(seeds = [ROUTER_CONFIG_SEED], bump = router_config.bump)]
    pub router_config: Box<Account<'info, RouterConfig>>,
    pub system_program: Program<'info, System>,
}

pub fn handle_pay_creator(ctx: Context<PayCreator>) -> Result<()> {
    let a = &ctx.accounts;
    require_running(&a.router_config)?;
    let mint = a.coin_rules.coin_mint;
    let available = above_floor(a.creator_pending.lamports(), rent_floor()?);
    let wallet = a.creator_wallet.to_account_info();
    let wallet_floor = Rent::get()?.minimum_balance(wallet.data_len());
    // Decision 1: dust or a below-floor wallet pays nothing and succeeds (the
    // money waits), so the round this rides with is never rolled back.
    // Review F4: a wallet that can never receive (made read-only by the runtime,
    // executable, or the pending account itself) pays nothing and succeeds too.
    let unpayable = !wallet.is_writable || wallet.executable || wallet.key() == a.creator_pending.key();
    let (paid, status) = if unpayable {
        (0, "unpayable")
    } else if available < CREATOR_DUST {
        (0, "dust")
    } else if wallet.lamports().saturating_add(available) < wallet_floor {
        (0, "floor")
    } else {
        let seeds: &[&[&[u8]]] = &[&[CREATOR_PENDING_SEED, mint.as_ref(), &[a.coin_rules.pending_bump]]];
        pda_pay(a.system_program.key(), a.creator_pending.to_account_info(), wallet.clone(), seeds, available)?;
        (available, "paid")
    };
    let rules = &mut ctx.accounts.coin_rules;
    rules.paid_to_creator = rules.paid_to_creator.saturating_add(paid);
    msg!(
        "fee_router: pay_creator mint={} wallet={} paid={} status={}",
        mint,
        rules.creator_wallet,
        paid,
        status
    );
    Ok(())
}

// =====================================================================
// The platform round: init_platform_round, claim_platform_vault,
// credit_forward, close_platform_round
// =====================================================================

/// Accounts for `init_platform_round` (anyone, once). FIELD ORDER IS THE ABI.
#[derive(Accounts)]
pub struct InitPlatformRound<'info> {
    #[account(
        init,
        payer = payer,
        space = 8 + PlatformRound::LEN,
        seeds = [PLATFORM_ROUND_STATE_SEED],
        bump
    )]
    pub platform_round: Box<Account<'info, PlatformRound>>,
    #[account(mut)]
    pub payer: Signer<'info>,
    pub system_program: Program<'info, System>,
}

pub fn handle_init_platform_round(ctx: Context<InitPlatformRound>) -> Result<()> {
    let (_, custody_bump) = Pubkey::find_program_address(&[PLATFORM_ROUND_SEED], &crate::ID);
    let pr = &mut ctx.accounts.platform_round;
    pr.version = PlatformRound::VERSION;
    pr.bump = ctx.bumps.platform_round;
    pr.custody_bump = custody_bump;
    pr.open = 0;
    pr.round = 0;
    pr.claimed = 0;
    pr.forward_budget = 0;
    pr.forward_credited = 0;
    pr.unattributed = 0;
    pr.opened_unix = 0;
    pr.reserved = [0u8; 64];
    msg!("fee_router: init_platform_round");
    Ok(())
}

/// Accounts for `claim_platform_vault`. FIELD ORDER IS THE ABI.
#[derive(Accounts)]
#[instruction(round: u64)]
pub struct ClaimPlatformVault<'info> {
    #[account(mut, seeds = [PLATFORM_ROUND_STATE_SEED], bump = platform_round.bump)]
    pub platform_round: Box<Account<'info, PlatformRound>>,
    #[account(mut, seeds = [PLATFORM_ROUND_SEED], bump = platform_round.custody_bump)]
    pub platform_round_custody: SystemAccount<'info>,
    pub authority: Signer<'info>,
    #[account(
        seeds = [ROUTER_CONFIG_SEED],
        bump = router_config.bump,
        constraint = router_config.round_signer() == authority.key()
            @ FeeRouterError::RegistrarNotAllowlisted,
    )]
    pub router_config: Box<Account<'info, RouterConfig>>,
    /// CHECK: the global Router PDA (seeds-checked): fee wallet signer and ATA payer.
    #[account(mut, seeds = [ROUTER_SEED], bump)]
    pub router_pda: UncheckedAccount<'info>,
    /// CHECK: LaunchLab-owned, platform_fee_wallet @16 == Router PDA (6005/6004).
    pub platform_config: UncheckedAccount<'info>,
    /// CHECK: must be WSOL (6001).
    pub quote_mint: UncheckedAccount<'info>,
    /// CHECK: pinned to LAUNCHLAB_PROGRAM_ID (6023).
    pub launchlab_program: UncheckedAccount<'info>,
    /// CHECK: derived on chain (6021).
    pub fee_vault_authority: UncheckedAccount<'info>,
    /// CHECK: derived on chain from PLATFORM_FEE_VAULT_SEED_PREFIX (6022).
    #[account(mut)]
    pub platform_fee_vault: UncheckedAccount<'info>,
    /// CHECK: ATA(Router PDA, WSOL) (6014).
    #[account(mut)]
    pub wsol_account: UncheckedAccount<'info>,
    /// CHECK: pinned to SPL Token (6015).
    pub token_program: UncheckedAccount<'info>,
    /// CHECK: forwarded to LaunchLab.
    pub associated_token_program: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
}

pub fn handle_claim_platform_vault(ctx: Context<ClaimPlatformVault>, round: u64) -> Result<()> {
    let a = &ctx.accounts;
    require_running(&a.router_config)?;
    let router_key = a.router_pda.key();
    require_keys_eq!(a.launchlab_program.key(), LAUNCHLAB_PROGRAM_ID, FeeRouterError::WrongLaunchlabProgram);
    {
        let cfg = &a.platform_config;
        require_keys_eq!(*cfg.owner, LAUNCHLAB_PROGRAM_ID, FeeRouterError::WrongPlatformConfigOwner);
        let data = cfg.try_borrow_data()?;
        require!(data.len() >= PLATFORM_FEE_WALLET.end, FeeRouterError::WrongPlatformConfigOwner);
        let fw = Pubkey::new_from_array(data[PLATFORM_FEE_WALLET].try_into().unwrap());
        require_keys_eq!(fw, router_key, FeeRouterError::WrongPlatformFeeWallet);
    }
    require_keys_eq!(a.quote_mint.key(), NATIVE_MINT, FeeRouterError::UnsupportedConfig);
    let (expected_auth, _) =
        Pubkey::find_program_address(&[PLATFORM_FEE_VAULT_AUTH_SEED], &LAUNCHLAB_PROGRAM_ID);
    require_keys_eq!(a.fee_vault_authority.key(), expected_auth, FeeRouterError::WrongFeeVaultAuthority);
    let (expected_vault, _) = Pubkey::find_program_address(
        &[
            PLATFORM_FEE_VAULT_SEED_PREFIX,
            a.platform_config.key().as_ref(),
            a.quote_mint.key().as_ref(),
        ],
        &LAUNCHLAB_PROGRAM_ID,
    );
    require_keys_eq!(a.platform_fee_vault.key(), expected_vault, FeeRouterError::WrongPlatformFeeVault);
    require_keys_eq!(a.wsol_account.key(), router_ata(&router_key, &NATIVE_MINT), FeeRouterError::WrongUnwrapAta);
    require_keys_eq!(a.token_program.key(), TOKEN_PROGRAM_ID, FeeRouterError::WrongTokenProgram);
    require!(a.platform_round.open == 0, FeeRouterError::PlatformRoundOpen);
    // Review F3: the next platform round exactly.
    require_next_round(round, a.platform_round.round)?;

    let custody_before = a.platform_round_custody.lamports();
    let wsol = a.wsol_account.to_account_info();
    let pre_wsol = spl_amount(&wsol);

    let router_bump = ctx.bumps.router_pda;
    let router_seeds: &[&[&[u8]]] = &[&[ROUTER_SEED, &[router_bump]]];
    let vault = a.platform_fee_vault.to_account_info();
    let funded = *vault.owner == TOKEN_PROGRAM_ID
        && spl_mint(&vault) == Some(NATIVE_MINT)
        && spl_amount(&vault) > 0;
    let claimed = if funded {
        let before = spl_amount(&wsol);
        cpi::claim_platform_fee_from_vault_cpi(
            &a.launchlab_program.to_account_info(),
            &a.router_pda.to_account_info(),
            &a.fee_vault_authority.to_account_info(),
            &a.platform_config.to_account_info(),
            &vault,
            &wsol,
            &a.quote_mint.to_account_info(),
            &a.token_program.to_account_info(),
            &a.system_program.to_account_info(),
            &a.associated_token_program.to_account_info(),
            router_seeds,
        )?;
        spl_amount(&wsol).saturating_sub(before)
    } else {
        0
    };
    // Review 2 F7: a round with nothing claimed is refused (6050); the whole
    // transaction rolls back, so earlier WSOL and custody lamports stay put.
    require!(claimed > 0, FeeRouterError::NothingClaimed);

    let custody = a.platform_round_custody.to_account_info();
    let rent = if spl_exists(&wsol) {
        let amount = spl_amount(&wsol);
        let rent = wsol.lamports().checked_sub(amount).ok_or(FeeRouterError::SumMismatch)?;
        cpi::close_token_account_cpi(
            &a.token_program.to_account_info(),
            &wsol,
            &custody,
            &a.router_pda.to_account_info(),
            router_seeds,
        )?;
        rent
    } else {
        0
    };
    let custody_seeds: &[&[&[u8]]] = &[&[PLATFORM_ROUND_SEED, &[a.platform_round.custody_bump]]];
    pda_pay(a.system_program.key(), custody, a.router_pda.to_account_info(), custody_seeds, rent)?;

    let unattributed = pre_wsol.checked_add(custody_before).ok_or(FeeRouterError::SumMismatch)?;
    let budget = forward_budget(claimed);
    let now = now_unix()?;
    let pr = &mut ctx.accounts.platform_round;
    pr.open = 1;
    pr.round = round;
    pr.claimed = claimed;
    pr.forward_budget = budget;
    pr.forward_credited = 0;
    pr.unattributed = unattributed;
    pr.opened_unix = now;
    msg!(
        "fee_router: claim_platform_vault round={} claimed={} unattributed={} rent={} forward_budget={}",
        round,
        claimed,
        unattributed,
        rent,
        budget
    );
    Ok(())
}

/// Accounts for `credit_forward`. FIELD ORDER IS THE ABI.
#[derive(Accounts)]
#[instruction(round: u64, coin: Pubkey)]
pub struct CreditForward<'info> {
    #[account(mut, seeds = [PLATFORM_ROUND_STATE_SEED], bump = platform_round.bump)]
    pub platform_round: Box<Account<'info, PlatformRound>>,
    #[account(mut, seeds = [PLATFORM_ROUND_SEED], bump = platform_round.custody_bump)]
    pub platform_round_custody: SystemAccount<'info>,
    pub authority: Signer<'info>,
    #[account(
        seeds = [ROUTER_CONFIG_SEED],
        bump = router_config.bump,
        constraint = router_config.round_signer() == authority.key()
            @ FeeRouterError::RegistrarNotAllowlisted,
    )]
    pub router_config: Box<Account<'info, RouterConfig>>,
    #[account(mut, seeds = [RULES_SEED, coin.as_ref()], bump = coin_rules.bump)]
    pub coin_rules: Box<Account<'info, CoinRules>>,
    #[account(mut, seeds = [CONTRIBUTOR_POT_SEED, coin.as_ref()], bump = coin_rules.pot_bump)]
    pub contributor_pot: SystemAccount<'info>,
    #[account(mut, seeds = [CREATOR_PENDING_SEED, coin.as_ref()], bump = coin_rules.pending_bump)]
    pub creator_pending: SystemAccount<'info>,
    #[account(mut, seeds = [COIN_TREASURY_SEED, coin.as_ref()], bump = coin_rules.treasury_bump)]
    pub coin_treasury: SystemAccount<'info>,
    pub system_program: Program<'info, System>,
}

pub fn handle_credit_forward(
    ctx: Context<CreditForward>,
    round: u64,
    coin: Pubkey,
    lamports: u64,
    attribution_hash: [u8; 32],
) -> Result<()> {
    let a = &ctx.accounts;
    require_running(&a.router_config)?;
    let pr = &a.platform_round;
    require!(pr.open == 1 && pr.round == round, FeeRouterError::PlatformRoundNotOpen);
    require!(lamports > 0, FeeRouterError::ZeroAmount);
    let credited = pr.forward_credited.checked_add(lamports).ok_or(FeeRouterError::ForwardOverBudget)?;
    require!(credited <= pr.forward_budget, FeeRouterError::ForwardOverBudget);
    require!(round > a.coin_rules.last_forward_round, FeeRouterError::ForwardAlreadyCredited);
    let floor = rent_floor()?;
    require!(
        a.contributor_pot.lamports() >= floor
            && a.creator_pending.lamports() >= floor
            && a.coin_treasury.lamports() >= floor,
        FeeRouterError::HomeBelowRentFloor
    );
    let r = &a.coin_rules;
    let split = split_v2(lamports, r.organic_bps, r.creator_bps, r.contributor_bps)?;
    // Decision 2: Organic's slice stays in platform round custody until close.
    let seeds: &[&[&[u8]]] = &[&[PLATFORM_ROUND_SEED, &[pr.custody_bump]]];
    let sys = a.system_program.key();
    let custody = a.platform_round_custody.to_account_info();
    pda_pay(sys, custody.clone(), a.contributor_pot.to_account_info(), seeds, split.contributors)?;
    pda_pay(sys, custody.clone(), a.creator_pending.to_account_info(), seeds, split.creator)?;
    pda_pay(sys, custody, a.coin_treasury.to_account_info(), seeds, split.treasury)?;
    let budget = pr.forward_budget;

    let rules = &mut ctx.accounts.coin_rules;
    rules.to_organic = rules.to_organic.saturating_add(split.organic);
    rules.to_contributor_pot = rules.to_contributor_pot.saturating_add(split.contributors);
    rules.to_creator_pending = rules.to_creator_pending.saturating_add(split.creator);
    rules.to_treasury = rules.to_treasury.saturating_add(split.treasury);
    rules.last_forward_round = round;
    ctx.accounts.platform_round.forward_credited = credited;

    let hash: String = attribution_hash.iter().map(|b| format!("{b:02x}")).collect();
    msg!(
        "fee_router: credit_forward round={} mint={} lamports={} organic={} creator={} contributors={} treasury={} credited={} budget={} attribution={}",
        round,
        coin,
        lamports,
        split.organic,
        split.creator,
        split.contributors,
        split.treasury,
        credited,
        budget,
        hash
    );
    Ok(())
}

/// Accounts for `close_platform_round`. FIELD ORDER IS THE ABI.
#[derive(Accounts)]
pub struct ClosePlatformRound<'info> {
    #[account(mut, seeds = [PLATFORM_ROUND_STATE_SEED], bump = platform_round.bump)]
    pub platform_round: Box<Account<'info, PlatformRound>>,
    #[account(mut, seeds = [PLATFORM_ROUND_SEED], bump = platform_round.custody_bump)]
    pub platform_round_custody: SystemAccount<'info>,
    pub authority: Signer<'info>,
    #[account(
        seeds = [ROUTER_CONFIG_SEED],
        bump = router_config.bump,
        constraint = router_config.round_signer() == authority.key()
            @ FeeRouterError::RegistrarNotAllowlisted,
    )]
    pub router_config: Box<Account<'info, RouterConfig>>,
    /// CHECK: must equal router_config.organic_wallet (checked in the handler).
    #[account(mut)]
    pub organic_wallet: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
}

pub fn handle_close_platform_round(ctx: Context<ClosePlatformRound>, round: u64) -> Result<()> {
    let a = &ctx.accounts;
    require_running(&a.router_config)?;
    let pr = &a.platform_round;
    require!(pr.open == 1 && pr.round == round, FeeRouterError::PlatformRoundNotOpen);
    let wallet = a.router_config.organic_wallet;
    require_keys_neq!(wallet, Pubkey::default(), FeeRouterError::OrganicWalletNotSet);
    require_keys_eq!(a.organic_wallet.key(), wallet, anchor_lang::error::ErrorCode::ConstraintAddress);
    let custody = a.platform_round_custody.to_account_info();
    let paid = custody.lamports();
    let seeds: &[&[&[u8]]] = &[&[PLATFORM_ROUND_SEED, &[pr.custody_bump]]];
    pda_pay(a.system_program.key(), custody.clone(), a.organic_wallet.to_account_info(), seeds, paid)?;
    require!(custody.lamports() == 0, FeeRouterError::SumMismatch);
    let (claimed, credited) = (pr.claimed, pr.forward_credited);
    ctx.accounts.platform_round.open = 0;
    msg!(
        "fee_router: close_platform_round round={} paid={} wallet={} claimed={} credited={}",
        round,
        paid,
        wallet,
        claimed,
        credited
    );
    Ok(())
}

// =====================================================================
// set_creator_wallet, bind_contributor_vault, pay_contributors
// =====================================================================

/// Accounts for `set_creator_wallet`. FIELD ORDER IS THE ABI.
#[derive(Accounts)]
pub struct SetCreatorWallet<'info> {
    #[account(
        mut,
        seeds = [RULES_SEED, coin_rules.coin_mint.as_ref()],
        bump = coin_rules.bump,
        has_one = creator_wallet,
    )]
    pub coin_rules: Box<Account<'info, CoinRules>>,
    pub creator_wallet: Signer<'info>,
}

pub fn handle_set_creator_wallet(ctx: Context<SetCreatorWallet>, new_wallet: Pubkey) -> Result<()> {
    require_keys_neq!(new_wallet, Pubkey::default(), FeeRouterError::InvalidCreatorWallet);
    let rules = &mut ctx.accounts.coin_rules;
    let old = rules.creator_wallet;
    rules.creator_wallet = new_wallet;
    msg!(
        "fee_router: set_creator_wallet mint={} old={} new={}",
        rules.coin_mint,
        old,
        new_wallet
    );
    Ok(())
}

/// Accounts for `bind_contributor_vault`. FIELD ORDER IS THE ABI.
#[derive(Accounts)]
pub struct BindContributorVault<'info> {
    #[account(mut, seeds = [RULES_SEED, coin_rules.coin_mint.as_ref()], bump = coin_rules.bump)]
    pub coin_rules: Box<Account<'info, CoinRules>>,
    pub authority: Signer<'info>,
    #[account(
        seeds = [ROUTER_CONFIG_SEED],
        bump = router_config.bump,
        constraint = router_config.round_signer() == authority.key()
            @ FeeRouterError::RegistrarNotAllowlisted,
    )]
    pub router_config: Box<Account<'info, RouterConfig>>,
    /// CHECK: owner, discriminator, mint and admin checked in the handler.
    pub hyphae_community: UncheckedAccount<'info>,
    /// CHECK: derived from the community under Hyphae and Hyphae-owned.
    pub hyphae_vault: UncheckedAccount<'info>,
}

pub fn handle_bind_contributor_vault(ctx: Context<BindContributorVault>) -> Result<()> {
    let a = &ctx.accounts;
    require_running(&a.router_config)?;
    require_keys_eq!(a.coin_rules.contributor_vault, Pubkey::default(), FeeRouterError::VaultAlreadyLinked);
    let publisher = a.router_config.hyphae_publisher;
    require_keys_neq!(publisher, Pubkey::default(), FeeRouterError::HyphaePublisherNotSet);
    let community = &a.hyphae_community;
    require_keys_eq!(*community.owner, HYPHAE_PROGRAM_ID, FeeRouterError::WrongHyphaeOwner);
    {
        let data = community.try_borrow_data()?;
        require!(
            data.len() >= HYPHAE_COMMUNITY_LEN && data[..8] == HYPHAE_COMMUNITY_DISC,
            FeeRouterError::WrongHyphaeCommunity
        );
        let mint = Pubkey::new_from_array(data[HYPHAE_COMMUNITY_MINT_OFF].try_into().unwrap());
        require_keys_eq!(mint, a.coin_rules.coin_mint, FeeRouterError::WrongHyphaeMint);
        let admin = Pubkey::new_from_array(data[HYPHAE_COMMUNITY_ADMIN_OFF].try_into().unwrap());
        require_keys_eq!(admin, publisher, FeeRouterError::WrongHyphaeAdmin);
    }
    let (expected_vault, _) = Pubkey::find_program_address(
        &[HYPHAE_VAULT_SEED, community.key().as_ref()],
        &HYPHAE_PROGRAM_ID,
    );
    require!(
        a.hyphae_vault.key() == expected_vault && *a.hyphae_vault.owner == HYPHAE_PROGRAM_ID,
        FeeRouterError::WrongHyphaeVault
    );
    let (community_key, vault_key) = (community.key(), a.hyphae_vault.key());
    let rules = &mut ctx.accounts.coin_rules;
    rules.contributor_vault = vault_key;
    msg!(
        "fee_router: bind_contributor_vault mint={} community={} vault={}",
        rules.coin_mint,
        community_key,
        vault_key
    );
    Ok(())
}

/// Accounts for `pay_contributors`. FIELD ORDER IS THE ABI.
#[derive(Accounts)]
pub struct PayContributors<'info> {
    #[account(seeds = [b"coin", registry.coin_mint.as_ref()], bump = registry.bump)]
    pub registry: Box<Account<'info, CoinRegistry>>,
    #[account(mut, seeds = [RULES_SEED, registry.coin_mint.as_ref()], bump = coin_rules.bump)]
    pub coin_rules: Box<Account<'info, CoinRules>>,
    pub authority: Signer<'info>,
    #[account(
        seeds = [ROUTER_CONFIG_SEED],
        bump = router_config.bump,
        constraint = router_config.round_signer() == authority.key()
            @ FeeRouterError::RegistrarNotAllowlisted,
    )]
    pub router_config: Box<Account<'info, RouterConfig>>,
    #[account(mut, seeds = [CONTRIBUTOR_POT_SEED, registry.coin_mint.as_ref()], bump = coin_rules.pot_bump)]
    pub contributor_pot: SystemAccount<'info>,
    /// CHECK: must equal rules.contributor_vault (checked in the handler, 2001).
    #[account(mut)]
    pub contributor_vault: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
}

pub fn handle_pay_contributors(
    ctx: Context<PayContributors>,
    amount: u64,
    hyphae_epoch: u64,
    expected_paid_before: u64,
) -> Result<()> {
    let a = &ctx.accounts;
    require_running(&a.router_config)?;
    // The caller states the running total it read: a retry, or a second run that
    // read the same total, refuses before any lamport moves.
    require!(
        a.coin_rules.paid_to_contributors == expected_paid_before,
        FeeRouterError::ContributorTotalMismatch
    );
    let linked = a.coin_rules.contributor_vault;
    require_keys_neq!(linked, Pubkey::default(), FeeRouterError::VaultNotLinked);
    require_keys_eq!(a.contributor_vault.key(), linked, anchor_lang::error::ErrorCode::ConstraintHasOne);
    require!(amount > 0, FeeRouterError::ZeroAmount);
    let available = above_floor(a.contributor_pot.lamports(), rent_floor()?);
    require!(amount <= available, FeeRouterError::Insufficient);
    let mint = a.coin_rules.coin_mint;
    let seeds: &[&[&[u8]]] = &[&[CONTRIBUTOR_POT_SEED, mint.as_ref(), &[a.coin_rules.pot_bump]]];
    pda_pay(
        a.system_program.key(),
        a.contributor_pot.to_account_info(),
        a.contributor_vault.to_account_info(),
        seeds,
        amount,
    )?;
    let rules = &mut ctx.accounts.coin_rules;
    rules.paid_to_contributors = rules.paid_to_contributors.saturating_add(amount);
    msg!(
        "fee_router: pay_contributors mint={} vault={} hyphae_epoch={} lamports={}",
        mint,
        linked,
        hyphae_epoch,
        amount
    );
    Ok(())
}

// =====================================================================
// sweep_ungraduated_pot ([ref])
// =====================================================================

/// Accounts for `sweep_ungraduated_pot`. FIELD ORDER IS THE ABI. Nobody signs but the fee
/// payer: anybody may call it, because the conditions are facts and the destination is fixed.
#[derive(Accounts)]
pub struct SweepUngraduatedPot<'info> {
    #[account(seeds = [b"coin", registry.coin_mint.as_ref()], bump = registry.bump, has_one = pool_state)]
    pub registry: Box<Account<'info, CoinRegistry>>,
    #[account(mut, seeds = [RULES_SEED, registry.coin_mint.as_ref()], bump = coin_rules.bump)]
    pub coin_rules: Box<Account<'info, CoinRules>>,
    #[account(seeds = [ROUTER_CONFIG_SEED], bump = router_config.bump)]
    pub router_config: Box<Account<'info, RouterConfig>>,
    #[account(mut, seeds = [CONTRIBUTOR_POT_SEED, registry.coin_mint.as_ref()], bump = coin_rules.pot_bump)]
    pub contributor_pot: SystemAccount<'info>,
    /// CHECK: must equal router_config.organic_wallet (checked in the handler, 2012).
    #[account(mut)]
    pub organic_wallet: UncheckedAccount<'info>,
    /// CHECK: this coin's one curve pool by address; owner, mint and status checked in the handler.
    #[account(
        seeds = [LAB_POOL_SEED, registry.coin_mint.as_ref(), NATIVE_MINT.as_ref()],
        bump,
        seeds::program = LAUNCHLAB_PROGRAM_ID
    )]
    pub launchlab_pool: UncheckedAccount<'info>,
    /// CHECK: has_one-bound to the registry: the address of the pool the coin graduates into.
    /// It must not be a CPMM account yet (checked in the handler).
    pub pool_state: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
}

/// [ref]: the contributor pot of a coin that did not graduate within 30 days goes to Organic.
/// It must never fire for a coin that graduated, also when its first round is late. The proof is
/// Raydium's own curve pool, at an address derived here: still trading by its status and by its
/// amounts, and set to move to the CPMM. Two extras: no round on the card, and nothing of the CPMM's at the registered pool
/// address (true only while that is the address the coin really graduates into). Anything
/// missing or unreadable refuses and the money stays. A linked Hyphae vault changes nothing.
/// The creator's money and the coin treasury are not touched. Fair only while no paid work
/// exists before graduation ([ref]): if that changes, this rule changes first.
pub fn handle_sweep_ungraduated_pot(ctx: Context<SweepUngraduatedPot>) -> Result<()> {
    let a = &ctx.accounts;
    require_running(&a.router_config)?;
    let wallet = a.router_config.organic_wallet;
    require_keys_neq!(wallet, Pubkey::default(), FeeRouterError::OrganicWalletNotSet);
    require_keys_eq!(a.organic_wallet.key(), wallet, anchor_lang::error::ErrorCode::ConstraintAddress);

    let mint = a.registry.coin_mint;
    let closes = a
        .coin_rules
        .created_unix
        .checked_add(GRADUATION_WINDOW_SECS)
        .ok_or(FeeRouterError::GraduationWindowOpen)?;
    require!(now_unix()? >= closes, FeeRouterError::GraduationWindowOpen);

    // A round only ever ran on a graduated pool.
    require!(a.coin_rules.round_cursor == 0, FeeRouterError::CoinGraduated);
    {
        let pool = &a.launchlab_pool;
        require_keys_eq!(*pool.owner, LAUNCHLAB_PROGRAM_ID, FeeRouterError::WrongLaunchlabPoolOwner);
        let data = pool.try_borrow_data()?;
        require!(data.len() >= LAB_POOL_BASE_MINT.end, FeeRouterError::WrongLaunchlabPoolOwner);
        let base_mint = Pubkey::new_from_array(data[LAB_POOL_BASE_MINT].try_into().unwrap());
        require_keys_eq!(base_mint, mint, FeeRouterError::WrongLaunchlabPoolMint);
        require!(data[LAB_POOL_STATUS] == LAB_STATUS_TRADING, FeeRouterError::CoinGraduated);
        // Full is full, whatever the status byte says: a curve ends when every token for sale is sold. The SOL is the
        // second sign and cannot stand alone: real graduated pools ended up to 3 lamports under their target.
        let amount = |at: core::ops::Range<usize>| u64::from_le_bytes(data[at].try_into().unwrap());
        require!(amount(LAB_POOL_SOLD) < amount(LAB_POOL_FOR_SALE), FeeRouterError::CoinGraduated);
        require!(amount(LAB_POOL_RAISED) < amount(LAB_POOL_TARGET), FeeRouterError::CoinGraduated);
        // Such a coin would never have a CPMM pool, and no round here either.
        require!(data[LAB_POOL_MIGRATE_TYPE] == LAB_MIGRATE_CPMM, FeeRouterError::UnsupportedConfig);
    }
    require_keys_neq!(*a.pool_state.owner, CPMM_PROGRAM_ID, FeeRouterError::CoinGraduated);

    let amount = above_floor(a.contributor_pot.lamports(), rent_floor()?);
    require!(amount > 0, FeeRouterError::ZeroAmount);
    let seeds: &[&[&[u8]]] = &[&[CONTRIBUTOR_POT_SEED, mint.as_ref(), &[a.coin_rules.pot_bump]]];
    pda_pay(
        a.system_program.key(),
        a.contributor_pot.to_account_info(),
        a.organic_wallet.to_account_info(),
        seeds,
        amount,
    )?;
    let rules = &mut ctx.accounts.coin_rules;
    rules.pot_to_organic = rules.pot_to_organic.saturating_add(amount);
    msg!(
        "fee_router: sweep_ungraduated_pot mint={} wallet={} lamports={} total={}",
        mint,
        wallet,
        amount,
        rules.pot_to_organic
    );
    Ok(())
}
