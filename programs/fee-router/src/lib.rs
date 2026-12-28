//! Organic Fee-Router — on-chain program.
//!
//! A Router PDA (`seeds = [b"router"]`) is set, via Raydium's
//! `platform_cp_creator`, as the CPMM `pool_creator` of migrated coins, and as
//! LaunchLab's `platform_fee_wallet` + the LP-lock Fee-Key NFT owner. It claims
//! the three Raydium fee streams by CPI (and, later, routes them).
//!
//! ## Task 1.0 — Anchor-CPI re-proof gate (this file's `reprove_*` instructions)
//!
//! Three CPIs were first PROVEN on a LiteSVM bench against REAL dumped mainnet
//! bytecode using a RAW (non-Anchor) `caller.so` harness. Task 1.0 re-proves the
//! SAME three CPIs — same positive deltas, same negative error codes — when they
//! are driven through THIS real Anchor Router's entrypoints (8-byte Anchor
//! discriminator) instead of the raw `[tag][signer_idx]` wire.
//!
//! The CPIs are hand-rolled via `invoke_signed` in `cpi.rs` (NOT
//! `declare_program!` / typed `CpiContext` / Raydium IDLs). Those helpers are
//! ALWAYS compiled (no cfg) so the future `claim_and_route` (Task 1.2) shares
//! them verbatim — that shareability is the whole point of the gate.
//!
//! ## cfg-gating (operator-DELEGATED decision, implemented here)
//!
//! The three `reprove_*` instructions (+ the H6 `metaorder` detector) are
//! TEST-ONLY entrypoints, cfg-gated behind the cargo feature `reproof-gate`
//! (default OFF). The committed bench artifact
//! `an internal file` is built `--features reproof-gate` so the
//! bench finds them; the PRODUCTION `.so` (built WITHOUT the feature) carries
//! only `ping` (and later the real instructions). The shared `cpi.rs` helpers
//! are unconditionally compiled, so production code and the gate exercise the
//! exact same CPI path.
//!
//! VERIFIED against current Anchor docs (Anchor 0.31.0 release notes, carried
//! into 1.0.2): `#[cfg(feature = "...")]` on an instruction handler inside
//! `#[program] mod` is supported — the program macro respects the cfg in its
//! dispatch, so the production build simply omits these handlers.
//!
//! ## ⚠ DEPLOY SAFETY — `reproof-gate` IS A TEST-ONLY FEATURE
//!
//! `reproof-gate` MUST NEVER be added to the `[features] default` list, and the
//! committed `an internal file` (the FEATURE-ON bench artifact)
//! MUST NOT be deployed to ANY cluster (devnet/mainnet). It exposes the
//! `reprove_*` entrypoints, which sign arbitrary forwarded Raydium accounts with
//! the Router seed and exist ONLY to drive the LiteSVM re-proof bench. EVERY
//! production deploy builds WITHOUT the feature (`cargo-build-sbf`, no
//! `--features reproof-gate`). (A mechanical predeploy discriminator/hash check
//! that the deployed `.so` carries no `reprove_*` disc is a separate deploy-task
//! gate — out of scope here; this is the standing warning.)
//!
//! ## Forwarded-signer / Anchor money-safety boundary
//!
//! Each `reprove_*` struct carries:
//!   * `authority: Signer` — the C2 authority gate (Anchor enforces it);
//!   * `router_pda` — seeds-constrained `[b"router"]`, used ONLY to source the
//!     canonical Router PDA key + `ctx.bumps.router_pda` for the seed signature;
//!   * a forwarded, NOT-pre-validated Raydium signer account as
//!     `UncheckedAccount` (`platform_fee_wallet` / `fee_nft_owner` / `creator`).
//! Anchor constraints are applied to the Router's OWN accounts only. The
//! forwarded Raydium accounts carry NO `Signer`/`has_one`/`address=` constraints
//! — adding them would MASK the very Raydium reject codes (6001 / 2015 / 2012 /
//! 6014 / PrivilegeEscalation) the gate must reproduce unmasked.

use anchor_lang::prelude::*;

pub mod cpi;
pub mod error;
pub mod state;
pub mod v2;
#[cfg(test)]
mod unit_tests;

pub use v2::*;

use error::FeeRouterError;
use state::{
    CoinRegistry, PaidMarker, RegisterCoinArgs, RouteReceipt, RouterConfig, SweptMarker,
    UnwrapReceipt,
};

declare_id!("8YtH5JPtu42PCHHzajAdQ2sPszHTuZLdi9RBjsmqMb5W");

/// Router PDA seed. The Router signs every Raydium fee-claim CPI with
/// `[b"router", &[bump]]`.
///
/// IMPORTANT — there is exactly ONE Router PDA for the WHOLE platform. It is the
/// `pool_creator` of EVERY migrated coin (because Raydium's `platform_cp_creator`
/// @800 is a single platform-wide field, not per-coin), and likewise LaunchLab's
/// `platform_fee_wallet` + the LP-lock Fee-Key NFT owner. The seed is the bare
/// `[b"router"]` — NEVER a per-coin derivation like `[b"router", coin_mint]`.
/// Task 1.1's `CoinRegistry.router_pda` is a per-coin CACHED COPY of this single
/// global key, never a re-derivation: a per-coin PDA would not match
/// `pool_state.pool_creator @40` and the CPMM `address =` guard would revert with
/// `2012 ConstraintAddress`.
pub const ROUTER_SEED: &[u8] = b"router";

/// Native SOL custody PDA seed (per-coin: `[b"custody", coin_mint]`). The native
/// lamport source `disburse` signs the PDA-signed `system_program::transfer` from.
pub const CUSTODY_SEED: &[u8] = b"custody";
/// Per-(coin, epoch) WSOL-unwrapped gate seed (`[b"unwrapped", coin_mint, epoch]`).
/// Created by the DEFERRED `settle_unwrap`; `disburse` requires the marker exists.
pub const UNWRAPPED_SEED: &[u8] = b"unwrapped";
/// Per-(coin, epoch, claim_nonce) paid-marker seed
/// (`[b"paid", coin_mint, epoch, claim_nonce]`). I2 set-once idempotency.
pub const PAID_SEED: &[u8] = b"paid";
/// Per-(coin, epoch) routine-sweep marker seed (`[b"swept", coin_mint, epoch]`).
/// Set-once replay guard for `sweep_remainder`.
pub const SWEPT_SEED: &[u8] = b"swept";
/// Per-(coin, epoch) terminal-sweep marker seed (`[b"swept_terminal", coin_mint,
/// epoch]`). Set-once replay guard for `sweep_terminal`.
pub const SWEPT_TERMINAL_SEED: &[u8] = b"swept_terminal";
/// Program-wide `RouterConfig` PDA seed (`[b"router_config"]`, program v2 item 1
/// register allowlist). One per program.
pub const ROUTER_CONFIG_SEED: &[u8] = b"router_config";
/// The upgradeable BPF loader. `init_router_config` reads this program's
/// ProgramData (owned by it) to prove the signer is the upgrade authority.
pub const BPF_LOADER_UPGRADEABLE_ID: Pubkey =
    pubkey!("BPFLoaderUpgradeab1e11111111111111111111111");
/// ProgramData metadata (bincode `UpgradeableLoaderState::ProgramData`):
/// u32 tag (3) @0..4 · u64 slot @4..12 · Option tag @12 · authority @13..45.
const PROGRAMDATA_TAG: [u8; 4] = [3, 0, 0, 0];
const PROGRAMDATA_AUTH_SOME_OFF: usize = 12;
const PROGRAMDATA_AUTH_OFF: core::ops::Range<usize> = 13..45;

/// Prove `signer` is this program's upgrade authority from `program_data`:
/// canonical ProgramData address, upgradeable-loader owner, ProgramData state
/// tag, authority present and equal to `signer`. 6027 on any mismatch. Used by
/// `init_router_config` and `set_hyphae_publisher`.
pub fn require_upgrade_authority(program_data: &AccountInfo, signer: &Pubkey) -> Result<()> {
    let (expected_pd, _) =
        Pubkey::find_program_address(&[crate::ID.as_ref()], &BPF_LOADER_UPGRADEABLE_ID);
    require_keys_eq!(program_data.key(), expected_pd, FeeRouterError::NotUpgradeAuthority);
    require_keys_eq!(*program_data.owner, BPF_LOADER_UPGRADEABLE_ID, FeeRouterError::NotUpgradeAuthority);
    let data = program_data.try_borrow_data()?;
    require!(data.len() >= PROGRAMDATA_AUTH_OFF.end, FeeRouterError::NotUpgradeAuthority);
    require!(data[0..4] == PROGRAMDATA_TAG, FeeRouterError::NotUpgradeAuthority);
    require!(data[PROGRAMDATA_AUTH_SOME_OFF] == 1, FeeRouterError::NotUpgradeAuthority);
    let authority = Pubkey::try_from(&data[PROGRAMDATA_AUTH_OFF])
        .map_err(|_| error!(FeeRouterError::NotUpgradeAuthority))?;
    require_keys_eq!(authority, *signer, FeeRouterError::NotUpgradeAuthority);
    Ok(())
}

/// LaunchLab platform-fee-vault authority seed (mechanic iv — distinct from
/// leg (i)'s `vault_auth_seed` authority).
pub const PLATFORM_FEE_VAULT_AUTH_SEED: &[u8] = b"platform_fee_vault_auth_seed";

/// Raydium CPMM program id — the owner a real migrated `PoolState` must have, and
/// the program whose `pool_creator @40` the Task 1.2 gate binds to the Router PDA.
pub const CPMM_PROGRAM_ID: Pubkey = pubkey!("CPMMoo8L3F4NbTegBCKVNunggL7H1ZpdTHKxQB5qKP1C");
/// Raydium LaunchLab program id — the owner a real `PlatformConfig` must have.
pub const LAUNCHLAB_PROGRAM_ID: Pubkey = pubkey!("LanMV9sAd7wArD4vJFi2qDdfnVhFxYSUg6eADduJ3uj");
/// SPL Token program — the owner of every WSOL ATA, and the CloseAccount CPI
/// target `settle_unwrap` pins (defense-in-depth, since the CPI is hand-rolled).
pub const TOKEN_PROGRAM_ID: Pubkey = pubkey!("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
/// Associated-Token program — used to re-derive `ata(router_pda, quote_mint)` so
/// `settle_unwrap` cannot close any account other than the canonical quote-leg ATA.
pub const ASSOCIATED_TOKEN_PROGRAM_ID: Pubkey =
    pubkey!("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL");
/// CPMM `PoolState.pool_creator` byte range (account data INCLUDES the 8-byte
/// Anchor disc). Proven ground-truth offset.
const POOL_CREATOR_OFF: core::ops::Range<usize> = 40..72;
/// LaunchLab `PlatformConfig.platform_fee_wallet` byte range. Proven ground-truth.
const PLATFORM_FEE_WALLET_OFF: core::ops::Range<usize> = 16..48;
/// LaunchLab bonding `PoolState.platform_config` byte range (data INCLUDES the
/// 8-byte Anchor disc). Derived from the dumped mainnet pool fixture by locating
/// the known config/mint/vault pubkeys (global_config @141, platform_config @173,
/// base_mint @205, quote_mint @237, base_vault @269, quote_vault @301) and
/// bench-proven by the Task 1.5 forgedlabpool* modes.
const LAB_POOL_PLATFORM_CONFIG_OFF: core::ops::Range<usize> = 173..205;
/// LaunchLab bonding `PoolState.base_mint` byte range. See above.
const LAB_POOL_BASE_MINT_OFF: core::ops::Range<usize> = 205..237;
/// LaunchLab bonding `PoolState.platform_fee` scalar (u64 LE; data INCLUDES the
/// 8-byte Anchor disc) — the IN-POOL accrued platform fee that leg (i)
/// (`claim_platform_fee`) collects. Verified against the LaunchLab IDL layout
/// and pinned by the bench's fixture tripwire (the dumped mainnet pool reads
/// exactly 227_928_715 here, the same value mechanic (i) physically claims).
/// [ref] findings: current LaunchLab pushes the platform fee to the
/// per-(platform_config, quote_mint) vault at trade time, so NEW pools hold 0
/// here forever — and LaunchLab's own `claim_platform_fee` reverts with
/// NoAssetsToCollect (6009) on a zero balance, which would abort the whole
/// composed claim_and_route (including the funded vault leg). Leg (i) is
/// therefore skipped when this scalar is 0, mirroring leg (i-b)'s
/// absent/empty-vault skip.
const LAB_POOL_PLATFORM_FEE_OFF: core::ops::Range<usize> = 85..93;
/// CPMM `PoolState.creator_fees_token_0` / `_token_1` scalars (u64 LE, adjacent;
/// data INCLUDES the 8-byte Anchor disc) — the IN-POOL accrued creator fees that
/// leg (iii) (`collect_creator_fee`) collects. Proven ground-truth offsets (the
/// bench patches exactly these bytes to seed the fee it then collects). Step 5d:
/// the CPMM's own `collect_creator_fee` reverts with NoFeeCollect (6014) when
/// BOTH are zero, which would abort the whole composed `claim_and_route` —
/// deterministically at the FIRST claim epoch after migration (the platform
/// vault accrues during bonding, but CPMM creator fees only accrue from
/// post-migration trades). Leg (iii) is therefore skipped when both scalars are
/// 0, the same guard shape as legs (i)/(i-b).
const CP_POOL_CREATOR_FEES_0_OFF: core::ops::Range<usize> = 397..405;
/// See `CP_POOL_CREATOR_FEES_0_OFF`.
const CP_POOL_CREATOR_FEES_1_OFF: core::ops::Range<usize> = 405..413;
/// SPL token account `amount` (u64 LE) byte range.
const SPL_AMOUNT_OFF: core::ops::Range<usize> = 64..72;

// =====================================================================
// SOL-leg 4-bucket split (C1) — LOCKED immutable compile-time preset.
//
// bps preset: Organic 1000 / Bagworkers 5000 / Creator 2500 / Stewards 1500. The
// preset is NOT stored per-row (see state.rs), so it cannot drift or be re-pointed.
// =====================================================================

/// bps denominator (10_000 = 100%).
const BPS_DEN: u128 = 10_000;
/// Organic bucket — FLOOR leg.
const ORGANIC_BPS: u128 = 1_000;
/// Bagworker (community) bucket — CEIL leg (the community floor never under-pays).
const BAGWORKER_BPS: u128 = 5_000;
/// Creator bucket — FLOOR leg.
const CREATOR_BPS: u128 = 2_500;

/// [ref] platform-fee forward ([ref] RECONCILED FINAL, operator-ticked
/// 2026-07-03; step 3b): the share of the claimed LaunchLab platform fee folded
/// into `community_sol` BEFORE the 4-bucket split — the bonding-phase community
/// funding of the merged fee model (platform 1.0%, 0.25pp forwarded ⇒ 2500 bps
/// of `platform_lamports`). Recorded-only arithmetic (FLOOR leg): the physical
/// lamports already land in the same custody via `settle_unwrap`; the recorded
/// Organic platform slice drops by the same amount, so the receipt total stays
/// conservation-exact. On-chain-visible, changeable only by program upgrade.
/// Note: Organic recoups ORGANIC_BPS of the forwarded slice via its bucket
/// (net non-Organic forward = 0.225pp) — accepted in the operator ruling.
const FORWARD_BPS: u128 = 2_500;

/// The lamport-exact 4-way split of a `community_sol` amount. Stewards is the
/// remainder sink, so the four fields always sum to `community_sol` (I1).
pub struct Buckets {
    pub organic: u64,
    pub bagworker: u64,
    pub creator: u64,
    pub steward: u64,
}

#[inline]
fn floor_bps(v: u128, bps: u128) -> u128 {
    v * bps / BPS_DEN
}

#[inline]
fn ceil_bps(v: u128, bps: u128) -> u128 {
    (v * bps + (BPS_DEN - 1)) / BPS_DEN
}

/// Split a `community_sol` lamport amount into the immutable 4-bucket preset.
/// All products are in u128 (`community_sol < 2^64`, `bps <= 10^4` ⇒ product
/// `< 2^78`), so no overflow is possible. Organic/Creator FLOOR, Bagworker CEIL
/// (community floor never under-pays), Stewards takes the remainder so Σ is exact.
fn split_community_sol(community_sol: u64) -> Result<Buckets> {
    let v = community_sol as u128;
    let organic = floor_bps(v, ORGANIC_BPS) as u64; // FLOOR
    let bagworker = ceil_bps(v, BAGWORKER_BPS) as u64; // CEIL — community-floor leg never under-pays
    let creator = floor_bps(v, CREATOR_BPS) as u64; // FLOOR
    let assigned = organic as u128 + bagworker as u128 + creator as u128;
    let steward = v
        .checked_sub(assigned)
        .ok_or(FeeRouterError::SumMismatch)? as u64; // remainder sink
    // I1 Σ-conservation (holds by construction; assert anyway).
    require!(
        organic as u128 + bagworker as u128 + creator as u128 + steward as u128 == v,
        FeeRouterError::SumMismatch
    );
    // Floor guard with IDENTICAL flooring + `>=`: ceil(x) >= floor(x) is a
    // tautology -> un-trippable by rounding (odd lamports SUCCEED); fires only on a
    // real bps/arithmetic bug.
    require!(
        bagworker as u128 >= floor_bps(v, BAGWORKER_BPS),
        FeeRouterError::CommunityFloorViolated
    );
    Ok(Buckets {
        organic,
        bagworker,
        creator,
        steward,
    })
}

#[program]
pub mod fee_router {
    use super::*;

    pub fn ping(_ctx: Context<Ping>) -> Result<()> {
        msg!("fee_router: ping");
        Ok(())
    }

    // -----------------------------------------------------------------
    // Task 1.1 — register_coin (PRODUCTION instruction, always compiled).
    // -----------------------------------------------------------------

    /// Register a migrated coin: create its `CoinRegistry` PDA `[b"coin",
    /// coin_mint]` and pin the immutable routing preset.
    ///
    /// * `authority` — `registry.authority` is set to the payer's key, and since
    ///   program v2 item 1 that key MUST be `router_config.registrar` (the
    ///   allowlist, error 6026; closes [ref], [ref]). The C2 "only the authority may
    ///   act" gate still lives on the value-moving instructions (1.2+) via
    ///   `has_one = authority`. (GUARDRAIL 2, amended.)
    /// * Idempotent: Anchor's `init` rejects a second `register_coin` for the same
    ///   `coin_mint` (account already initialized) BEFORE this body; the
    ///   `!initialized` guard is the in-handler belt-and-braces.
    /// * v1 config guards: SOL-quoted only (`sol_leg_index ∈ {0,1}`) and token leg
    ///   Disabled|Burn (`token_leg_mode ∈ {0,1}`). Anything else -> `UnsupportedConfig`.
    ///
    /// CLOSED by coin treasury Phase 1 (spec 4.1): every call fails with
    /// `LegacyRegisterClosed` (6029), so no coin can be created the old way after
    /// the upgrade. The accounts (and their allowlist constraint) are unchanged;
    /// Anchor's `init` runs first and the whole transaction reverts.
    pub fn register_coin(_ctx: Context<RegisterCoin>, _args: RegisterCoinArgs) -> Result<()> {
        err!(FeeRouterError::LegacyRegisterClosed)
    }

    // -----------------------------------------------------------------
    // Program v2 item 1 — register allowlist (PRODUCTION, always compiled).
    // Spec: an internal file
    // -----------------------------------------------------------------

    /// Create the program-wide `RouterConfig` (once). Only this program's
    /// UPGRADE AUTHORITY may sign: the handler proves it from the ProgramData
    /// account (canonical address, upgradeable-loader owner, ProgramData state
    /// tag, authority present and equal to the signer). Nobody can front-run the
    /// init, and it grants nothing the upgrade authority does not already hold.
    pub fn init_router_config(
        ctx: Context<InitRouterConfig>,
        admin: Pubkey,
        registrar: Pubkey,
    ) -> Result<()> {
        require_keys_neq!(admin, Pubkey::default(), FeeRouterError::InvalidAdmin);

        require_upgrade_authority(
            &ctx.accounts.program_data,
            &ctx.accounts.upgrade_authority.key(),
        )?;

        let config = &mut ctx.accounts.router_config;
        config.version = RouterConfig::VERSION;
        config.bump = ctx.bumps.router_config;
        config.admin = admin;
        config.registrar = registrar;
        config.paused = 0;
        config.organic_wallet = Pubkey::default();
        config.hyphae_publisher = Pubkey::default();
        config.round_key = Pubkey::default();
        config.reserved = [0u8; 95];
        msg!("fee_router: router_config admin {} registrar {}", admin, registrar);
        Ok(())
    }

    /// Rotate the allowlisted registrar (`config.admin` signs). `Pubkey::default()`
    /// pauses registration: nobody can sign as the default key.
    pub fn set_registrar(ctx: Context<AdminConfig>, registrar: Pubkey) -> Result<()> {
        ctx.accounts.router_config.registrar = registrar;
        msg!("fee_router: registrar set to {}", registrar);
        Ok(())
    }

    /// Hand the config admin to a new key (`config.admin` signs). The default key
    /// is refused: it would lock the config forever.
    pub fn set_admin(ctx: Context<AdminConfig>, new_admin: Pubkey) -> Result<()> {
        require_keys_neq!(new_admin, Pubkey::default(), FeeRouterError::InvalidAdmin);
        ctx.accounts.router_config.admin = new_admin;
        msg!("fee_router: admin set to {}", new_admin);
        Ok(())
    }

    // -----------------------------------------------------------------
    // Coin treasury Phase 1 (fee-router v2). Handlers live in v2.rs; the
    // frozen contract is an internal file.
    // -----------------------------------------------------------------

    /// Pause (1) or resume (0) every value-moving instruction (`config.admin`).
    /// It never moves money.
    pub fn set_paused(ctx: Context<AdminConfig>, paused: bool) -> Result<()> {
        ctx.accounts.router_config.paused = paused as u8;
        msg!("fee_router: set_paused paused={}", paused as u8);
        Ok(())
    }

    /// Where platform rounds pay Organic and the treasury of every new coin
    /// (`config.admin`). The default key is refused (6036).
    pub fn set_organic_wallet(ctx: Context<AdminConfig>, wallet: Pubkey) -> Result<()> {
        require_keys_neq!(wallet, Pubkey::default(), FeeRouterError::OrganicWalletNotSet);
        ctx.accounts.router_config.organic_wallet = wallet;
        msg!("fee_router: set_organic_wallet wallet={}", wallet);
        Ok(())
    }

    /// The key that signs rounds in place of the registrar (`config.admin` signs, as in
    /// `set_registrar`). `Pubkey::default()` gives the rounds back to the registrar.
    pub fn set_round_key(ctx: Context<AdminConfig>, key: Pubkey) -> Result<()> {
        ctx.accounts.router_config.round_key = key;
        msg!("fee_router: set_round_key key={}", key);
        Ok(())
    }

    /// The only Hyphae community admin whose vaults may be linked. Signed by this
    /// program's UPGRADE AUTHORITY, proven from ProgramData like
    /// `init_router_config` (6027), not by `config.admin`: the publisher decides
    /// where every coin's contributor money goes, so it sits behind the same key
    /// (and delay) as the code itself. Default = linking off.
    pub fn set_hyphae_publisher(ctx: Context<SetHyphaePublisher>, publisher: Pubkey) -> Result<()> {
        require_upgrade_authority(
            &ctx.accounts.program_data,
            &ctx.accounts.upgrade_authority.key(),
        )?;
        ctx.accounts.router_config.hyphae_publisher = publisher;
        msg!("fee_router: set_hyphae_publisher publisher={}", publisher);
        Ok(())
    }

    /// Transaction A for a new coin: registry + rules card (+ optional home rents).
    pub fn register_coin_v2(
        ctx: Context<RegisterCoinV2>,
        pool_state: Pubkey,
        platform_config: Pubkey,
        sol_leg_index: u8,
        pledge_contributor_pct: u8,
        pledge_community_pct: u8,
    ) -> Result<()> {
        v2::handle_register_coin_v2(ctx, pool_state, platform_config, sol_leg_index, pledge_contributor_pct, pledge_community_pct)
    }

    /// Top each of a new coin's three homes up to its rent floor (anyone).
    pub fn open_coin_accounts(ctx: Context<OpenCoinAccounts>) -> Result<()> {
        v2::handle_open_coin_accounts(ctx)
    }

    /// One round for one new coin: collect, split, pay; round custody ends at 0.
    pub fn collect_and_split(ctx: Context<CollectAndSplit>, round: u64) -> Result<()> {
        v2::handle_collect_and_split(ctx, round)
    }

    /// Pay creator pending above its rent floor to the creator wallet (anyone).
    pub fn pay_creator(ctx: Context<PayCreator>) -> Result<()> {
        v2::handle_pay_creator(ctx)
    }

    /// Create the platform round state (anyone, once).
    pub fn init_platform_round(ctx: Context<InitPlatformRound>) -> Result<()> {
        v2::handle_init_platform_round(ctx)
    }

    /// Claim the shared LaunchLab fee box into platform round custody.
    pub fn claim_platform_vault(ctx: Context<ClaimPlatformVault>, round: u64) -> Result<()> {
        v2::handle_claim_platform_vault(ctx, round)
    }

    /// Credit one new coin's share of the curve forward, split four ways.
    pub fn credit_forward(
        ctx: Context<CreditForward>,
        round: u64,
        coin: Pubkey,
        lamports: u64,
        attribution_hash: [u8; 32],
    ) -> Result<()> {
        v2::handle_credit_forward(ctx, round, coin, lamports, attribution_hash)
    }

    /// Pay what is left in platform round custody to `organic_wallet`.
    pub fn close_platform_round(ctx: Context<ClosePlatformRound>, round: u64) -> Result<()> {
        v2::handle_close_platform_round(ctx, round)
    }

    /// The current creator wallet moves the payouts to a new wallet.
    pub fn set_creator_wallet(ctx: Context<SetCreatorWallet>, new_wallet: Pubkey) -> Result<()> {
        v2::handle_set_creator_wallet(ctx, new_wallet)
    }

    /// Link the coin's genuine Hyphae vault, once (registrar).
    pub fn bind_contributor_vault(ctx: Context<BindContributorVault>) -> Result<()> {
        v2::handle_bind_contributor_vault(ctx)
    }

    /// Pay `amount` from the contributor pot to the linked Hyphae vault (registrar).
    /// `expected_paid_before` must equal `rules.paid_to_contributors` (6049), so a
    /// retry or two runs at once can never pay the same epoch twice.
    pub fn pay_contributors(
        ctx: Context<PayContributors>,
        amount: u64,
        hyphae_epoch: u64,
        expected_paid_before: u64,
    ) -> Result<()> {
        v2::handle_pay_contributors(ctx, amount, hyphae_epoch, expected_paid_before)
    }

    /// [ref]: 30 days after registration, a coin that did not graduate leaves its contributor
    /// pot to Organic. Anybody may call it; it refuses for every coin that graduated.
    pub fn sweep_ungraduated_pot(ctx: Context<SweepUngraduatedPot>) -> Result<()> {
        v2::handle_sweep_ungraduated_pot(ctx)
    }

    // -----------------------------------------------------------------
    // Task 1.2 — claim_and_route (PRODUCTION instruction, always compiled).
    //
    // Composes TWO of the FROZEN cpi.rs helpers — (i) claim_platform_fee and
    // (iii) collect_creator_fee — behind a load-bearing validation gate. The
    // gate (owner + ground-truth field checks + forward-only cursor) runs IN FULL
    // before the first invoke_signed, so a forged registry entry fails closed
    // before ANY value moves. Per-CPI tight delta capture records the harvested
    // amounts into the `init` settle marker (I2 set-once + receipt) and advances
    // the I1 route cursor. The LP-lock Fee-Key leg (collect_cp_fees) is deferred
    // in v1 (0-value, not in RouteReceipt, proven in isolation) — see the
    // in-handler note below.
    // -----------------------------------------------------------------

    /// Claim and route one settle epoch's Raydium fees for a registered coin.
    ///
    /// VALIDATION GATE (all BEFORE the first CPI): the recorded `pool_state` is
    /// proven the REAL CPMM pool whose `pool_creator @40` is the Router PDA
    /// (CPMM-owned) and this coin's own pool (WSOL on the `sol_leg_index` side,
    /// `registry.coin_mint` on the other), the recorded `platform_config` is proven the REAL LaunchLab
    /// config whose `platform_fee_wallet @16` is the Router PDA (LaunchLab-owned),
    /// the passed `launchlab_pool_state` is proven the REAL bonding pool of THIS
    /// coin (LaunchLab-owned, `base_mint @205` == `registry.project_mint` ==
    /// `registry.coin_mint`, `platform_config @173` == the validated config — Task 1.5), and `epoch`
    /// must strictly advance `registry.route_cursor`.
    pub fn claim_and_route(ctx: Context<ClaimAndRoute>, epoch: u64) -> Result<()> {
        let router_key = ctx.accounts.router_pda.key();
        // Coin treasury Phase 1: the pause, and no new coin on the old route.
        v2::require_running(&ctx.accounts.router_config)?;
        {
            let rules = &ctx.accounts.coin_rules;
            require!(
                *rules.owner != crate::ID && rules.data_is_empty(),
                FeeRouterError::NewCoinOnOldRoute
            );
        }

        // ---- VALIDATION GATE (all BEFORE the first invoke_signed) ----
        // CPI target executables: both program accounts are pinned to the known
        // ids before any invoke_signed forwards the Router PDA as signer
        // (multi-reviewer 2026-07-14 — closes the arbitrary-CPI-target class
        // ahead of any delegated/permissionless claim path).
        require_keys_eq!(
            ctx.accounts.launchlab_program.key(),
            LAUNCHLAB_PROGRAM_ID,
            FeeRouterError::WrongLaunchlabProgram
        );
        require_keys_eq!(
            ctx.accounts.cpmm_program.key(),
            CPMM_PROGRAM_ID,
            FeeRouterError::WrongCpmmProgram
        );
        // pool_state: real CPMM pool whose pool_creator is our Router PDA.
        {
            let ps = &ctx.accounts.pool_state;
            require_keys_eq!(*ps.owner, CPMM_PROGRAM_ID, FeeRouterError::WrongPoolOwner);
            let data = ps.try_borrow_data()?;
            require!(
                data.len() >= CP_POOL_CREATOR_FEES_1_OFF.end,
                FeeRouterError::WrongPoolOwner
            );
            let pc = Pubkey::try_from(&data[POOL_CREATOR_OFF])
                .expect("32-byte slice guaranteed by the len check above");
            require_keys_eq!(pc, router_key, FeeRouterError::WrongPoolCreator);
            // PoolState.amm_config @8 must bind the share PDA to this pool's tier,
            // including when creator fees are zero and the collection CPI skips.
            let amm_config = Pubkey::try_from(&data[8..40])
                .expect("32-byte slice guaranteed by the pool_creator len check");
            require_keys_eq!(
                amm_config,
                ctx.accounts.cpmm_amm_config.key(),
                FeeRouterError::WrongCpmmAmmConfig
            );
            // The pool must be this coin's own, the same check as collect_and_split:
            // WSOL on the `sol_leg_index` side, the registry's coin on the other.
            let registry = &ctx.accounts.registry;
            let (sol_mint, coin_mint) = v2::pool_mints(&data, registry.sol_leg_index);
            require!(
                sol_mint == v2::NATIVE_MINT
                    && registry.quote_mint == v2::NATIVE_MINT
                    && coin_mint == registry.coin_mint,
                FeeRouterError::WrongPoolMint
            );
        }
        // platform_config: real LaunchLab config whose platform_fee_wallet is our PDA.
        {
            let cfg = &ctx.accounts.platform_config;
            require_keys_eq!(
                *cfg.owner,
                LAUNCHLAB_PROGRAM_ID,
                FeeRouterError::WrongPlatformConfigOwner
            );
            let data = cfg.try_borrow_data()?;
            require!(
                data.len() >= PLATFORM_FEE_WALLET_OFF.end,
                FeeRouterError::WrongPlatformConfigOwner
            );
            let fw = Pubkey::try_from(&data[PLATFORM_FEE_WALLET_OFF])
                .expect("32-byte slice guaranteed by the len check above");
            require_keys_eq!(fw, router_key, FeeRouterError::WrongPlatformFeeWallet);
        }
        // launchlab_pool_state: real LaunchLab bonding pool, pinned to THIS coin
        // and THIS config (Task 1.5 — closes the 1.2 carry-forward). Without the
        // base_mint pin, a config-consistent WRONG pool (another coin under the
        // same platform config) passed every gate and its fee was claimed into
        // our custody (bench-reproduced). Owner first (field bytes untrusted
        // otherwise), then the identity pin, then the pool<->config linkage
        // (enforced HERE pre-CPI instead of borrowed from LaunchLab).
        {
            let lp = &ctx.accounts.launchlab_pool_state;
            require_keys_eq!(
                *lp.owner,
                LAUNCHLAB_PROGRAM_ID,
                FeeRouterError::WrongLaunchlabPoolOwner
            );
            let data = lp.try_borrow_data()?;
            require!(
                data.len() >= LAB_POOL_BASE_MINT_OFF.end,
                FeeRouterError::WrongLaunchlabPoolOwner
            );
            let base_mint = Pubkey::try_from(&data[LAB_POOL_BASE_MINT_OFF])
                .expect("32-byte slice guaranteed by the len check above");
            require_keys_eq!(
                base_mint,
                ctx.accounts.registry.project_mint,
                FeeRouterError::WrongLaunchlabPoolMint
            );
            // A coin has one mint on the curve and on the CPMM pool.
            require_keys_eq!(
                base_mint,
                ctx.accounts.registry.coin_mint,
                FeeRouterError::WrongLaunchlabPoolMint
            );
            let cfg = Pubkey::try_from(&data[LAB_POOL_PLATFORM_CONFIG_OFF])
                .expect("32-byte slice guaranteed by the len check above");
            require_keys_eq!(
                cfg,
                ctx.accounts.platform_config.key(),
                FeeRouterError::WrongLaunchlabPoolConfig
            );
        }
        // Leg (i-b) (the shared fee box) was REMOVED by coin treasury Phase 1
        // (spec 4.4): the box mixes every coin's curve fee, so it is claimed once
        // per platform round by `claim_platform_vault`. Slots 12-13 stay in the
        // account list as ignored placeholders (interface decision 6).
        // I1 forward-only cursor (before any value moves).
        require!(
            epoch > ctx.accounts.registry.route_cursor,
            FeeRouterError::CursorRegression
        );

        // CARRIED-FORWARD HARDENING (multi-reviewer 2026-06-26; none is a live
        // custody hole in v1 — the recipients are bound by Raydium's own CPI
        // guards (6001/2015/2012, proven), the pilot pool is operator-operated —
        // but each tightens custody before mainnet / 3rd-party coins).
        // CLOSED by Task 1.5 (2026-07-03): launchlab_pool_state binding (the
        // owner/base_mint/platform_config gate above, 6018/6019/6020) and the
        // sol_leg_index == 1 leg-swap positive (bench claim-and-route-leg1).
        // STILL OPEN:
        //   * Recipient ATAs (platform_fee_recipient / creator_token_0/1) are not
        //     independently asserted == ata(router_pda, mint); custody currently
        //     leans on Raydium's associated_token::authority guard. Add the explicit
        //     derivation assert to remove the closed-source dependency.
        //   * WSOL-leg aliasing: in a real WSOL-quoted pool platform_fee_recipient
        //     == the creator SOL-leg ATA. The per-CPI tight delta capture stays
        //     correct, but platform_lamports + community_sol then share ONE physical
        //     ATA — 1.3 disburse MUST NOT over-spend it.

        let bump = ctx.bumps.router_pda;
        let seeds: &[&[&[u8]]] = &[&[ROUTER_SEED, &[bump]]];
        let a = &ctx.accounts;

        // ---- (i) claim_platform_fee — tight delta around the helper ----
        // Deterministic skip ([ref]): vault-push pools accrue NOTHING in-pool
        // (the fee goes to the leg (i-b) vault at trade time), and LaunchLab's
        // own claim_platform_fee reverts with NoAssetsToCollect (6009) on a
        // zero in-pool balance — which would abort the WHOLE composed claim,
        // vault leg included. Read the in-pool platform_fee scalar from the
        // already-validated (owner/base_mint/platform_config-gated) pool and
        // run leg (i) only when it holds value — the exact mirror of leg
        // (i-b)'s absent/empty-vault skip below.
        let in_pool_fee = {
            let data = a.launchlab_pool_state.try_borrow_data()?;
            if data.len() >= LAB_POOL_PLATFORM_FEE_OFF.end {
                u64::from_le_bytes(
                    data[LAB_POOL_PLATFORM_FEE_OFF]
                        .try_into()
                        .expect("8-byte slice guaranteed by the len check above"),
                )
            } else {
                0
            }
        };
        let platform_lamports = if in_pool_fee > 0 {
            let plat_before = read_spl_amount(&a.platform_fee_recipient);
            cpi::collect_platform_fee_cpi(
                &a.launchlab_program.to_account_info(),
                &a.router_pda.to_account_info(), // platform_fee_wallet (signer)
                &a.launchlab_authority.to_account_info(),
                &a.launchlab_pool_state.to_account_info(),
                &a.platform_config.to_account_info(),
                &a.launchlab_quote_vault.to_account_info(),
                &a.platform_fee_recipient.to_account_info(),
                &a.quote_mint.to_account_info(),
                &a.token_program.to_account_info(),
                &a.system_program.to_account_info(),
                &a.associated_token_program.to_account_info(),
                seeds,
            )?;
            read_spl_amount(&a.platform_fee_recipient).saturating_sub(plat_before)
        } else {
            msg!("fee_router: in-pool platform fee zero/absent — leg (i) skipped");
            0
        };

        // Leg (i-b) removed (see the gate note above): the log keeps `vault=0`
        // so the old parser (parse-routed-log.ts) still reads every field.
        let vault_lamports: u64 = 0;

        // NOTE — the LP-lock Fee-Key leg (collect_cp_fees) is INTENTIONALLY NOT
        // composed here in v1. It is deferred / 0-value / absent from RouteReceipt
        // per the locked model, and is proven in isolation by the bench's anchor_ii
        // mode. Composing it is infeasible against the cloned pool the creator-fee
        // proof must patch (the closed-source lock panics at locked_liquidity.rs:111
        // on the patched pool, any CPI order), so the Fee-Key harvest defers to its
        // own future instruction once it carries value. v1 routes (i) + (iii) only.

        // ---- (iii) collect_creator_fee — tight deltas around the helper ----
        // Deterministic skip (5d, same guard shape as legs (i)/(i-b)): the CPMM
        // reverts NoFeeCollect (6014) when both in-pool creator-fee scalars are
        // zero, which would abort the WHOLE composed claim — and it does so
        // deterministically at the FIRST claim epoch after migration (platform
        // vault funded during bonding; creator fees only accrue from
        // post-migration CPMM trades). Read both scalars from the
        // already-validated (owner/pool_creator-gated, has_one-bound) pool and
        // run leg (iii) only when either holds value.
        let in_pool_creator_fee = {
            let data = a.pool_state.try_borrow_data()?;
            if data.len() >= CP_POOL_CREATOR_FEES_1_OFF.end {
                let f0 = u64::from_le_bytes(
                    data[CP_POOL_CREATOR_FEES_0_OFF]
                        .try_into()
                        .expect("8-byte slice guaranteed by the len check above"),
                );
                let f1 = u64::from_le_bytes(
                    data[CP_POOL_CREATOR_FEES_1_OFF]
                        .try_into()
                        .expect("8-byte slice guaranteed by the len check above"),
                );
                f0.saturating_add(f1)
            } else {
                0
            }
        };
        let (d0, d1) = if in_pool_creator_fee > 0 {
            let c0_before = read_spl_amount(&a.creator_token_0);
            let c1_before = read_spl_amount(&a.creator_token_1);
            cpi::collect_creator_fee_cpi(
                &a.cpmm_program.to_account_info(),
                &a.router_pda.to_account_info(), // creator (signer)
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
                seeds,
            )?;
            (
                read_spl_amount(&a.creator_token_0).saturating_sub(c0_before),
                read_spl_amount(&a.creator_token_1).saturating_sub(c1_before),
            )
        } else {
            msg!("fee_router: in-pool creator fee zero — leg (iii) skipped");
            (0, 0)
        };
        // sol_leg_index selects which leg is the SOL (cash) leg.
        let (community_sol, community_token) = if a.registry.sol_leg_index == 0 {
            (d0, d1)
        } else {
            (d1, d0)
        };

        // ---- [ref] platform-fee forward (step 3b, [ref]) ----
        // Fold FORWARD_BPS of the claimed platform fee into the community pool
        // PRE-split; the recorded Organic platform slice drops by the same
        // amount (conservation-exact: forward <= platform_lamports by FLOOR, and
        // the checked_add maps an unrepresentable community total to the
        // conservation error 6010 — unreachable for real lamport supplies).
        let forward = floor_bps(platform_lamports as u128, FORWARD_BPS) as u64;
        let community_sol = community_sol
            .checked_add(forward)
            .ok_or(FeeRouterError::SumMismatch)?;
        let platform_lamports = platform_lamports - forward;

        // ---- persist receipt + advance cursor ----
        let receipt_bump = ctx.bumps.settle_marker;
        let marker = &mut ctx.accounts.settle_marker;
        marker.platform_lamports = platform_lamports;
        marker.community_sol = community_sol;
        marker.community_token = community_token;
        marker.bump = receipt_bump;
        ctx.accounts.registry.route_cursor = epoch;

        msg!(
            "fee_router: routed epoch {} platform={} community_sol={} community_token={} forward={} vault={}",
            epoch,
            platform_lamports,
            community_sol,
            community_token,
            forward,
            vault_lamports
        );
        Ok(())
    }

    // -----------------------------------------------------------------
    // Task 1.3 — disburse (PRODUCTION instruction, always compiled).
    //
    // Pays BAGWORKERS only, in NATIVE SOL, from the per-coin native custody PDA.
    // The 4-bucket split (C1) is derived from the 1.2 RouteReceipt's recorded
    // `community_sol` (aliasing-safe — NEVER a custody balance). Guarded by the H3
    // global-monotonic nonce, the H1 per-epoch bagworker ceiling, a backward-epoch
    // block, a liquidity check, and I2 set-once idempotency (the `init` paid
    // marker). Fail-closed before unwrap: the per-epoch UnwrapReceipt MUST exist.
    // `settle_unwrap` (the WSOL->native producer of that marker) NOW EXISTS (see
    // below); the Organic/Creator/Steward one-shot payouts remain the DEFERRED
    // fast-follow — NOT in 1.3.
    // -----------------------------------------------------------------

    /// Disburse one bagworker payout for `epoch` to `recipient`, in native SOL,
    /// from the per-coin custody PDA. `epoch`/`claim_nonce`/`lamports` are args;
    /// the payee is the `recipient` ACCOUNT. The bagworker bucket (CEIL leg of the
    /// recorded `community_sol`) caps the cumulative per-epoch total.
    ///
    /// OPERATIONAL INVARIANT — MONOTONIC EPOCH DISBURSEMENT (carry-forward hardening):
    /// the per-epoch bagworker ceiling is tracked by a SINGLE registry cursor
    /// (`disburse_epoch` / `epoch_disbursed`), not per-epoch state. `EpochRegression`
    /// (`epoch >= disburse_epoch`) plus the strictly-greater roll-reset mean epochs MUST
    /// be disbursed in non-decreasing order, each finished before the next begins.
    /// Disbursing a higher epoch first PERMANENTLY locks any skipped lower epoch (6012
    /// forever); its bagworker bucket is then recoverable only via `sweep_remainder`
    /// (1.4) to treasury, NOT payable to its bagworkers. This FAILS SAFE (it locks,
    /// never double-funds), and the v1 pilot's single operator-operated orchestrator
    /// disburses in order. Before 3rd-party coins, consider per-epoch ceiling markers
    /// (`[b"disbursed", coin, epoch]`) so any-order disbursement cannot strand funds.
    pub fn disburse(
        ctx: Context<Disburse>,
        epoch: u64,
        lamports: u64,
        claim_nonce: u64,
    ) -> Result<()> {
        v2::require_running(&ctx.accounts.router_config)?;
        let reg = &mut ctx.accounts.registry;

        // (1) backward-epoch guard (bucket-fund integrity).
        require!(epoch >= reg.disburse_epoch, FeeRouterError::EpochRegression);
        // (2) H3 nonce pin (global monotonic; == reward_claims.id high-water off-chain).
        let want = reg
            .last_claim_nonce
            .checked_add(1)
            .ok_or(FeeRouterError::NonceOutOfOrder)?;
        require!(claim_nonce == want, FeeRouterError::NonceOutOfOrder);

        // (3) aliasing-safe base: the RECORDED community_sol from the 1.2 marker (NOT a balance).
        let community_sol = ctx.accounts.route_receipt.community_sol;
        // Defense-in-depth: the unwrap marker (the fail-closed gate) must echo the SAME
        // base the future settle_unwrap copied from the route receipt; a divergence fails
        // closed (consistent with the SumMismatch / CommunityFloorViolated asserts).
        require!(
            ctx.accounts.unwrap_marker.community_sol == community_sol,
            FeeRouterError::UnwrapMismatch
        );
        // (4) C1 split (Σ + floor asserts inside).
        let buckets = split_community_sol(community_sol)?;

        // (5) epoch roll: reset the running bagworker total on a strictly-greater epoch.
        if epoch > reg.disburse_epoch {
            reg.epoch_disbursed = 0;
            reg.disburse_epoch = epoch;
        }
        // (6) H1 bagworker ceiling (the legitimately-routed bagworker amount).
        let total = reg
            .epoch_disbursed
            .checked_add(lamports)
            .ok_or(FeeRouterError::EpochCeilingExceeded)?;
        require!(
            total <= buckets.bagworker,
            FeeRouterError::EpochCeilingExceeded
        );
        // (7) liquidity.
        // Liquidity guard. NOTE: a near-drain leaving custody in (0, rent_exempt_min)
        // reverts at the system-program layer (opaque CPI error), not via this 6009; the
        // bagworker ceiling (<= 50% of community_sol) + the unwrap rent reserve keep
        // custody well above the rent floor in practice.
        require!(
            lamports <= ctx.accounts.custody.to_account_info().lamports(),
            FeeRouterError::Insufficient
        );

        // (8) PDA-signed NATIVE transfer custody -> recipient (Anchor system_program::transfer).
        let coin = reg.coin_mint;
        let bump = ctx.bumps.custody;
        let signer: &[&[&[u8]]] = &[&[CUSTODY_SEED, coin.as_ref(), &[bump]]];
        anchor_lang::system_program::transfer(
            // anchor-lang 1.1.2: CpiContext::new takes the program's Pubkey (NOT an AccountInfo
            // as in <=0.30 / the hand-rolled cpi.rs helpers). `.key()` is the deliberate
            // version-correct form — do NOT change it to `.to_account_info()`.
            CpiContext::new(
                ctx.accounts.system_program.key(),
                anchor_lang::system_program::Transfer {
                    from: ctx.accounts.custody.to_account_info(),
                    to: ctx.accounts.recipient.to_account_info(),
                },
            )
            .with_signer(signer),
            lamports,
        )?;

        // (9) commit cursors + marker (paid_marker `init` persisted by Anchor = idempotency).
        reg.epoch_disbursed = total;
        reg.last_claim_nonce = claim_nonce;
        ctx.accounts.paid_marker.bump = ctx.bumps.paid_marker;

        msg!(
            "fee_router: disburse epoch={} nonce={} lamports={} csol={} buckets[o={} b={} c={} s={}]",
            epoch,
            claim_nonce,
            lamports,
            community_sol,
            buckets.organic,
            buckets.bagworker,
            buckets.creator,
            buckets.steward
        );
        Ok(())
    }

    // -----------------------------------------------------------------
    // settle_unwrap (PRODUCTION instruction, always compiled).
    //
    // The PRODUCER of the [b"unwrapped", coin, epoch] marker that disburse (1.3)
    // requires. ONE SPL-Token CloseAccount of the Router's quote-leg WSOL ATA
    // (ata(router_pda, quote_mint)) -> ALL lamports (community_sol + aliased
    // platform_lamports + ~0.00204 SOL rent reserve) land in the native custody
    // PDA [b"custody", coin_mint] as commingled lamports. The marker records ONLY
    // community_sol (the disburse base + sweep-reconciliation echo); the platform-
    // fee + rent surplus is Router residual recovered by sweep_remainder (1.4).
    // C2 authority-gated. Signed by the Router seed [b"router", bump] (the WSOL ATA
    // owner / CloseAccount authority).
    // -----------------------------------------------------------------

    /// Unwrap one epoch's SOL-leg WSOL ATA to native lamports in custody, and init
    /// the per-epoch unwrap marker. Must run AFTER claim_and_route(epoch) (reads its
    /// RouteReceipt) and BEFORE disburse(epoch) (which fail-closes without this marker).
    ///
    /// OPERATIONAL INVARIANT — PER-EPOCH UNWRAP ORDERING (parity with `disburse`'s
    /// monotonic-epoch note): the closed WSOL ATA `ata(router_pda, quote_mint)` is a
    /// SINGLE GLOBAL account, NOT per-epoch, whereas the `[b"unwrapped", coin, epoch]`
    /// marker IS per-epoch. The orchestrator MUST complete `claim_and_route(epoch) ->
    /// settle_unwrap(epoch)` before the next `claim_and_route(epoch+1)`. If
    /// `claim_and_route(epoch+1)` runs first, epoch+1's fees accrue into the SAME
    /// physical ATA; `settle_unwrap(epoch)` then sweeps epoch + epoch+1 commingled into
    /// custody (the marker still records only `community_sol(epoch)`), and the later
    /// `settle_unwrap(epoch+1)` fails (ATA already closed) -> `disburse(epoch+1)` is
    /// blocked at 3012 and epoch+1's community funds strand until `sweep_remainder`
    /// (1.4) recovers them. This FAILS SAFE (strands, never double-pays/misroutes); the
    /// single operator-operated in-order orchestrator avoids it.
    pub fn settle_unwrap(ctx: Context<SettleUnwrap>, epoch: u64) -> Result<()> {
        v2::require_running(&ctx.accounts.router_config)?;
        let router_key = ctx.accounts.router_pda.key();

        // (1) Pin the token program (we hand-roll the CloseAccount CPI).
        require_keys_eq!(
            ctx.accounts.token_program.key(),
            TOKEN_PROGRAM_ID,
            FeeRouterError::WrongTokenProgram
        );

        // (2) Bind the account-to-close to the Router's canonical quote-leg ATA.
        // Closing the wrong account is irreversible — derive and assert.
        let expected_ata = Pubkey::find_program_address(
            &[
                router_key.as_ref(),
                TOKEN_PROGRAM_ID.as_ref(),
                ctx.accounts.registry.quote_mint.as_ref(),
            ],
            &ASSOCIATED_TOKEN_PROGRAM_ID,
        )
        .0;
        require_keys_eq!(
            ctx.accounts.wsol_ata.key(),
            expected_ata,
            FeeRouterError::WrongUnwrapAta
        );

        // (3) The disburse/sweep-reconciliation base = the 1.2 receipt's community_sol.
        let community_sol = ctx.accounts.route_receipt.community_sol;

        // (4) Close the WSOL ATA -> ALL lamports into custody. PDA-signed by Router seed.
        let bump = ctx.bumps.router_pda;
        let signer: &[&[&[u8]]] = &[&[ROUTER_SEED, &[bump]]];
        cpi::close_token_account_cpi(
            &ctx.accounts.token_program.to_account_info(),
            &ctx.accounts.wsol_ata.to_account_info(),
            &ctx.accounts.custody.to_account_info(),
            &ctx.accounts.router_pda.to_account_info(),
            signer,
        )?;

        // (5) Persist the marker echoing community_sol (disburse 6013 cross-check).
        let marker = &mut ctx.accounts.unwrap_marker;
        marker.community_sol = community_sol;
        marker.bump = ctx.bumps.unwrap_marker;

        msg!(
            "fee_router: settle_unwrap epoch={} community_sol={} ata={}",
            epoch,
            community_sol,
            expected_ata
        );
        Ok(())
    }

    // -----------------------------------------------------------------
    // sweep_remainder (Task 1.4, PRODUCTION instruction, always compiled).
    //
    // Recovers the FULL native-custody residual of a STRICTLY-CLOSED epoch to the
    // immutable registry.treasury: rent reserve + aliased platform-fee surplus +
    // the un-paid Organic/Creator/Steward buckets + any monotonic-skip stranded
    // bagworker remainder. Reads the LIVE custody balance and PDA-signed-transfers
    // EXACTLY that amount custody -> treasury, draining custody to EXACTLY 0
    // (-> RentState::Uninitialized, allowed + reaped; settle_unwrap(N+1) re-creates
    // it, so the drain is reversible). The routine sweep refuses the live/future
    // epoch (epoch >= disburse_epoch) via the strict-closed cursor guard; the
    // current epoch's end-of-life drain uses sweep_terminal. C2 authority-gated.
    // Does NOT read route_receipt/unwrap_marker — operates on raw custody balance so
    // a marker-missing/commingle-stranded epoch is still recoverable.
    // -----------------------------------------------------------------

    /// Sweep a strictly-closed epoch's full custody residual to `registry.treasury`.
    ///
    /// OPERATIONAL INVARIANT — COMMINGLED CUSTODY (parity with `disburse`/`settle_unwrap`
    /// monotonic notes): custody `[b"custody", coin_mint]` is a SINGLE per-coin account with
    /// NO epoch in its seed, so the drain always takes the WHOLE live balance; the `epoch` arg
    /// only selects the marker + the ordering guard. The disburse cursor advances ONLY inside
    /// `disburse(N+1)`, which requires `settle_unwrap(N+1)` already funded custody — so by the
    /// time `sweep_remainder(N)` becomes legal (`N < disburse_epoch`), custody already holds
    /// epoch N+1's settled funds COMMINGLED with N's residual, and this drain sends BOTH to
    /// treasury. Therefore the PER-EPOCH drain is `sweep_terminal(N)` (run at
    /// `disburse_epoch == N`, after that epoch's `disburse` calls, before `claim_and_route(N+1)`);
    /// `sweep_remainder` is the GUARDED recovery path for an older closed / skip-stranded epoch
    /// and must only be used when no newer epoch's funds should remain on-chain (true wind-down
    /// or an abandoned tail). It FAILS SAFE — funds always reach the immutable, `has_one`-bound
    /// `registry.treasury` (recoverable), never lost — but the single in-order orchestrator is
    /// what keeps a live epoch's bagworker funds from being swept before payout.
    pub fn sweep_remainder(ctx: Context<SweepRemainder>, epoch: u64) -> Result<()> {
        v2::require_running(&ctx.accounts.router_config)?;
        // (1) ordering: only a strictly-closed epoch (cursor advanced past it).
        require!(
            epoch < ctx.accounts.registry.disburse_epoch,
            FeeRouterError::EpochNotClosed
        );
        // (2) drain the LIVE custody balance to EXACTLY 0 (raw balance; never stale).
        let swept = sweep_custody_to_treasury(
            &ctx.accounts.custody,
            &ctx.accounts.treasury,
            &ctx.accounts.system_program,
            &ctx.accounts.registry.coin_mint,
            ctx.bumps.custody,
        )?;
        // (3) set-once replay marker.
        ctx.accounts.swept_marker.bump = ctx.bumps.swept_marker;
        msg!(
            "fee_router: sweep_remainder epoch={} lamports={} treasury={}",
            epoch,
            swept,
            ctx.accounts.treasury.key()
        );
        Ok(())
    }

    // -----------------------------------------------------------------
    // sweep_terminal (Task 1.4, PRODUCTION instruction, always compiled).
    //
    // The deliberate end-of-life drain of the coin's CURRENT (last) epoch — its
    // distinct discriminator + [b"swept_terminal"] marker are the operator's
    // "this coin is retired" assertion. Same drain-to-exactly-0 mechanic; guard is
    // epoch == disburse_epoch (the live epoch the routine sweep refuses). Closes the
    // terminal-strand: the last epoch is never < disburse_epoch, so without this it
    // could never be swept.
    // -----------------------------------------------------------------

    /// Terminal end-of-life drain of the current epoch's full custody residual.
    pub fn sweep_terminal(ctx: Context<SweepTerminal>, epoch: u64) -> Result<()> {
        v2::require_running(&ctx.accounts.router_config)?;
        require!(
            epoch == ctx.accounts.registry.disburse_epoch,
            FeeRouterError::NotTerminalEpoch
        );
        let swept = sweep_custody_to_treasury(
            &ctx.accounts.custody,
            &ctx.accounts.treasury,
            &ctx.accounts.system_program,
            &ctx.accounts.registry.coin_mint,
            ctx.bumps.custody,
        )?;
        ctx.accounts.swept_marker.bump = ctx.bumps.swept_marker;
        msg!(
            "fee_router: sweep_terminal epoch={} lamports={} treasury={}",
            epoch,
            swept,
            ctx.accounts.treasury.key()
        );
        Ok(())
    }

    // -----------------------------------------------------------------
    // Task 1.0 re-proof gate — TEST-ONLY (cfg-gated, default OFF).
    // -----------------------------------------------------------------

    /// Re-prove mechanic (i): drive LaunchLab `claim_platform_fee` through the
    /// Router via the shared `collect_platform_fee_cpi` helper.
    #[cfg(feature = "reproof-gate")]
    pub fn reprove_collect_platform_fee(ctx: Context<ReproveCollectPlatformFee>) -> Result<()> {
        let bump = ctx.bumps.router_pda;
        let seeds: &[&[&[u8]]] = &[&[ROUTER_SEED, &[bump]]];
        let a = &ctx.accounts;
        cpi::collect_platform_fee_cpi(
            &a.launchlab_program,
            &a.platform_fee_wallet,
            &a.authority_pda,
            &a.pool_state,
            &a.platform_config,
            &a.quote_vault,
            &a.recipient_token_account,
            &a.quote_mint,
            &a.token_program,
            &a.system_program,
            &a.associated_token_program,
            seeds,
        )
    }

    /// Re-prove mechanic (iv): drive LaunchLab `claim_platform_fee_from_vault`
    /// through the Router via the shared `claim_platform_fee_from_vault_cpi`
    /// helper ([ref] [ref] vault-push path).
    #[cfg(feature = "reproof-gate")]
    pub fn reprove_claim_platform_fee_from_vault(
        ctx: Context<ReproveClaimPlatformFeeFromVault>,
    ) -> Result<()> {
        let bump = ctx.bumps.router_pda;
        let seeds: &[&[&[u8]]] = &[&[ROUTER_SEED, &[bump]]];
        let a = &ctx.accounts;
        cpi::claim_platform_fee_from_vault_cpi(
            &a.launchlab_program,
            &a.platform_fee_wallet,
            &a.fee_vault_authority,
            &a.platform_config,
            &a.platform_fee_vault,
            &a.recipient_token_account,
            &a.quote_mint,
            &a.token_program,
            &a.system_program,
            &a.associated_token_program,
            seeds,
        )
    }

    /// Re-prove mechanic (ii): drive LP-lock `collect_cp_fees` through the Router
    /// via the shared `collect_cp_fees_cpi` helper.
    #[cfg(feature = "reproof-gate")]
    pub fn reprove_collect_cp_fees(ctx: Context<ReproveCollectCpFees>) -> Result<()> {
        let bump = ctx.bumps.router_pda;
        let seeds: &[&[&[u8]]] = &[&[ROUTER_SEED, &[bump]]];
        let a = &ctx.accounts;
        cpi::collect_cp_fees_cpi(
            &a.lock_program,
            &a.lock_authority,
            &a.fee_nft_owner,
            &a.fee_nft_account,
            &a.locked_liquidity,
            &a.cpmm_program,
            &a.cp_authority,
            &a.pool_state,
            &a.lp_mint,
            &a.recipient_token_0,
            &a.recipient_token_1,
            &a.token_0_vault,
            &a.token_1_vault,
            &a.vault_0_mint,
            &a.vault_1_mint,
            &a.locked_lp_vault,
            &a.token_program,
            &a.token_program_2022,
            &a.memo_program,
            seeds,
        )
    }

    /// Re-prove mechanic (iii): drive CPMM `collect_creator_fee` through the
    /// Router via the shared `collect_creator_fee_cpi` helper.
    #[cfg(feature = "reproof-gate")]
    pub fn reprove_collect_creator_fee(ctx: Context<ReproveCollectCreatorFee>) -> Result<()> {
        let bump = ctx.bumps.router_pda;
        let seeds: &[&[&[u8]]] = &[&[ROUTER_SEED, &[bump]]];
        let a = &ctx.accounts;
        cpi::collect_creator_fee_cpi(
            &a.cpmm_program,
            &a.creator,
            &a.authority_pda,
            &a.pool_state,
            &a.amm_config,
            &a.token_0_vault,
            &a.token_1_vault,
            &a.vault_0_mint,
            &a.vault_1_mint,
            &a.creator_token_0,
            &a.creator_token_1,
            &a.token_0_program,
            &a.token_1_program,
            &a.associated_token_program,
            &a.system_program,
            &a.creator_fee_share,
            seeds,
        )
    }

    /// H6 meta-order detector: same as `reprove_collect_creator_fee` but the two
    /// adjacent vault metas are swapped before `invoke_signed`. The CPMM MUST
    /// reject the permuted order (the bench asserts it does NOT produce the
    /// positive delta). The permutation is INTENTIONAL and must NEVER be "fixed"
    /// to green by reordering.
    #[cfg(feature = "reproof-gate")]
    pub fn reprove_collect_creator_fee_metaorder(
        ctx: Context<ReproveCollectCreatorFee>,
    ) -> Result<()> {
        let bump = ctx.bumps.router_pda;
        let seeds: &[&[&[u8]]] = &[&[ROUTER_SEED, &[bump]]];
        let a = &ctx.accounts;
        cpi::collect_creator_fee_cpi_metaorder(
            &a.cpmm_program,
            &a.creator,
            &a.authority_pda,
            &a.pool_state,
            &a.amm_config,
            &a.token_0_vault,
            &a.token_1_vault,
            &a.vault_0_mint,
            &a.vault_1_mint,
            &a.creator_token_0,
            &a.creator_token_1,
            &a.token_0_program,
            &a.token_1_program,
            &a.associated_token_program,
            &a.system_program,
            &a.creator_fee_share,
            seeds,
        )
    }
}

#[derive(Accounts)]
pub struct Ping {}

/// Accounts for `register_coin` (Task 1.1, PRODUCTION).
///
/// The registry PDA is `[b"coin", coin_mint]` — its `init` makes a second
/// registration for the same `coin_mint` fail at the framework layer. `authority`
/// is the payer AND the recorded C2 authority (it must sign — the `Signer`
/// constraint is what rejects an unsigned register attempt — and, since program
/// v2 item 1, it must be `router_config.registrar`). `coin_mint` is
/// recorded only (Unchecked). `pool_state` is carried in `RegisterCoinArgs` and
/// recorded; it gains its anti-substitution `has_one` role in Task 1.2.
#[derive(Accounts)]
pub struct RegisterCoin<'info> {
    #[account(
        init,
        payer = authority,
        space = 8 + CoinRegistry::LEN,
        seeds = [b"coin", coin_mint.key().as_ref()],
        bump
    )]
    pub registry: Account<'info, CoinRegistry>,
    /// Payer + recorded C2 authority. MUST sign and MUST be the allowlisted
    /// registrar (checked on `router_config`); `mut` because `init` debits its
    /// lamports for rent.
    #[account(mut)]
    pub authority: Signer<'info>,
    /// CHECK: recorded only — `register_coin` stores `coin_mint.key()`; it is also
    /// the second PDA seed, so its identity is bound into the registry address.
    pub coin_mint: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
    /// Program v2 item 1 allowlist. MUST stay the LAST field: the live program
    /// ignores a trailing fifth account, so tx A can carry it before the upgrade
    /// (bench `register-allowlist-live-compat`). Seeds-bound (2006 on a forged
    /// address), owner + discriminator checked by `Account` (3007/3012 when
    /// absent), and the signer must be the allowlisted registrar (6026).
    #[account(
        seeds = [ROUTER_CONFIG_SEED],
        bump = router_config.bump,
        constraint = router_config.registrar == authority.key()
            @ FeeRouterError::RegistrarNotAllowlisted,
    )]
    pub router_config: Account<'info, RouterConfig>,
}

/// Accounts for `init_router_config` (program v2 item 1). FIELD ORDER IS THE ABI
/// (the bench builds these metas by hand).
#[derive(Accounts)]
pub struct InitRouterConfig<'info> {
    #[account(
        init,
        payer = payer,
        space = 8 + RouterConfig::LEN,
        seeds = [ROUTER_CONFIG_SEED],
        bump
    )]
    pub router_config: Account<'info, RouterConfig>,
    /// Pays the config rent (may be the same key as `upgrade_authority`).
    #[account(mut)]
    pub payer: Signer<'info>,
    /// Must equal the upgrade authority recorded in `program_data` (6027).
    pub upgrade_authority: Signer<'info>,
    /// CHECK: validated in the handler — canonical ProgramData address of this
    /// program, owned by the upgradeable loader, ProgramData state, authority ==
    /// `upgrade_authority` (6027 on any mismatch).
    pub program_data: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
}

/// Accounts for `set_registrar` / `set_admin` (program v2 item 1). FIELD ORDER IS
/// THE ABI.
#[derive(Accounts)]
pub struct AdminConfig<'info> {
    /// `has_one = admin`: 2001 for any other signer.
    #[account(
        mut,
        seeds = [ROUTER_CONFIG_SEED],
        bump = router_config.bump,
        has_one = admin,
    )]
    pub router_config: Account<'info, RouterConfig>,
    pub admin: Signer<'info>,
}

/// Accounts for `set_hyphae_publisher` (review F2). FIELD ORDER IS THE ABI.
#[derive(Accounts)]
pub struct SetHyphaePublisher<'info> {
    #[account(mut, seeds = [ROUTER_CONFIG_SEED], bump = router_config.bump)]
    pub router_config: Account<'info, RouterConfig>,
    /// Must equal the upgrade authority recorded in `program_data` (6027).
    pub upgrade_authority: Signer<'info>,
    /// CHECK: validated in the handler by `require_upgrade_authority` (6027).
    pub program_data: UncheckedAccount<'info>,
}

/// Accounts for `claim_and_route` (Task 1.2, PRODUCTION).
///
/// FIELD DECLARATION ORDER IS THE ABI — the bench driver builds its metas in this
/// exact order; any divergence is a positional CPI/deserialize failure. The
/// handler validates `pool_state`/`platform_config` against on-chain ground truth
/// (owner + the @40/@16 field bytes) BEFORE the first CPI, so a forged registry
/// entry fails closed before any value moves.
#[derive(Accounts)]
#[instruction(epoch: u64)]
pub struct ClaimAndRoute<'info> {
    // ---- core / validation gate ----
    #[account(
        mut,
        seeds = [b"coin", registry.coin_mint.as_ref()],
        bump = registry.bump,
        has_one = authority,        // C2 — 2001 ConstraintHasOne on a wrong authority
        has_one = router_pda,       // cached copy == the seeds-checked global PDA
        has_one = pool_state,       // recorded CPMM pool == passed account
        has_one = platform_config,  // recorded LaunchLab config == passed account
        has_one = quote_mint,       // recorded quote leg == passed account
    )]
    pub registry: Account<'info, CoinRegistry>,

    /// C2 authority — MUST sign (3010 if not). 2001 if != registry.authority.
    /// `mut` because it pays the settle-marker rent.
    #[account(mut)]
    pub authority: Signer<'info>,

    /// The ONE global Router PDA. `seeds`-constrained so it is provably the real
    /// `[b"router"]` PDA (2006 ConstraintSeeds otherwise), AND `has_one`-bound from
    /// `registry` above (2001 if the cached copy is forged). Forwarded as the
    /// signer for all 3 CPIs; signs via `invoke_signed` with `[b"router", bump]`.
    /// `mut`: it is the writable signer of CPI (i)/(iii) (it pays the recipient ATAs'
    /// `init_if_needed` rent), so it MUST carry writable privilege at the tx level —
    /// `invoke_signed` cannot escalate readonly→writable.
    /// CHECK: seeds-constrained; sources signer seed/bump + the ground-truth pubkey.
    #[account(mut, seeds = [ROUTER_SEED], bump)]
    pub router_pda: UncheckedAccount<'info>,

    /// I2 set-once marker + RouteReceipt. `init` => a 2nd claim for the same
    /// (coin, epoch) fails at the framework layer (idempotency).
    #[account(
        init,
        payer = authority,
        space = 8 + RouteReceipt::LEN,
        seeds = [b"settle", registry.coin_mint.as_ref(), &epoch.to_le_bytes()],
        bump
    )]
    pub settle_marker: Account<'info, RouteReceipt>,

    // ---- gate targets (validated in the handler against ground truth) ----
    /// CPMM PoolState. has_one-bound; handler asserts owner==CPMM_PROGRAM_ID and
    /// data[40..72]==router_pda (WrongPoolOwner / WrongPoolCreator).
    /// CHECK: validated in handler; also CPI (iii) account 2 + CPI (ii) account 6.
    pub pool_state: UncheckedAccount<'info>,
    /// LaunchLab PlatformConfig. has_one-bound; handler asserts owner==LAUNCHLAB and
    /// data[16..48]==router_pda (WrongPlatformConfigOwner / WrongPlatformFeeWallet).
    /// CHECK: validated in handler; also CPI (i) account 3.
    pub platform_config: UncheckedAccount<'info>,
    /// Quote-leg mint (WSOL). has_one-bound. CHECK: also CPI (i) account 6.
    pub quote_mint: UncheckedAccount<'info>,

    // ---- CPI (i) claim_platform_fee extra accounts (router_pda=fee wallet acct0,
    //      platform_config=acct3, quote_mint=acct6 reused from above) ----
    /// CHECK: target LaunchLab program (executable). CPI (i) program.
    pub launchlab_program: UncheckedAccount<'info>,
    /// CHECK: LaunchLab vault_auth_seed PDA. CPI (i) account 1.
    pub launchlab_authority: UncheckedAccount<'info>,
    /// CHECK: LaunchLab PoolState (bonding pool the platform fee is claimed from —
    /// NOT the CPMM pool_state above). Handler-validated (Task 1.5): owner ==
    /// LAUNCHLAB, `base_mint @205` == registry.project_mint, `platform_config
    /// @173` == the validated platform_config (6018/6019/6020). CPI (i) account 2.
    pub launchlab_pool_state: UncheckedAccount<'info>,
    /// CHECK: LaunchLab quote_vault. CPI (i) account 4.
    pub launchlab_quote_vault: UncheckedAccount<'info>,
    /// CHECK: router_pda's WSOL ATA — the platform-fee recipient. CPI (i) account 5.
    pub platform_fee_recipient: UncheckedAccount<'info>,

    // ---- slots 12-13: the removed leg (i-b)'s accounts, kept as IGNORED
    //      placeholders so the account order does not move (interface decision 6) ----
    /// CHECK: ignored since coin treasury Phase 1 (never read, written or CPI'd).
    pub fee_vault_authority: UncheckedAccount<'info>,
    /// CHECK: ignored since coin treasury Phase 1 (never read, written or CPI'd).
    pub platform_fee_vault: UncheckedAccount<'info>,

    // ---- CPI (iii) collect_creator_fee extra accounts (router_pda=creator acct0,
    //      pool_state=acct2 reused). The LP-lock Fee-Key leg is deferred (see the
    //      handler note), so no lock accounts appear in v1. ----
    /// CHECK: target Raydium CPMM program (executable). CPI (iii) program.
    pub cpmm_program: UncheckedAccount<'info>,
    /// CHECK: CPMM vault_and_lp_mint_auth_seed PDA. CPI (iii) account 1.
    pub cpmm_authority: UncheckedAccount<'info>,
    /// CHECK: CPMM amm_config. CPI (iii) account 3.
    pub cpmm_amm_config: UncheckedAccount<'info>,
    /// CHECK: CPMM token_0_vault. CPI (iii) account 4.
    pub cpmm_token_0_vault: UncheckedAccount<'info>,
    /// CHECK: CPMM token_1_vault. CPI (iii) account 5.
    pub cpmm_token_1_vault: UncheckedAccount<'info>,
    /// CHECK: CPMM vault_0_mint. CPI (iii) account 6.
    pub cpmm_vault_0_mint: UncheckedAccount<'info>,
    /// CHECK: CPMM vault_1_mint. CPI (iii) account 7.
    pub cpmm_vault_1_mint: UncheckedAccount<'info>,
    /// CHECK: router_pda's vault_0_mint ATA — creator-fee leg 0 recipient. CPI (iii) 8.
    pub creator_token_0: UncheckedAccount<'info>,
    /// CHECK: router_pda's vault_1_mint ATA — creator-fee leg 1 recipient. CPI (iii) 9.
    pub creator_token_1: UncheckedAccount<'info>,

    // ---- shared programs ----
    /// CHECK: SPL token program. CPI (i) acct7, (iii) acct10/11.
    pub token_program: UncheckedAccount<'info>,
    /// CHECK: associated token program. CPI (i) acct9, (iii) acct12.
    pub associated_token_program: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,

    /// CHECK: canonical CPMM override PDA; it may be empty (config default).
    /// Appended at outer index 26; inner index 14 is read-only/nonsigning.
    #[account(
        seeds = [b"creator_fee_share", router_pda.key().as_ref(), cpmm_amm_config.key().as_ref()],
        bump,
        seeds::program = CPMM_PROGRAM_ID
    )]
    pub creator_fee_share: UncheckedAccount<'info>,

    /// 27 — coin treasury Phase 1: the pause (6030).
    #[account(seeds = [ROUTER_CONFIG_SEED], bump = router_config.bump)]
    pub router_config: Box<Account<'info, RouterConfig>>,
    /// 28 — the coin's rules-card address `[b"rules", coin_mint]`: it must be
    /// empty and not program-owned, else this is a new coin (6031).
    /// CHECK: seeds-bound; ownership and emptiness checked in the handler.
    #[account(seeds = [v2::RULES_SEED, registry.coin_mint.as_ref()], bump)]
    pub coin_rules: UncheckedAccount<'info>,
}

/// Accounts for `disburse` (Task 1.3, PRODUCTION).
///
/// FIELD DECLARATION ORDER IS THE ABI — the bench driver builds its metas in this
/// exact order; any divergence is a positional failure. The dependency chain is
/// enforced purely by marker existence: `disburse(epoch)` requires BOTH
/// `claim_and_route(epoch)` (the `route_receipt` @4) AND `settle_unwrap(epoch)`
/// (the `unwrap_marker` @5) ran — an absent marker fails at the framework layer
/// with `AccountNotInitialized` (3012, fail-closed before unwrap). The native
/// `custody` PDA is the seeds-bound, `mut` lamport source that signs the transfer.
#[derive(Accounts)]
#[instruction(epoch: u64, lamports: u64, claim_nonce: u64)]
pub struct Disburse<'info> {
    /// C2 core: seeds-bound + `has_one = authority` (2001 on a wrong authority).
    /// `mut` — the disburse cursors advance here.
    #[account(
        mut,
        seeds = [b"coin", registry.coin_mint.as_ref()],
        bump = registry.bump,
        has_one = authority,
    )]
    pub registry: Account<'info, CoinRegistry>,

    /// C2 authority — MUST sign (3010 if not). 2001 if != registry.authority.
    /// `mut` because it pays the paid-marker rent.
    #[account(mut)]
    pub authority: Signer<'info>,

    /// Native SOL custody PDA `[b"custody", coin_mint]` — the lamport source. `mut`
    /// (its balance is debited) and seeds-bound so `invoke_signed` can sign the
    /// `system_program::transfer` with `[b"custody", coin_mint, bump]`.
    #[account(mut, seeds = [CUSTODY_SEED, registry.coin_mint.as_ref()], bump)]
    pub custody: SystemAccount<'info>,

    /// Bagworker payee. Unconstrained (H1 hot-key picks it — accepted residual
    /// trust). `mut` because it receives the lamports.
    #[account(mut)]
    pub recipient: SystemAccount<'info>,

    /// The 1.2 settle marker / RouteReceipt — aliasing-safe base (`community_sol`).
    /// Absent ⇒ 3012 (`claim_and_route(epoch)` must have run).
    #[account(
        seeds = [b"settle", registry.coin_mint.as_ref(), &epoch.to_le_bytes()],
        bump = route_receipt.bump
    )]
    pub route_receipt: Account<'info, RouteReceipt>,

    /// Per-(coin, epoch) WSOL-unwrapped GATE — existence is the check. Absent ⇒
    /// 3012 (fail-closed before unwrap; `settle_unwrap(epoch)` must have run).
    #[account(
        seeds = [UNWRAPPED_SEED, registry.coin_mint.as_ref(), &epoch.to_le_bytes()],
        bump = unwrap_marker.bump
    )]
    pub unwrap_marker: Account<'info, UnwrapReceipt>,

    /// I2 idempotency: `init` => a replay of the same (coin, epoch, claim_nonce)
    /// fails at the framework layer (account already in use) BEFORE the handler.
    #[account(
        init,
        payer = authority,
        space = 8 + PaidMarker::LEN,
        seeds = [PAID_SEED, registry.coin_mint.as_ref(), &epoch.to_le_bytes(), &claim_nonce.to_le_bytes()],
        bump
    )]
    pub paid_marker: Account<'info, PaidMarker>,

    pub system_program: Program<'info, System>,
    /// Coin treasury Phase 1: the pause (6030). Trailing, so the live program
    /// ignores it and the crank can send it before the upgrade (decision 8).
    #[account(seeds = [ROUTER_CONFIG_SEED], bump = router_config.bump)]
    pub router_config: Box<Account<'info, RouterConfig>>,
}

/// Accounts for `settle_unwrap` (PRODUCTION).
///
/// FIELD DECLARATION ORDER IS THE ABI — the bench driver builds its metas in this
/// exact order. The `unwrap_marker` `init` is the I2 set-once idempotency gate: a
/// 2nd settle_unwrap for the same (coin, epoch) fails with AccountAlreadyInUse
/// DURING account resolution (before the CloseAccount CPI runs), so a double-call
/// can never re-close (the ATA is already gone) or double-credit custody.
#[derive(Accounts)]
#[instruction(epoch: u64)]
pub struct SettleUnwrap<'info> {
    /// C2 core: seeds-bound + `has_one = authority`. Read-only (no cursor advances here).
    #[account(
        seeds = [b"coin", registry.coin_mint.as_ref()],
        bump = registry.bump,
        has_one = authority,
    )]
    pub registry: Account<'info, CoinRegistry>,

    /// C2 authority — MUST sign. `mut` because it pays the unwrap-marker init rent.
    #[account(mut)]
    pub authority: Signer<'info>,

    /// The ONE global Router PDA — owner of the WSOL ATA and the CloseAccount
    /// authority. seeds-constrained; signs the close via `invoke_signed` with
    /// `[b"router", bump]`. NOT `mut` (authority/signer only, not debited here).
    /// CHECK: seeds-constrained; sources the signer seed/bump + the ground-truth key.
    #[account(seeds = [ROUTER_SEED], bump)]
    pub router_pda: UncheckedAccount<'info>,

    /// The SOL-leg WSOL ATA being closed. `mut` (closed). Typed `UncheckedAccount`
    /// so a replay (already-closed account) does NOT fail on a deserialize before
    /// the marker-init collision — the handler validates its key against
    /// `ata(router_pda, registry.quote_mint)` (WrongUnwrapAta 6014).
    /// CHECK: validated in-handler via the canonical ATA derivation.
    #[account(mut)]
    pub wsol_ata: UncheckedAccount<'info>,

    /// Native custody PDA `[b"custody", coin_mint]` — the CloseAccount lamport
    /// destination. `mut` (credited). SystemAccount: a not-yet-funded PDA is
    /// system-owned, so this resolves even on the first unwrap.
    #[account(mut, seeds = [CUSTODY_SEED, registry.coin_mint.as_ref()], bump)]
    pub custody: SystemAccount<'info>,

    /// The 1.2 RouteReceipt — source of `community_sol`. Absent => 3012
    /// (`claim_and_route(epoch)` must have run first).
    #[account(
        seeds = [b"settle", registry.coin_mint.as_ref(), &epoch.to_le_bytes()],
        bump = route_receipt.bump
    )]
    pub route_receipt: Account<'info, RouteReceipt>,

    /// I2 set-once unwrap marker. `init` => the idempotency gate.
    #[account(
        init,
        payer = authority,
        space = 8 + UnwrapReceipt::LEN,
        seeds = [UNWRAPPED_SEED, registry.coin_mint.as_ref(), &epoch.to_le_bytes()],
        bump
    )]
    pub unwrap_marker: Account<'info, UnwrapReceipt>,

    /// CHECK: SPL Token program — pinned to TOKEN_PROGRAM_ID in-handler (6015).
    pub token_program: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
    /// Coin treasury Phase 1: the pause (6030). Trailing, so the live program
    /// ignores it and the crank can send it before the upgrade (decision 8).
    #[account(seeds = [ROUTER_CONFIG_SEED], bump = router_config.bump)]
    pub router_config: Box<Account<'info, RouterConfig>>,
}

/// Accounts for `sweep_remainder` (Task 1.4, PRODUCTION).
///
/// FIELD DECLARATION ORDER IS THE ABI — the bench driver builds its metas in this
/// exact order. The native `custody` PDA is the seeds-bound `mut` lamport source
/// that signs the drain; `treasury` is `has_one`-bound to the immutable
/// `registry.treasury` (D2 sink) so the residual can never be misrouted. The
/// `swept_marker` `init` is the set-once replay gate. The sweep reads RAW custody
/// balance and does NOT take `route_receipt`/`unwrap_marker` (a marker-missing epoch
/// must stay recoverable).
///
/// INVARIANT: registry.treasury MUST be a rent-exempt operator wallet (the D2 sink,
/// set at register_coin). The drain only CREDITS it; the [ref] destination-rent
/// belt-and-braces guard is deferred to the first 3rd-party-treasury coin (see
/// an internal file [ref]).
#[derive(Accounts)]
#[instruction(epoch: u64)]
pub struct SweepRemainder<'info> {
    /// C2 core: seeds-bound + `has_one = authority` (2001 on wrong authority) +
    /// `has_one = treasury` (2001 on a substituted destination).
    #[account(
        seeds = [b"coin", registry.coin_mint.as_ref()],
        bump = registry.bump,
        has_one = authority,
        has_one = treasury,
    )]
    pub registry: Account<'info, CoinRegistry>,

    /// C2 authority — MUST sign (3010 if not). 2001 if != registry.authority.
    /// `mut` because it pays the swept-marker init rent.
    #[account(mut)]
    pub authority: Signer<'info>,

    /// Native custody PDA `[b"custody", coin_mint]` — the lamport source. `mut`
    /// (debited to 0) and seeds-bound so `invoke_signed` signs the drain with
    /// `[b"custody", coin_mint, bump]`.
    #[account(mut, seeds = [CUSTODY_SEED, registry.coin_mint.as_ref()], bump)]
    pub custody: SystemAccount<'info>,

    /// The D2 residual sink — `has_one`-bound to the immutable `registry.treasury`.
    /// `mut` (credited). SystemAccount: the operator treasury wallet.
    #[account(mut)]
    pub treasury: SystemAccount<'info>,

    /// Set-once routine-sweep marker. `init` => replay of the same (coin, epoch)
    /// fails at the framework layer (account already in use) BEFORE the handler.
    #[account(
        init,
        payer = authority,
        space = 8 + SweptMarker::LEN,
        seeds = [SWEPT_SEED, registry.coin_mint.as_ref(), &epoch.to_le_bytes()],
        bump
    )]
    pub swept_marker: Account<'info, SweptMarker>,

    pub system_program: Program<'info, System>,
    /// Coin treasury Phase 1: the pause (6030). Trailing, so the live program
    /// ignores it and the crank can send it before the upgrade (decision 8).
    #[account(seeds = [ROUTER_CONFIG_SEED], bump = router_config.bump)]
    pub router_config: Box<Account<'info, RouterConfig>>,
}

/// Accounts for `sweep_terminal` (Task 1.4, PRODUCTION). Identical to
/// `SweepRemainder` except the marker seed is `[b"swept_terminal", coin, epoch]`
/// (a distinct namespace so a terminal drain and a routine sweep of the same epoch
/// number never collide) — the separate instruction + marker is the operator's
/// deliberate "retire this coin" assertion.
#[derive(Accounts)]
#[instruction(epoch: u64)]
pub struct SweepTerminal<'info> {
    #[account(
        seeds = [b"coin", registry.coin_mint.as_ref()],
        bump = registry.bump,
        has_one = authority,
        has_one = treasury,
    )]
    pub registry: Account<'info, CoinRegistry>,

    #[account(mut)]
    pub authority: Signer<'info>,

    #[account(mut, seeds = [CUSTODY_SEED, registry.coin_mint.as_ref()], bump)]
    pub custody: SystemAccount<'info>,

    #[account(mut)]
    pub treasury: SystemAccount<'info>,

    #[account(
        init,
        payer = authority,
        space = 8 + SweptMarker::LEN,
        seeds = [SWEPT_TERMINAL_SEED, registry.coin_mint.as_ref(), &epoch.to_le_bytes()],
        bump
    )]
    pub swept_marker: Account<'info, SweptMarker>,

    pub system_program: Program<'info, System>,
    /// Coin treasury Phase 1: the pause (6030). Trailing, so the live program
    /// ignores it and the crank can send it before the upgrade (decision 8).
    #[account(seeds = [ROUTER_CONFIG_SEED], bump = router_config.bump)]
    pub router_config: Box<Account<'info, RouterConfig>>,
}

/// Read an SPL token account `amount` (u64 LE @ 64..72) from a raw `AccountInfo`;
/// 0 if the account does not yet exist / is too small (matches the bench's
/// `token_amount`). After a CPI that `init_if_needed`-creates or credits the ATA,
/// a fresh borrow reflects it. Borrows and drops the account data internally — it
/// MUST NOT be called while a CPI holds a borrow on the same account.
fn read_spl_amount(ai: &UncheckedAccount) -> u64 {
    let data = match ai.try_borrow_data() {
        Ok(d) => d,
        Err(_) => return 0,
    };
    if data.len() < SPL_AMOUNT_OFF.end {
        return 0;
    }
    u64::from_le_bytes(data[SPL_AMOUNT_OFF].try_into().unwrap())
}

/// PDA-signed native drain of the ENTIRE live custody balance to `treasury`,
/// leaving custody at EXACTLY 0 lamports. Reads `custody.to_account_info().lamports()`
/// at RUNTIME (never a precomputed value) and transfers exactly that — landing on 0
/// (RentState::Uninitialized, allowed) and never in the forbidden (0, rent_exempt_min)
/// band. Same mechanism as `disburse` (anchor system_program::transfer signed by the
/// custody seeds). A 0-balance custody makes this a harmless 0-lamport no-op. Returns
/// the drained lamport amount for the caller's `msg!` receipt.
fn sweep_custody_to_treasury<'info>(
    custody: &SystemAccount<'info>,
    treasury: &SystemAccount<'info>,
    system_program: &Program<'info, System>,
    coin_mint: &Pubkey,
    custody_bump: u8,
) -> Result<u64> {
    let amt = custody.to_account_info().lamports();
    let signer: &[&[&[u8]]] = &[&[CUSTODY_SEED, coin_mint.as_ref(), &[custody_bump]]];
    anchor_lang::system_program::transfer(
        CpiContext::new(
            system_program.key(),
            anchor_lang::system_program::Transfer {
                from: custody.to_account_info(),
                to: treasury.to_account_info(),
            },
        )
        .with_signer(signer),
        amt,
    )?;
    Ok(amt)
}

// =====================================================================
// Re-proof-gate account structs (cfg-gated, TEST-ONLY).
//
// Each carries: authority (C2 Signer gate), router_pda (seeds-constrained, ONLY
// to source the canonical PDA + bump), then the forwarded Raydium accounts as
// UncheckedAccount (pass-through, NOT pre-validated — so Raydium's own guards
// and the runtime signer check are what reject in the negatives). The forwarded
// signer account is the one the helper marks is_signer=true in the inner meta.
//
// CHECK justifications: every UncheckedAccount is a Raydium-owned account whose
// validation is intentionally deferred to the Raydium program being CPI'd into
// (that deferral is the re-proof gate's purpose). The Router never reads or
// writes their data directly.
// =====================================================================

/// Accounts for `reprove_collect_platform_fee` (LaunchLab, 10 inner metas).
#[cfg(feature = "reproof-gate")]
#[derive(Accounts)]
pub struct ReproveCollectPlatformFee<'info> {
    /// C2 authority gate.
    pub authority: Signer<'info>,
    /// Canonical Router PDA — sources the key + bump for the seed signature.
    /// CHECK: seeds-constrained; used only to derive the signer seed/bump.
    #[account(seeds = [ROUTER_SEED], bump)]
    pub router_pda: UncheckedAccount<'info>,

    /// CHECK: target Raydium LaunchLab program (executable), CPI target.
    pub launchlab_program: UncheckedAccount<'info>,

    /// Forwarded signer (inner meta 0). NOT pre-validated.
    /// CHECK: forwarded pass-through signer; the helper marks it is_signer.
    pub platform_fee_wallet: UncheckedAccount<'info>,
    /// CHECK: LaunchLab vault_auth_seed PDA (inner meta 1).
    pub authority_pda: UncheckedAccount<'info>,
    /// CHECK: LaunchLab pool_state (inner meta 2).
    pub pool_state: UncheckedAccount<'info>,
    /// CHECK: LaunchLab platform_config (inner meta 3).
    pub platform_config: UncheckedAccount<'info>,
    /// CHECK: quote_vault (inner meta 4).
    pub quote_vault: UncheckedAccount<'info>,
    /// CHECK: recipient_token_account / fee-wallet WSOL ATA (inner meta 5).
    pub recipient_token_account: UncheckedAccount<'info>,
    /// CHECK: quote_mint / WSOL (inner meta 6).
    pub quote_mint: UncheckedAccount<'info>,
    /// CHECK: SPL token program (inner meta 7).
    pub token_program: UncheckedAccount<'info>,
    /// CHECK: system program (inner meta 8).
    pub system_program: UncheckedAccount<'info>,
    /// CHECK: associated token program (inner meta 9).
    pub associated_token_program: UncheckedAccount<'info>,
}

/// Accounts for `reprove_claim_platform_fee_from_vault` (mechanic iv, 9 inner metas).
#[cfg(feature = "reproof-gate")]
#[derive(Accounts)]
pub struct ReproveClaimPlatformFeeFromVault<'info> {
    /// C2 authority gate.
    pub authority: Signer<'info>,
    /// Canonical Router PDA — sources the key + bump for the seed signature.
    /// CHECK: seeds-constrained; used only to derive the signer seed/bump.
    #[account(seeds = [ROUTER_SEED], bump)]
    pub router_pda: UncheckedAccount<'info>,

    /// CHECK: target Raydium LaunchLab program (executable), CPI target.
    pub launchlab_program: UncheckedAccount<'info>,

    /// Forwarded signer (inner meta 0). NOT pre-validated.
    /// CHECK: forwarded pass-through signer; the helper marks it is_signer.
    pub platform_fee_wallet: UncheckedAccount<'info>,
    /// CHECK: LaunchLab platform_fee_vault_auth_seed PDA (inner meta 1).
    pub fee_vault_authority: UncheckedAccount<'info>,
    /// CHECK: LaunchLab platform_config (inner meta 2).
    pub platform_config: UncheckedAccount<'info>,
    /// CHECK: per-(platform_config, quote_mint) fee vault (inner meta 3).
    pub platform_fee_vault: UncheckedAccount<'info>,
    /// CHECK: recipient_token_account / fee-wallet WSOL ATA (inner meta 4).
    pub recipient_token_account: UncheckedAccount<'info>,
    /// CHECK: quote_mint / WSOL (inner meta 5).
    pub quote_mint: UncheckedAccount<'info>,
    /// CHECK: SPL token program (inner meta 6).
    pub token_program: UncheckedAccount<'info>,
    /// CHECK: system program (inner meta 7).
    pub system_program: UncheckedAccount<'info>,
    /// CHECK: associated token program (inner meta 8).
    pub associated_token_program: UncheckedAccount<'info>,
}

/// Accounts for `reprove_collect_cp_fees` (LP-lock, 18 inner metas).
#[cfg(feature = "reproof-gate")]
#[derive(Accounts)]
pub struct ReproveCollectCpFees<'info> {
    /// C2 authority gate.
    pub authority: Signer<'info>,
    /// CHECK: seeds-constrained Router PDA; sources signer seed/bump only.
    #[account(seeds = [ROUTER_SEED], bump)]
    pub router_pda: UncheckedAccount<'info>,

    /// CHECK: target Raydium LP-lock program (executable), CPI target.
    pub lock_program: UncheckedAccount<'info>,

    /// CHECK: lock authority PDA (inner meta 0).
    pub lock_authority: UncheckedAccount<'info>,
    /// Forwarded signer (inner meta 1). NOT pre-validated.
    /// CHECK: forwarded pass-through signer; the helper marks it is_signer.
    pub fee_nft_owner: UncheckedAccount<'info>,
    /// CHECK: fee_nft_account (inner meta 2).
    pub fee_nft_account: UncheckedAccount<'info>,
    /// CHECK: locked_liquidity (inner meta 3).
    pub locked_liquidity: UncheckedAccount<'info>,
    /// CHECK: CPMM program (inner meta 4).
    pub cpmm_program: UncheckedAccount<'info>,
    /// CHECK: cp_authority (inner meta 5).
    pub cp_authority: UncheckedAccount<'info>,
    /// CHECK: pool_state (inner meta 6).
    pub pool_state: UncheckedAccount<'info>,
    /// CHECK: lp_mint (inner meta 7).
    pub lp_mint: UncheckedAccount<'info>,
    /// CHECK: recipient_token_0 (inner meta 8).
    pub recipient_token_0: UncheckedAccount<'info>,
    /// CHECK: recipient_token_1 (inner meta 9).
    pub recipient_token_1: UncheckedAccount<'info>,
    /// CHECK: token_0_vault (inner meta 10).
    pub token_0_vault: UncheckedAccount<'info>,
    /// CHECK: token_1_vault (inner meta 11).
    pub token_1_vault: UncheckedAccount<'info>,
    /// CHECK: vault_0_mint (inner meta 12).
    pub vault_0_mint: UncheckedAccount<'info>,
    /// CHECK: vault_1_mint (inner meta 13).
    pub vault_1_mint: UncheckedAccount<'info>,
    /// CHECK: locked_lp_vault (inner meta 14).
    pub locked_lp_vault: UncheckedAccount<'info>,
    /// CHECK: SPL token program (inner meta 15).
    pub token_program: UncheckedAccount<'info>,
    /// CHECK: token-2022 program (inner meta 16).
    pub token_program_2022: UncheckedAccount<'info>,
    /// CHECK: memo program (inner meta 17).
    pub memo_program: UncheckedAccount<'info>,
}

/// Accounts for `reprove_collect_creator_fee` (CPMM, 15 inner metas). Reused by
/// the `metaorder` detector instruction.
#[cfg(feature = "reproof-gate")]
#[derive(Accounts)]
pub struct ReproveCollectCreatorFee<'info> {
    /// C2 authority gate.
    pub authority: Signer<'info>,
    /// CHECK: seeds-constrained Router PDA; sources signer seed/bump only.
    #[account(seeds = [ROUTER_SEED], bump)]
    pub router_pda: UncheckedAccount<'info>,

    /// CHECK: target Raydium CPMM program (executable), CPI target.
    pub cpmm_program: UncheckedAccount<'info>,

    /// Forwarded signer (inner meta 0). NOT pre-validated.
    /// CHECK: forwarded pass-through signer; the helper marks it is_signer.
    pub creator: UncheckedAccount<'info>,
    /// CHECK: CPMM vault_and_lp_mint_auth_seed PDA (inner meta 1).
    pub authority_pda: UncheckedAccount<'info>,
    /// CHECK: pool_state (inner meta 2).
    pub pool_state: UncheckedAccount<'info>,
    /// CHECK: amm_config (inner meta 3).
    pub amm_config: UncheckedAccount<'info>,
    /// CHECK: token_0_vault (inner meta 4).
    pub token_0_vault: UncheckedAccount<'info>,
    /// CHECK: token_1_vault (inner meta 5).
    pub token_1_vault: UncheckedAccount<'info>,
    /// CHECK: vault_0_mint (inner meta 6).
    pub vault_0_mint: UncheckedAccount<'info>,
    /// CHECK: vault_1_mint (inner meta 7).
    pub vault_1_mint: UncheckedAccount<'info>,
    /// CHECK: creator_token_0 ATA (inner meta 8).
    pub creator_token_0: UncheckedAccount<'info>,
    /// CHECK: creator_token_1 ATA (inner meta 9).
    pub creator_token_1: UncheckedAccount<'info>,
    /// CHECK: token_0_program (inner meta 10).
    pub token_0_program: UncheckedAccount<'info>,
    /// CHECK: token_1_program (inner meta 11).
    pub token_1_program: UncheckedAccount<'info>,
    /// CHECK: associated token program (inner meta 12).
    pub associated_token_program: UncheckedAccount<'info>,
    /// CHECK: system program (inner meta 13).
    pub system_program: UncheckedAccount<'info>,
    /// CHECK: test-only pass-through to the real CPMM PDA constraint.
    pub creator_fee_share: UncheckedAccount<'info>,
}
