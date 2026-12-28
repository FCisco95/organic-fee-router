//! Fee-Router on-chain state.
//!
//! ## `CoinRegistry` — the per-coin routing record (PDA `[b"coin", coin_mint]`)
//!
//! One row per migrated coin. It pins the immutable routing preset and the
//! mutable disbursement cursors the later value-moving instructions (1.2
//! `claim_and_route`, 1.3 `disburse`, 1.4 `sweep`) read and advance.
//!
//! ### Authority (C2) and the single global Router PDA (GUARDRAIL 1)
//!
//! * `authority` is the registering signer (`register_coin` sets it to the
//!   payer's key). Since program v2 item 1 that signer must be the allowlisted
//!   `RouterConfig.registrar` (the [ref] closure); the field layout is unchanged. The C2
//!   "only the authority may act" enforcement lives on the VALUE-MOVING
//!   instructions via `#[account(has_one = authority)] + authority: Signer`, which
//!   land in 1.2+.
//! * `router_pda` is a per-coin CACHED COPY of the ONE global `[b"router"]` PDA
//!   (the platform-wide CPMM `pool_creator` / `collect_creator_fee` signer). It is
//!   the SAME value in every row — NEVER a per-coin derivation like
//!   `[b"router", coin_mint]` (that would not match `pool_state.pool_creator @40`
//!   and the CPMM `address =` guard would revert with `2012 ConstraintAddress`).
//!   See `lib.rs::ROUTER_SEED`.
//!
//! ### Split preset (immutable, compile-time)
//!
//! The SOL-leg split bps `[1000, 5000, 2500, 1500]` (floor 5000) is an immutable
//! compile-time preset — it is NOT stored per-row, so it cannot drift or be
//! re-pointed after registration. It is consumed by the 1.3 disburse math.

use anchor_lang::prelude::*;

/// Per-coin routing registry. PDA seeds `[b"coin", coin_mint]`.
#[account]
pub struct CoinRegistry {
    /// C2 authority — the ONLY key allowed to register/route/disburse/sweep.
    /// Self-asserted to the payer at registration; enforced via `has_one` on the
    /// value-moving instructions (1.2+).
    pub authority: Pubkey,
    /// CACHED COPY of the single global `[b"router"]` PDA (the CPMM `pool_creator`
    /// / `collect_creator_fee` signer). Same value in every row — never per-coin.
    pub router_pda: Pubkey,
    /// The migrated coin's mint (also the second PDA seed).
    pub coin_mint: Pubkey,
    /// CPMM PoolState (gets the anti-substitution `has_one` role in Task 1.2).
    pub pool_state: Pubkey,
    /// The coin's Raydium platform_config.
    pub platform_config: Pubkey,
    /// Token-leg mint (the project token).
    pub project_mint: Pubkey,
    /// Quote-leg mint (SOL / WSOL leg).
    pub quote_mint: Pubkey,
    /// Which CPMM vault mint is WSOL: `0` or `1`. `255` = none (non-SOL-quoted,
    /// rejected in v1 — `register_coin` requires 0|1).
    pub sol_leg_index: u8,
    /// Token-leg handling: `0` Disabled (v1 default) · `1` Burn · `2` LpReadd
    /// (deferred) · `3` Treasury (deferred). v1 accepts only 0|1.
    pub token_leg_mode: u8,
    /// Token-leg treasury PDA destination when `token_leg_mode == 3`; otherwise
    /// `Pubkey::default()`.
    pub token_leg_dest: Pubkey,
    /// Cap-clipped SOL residual sink (the `sweep_remainder` destination, Task 1.4).
    pub treasury: Pubkey,
    /// Current disbursement epoch (advanced by 1.3 disburse).
    pub disburse_epoch: u64,
    /// Amount disbursed in the current epoch.
    pub epoch_disbursed: u64,
    /// Reserved (UNUSED in v1). 1.2 `claim_and_route` does NOT read or write this:
    /// replay/idempotency is enforced by the per-epoch `init` settle marker
    /// (`[b"settle", coin_mint, epoch]`, set-once) plus the forward-only
    /// `route_cursor`. Earmarked for the 1.3 `disburse` per-recipient nonce pin (H3).
    pub last_claim_nonce: u64,
    /// Routing cursor (monotonic; advanced by 1.2 claim_and_route).
    pub route_cursor: u64,
    /// Idempotent-register guard — set true on first `register_coin`.
    pub initialized: bool,
    /// PDA bump (from `ctx.bumps.registry`).
    pub bump: u8,
}

impl CoinRegistry {
    /// Serialized length of the fields (EXCLUDING the 8-byte Anchor account
    /// discriminator). Account `space = 8 + CoinRegistry::LEN`.
    ///
    /// 9 × Pubkey (32) + 2 × u8 (1) + 4 × u64 (8) + bool (1) + u8 (1)
    ///   = 288 + 2 + 32 + 1 + 1 = 324.
    pub const LEN: usize = 32 * 9 // authority,router_pda,coin_mint,pool_state,platform_config,project_mint,quote_mint,token_leg_dest,treasury
        + 1  // sol_leg_index
        + 1  // token_leg_mode
        + 8  // disburse_epoch
        + 8  // epoch_disbursed
        + 8  // last_claim_nonce
        + 8  // route_cursor
        + 1  // initialized
        + 1; // bump
}

/// Program-wide configuration (program v2 item 1, register allowlist). PDA seeds
/// `[b"router_config"]`, one per program, created once by the program's upgrade
/// authority (`init_router_config`). Spec:
/// `an internal file`.
///
/// * `registrar` is the ONLY key `register_coin` accepts as signer;
///   `Pubkey::default()` pauses registration (nobody can sign as it).
/// * `round_key` signs the rounds once it is set; until then the registrar does.
/// * `admin` (the Squads vault) rotates the registrar and hands admin over.
/// * `reserved` is zeroed at init and is the room for v2 items 2 to 5
///   (platform-wide dials only; zero always means "off / v1 behaviour"). Per-coin
///   and per-epoch facts get their own PDAs: `CoinRegistry` is never resized.
#[account]
pub struct RouterConfig {
    /// Layout version (`1`).
    pub version: u8,
    /// PDA bump.
    pub bump: u8,
    /// May call `set_registrar` / `set_admin`.
    pub admin: Pubkey,
    /// The allowlisted `register_coin` signer (the [ref] platform crank). Since
    /// coin treasury Phase 1 it also signs every NEW crank instruction (interface
    /// decisions 3 and 10) while `round_key` is empty, so the fast account can
    /// replace a lost crank key.
    pub registrar: Pubkey,
    /// Coin treasury Phase 1 (taken from the old 192 reserved bytes, offset 74):
    /// `0` running, `1` paused. Every value-moving instruction refuses while 1.
    pub paused: u8,
    /// Offset 75: where platform rounds pay Organic, and the `registry.treasury`
    /// of every new coin. Default = not set (register_coin_v2 and
    /// close_platform_round refuse).
    pub organic_wallet: Pubkey,
    /// Offset 107: the only Hyphae community admin whose vaults may be linked.
    /// Default = linking refused.
    pub hyphae_publisher: Pubkey,
    /// Offset 139 (decision 15): the key that signs the rounds, the credits, the vault link
    /// and the pay-out to contributors in place of the registrar. Default = the registrar.
    pub round_key: Pubkey,
    /// Zeroed; the rest of the original reservation (zero always means "off").
    pub reserved: [u8; 95],
}

impl RouterConfig {
    /// u8 + u8 + 2 × Pubkey + u8 + 3 × Pubkey + 95 = 258 (unchanged since v1:
    /// the four Phase 1 fields were carved out of the 192 reserved bytes).
    /// Account space = 8 + LEN = 266.
    pub const LEN: usize = 1 + 1 + 32 + 32 + 1 + 32 + 32 + 32 + 95;
    /// Current layout version.
    pub const VERSION: u8 = 1;

    /// The one key that signs rounds: the round key, or the registrar while none is set.
    pub fn round_signer(&self) -> Pubkey {
        if self.round_key == Pubkey::default() {
            self.registrar
        } else {
            self.round_key
        }
    }
}

/// Args for `register_coin`: the fields not derivable from passed accounts. Borsh
/// field order MUST stay in lock-step with the driver's manual serialization (the
/// bench builds this struct by hand). `coin_mint`/`pool_state` come from accounts.
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Debug)]
pub struct RegisterCoinArgs {
    pub router_pda: Pubkey,
    pub pool_state: Pubkey,
    pub platform_config: Pubkey,
    pub project_mint: Pubkey,
    pub quote_mint: Pubkey,
    pub sol_leg_index: u8,
    pub token_leg_mode: u8,
    pub token_leg_dest: Pubkey,
    pub treasury: Pubkey,
}

/// Per-(coin, epoch) settle marker AND route receipt. PDA seeds
/// `[b"settle", coin_mint, epoch.to_le_bytes()]`. Its `init` is the I2 set-once
/// guard (a 2nd claim for the same epoch fails at the framework layer). Records
/// the captured deltas so 1.3 `disburse` derives the SOL-leg buckets from
/// on-chain ground truth.
#[account]
pub struct RouteReceipt {
    /// LaunchLab platform fee captured this epoch (WSOL lamports), NET of the
    /// [ref] `FORWARD_BPS` fold (step 3b, [ref]) — the Organic slice.
    pub platform_lamports: u64,
    /// CPMM creator-fee SOL (cash) leg captured this epoch PLUS the folded
    /// `FORWARD_BPS` share of the platform fee — the bagworker/community pool
    /// base (pre-split). Leg selected by `registry.sol_leg_index`.
    pub community_sol: u64,
    /// CPMM creator-fee token leg (0 under D6 OnlyTokenB). Recorded, not routed
    /// in v1.
    pub community_token: u64,
    /// PDA bump.
    pub bump: u8,
}

impl RouteReceipt {
    /// 3 × u64 + u8. Account space = 8 + LEN.
    pub const LEN: usize = 8 + 8 + 8 + 1; // 25
}

/// Per-(coin, epoch) "the WSOL leg has been unwrapped to native custody" gate. PDA
/// seeds `[b"unwrapped", coin_mint, epoch.to_le_bytes()]`. Created by the DEFERRED
/// `settle_unwrap`; `disburse` REQUIRES it to exist (fail-closed before unwrap — an
/// absent marker fails at the framework layer with `AccountNotInitialized` 3012).
/// `community_sol` echoes `RouteReceipt` for future sweep reconciliation; `disburse`
/// reads its base from the `RouteReceipt`, NOT from here.
#[account]
pub struct UnwrapReceipt {
    /// Echo of `RouteReceipt.community_sol` for sweep-time reconciliation (not the
    /// disburse base). ALSO cross-checked by `disburse`: it must equal the
    /// `RouteReceipt.community_sol` or disburse fails closed with `UnwrapMismatch`
    /// (6013) — so this is no longer merely future-use.
    pub community_sol: u64,
    /// PDA bump.
    pub bump: u8,
}

impl UnwrapReceipt {
    /// u64 + u8. Account space = 8 + LEN.
    pub const LEN: usize = 8 + 1; // 9
}

/// Per-(coin, epoch, claim_nonce) paid marker — I2-disburse set-once (distinct from
/// the 1.2 settle marker's set-once). PDA seeds
/// `[b"paid", coin_mint, epoch.to_le_bytes(), claim_nonce.to_le_bytes()]`. Its
/// `init` is the set-once guard: a replay of the same (epoch, claim_nonce) is
/// rejected by the framework's account-already-in-use check (NOT a custom code)
/// BEFORE the handler, so no double transfer can occur.
#[account]
pub struct PaidMarker {
    /// PDA bump.
    pub bump: u8,
}

impl PaidMarker {
    /// u8. Account space = 8 + LEN.
    pub const LEN: usize = 1;
}

/// Per-(coin, epoch) swept marker — set-once replay guard for `sweep_remainder`
/// (routine) and `sweep_terminal` (end-of-life). PDA seeds `[b"swept", coin_mint,
/// epoch]` (routine) or `[b"swept_terminal", coin_mint, epoch]` (terminal). Its
/// `init` is the idempotency gate: a replay of the same (coin, epoch) is rejected
/// by the framework's account-already-in-use check BEFORE the handler.
#[account]
pub struct SweptMarker {
    /// PDA bump.
    pub bump: u8,
}
impl SweptMarker {
    /// u8. Account space = 8 + LEN.
    pub const LEN: usize = 1;
}

/// Coin treasury Phase 1 rules card, one per NEW coin. PDA seeds
/// `[b"rules", coin_mint]`; its existence marks a new coin. Layout frozen in
/// `an internal file` [ref] (offsets there
/// include the 8-byte discriminator). `organic_bps`, `creator_bps` and
/// the creator's promise (`pledge_*`) are written ONLY by `register_coin_v2` (a source test enforces it).
#[account]
pub struct CoinRules {
    pub version: u8,
    pub bump: u8,
    pub treasury_bump: u8,
    pub pot_bump: u8,
    pub pending_bump: u8,
    pub coin_mint: Pubkey,
    /// The wallet that signed transaction A; changeable only by itself.
    pub creator_wallet: Pubkey,
    /// Default = not linked; set once by `bind_contributor_vault`.
    pub contributor_vault: Pubkey,
    pub organic_bps: u16,
    pub creator_bps: u16,
    pub contributor_bps: u16,
    pub treasury_bps: u16,
    /// Strictly increasing round number (`collect_and_split`).
    pub round_cursor: u64,
    pub created_unix: i64,
    pub last_round_unix: i64,
    pub to_organic: u64,
    pub to_creator_pending: u64,
    pub paid_to_creator: u64,
    pub to_treasury: u64,
    pub to_contributor_pot: u64,
    pub paid_to_contributors: u64,
    pub unattributed_to_organic: u64,
    /// Interface decision 5: the last platform round this coin was credited in.
    pub last_forward_round: u64,
    /// [ref]: moved from the contributor pot to Organic because the coin had not graduated
    /// (`sweep_ungraduated_pot`). Never contributor pay. Taken from the front of the reservation.
    pub pot_to_organic: u64,
    /// The creator's promise, signed at registration: of the creator's own share of a round, in whole
    /// per cent, what goes to the contributor pot. The creator keeps what the two gifts leave;
    /// two zeros mean the creator keeps all.
    pub pledge_contributor_pct: u8,
    /// The same: what goes to the coin treasury.
    pub pledge_community_pct: u8,
    /// Moved by the promise from the creator's share to the pot. Part of `to_contributor_pot`.
    pub creator_to_pot: u64,
    /// Moved by the promise from the creator's share to the coin treasury. Part of `to_treasury`.
    pub creator_to_treasury: u64,
    /// Zeroed; zero always means "off" (Phase 2 and 3 settings).
    pub reserved: [u8; 350],
}

impl CoinRules {
    /// 5 × u8 + 3 × Pubkey + 4 × u16 + u64 + 2 × i64 + 9 × u64 + 2 × u8 + 2 × u64 + 350 = 573.
    /// Account space = 8 + LEN = 581.
    pub const LEN: usize = 5 + 32 * 3 + 2 * 4 + 8 + 8 * 2 + 8 * 9 + 2 + 8 * 2 + 350;
    pub const VERSION: u8 = 1;
}

/// The platform round state (one per program). PDA seeds
/// `[b"platform_round_state"]`, created once by `init_platform_round`. Layout
/// frozen in the interface doc [ref]
#[account]
pub struct PlatformRound {
    pub version: u8,
    pub bump: u8,
    /// Bump of the `[b"platform_round"]` custody PDA.
    pub custody_bump: u8,
    /// 1 between `claim_platform_vault` and `close_platform_round`.
    pub open: u8,
    /// The last opened platform round (strictly increasing).
    pub round: u64,
    pub claimed: u64,
    pub forward_budget: u64,
    pub forward_credited: u64,
    pub unattributed: u64,
    pub opened_unix: i64,
    pub reserved: [u8; 64],
}

impl PlatformRound {
    /// 4 × u8 + 5 × u64 + i64 + 64 = 116. Account space = 8 + LEN = 124.
    pub const LEN: usize = 4 + 8 * 5 + 8 + 64;
    pub const VERSION: u8 = 1;
}
