//! Fee-Router program error codes.
//!
//! ## Discipline: only codes actually returned live here
//!
//! The Task 1.0 review flagged dead error variants (an `error.rs` that held a
//! never-returned variant was DELETED). This file is re-created for Task 1.1 with
//! ONLY the codes `register_coin` actually `require!`s:
//!
//!   * [`FeeRouterError::PresetImmutable`]  — the idempotent-register guard
//!     (`require!(!registry.initialized, …)`). NOTE: with Anchor's `init`
//!     constraint, a SECOND `register_coin` for the same `coin_mint` is rejected
//!     by the framework's account-already-initialized check BEFORE this handler
//!     guard is reached; this variant is the in-handler belt-and-braces guard and
//!     the precise code the bench pins IF the handler is reached.
//!   * [`FeeRouterError::UnsupportedConfig`] — the v1 config-validation guard for
//!     `sol_leg_index` (SOL-quoted only: 0|1) and `token_leg_mode` (Disabled|Burn:
//!     0|1). A 255 `sol_leg_index` (non-SOL-quoted) or a deferred token-leg mode
//!     (2 LpReadd / 3 Treasury) is a CONFIG error, not an auth error — so this is a
//!     dedicated config variant, NOT the plan's placeholder `Unauthorized` (see the
//!     Task 1.1 report for the rename rationale).
//!
//! Codes for later instructions are added with their instruction, so no variant
//! here is ever dead. Task 1.2 `claim_and_route` adds the five validation-gate +
//! cursor codes below (6002–6006); it deliberately does NOT add `AlreadySettled`
//! (the `init` settle marker is rejected by the framework's account-already-in-use
//! check BEFORE the handler — a custom code would be dead) nor `NothingToRoute`
//! (a zero creator fee makes CPI (iii) revert with CPMM `NoFeeCollect` and the
//! whole tx reverts atomically — no in-handler guard is ever reached).

use anchor_lang::prelude::*;

#[error_code]
pub enum FeeRouterError {
    /// The registry preset is immutable once initialized. Returned by the
    /// idempotent-register guard `require!(!registry.initialized, …)`.
    #[msg("CoinRegistry preset is immutable once initialized")]
    PresetImmutable,

    /// The supplied leg configuration is not supported in v1. Returned when
    /// `sol_leg_index` is not 0|1 (v1 is SOL-quoted only; 255/non-SOL is rejected)
    /// or `token_leg_mode` is not 0|1 (v1 supports only Disabled or Burn; the
    /// LpReadd/Treasury modes are deferred).
    #[msg("Unsupported leg configuration for v1 (SOL-quoted only; token leg Disabled or Burn)")]
    UnsupportedConfig,

    /// 6002 — `pool_state.pool_creator @40` != the global Router PDA. The crux of
    /// the validation gate: `registry.pool_state` is an untrusted recorded copy;
    /// `has_one` only proves the passed account == that copy. THIS proves the
    /// passed account is the REAL migrated CPMM pool whose on-chain `pool_creator`
    /// is our Router PDA, so a forged registry entry cannot redirect the
    /// creator-fee claim.
    #[msg("pool_state.pool_creator @40 does not match the Router PDA")]
    WrongPoolCreator, // 6002

    /// 6003 — `pool_state` is not owned by the CPMM program (so its @40 bytes
    /// cannot be trusted as a real `pool_creator` field). Blocks a fabricated
    /// look-alike account.
    #[msg("pool_state is not owned by the CPMM program")]
    WrongPoolOwner, // 6003

    /// 6004 — `platform_config.platform_fee_wallet @16` != the global Router PDA.
    /// Same ground-truth binding for the LaunchLab platform-fee leg.
    #[msg("platform_config.platform_fee_wallet @16 does not match the Router PDA")]
    WrongPlatformFeeWallet, // 6004

    /// 6005 — `platform_config` is not owned by the LaunchLab program.
    #[msg("platform_config is not owned by the LaunchLab program")]
    WrongPlatformConfigOwner, // 6005

    /// 6006 — settle epoch did not strictly advance
    /// (`epoch <= registry.route_cursor`). I1 forward-only cursor.
    #[msg("settle epoch did not strictly advance past the route cursor")]
    CursorRegression, // 6006

    /// 6007 — the supplied `claim_nonce` is not the next in sequence
    /// (`claim_nonce != registry.last_claim_nonce + 1`, or the +1 overflows). H3
    /// global-monotonic nonce pin on `disburse`.
    #[msg("claim_nonce is not registry.last_claim_nonce + 1")]
    NonceOutOfOrder, // 6007

    /// 6008 — this `disburse` would push the running per-epoch bagworker total past
    /// the bagworker bucket (`epoch_disbursed + lamports > buckets.bagworker`, or
    /// the checked_add overflows). H1 cumulative per-epoch cap.
    #[msg("epoch bagworker disbursement would exceed the bagworker bucket")]
    EpochCeilingExceeded, // 6008

    /// 6009 — `lamports` exceeds the native custody PDA balance
    /// (`lamports > custody.lamports()`). Liquidity guard before the transfer.
    #[msg("insufficient custody lamports for the requested disbursement")]
    Insufficient, // 6009

    /// 6010 — the 4-bucket split does not conserve `community_sol`
    /// (`organic + bagworker + creator + steward != community_sol`).
    /// Defense-in-depth; holds by construction and never fires on correct math.
    /// Also fires on the `checked_sub` remainder underflow
    /// (`organic + bagworker + creator > community_sol`), not only the 4-term
    /// inequality.
    #[msg("split buckets do not sum to community_sol")]
    SumMismatch, // 6010

    /// 6011 — the bagworker bucket fell below its community floor
    /// (`bagworker < floor_bps(community_sol, 5000)`). Defense-in-depth; the ceil
    /// leg makes this a tautology, so it fires only on a real bps/arithmetic bug.
    #[msg("bagworker bucket fell below the community floor")]
    CommunityFloorViolated, // 6011

    /// 6012 — `disburse` epoch ran backward (`epoch < registry.disburse_epoch`).
    /// Blocks a backward-epoch bagworker bucket re-fill / double-fund.
    #[msg("disburse epoch regressed below the current disburse_epoch")]
    EpochRegression, // 6012

    /// 6013 — the unwrap marker's recorded community_sol disagrees with the 1.2
    /// RouteReceipt's community_sol. Defense-in-depth: a future settle_unwrap that
    /// records a divergent base fails closed at disburse time (the disburse base and
    /// the sweep-reconciliation base must agree). Cannot fire today (settle_unwrap is
    /// not built; its only writer will copy RouteReceipt.community_sol verbatim).
    #[msg("unwrap marker community_sol disagrees with the route receipt")]
    UnwrapMismatch, // 6013

    /// 6014 — the account-to-close is not the Router's canonical quote-leg WSOL
    /// ATA (`wsol_ata != ata(router_pda, registry.quote_mint)`). Closing the wrong
    /// account is irreversible, so `settle_unwrap` binds the ATA derivation BEFORE
    /// the CloseAccount CPI.
    #[msg("account-to-close is not the Router's quote-leg WSOL ATA")]
    WrongUnwrapAta, // 6014

    /// 6015 — the passed `token_program` is not the SPL Token program.
    /// Defense-in-depth: `settle_unwrap` hand-rolls the CloseAccount CPI, so it
    /// pins the program id rather than trusting the passed account.
    #[msg("token_program is not the SPL Token program")]
    WrongTokenProgram, // 6015

    /// 6016 — `sweep_remainder` was called for an epoch that is not strictly closed
    /// (`epoch >= registry.disburse_epoch`). The routine sweep may recover ONLY an
    /// epoch the monotonic disburse cursor has already advanced PAST, which proves
    /// that epoch's bagworker payouts are finished; the live epoch (`== disburse_epoch`)
    /// and any future epoch fail closed here. Terminal recovery of the current epoch
    /// uses `sweep_terminal` instead.
    #[msg("sweep_remainder epoch is not strictly closed (epoch >= disburse_epoch)")]
    EpochNotClosed, // 6016

    /// 6017 — `sweep_terminal` was called for an epoch other than the current disburse
    /// epoch (`epoch != registry.disburse_epoch`). The terminal end-of-life drain
    /// applies ONLY to the coin's current (last) epoch; closed epochs use the routine
    /// `sweep_remainder`.
    #[msg("sweep_terminal epoch is not the current disburse epoch")]
    NotTerminalEpoch, // 6017

    /// 6018 — `launchlab_pool_state` is not owned by the LaunchLab program (so its
    /// field bytes cannot be trusted). First gate of the Task 1.5 bonding-pool
    /// binding; fires before any field byte is read.
    #[msg("launchlab_pool_state is not owned by the LaunchLab program")]
    WrongLaunchlabPoolOwner, // 6018

    /// 6019 — `launchlab_pool_state.base_mint @205` != `registry.project_mint`, or !=
    /// `registry.coin_mint` (since 2026-12-24: a coin has one mint on both venues).
    /// The identity pin of the Task 1.5 binding: without it, a config-consistent
    /// WRONG bonding pool (another coin launched under the same platform config)
    /// passes every other gate and its platform fee is claimed into OUR custody
    /// (bench-reproduced before the fix). The bonding pool is pinned to the
    /// registered coin itself.
    #[msg("launchlab_pool_state.base_mint @205 does not match registry.project_mint")]
    WrongLaunchlabPoolMint, // 6019

    /// 6020 — `launchlab_pool_state.platform_config @173` != the passed (already
    /// ground-truth-validated) `platform_config`. Belt-and-braces of the Task 1.5
    /// binding: the pool<->config invariant is enforced HERE, pre-CPI, instead of
    /// being borrowed from LaunchLab's internal checks.
    #[msg("launchlab_pool_state.platform_config @173 does not match the platform_config account")]
    WrongLaunchlabPoolConfig, // 6020

    /// claim_and_route: the passed fee_vault_authority is not the canonical
    /// LaunchLab `[b"platform_fee_vault_auth_seed"]` PDA.
    #[msg("fee_vault_authority is not the canonical LaunchLab fee-vault authority PDA")]
    WrongFeeVaultAuthority, // 6021
    /// claim_platform_vault: the passed platform_fee_vault is not the canonical
    /// per-(platform_config, quote_mint) LaunchLab vault PDA.
    #[msg("platform_fee_vault is not the canonical [platform_fee_vault_seed, platform_config, quote_mint] vault PDA")]
    WrongPlatformFeeVault, // 6022

    /// 6023 — `claim_and_route`: the passed `launchlab_program` executable is not
    /// the pinned LaunchLab program id. Closes the arbitrary-CPI-target class:
    /// without it a substituted program would receive the Router PDA as a
    /// forwarded signer alongside Router-owned writable token accounts.
    #[msg("launchlab_program is not the pinned LaunchLab program id")]
    WrongLaunchlabProgram, // 6023

    /// 6024 — `claim_and_route`: the passed `cpmm_program` executable is not the
    /// pinned CPMM program id. Same arbitrary-CPI-target closure as 6023.
    #[msg("cpmm_program is not the pinned CPMM program id")]
    WrongCpmmProgram, // 6024

    /// Claim share PDA must use the pool's actual AmmConfig, even on a skipped leg.
    #[msg("cpmm_amm_config does not match pool_state.amm_config")]
    WrongCpmmAmmConfig, // 6025

    /// 6026 — `register_coin` (program v2 item 1): the signer is not
    /// `router_config.registrar` (or registration is paused: registrar = default).
    /// Since coin treasury Phase 1 also returned by every new crank instruction
    /// (interface decisions 3 and 10) when the signer is not the registrar.
    #[msg("signer is not the allowlisted registrar")]
    RegistrarNotAllowlisted, // 6026

    /// 6027 — `init_router_config` / `set_hyphae_publisher`: the signer is not this program's upgrade
    /// authority, or the passed ProgramData is not this program's (address, owner,
    /// state tag or authority mismatch).
    #[msg("init_router_config signer is not the program upgrade authority")]
    NotUpgradeAuthority, // 6027

    /// 6028 — `init_router_config` / `set_admin`: the admin would be the default
    /// (unsignable) key, which would lock the config forever.
    #[msg("router_config admin must not be the default key")]
    InvalidAdmin, // 6028

    // ---- Coin treasury Phase 1 (interface doc [ref]; appended, no code moves) ----
    /// 6029 — `register_coin` is closed: new coins use `register_coin_v2`.
    #[msg("register_coin is closed: new coins register with register_coin_v2")]
    LegacyRegisterClosed, // 6029
    /// 6030 — `router_config.paused == 1`: value-moving instructions refuse.
    #[msg("the router is paused")]
    Paused, // 6030
    /// 6031 — `claim_and_route` on a coin that has a rules card.
    #[msg("this coin has a rules card: the old route is refused")]
    NewCoinOnOldRoute, // 6031
    /// 6032 — a coin home is below its rent floor (run open_coin_accounts).
    #[msg("a coin money account is below its rent floor")]
    HomeBelowRentFloor, // 6032
    /// 6033 — `claim_platform_vault` while a platform round is open.
    #[msg("a platform round is already open")]
    PlatformRoundOpen, // 6033
    /// 6034 — the platform round is not open, or the round number differs.
    #[msg("the platform round is not open or the round number does not match")]
    PlatformRoundNotOpen, // 6034
    /// 6035 — `forward_credited + lamports > forward_budget`.
    #[msg("forward credit exceeds the platform round forward budget")]
    ForwardOverBudget, // 6035
    /// 6036 — `router_config.organic_wallet` is (or would be set to) default.
    #[msg("router_config.organic_wallet is not set")]
    OrganicWalletNotSet, // 6036
    /// 6037 — `set_creator_wallet` to the default key.
    #[msg("the creator wallet must not be the default key")]
    InvalidCreatorWallet, // 6037
    /// 6038 — `bind_contributor_vault` when a vault is already linked.
    #[msg("a contributor vault is already linked")]
    VaultAlreadyLinked, // 6038
    /// 6039 — `pay_contributors` before a vault is linked.
    #[msg("no contributor vault is linked")]
    VaultNotLinked, // 6039
    /// 6040 — `router_config.hyphae_publisher` is default (linking off).
    #[msg("router_config.hyphae_publisher is not set")]
    HyphaePublisherNotSet, // 6040
    /// 6041 — the community account is not owned by the Hyphae program.
    #[msg("hyphae_community is not owned by the Hyphae program")]
    WrongHyphaeOwner, // 6041
    /// 6042 — the community account is too short or has the wrong discriminator.
    #[msg("hyphae_community is not a Hyphae Community account")]
    WrongHyphaeCommunity, // 6042
    /// 6043 — `community.mint @8` != this coin's mint.
    #[msg("hyphae_community mint does not match the coin")]
    WrongHyphaeMint, // 6043
    /// 6044 — `community.admin @40` != `router_config.hyphae_publisher`.
    #[msg("hyphae_community admin is not the allowed publisher")]
    WrongHyphaeAdmin, // 6044
    /// 6045 — the vault is not PDA(["vault", community]) under Hyphae, or not
    /// Hyphae-owned.
    #[msg("hyphae_vault is not the community's Hyphae vault")]
    WrongHyphaeVault, // 6045
    /// 6046 — a zero amount where a payment is required.
    #[msg("amount must be greater than zero")]
    ZeroAmount, // 6046
    /// 6047 — this coin was already credited in this platform round.
    #[msg("this coin was already credited in this platform round")]
    ForwardAlreadyCredited, // 6047

    // ---- Review findings 2026-12-15 (appended, no code moves) ----
    /// 6048 — `collect_and_split` and `claim_and_route`: the registered pool does not hold
    /// WSOL on the `sol_leg_index` side and this coin's mint on the other: a coin is served
    /// by its own pool only (review 1, F1).
    #[msg("pool_state does not hold WSOL and this coin's mint on the registered sides")]
    WrongPoolMint, // 6048
    /// 6049 — `pay_contributors`: `expected_paid_before` != `rules.paid_to_contributors`
    /// (review 2, F4: a retry or two concurrent runs would pay one epoch twice).
    #[msg("expected_paid_before does not match the coin's paid_to_contributors total")]
    ContributorTotalMismatch, // 6049

    /// 6050 — `claim_platform_vault`: the LaunchLab fee box had nothing to claim
    /// (review 2 F7). An empty claim would only move `opened_unix` and open a
    /// round with nothing to forward; WSOL or custody lamports found before the
    /// round stay where they are and count in the next funded round.
    #[msg("claim_platform_vault claimed nothing")]
    NothingClaimed, // 6050

    // ---- [ref], 2026-12-24 (appended, no code moves) ----
    /// 6051 — `sweep_ungraduated_pot` less than 30 days after the coin's registration.
    #[msg("the coin still has time to graduate")]
    GraduationWindowOpen, // 6051
    /// 6052 — `sweep_ungraduated_pot` on a coin with a round behind it, a curve pool whose
    /// status is not "trading", or a graduated pool: its pot stays with its contributors.
    #[msg("the coin graduated or is about to: its contributor pot stays")]
    CoinGraduated, // 6052

    // ---- The creator's promise, 2026-12-25 (appended, no code moves) ----
    /// 6053 — `register_coin_v2`: the two gifts of the promise are together more than 100 per cent.
    #[msg("the creator's promise is over 100 per cent")]
    InvalidPledge, // 6053
}
