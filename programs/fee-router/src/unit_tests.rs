//! Unit tests for coin treasury Phase 1 (plan task 2): the split, the frozen
//! layouts, discriminators and error codes of the interface doc, and the source
//! tests the spec requires (locked shares, no signing with the coin treasury seed).

use super::*;
use crate::error::FeeRouterError;
use crate::state::{CoinRegistry, CoinRules, PlatformRound, RouterConfig};
use anchor_lang::Discriminator;

fn hex8(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(" ")
}

// ---------------------------------------------------------------- split

#[test]
fn split_v2_is_exact_at_the_edges() {
    for v in [0u64, 1, 2, 3, 7, 9_999, 10_000, 10_001, 95_000_000, u64::MAX - 1, u64::MAX] {
        let s = split_v2(v, V2_ORGANIC_BPS, V2_CREATOR_BPS, V2_CONTRIBUTOR_BPS).unwrap();
        let sum = s.organic as u128 + s.creator as u128 + s.contributors as u128 + s.treasury as u128;
        assert_eq!(sum, v as u128, "sum exact for {v}");
    }
}

#[test]
fn split_v2_floors_and_ceils() {
    // Deterministic pseudo-random sweep (no rand dependency).
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    for _ in 0..20_000 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let v = x >> (x % 50);
        let s = split_v2(v, 2_000, 2_500, 4_000).unwrap();
        let w = v as u128;
        assert_eq!(s.organic as u128, w * 2_000 / 10_000, "organic floor");
        assert_eq!(s.creator as u128, w * 2_500 / 10_000, "creator floor");
        assert_eq!(s.contributors as u128, (w * 4_000 + 9_999) / 10_000, "contributors ceil");
        assert!(s.contributors as u128 * 10_000 >= w * 4_000, "contributors never under-paid");
        assert_eq!(
            s.organic as u128 + s.creator as u128 + s.contributors as u128 + s.treasury as u128,
            w
        );
        // The treasury remainder stays within one lamport of its 15% share.
        // Two floors and one ceil: the remainder is within (15% - 1, 15% + 2).
        let t = w * 1_500 / 10_000;
        assert!(s.treasury as u128 <= t + 2 && s.treasury as u128 + 1 >= t, "treasury near 15% for {v}");
    }
}

#[test]
fn split_v2_worked_examples() {
    // Spec [ref]: 950 of 1000 reaches the program -> 190 / 237.50 / 380 / 142.50.
    let s = split_v2(95_000_000, 2_000, 2_500, 4_000).unwrap();
    assert_eq!(s, SplitV2 { organic: 19_000_000, creator: 23_750_000, contributors: 38_000_000, treasury: 14_250_000 });
    // 1 lamport: contributors get it (ceil leg).
    let s = split_v2(1, 2_000, 2_500, 4_000).unwrap();
    assert_eq!(s, SplitV2 { organic: 0, creator: 0, contributors: 1, treasury: 0 });
}

#[test]
fn split_v2_refuses_bps_past_the_whole() {
    assert!(split_v2(100, 5_000, 5_000, 4_000).is_err());
}

#[test]
fn a_promise_is_at_most_a_hundred_per_cent() {
    for contributors in 0..=255u8 {
        for community in 0..=255u8 {
            let fits = contributors as u32 + community as u32 <= 100;
            assert_eq!(require_valid_pledge(contributors, community).is_ok(), fits, "{contributors}/{community}");
        }
    }
}

#[test]
fn split_creator_rounds_the_gifts_down_and_leaves_the_rest_to_the_creator() {
    for contributors in 0..=100u8 {
        for community in 0..=(100 - contributors) {
            for share in [0u64, 1, 2, 3, 7, 99, 100, 101, 23_750_000, 23_750_001, u64::MAX - 1, u64::MAX] {
                let s = split_creator(share, contributors, community).unwrap();
                let v = share as u128;
                assert_eq!(s.contributors as u128, v * contributors as u128 / 100);
                assert_eq!(s.community as u128, v * community as u128 / 100);
                assert_eq!(s.keep as u128 + s.contributors as u128 + s.community as u128, v, "sum exact");
                // The creator's part of 100 per cent, and under two lamports more.
                let exact = v * (100 - contributors - community) as u128;
                assert!(s.keep as u128 * 100 >= exact && (s.keep as u128) * 100 < exact + 200);
            }
        }
    }
    // All of it to one part: that part gets every lamport.
    assert_eq!(split_creator(7, 100, 0).unwrap(), CreatorSplit { keep: 0, contributors: 7, community: 0 });
    assert_eq!(split_creator(7, 0, 100).unwrap(), CreatorSplit { keep: 0, contributors: 0, community: 7 });
    // The odd lamport stays with the creator, also when both gifts together are 100.
    assert_eq!(split_creator(1, 50, 50).unwrap(), CreatorSplit { keep: 1, contributors: 0, community: 0 });
    assert_eq!(split_creator(23_750_000, 25, 15).unwrap(), CreatorSplit { keep: 14_250_000, contributors: 5_937_500, community: 3_562_500 });
}

#[test]
fn two_zeros_keep_all_for_the_creator_and_a_broken_card_refuses() {
    for share in [0u64, 1, 7, 23_750_001, u64::MAX] {
        assert_eq!(split_creator(share, 0, 0).unwrap(), CreatorSplit { keep: share, contributors: 0, community: 0 });
    }
    assert!(split_creator(100, 60, 41).is_err());
    assert!(split_creator(u64::MAX, 255, 255).is_err());
}

/// The promise is read in `collect_and_split` and nowhere else: `credit_forward` runs before graduation,
/// when the pot may still go to Organic, so a creator's gift must not land there.
#[test]
fn the_promise_is_kept_only_in_a_round() {
    let v2 = include_str!("v2.rs");
    assert_eq!(v2.matches("split_creator(split.creator, r.pledge_contributor_pct, r.pledge_community_pct)").count(), 1);
    let body = |name: &str| v2.split(&format!("pub fn {name}")).nth(1).unwrap().split("\npub fn ").next().unwrap().to_string();
    let round = body("handle_collect_and_split");
    assert!(round.contains("split_creator(") && round.contains("rules.round_cursor = round;"));
    for other in ["handle_credit_forward", "handle_pay_creator", "handle_pay_contributors", "handle_sweep_ungraduated_pot", "handle_set_creator_wallet"] {
        let b = body(other);
        assert!(!b.contains("pledge") && !b.contains("split_creator") && !b.contains("creator_to_"), "{other}");
    }
}

#[test]
fn forward_budget_is_a_floor_quarter() {
    assert_eq!(forward_budget(0), 0);
    assert_eq!(forward_budget(3), 0);
    assert_eq!(forward_budget(4), 1);
    assert_eq!(forward_budget(400_000_000), 100_000_000);
    assert_eq!(forward_budget(u64::MAX), (u64::MAX as u128 / 4) as u64);
}

#[test]
fn rent_floor_helpers() {
    assert_eq!(above_floor(1_000, 400), 600);
    assert_eq!(above_floor(300, 400), 0);
    assert_eq!(top_up_needed(0, 400), 400);
    assert_eq!(top_up_needed(400, 400), 0);
    assert_eq!(top_up_needed(900, 400), 0);
}

// ---------------------------------------------------------------- checked sums
// The release profile sets overflow-checks, and the sums below are checked
// on their own as well: an overflow refuses with SumMismatch, never wraps.

fn is_sum_mismatch(r: Result<u64>) -> bool {
    match r {
        Err(anchor_lang::error::Error::AnchorError(e)) => e.error_code_number == 6010,
        _ => false,
    }
}

#[test]
fn organic_leg_adds_the_unattributed_sol_checked() {
    assert_eq!(organic_leg(19_000_000, 0).unwrap(), 19_000_000);
    assert_eq!(organic_leg(19_000_000, 2_039_280).unwrap(), 21_039_280);
    assert_eq!(organic_leg(u64::MAX - 5, 5).unwrap(), u64::MAX);
    assert!(is_sum_mismatch(organic_leg(u64::MAX, 1)), "organic + unattributed past u64 refuses");
    assert!(is_sum_mismatch(organic_leg(1, u64::MAX)));
}

#[test]
fn add_funded_is_checked() {
    assert_eq!(add_funded(0, 0).unwrap(), 0);
    assert_eq!(add_funded(1_000, 2_000).unwrap(), 3_000);
    assert_eq!(add_funded(u64::MAX - 1, 1).unwrap(), u64::MAX);
    assert!(is_sum_mismatch(add_funded(u64::MAX, 1)), "funded past u64 refuses");
}

#[test]
fn handlers_use_the_checked_sums() {
    let v2 = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/v2.rs")).unwrap();
    assert!(!v2.contains("funded +="), "funded totals go through add_funded");
    assert!(!v2.contains("split.organic + "), "the organic leg goes through organic_leg");
    assert_eq!(v2.matches("add_funded(funded, top_up(").count(), 3);
    assert_eq!(v2.matches("organic_leg(split.organic, unattributed)").count(), 1);
}

#[test]
fn release_profile_keeps_overflow_checks() {
    let toml = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
    let profile = toml.split("[profile.release]").nth(1).expect("a [profile.release] section");
    let body: Vec<&str> = profile
        .lines()
        .map(str::trim)
        .take_while(|l| !l.starts_with('['))
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    assert_eq!(body, vec!["overflow-checks = true"], "overflow-checks only: no lto or opt-level change");
}

#[test]
fn split_constants_sum_to_the_whole() {
    assert_eq!(
        V2_ORGANIC_BPS as u32 + V2_CREATOR_BPS as u32 + V2_CONTRIBUTOR_BPS as u32 + V2_TREASURY_BPS as u32,
        10_000
    );
    assert_eq!(V2_FORWARD_BPS, 2_500);
    assert_eq!(CREATOR_DUST, 1_000_000);
}

// ---------------------------------------------------------------- layouts

fn sample_rules() -> CoinRules {
    CoinRules {
        version: 1,
        bump: 2,
        treasury_bump: 3,
        pot_bump: 4,
        pending_bump: 5,
        coin_mint: Pubkey::new_from_array([6; 32]),
        creator_wallet: Pubkey::new_from_array([7; 32]),
        contributor_vault: Pubkey::new_from_array([8; 32]),
        organic_bps: 0x0909,
        creator_bps: 0x0a0a,
        contributor_bps: 0x0b0b,
        treasury_bps: 0x0c0c,
        round_cursor: 0x0d0d_0d0d_0d0d_0d0d,
        created_unix: 0x0e0e_0e0e_0e0e_0e0e,
        last_round_unix: 0x0f0f_0f0f_0f0f_0f0f,
        to_organic: 0x1010_1010_1010_1010,
        to_creator_pending: 0x1111_1111_1111_1111,
        paid_to_creator: 0x1212_1212_1212_1212,
        to_treasury: 0x1313_1313_1313_1313,
        to_contributor_pot: 0x1414_1414_1414_1414,
        paid_to_contributors: 0x1515_1515_1515_1515,
        unattributed_to_organic: 0x1616_1616_1616_1616,
        last_forward_round: 0x1717_1717_1717_1717,
        pot_to_organic: 0x1818_1818_1818_1818,
        pledge_contributor_pct: 0x19,
        pledge_community_pct: 0x1a,
        creator_to_pot: 0x1b1b_1b1b_1b1b_1b1b,
        creator_to_treasury: 0x1c1c_1c1c_1c1c_1c1c,
        reserved: [0u8; 350],
    }
}

/// Interface [ref] offsets (they include the 8-byte discriminator).
#[test]
fn coin_rules_layout_matches_the_interface() {
    assert_eq!(CoinRules::LEN, 573);
    let mut buf = Vec::new();
    sample_rules().try_serialize(&mut buf).unwrap();
    assert_eq!(buf.len(), 8 + 573, "space 581");
    assert_eq!(&buf[..8], CoinRules::DISCRIMINATOR);
    let at = |o: usize| buf[o];
    for (off, byte) in [
        (8, 1u8), (9, 2), (10, 3), (11, 4), (12, 5), (13, 6), (44, 6), (45, 7), (76, 7), (77, 8), (108, 8),
        (109, 9), (110, 9), (111, 10), (113, 11), (115, 12), (116, 12), (117, 13), (124, 13), (125, 14),
        (133, 15), (141, 16), (149, 17), (157, 18), (165, 19), (173, 20), (181, 21), (189, 22), (196, 22),
        (197, 23), (204, 23), (205, 24), (212, 24), (213, 25), (214, 26),
        (215, 27), (222, 27), (223, 28), (230, 28), (231, 0), (580, 0),
    ] {
        assert_eq!(at(off), byte, "CoinRules byte at offset {off}");
    }
}

#[test]
fn platform_round_layout_matches_the_interface() {
    assert_eq!(PlatformRound::LEN, 116);
    let pr = PlatformRound {
        version: 1,
        bump: 2,
        custody_bump: 3,
        open: 4,
        round: 0x0505_0505_0505_0505,
        claimed: 0x0606_0606_0606_0606,
        forward_budget: 0x0707_0707_0707_0707,
        forward_credited: 0x0808_0808_0808_0808,
        unattributed: 0x0909_0909_0909_0909,
        opened_unix: 0x0a0a_0a0a_0a0a_0a0a,
        reserved: [0u8; 64],
    };
    let mut buf = Vec::new();
    pr.try_serialize(&mut buf).unwrap();
    assert_eq!(buf.len(), 124);
    for (off, byte) in [(8, 1u8), (9, 2), (10, 3), (11, 4), (12, 5), (20, 6), (28, 7), (36, 8), (44, 9), (52, 10), (59, 10), (60, 0), (123, 0)] {
        assert_eq!(buf[off], byte, "PlatformRound byte at offset {off}");
    }
}

#[test]
fn router_config_layout_keeps_v1_and_adds_four_fields() {
    assert_eq!(RouterConfig::LEN, 258);
    let rc = RouterConfig {
        version: 1,
        bump: 2,
        admin: Pubkey::new_from_array([3; 32]),
        registrar: Pubkey::new_from_array([4; 32]),
        paused: 5,
        organic_wallet: Pubkey::new_from_array([6; 32]),
        hyphae_publisher: Pubkey::new_from_array([7; 32]),
        round_key: Pubkey::new_from_array([8; 32]),
        reserved: [0u8; 95],
    };
    let mut buf = Vec::new();
    rc.try_serialize(&mut buf).unwrap();
    assert_eq!(buf.len(), 266);
    for (off, byte) in [(8, 1u8), (9, 2), (10, 3), (41, 3), (42, 4), (73, 4), (74, 5), (75, 6), (106, 6), (107, 7), (138, 7), (139, 8), (170, 8), (171, 0), (265, 0)] {
        assert_eq!(buf[off], byte, "RouterConfig byte at offset {off}");
    }
    assert_eq!(rc.round_signer(), rc.round_key, "a round key takes the rounds over");
    // A v1 config (all reserved bytes zero) reads as running, no wallet, no publisher, the registrar signing the rounds.
    let mut v1 = buf.clone();
    for b in v1[74..266].iter_mut() {
        *b = 0;
    }
    let back = RouterConfig::try_deserialize(&mut v1.as_slice()).unwrap();
    assert_eq!(back.paused, 0);
    assert_eq!(back.organic_wallet, Pubkey::default());
    assert_eq!(back.hyphae_publisher, Pubkey::default());
    assert_eq!(back.round_key, Pubkey::default());
    assert_eq!(back.round_signer(), Pubkey::new_from_array([4; 32]));
}

/// Decision 15: registering stays with the registrar, the six round instructions ask for the round signer, and the
/// setter is the admin's, like the registrar's own.
#[test]
fn the_round_key_signs_six_instructions_and_never_a_registration() {
    let v2 = include_str!("v2.rs");
    let accounts = |name: &str| v2.split(&format!("pub struct {name}<'info> {{")).nth(1).unwrap().split("\n}\n").next().unwrap().to_string();
    let (rounds, registers) = ("constraint = router_config.round_signer() == authority.key()", "constraint = router_config.registrar == authority.key()");
    for name in ["CollectAndSplit", "ClaimPlatformVault", "CreditForward", "ClosePlatformRound", "BindContributorVault", "PayContributors"] {
        assert!(accounts(name).contains(rounds), "{name}");
    }
    assert!(accounts("RegisterCoinV2").contains(registers));
    assert_eq!((v2.matches(rounds).count(), v2.matches(registers).count()), (6, 1));
    let lib = include_str!("lib.rs");
    assert_eq!(lib.matches("ctx: Context<AdminConfig>, key: Pubkey").count(), 1);
    assert_eq!(lib.matches(".round_key = ").count(), 2, "written at init (empty) and by its setter only");
}

#[test]
fn coin_registry_layout_unchanged() {
    assert_eq!(CoinRegistry::LEN, 324);
}

#[test]
fn account_discriminators_match_the_interface() {
    assert_eq!(hex8(CoinRules::DISCRIMINATOR), "c3 02 dd 98 5f f3 69 ba");
    assert_eq!(hex8(PlatformRound::DISCRIMINATOR), "6c c6 9d 46 79 d6 d0 21");
    assert_eq!(hex8(&HYPHAE_COMMUNITY_DISC), "c0 49 d3 9e b2 51 13 70");
}

#[test]
fn instruction_discriminators_match_the_interface() {
    use crate::instruction as ix;
    for (got, want) in [
        (ix::RegisterCoinV2::DISCRIMINATOR, "63 c6 5b 1d 53 3d 3f 1c"),
        (ix::OpenCoinAccounts::DISCRIMINATOR, "17 20 45 63 36 38 20 3a"),
        (ix::CollectAndSplit::DISCRIMINATOR, "5c c7 dd c8 08 6d 27 bb"),
        (ix::PayCreator::DISCRIMINATOR, "f3 36 40 44 80 0a b3 dd"),
        (ix::InitPlatformRound::DISCRIMINATOR, "bd 29 38 cc e5 e2 06 d4"),
        (ix::ClaimPlatformVault::DISCRIMINATOR, "0f 16 2d c6 7d d1 99 49"),
        (ix::CreditForward::DISCRIMINATOR, "6d dd e3 84 e2 f0 70 18"),
        (ix::ClosePlatformRound::DISCRIMINATOR, "ac 61 b2 d0 64 47 b6 fc"),
        (ix::SetCreatorWallet::DISCRIMINATOR, "d5 51 7e 51 dd a5 05 f4"),
        (ix::BindContributorVault::DISCRIMINATOR, "ce e8 4f 63 bf 56 a2 15"),
        (ix::PayContributors::DISCRIMINATOR, "99 6b 67 e9 a5 16 f5 e7"),
        (ix::SweepUngraduatedPot::DISCRIMINATOR, "b5 86 35 83 29 7d 59 76"),
        (ix::SetPaused::DISCRIMINATOR, "5b 3c 7d c0 b0 e1 a6 da"),
        (ix::SetOrganicWallet::DISCRIMINATOR, "09 91 74 98 3c f8 4c 02"),
        (ix::SetHyphaePublisher::DISCRIMINATOR, "5c b6 92 a9 61 1b 60 e0"),
        (ix::SetRoundKey::DISCRIMINATOR, "dd 34 df fe 4e 40 83 20"),
        (ix::RegisterCoin::DISCRIMINATOR, "4f 25 bc 2e d1 68 5a 0a"),
        (ix::ClaimAndRoute::DISCRIMINATOR, "00 9f 8c e0 47 35 83 d8"),
        (ix::SettleUnwrap::DISCRIMINATOR, "0b be 0f 77 32 4c 80 98"),
        (ix::Disburse::DISCRIMINATOR, "44 fa cd 59 d9 8e 0d 2c"),
        (ix::SweepRemainder::DISCRIMINATOR, "9e e2 3c e1 14 c4 6f 9c"),
        (ix::SweepTerminal::DISCRIMINATOR, "c9 8c de 37 04 a9 fd 15"),
    ] {
        assert_eq!(hex8(got), want);
    }
}

// ---------------------------------------------------------------- errors

#[test]
fn error_codes_match_the_interface() {
    let code = |e: FeeRouterError| e as u32 + 6000;
    assert_eq!(code(FeeRouterError::InvalidAdmin), 6028, "no existing code moved");
    for (e, want) in [
        (FeeRouterError::LegacyRegisterClosed, 6029),
        (FeeRouterError::Paused, 6030),
        (FeeRouterError::NewCoinOnOldRoute, 6031),
        (FeeRouterError::HomeBelowRentFloor, 6032),
        (FeeRouterError::PlatformRoundOpen, 6033),
        (FeeRouterError::PlatformRoundNotOpen, 6034),
        (FeeRouterError::ForwardOverBudget, 6035),
        (FeeRouterError::OrganicWalletNotSet, 6036),
        (FeeRouterError::InvalidCreatorWallet, 6037),
        (FeeRouterError::VaultAlreadyLinked, 6038),
        (FeeRouterError::VaultNotLinked, 6039),
        (FeeRouterError::HyphaePublisherNotSet, 6040),
        (FeeRouterError::WrongHyphaeOwner, 6041),
        (FeeRouterError::WrongHyphaeCommunity, 6042),
        (FeeRouterError::WrongHyphaeMint, 6043),
        (FeeRouterError::WrongHyphaeAdmin, 6044),
        (FeeRouterError::WrongHyphaeVault, 6045),
        (FeeRouterError::ZeroAmount, 6046),
        (FeeRouterError::ForwardAlreadyCredited, 6047),
        (FeeRouterError::WrongPoolMint, 6048),
        (FeeRouterError::ContributorTotalMismatch, 6049),
        (FeeRouterError::NothingClaimed, 6050),
        (FeeRouterError::GraduationWindowOpen, 6051),
        (FeeRouterError::CoinGraduated, 6052),
        (FeeRouterError::InvalidPledge, 6053),
    ] {
        assert_eq!(code(e), want);
    }
}

// ---------------------------------------------------------------- pool mints (F1)

fn pool_bytes(m0: &Pubkey, m1: &Pubkey) -> Vec<u8> {
    let mut d = vec![0u8; 637];
    d[168..200].copy_from_slice(m0.as_ref());
    d[200..232].copy_from_slice(m1.as_ref());
    d
}

#[test]
fn pool_mints_reads_the_sol_side_first() {
    let coin = Pubkey::new_from_array([7; 32]);
    let d = pool_bytes(&NATIVE_MINT, &coin);
    assert_eq!(pool_mints(&d, 0), (NATIVE_MINT, coin));
    assert_eq!(pool_mints(&d, 1), (coin, NATIVE_MINT));
    let d = pool_bytes(&coin, &NATIVE_MINT);
    assert_eq!(pool_mints(&d, 1), (NATIVE_MINT, coin));
}

#[test]
fn collect_and_split_checks_the_pool_mints() {
    let v2 = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/v2.rs")).unwrap();
    let gate = v2.split("pub fn handle_collect_and_split").nth(1).unwrap().split("---- pre:").next().unwrap();
    assert!(gate.contains("pool_mints(&data, a.registry.sol_leg_index)"), "the gate reads the pool's mints");
    assert!(gate.contains("FeeRouterError::WrongPoolMint"), "and refuses with 6048 before the CPI");
}

#[test]
fn claim_and_route_checks_the_pool_mints() {
    let lib = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/lib.rs")).unwrap();
    let gate = lib.split("pub fn claim_and_route").nth(1).unwrap().split("_cpi(").next().unwrap();
    assert!(gate.contains("v2::pool_mints(&data, registry.sol_leg_index)"), "the gate reads the pool's mints");
    for check in [
        "sol_mint == v2::NATIVE_MINT",
        "registry.quote_mint == v2::NATIVE_MINT",
        "coin_mint == registry.coin_mint",
        "FeeRouterError::WrongPoolMint",
    ] {
        assert!(gate.contains(check), "before the first CPI: {check}");
    }
}

#[test]
fn pay_contributors_checks_the_running_total_before_paying() {
    let v2 = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/v2.rs")).unwrap();
    let body = v2.split("pub fn handle_pay_contributors").nth(1).unwrap();
    let check = body.find("paid_to_contributors == expected_paid_before").expect("the total is checked");
    let pay = body.find("pda_pay(").expect("the payment");
    assert!(check < pay, "the total is checked before any lamport moves");
    assert!(body.contains("FeeRouterError::ContributorTotalMismatch"));
}

fn program_data_bytes(authority: Option<&Pubkey>) -> Vec<u8> {
    let mut d = vec![0u8; 45];
    d[0..4].copy_from_slice(&[3, 0, 0, 0]);
    if let Some(a) = authority {
        d[12] = 1;
        d[13..45].copy_from_slice(a.as_ref());
    }
    d
}

fn check_upgrade_authority(key: Pubkey, owner: Pubkey, mut data: Vec<u8>, signer: &Pubkey) -> bool {
    let mut lamports = 1_000_000u64;
    let info = AccountInfo::new(&key, false, false, &mut lamports, &mut data, &owner, false);
    crate::require_upgrade_authority(&info, signer).is_ok()
}

#[test]
fn upgrade_authority_is_proven_from_the_real_program_data() {
    let ua = Pubkey::new_unique();
    let stranger = Pubkey::new_unique();
    let loader = crate::BPF_LOADER_UPGRADEABLE_ID;
    let (pd, _) = Pubkey::find_program_address(&[crate::ID.as_ref()], &loader);
    assert!(check_upgrade_authority(pd, loader, program_data_bytes(Some(&ua)), &ua));
    assert!(!check_upgrade_authority(pd, loader, program_data_bytes(Some(&ua)), &stranger), "another signer");
    assert!(!check_upgrade_authority(pd, loader, program_data_bytes(None), &ua), "authority removed");
    // A forged ProgramData naming the stranger: wrong address, or right address but wrong owner.
    let forged = Pubkey::new_unique();
    assert!(!check_upgrade_authority(forged, loader, program_data_bytes(Some(&stranger)), &stranger));
    assert!(!check_upgrade_authority(pd, stranger, program_data_bytes(Some(&stranger)), &stranger));
    let mut wrong_tag = program_data_bytes(Some(&ua));
    wrong_tag[0] = 2;
    assert!(!check_upgrade_authority(pd, loader, wrong_tag, &ua), "not ProgramData state");
}

#[test]
fn publisher_is_set_by_the_upgrade_authority_not_the_admin() {
    let lib = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/lib.rs")).unwrap();
    let body = lib.split("pub fn set_hyphae_publisher(").nth(1).unwrap().split("Ok(())").next().unwrap();
    assert!(body.starts_with("ctx: Context<SetHyphaePublisher>"));
    let check = body.find("require_upgrade_authority(").expect("the authority is proven");
    let write = body.find("hyphae_publisher = publisher").expect("the write");
    assert!(check < write);
    let init = lib.split("pub fn init_router_config(").nth(1).unwrap().split("Ok(())").next().unwrap();
    assert!(init.contains("require_upgrade_authority("), "one check for both");
}

#[test]
fn rounds_are_exactly_the_next() {
    assert!(crate::v2::require_next_round(1, 0).is_ok());
    assert!(crate::v2::require_next_round(8, 7).is_ok());
    assert!(crate::v2::require_next_round(7, 7).is_err(), "a repeat");
    assert!(crate::v2::require_next_round(9, 7).is_err(), "a skip");
    assert!(crate::v2::require_next_round(0, u64::MAX).is_err(), "no wrap");
    let v2 = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/v2.rs")).unwrap();
    for handler in ["pub fn handle_collect_and_split", "pub fn handle_claim_platform_vault"] {
        let body = v2.split(handler).nth(1).unwrap().split("\npub fn ").next().unwrap();
        assert!(body.contains("require_next_round(round,"), "{handler}");
    }
}

#[test]
fn pay_creator_skips_a_wallet_that_cannot_receive() {
    let v2 = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/v2.rs")).unwrap();
    let accounts = v2.split("pub struct PayCreator<").nth(1).unwrap().split("pub fn handle_pay_creator").next().unwrap();
    let field = accounts.find("pub creator_wallet:").unwrap();
    let attrs = &accounts[accounts[..field].rfind("pub creator_pending").unwrap()..field];
    assert!(!attrs.contains("#[account(mut)]"), "no mut check on creator_wallet");
    let body = v2.split("pub fn handle_pay_creator").nth(1).unwrap().split("\npub fn ").next().unwrap();
    let skip = body.find("\"unpayable\"").expect("the unpayable status");
    assert!(skip < body.find("pda_pay(").unwrap());
    for cond in ["!wallet.is_writable", "wallet.executable", "wallet.key() == a.creator_pending.key()"] {
        assert!(body.contains(cond), "{cond}");
    }
}

#[test]
fn an_empty_platform_claim_is_refused_before_anything_moves() {
    let v2 = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/v2.rs")).unwrap();
    let body = v2.split("pub fn handle_claim_platform_vault").nth(1).unwrap().split("\npub fn ").next().unwrap();
    let check = body.find("require!(claimed > 0, FeeRouterError::NothingClaimed)").expect("the zero check");
    assert!(check < body.find("close_token_account_cpi(").unwrap());
    assert!(check < body.find("pr.open = 1").unwrap_or(usize::MAX));
}

// ---------------------------------------------------------------- canonical
//
// The program id, Router PDA and Hyphae id are compared with
// an internal file by the repo-side test
// an internal file: this crate is
// mirrored alone to the public verified-build repo, so its tests read nothing
// outside programs/fee-router.

#[test]
fn fee_box_is_raydiums_prefixed_vault_and_not_the_legacy_one() {
    // LaunchLab since 2026-12-21: [b"platform_fee_vault_seed", config, mint]. The seed is
    // written out here on purpose, so a change of the constant alone turns this red.
    let cfg = Pubkey::new_from_array([1; 32]);
    let derive = |seeds: &[&[u8]]| Pubkey::find_program_address(seeds, &LAUNCHLAB_PROGRAM_ID).0;
    let ours = derive(&[PLATFORM_FEE_VAULT_SEED_PREFIX, cfg.as_ref(), NATIVE_MINT.as_ref()]);
    assert_eq!(ours, derive(&[b"platform_fee_vault_seed", cfg.as_ref(), NATIVE_MINT.as_ref()]));
    assert_ne!(ours, derive(&[cfg.as_ref(), NATIVE_MINT.as_ref()]), "the legacy box");
}

// ---------------------------------------------------------------- source tests

fn sources() -> Vec<(String, String)> {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src");
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let p = entry.unwrap().path();
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        if p.extension().map(|e| e == "rs").unwrap_or(false) && name != "unit_tests.rs" {
            out.push((name, std::fs::read_to_string(&p).unwrap()));
        }
    }
    assert!(out.len() >= 5, "found the program sources");
    out
}

/// Spec [ref] item 1: no `invoke_signed` (or `with_signer`) uses the coin treasury
/// seed. The seed may appear only in its definition, in Anchor `seeds = [...]`
/// account constraints and in `find_program_address` (address derivation).
#[test]
fn no_signing_site_uses_the_coin_treasury_seed() {
    let mut uses = 0;
    for (name, src) in sources() {
        let code_only: String = src.lines().map(|l| l.split("//").next().unwrap()).collect::<Vec<_>>().join("\n");
        assert_eq!(
            code_only.matches("b\"coin_treasury\"").count(),
            if name == "v2.rs" { 1 } else { 0 },
            "{name}: the seed literal is written only once, in COIN_TREASURY_SEED"
        );
        for (i, line) in src.lines().enumerate() {
            let code = line.split("//").next().unwrap();
            if !code.contains("COIN_TREASURY_SEED") && !code.contains("treasury_bump") {
                continue;
            }
            uses += 1;
            let allowed = code.contains("pub const COIN_TREASURY_SEED")
                || code.contains("seeds = [COIN_TREASURY_SEED")
                || code.contains("find_program_address(&[COIN_TREASURY_SEED")
                || code.contains("pub treasury_bump")
                || code.contains("bump = coin_rules.treasury_bump")
                || code.contains("rules.treasury_bump = ");
            assert!(allowed, "{name}:{}: coin treasury seed or bump in a non-derivation context: {line}", i + 1);
            for banned in ["invoke_signed", "with_signer", "signer_seeds", "&[&["] {
                assert!(!code.contains(banned), "{name}:{}: signing with the coin treasury seed", i + 1);
            }
        }
    }
    assert!(uses > 0, "the seed is used somewhere (the scan is not vacuous)");
}

/// Spec [ref] item 1: `organic_bps` and `creator_bps` are written once, at creation
/// in `register_coin_v2`, and by no other instruction. The same for the creator's promise.
#[test]
fn locked_shares_are_written_only_at_creation() {
    for field in ["organic_bps", "creator_bps", "pledge_contributor_pct", "pledge_community_pct"] {
        let mut writes = Vec::new();
        for (name, src) in sources() {
            let mut current_fn = String::new();
            for line in src.lines() {
                let code = line.split("//").next().unwrap().trim();
                if let Some(rest) = code.strip_prefix("pub fn ").or_else(|| code.strip_prefix("fn ")) {
                    current_fn = rest.split(['(', '<']).next().unwrap().to_string();
                }
                let assign = format!(".{field} =");
                let assign_op = format!(".{field} +=");
                if code.contains(&assign) || code.contains(&assign_op) || code.contains(&format!(".{field} -=")) {
                    writes.push(format!("{name}:{current_fn}"));
                }
            }
        }
        assert_eq!(writes, vec!["v2.rs:handle_register_coin_v2".to_string()], "{field} writers");
    }
}

/// [ref]: only `sweep_ungraduated_pot` may write `pot_to_organic`, it never books contributor pay,
/// and every one of its checks stands before the payment.
#[test]
fn the_ungraduated_pot_is_checked_before_it_is_paid() {
    assert_eq!(GRADUATION_WINDOW_SECS, 2_592_000);
    let v2 = include_str!("v2.rs");
    let body = v2.split("pub fn handle_sweep_ungraduated_pot").nth(1).unwrap();
    let (before, after) = body.split_once("pda_pay(").unwrap();
    for check in [
        "require_running(", "ErrorCode::ConstraintAddress", "FeeRouterError::GraduationWindowOpen)", "round_cursor == 0",
        "*pool.owner, LAUNCHLAB_PROGRAM_ID", "base_mint, mint", "== LAB_STATUS_TRADING", "== LAB_MIGRATE_CPMM", "*a.pool_state.owner, CPMM_PROGRAM_ID",
    ] {
        assert!(before.contains(check), "missing before the payment: {check}");
    }
    assert!(!body.contains("paid_to_contributors"), "never booked as contributor pay");
    assert_eq!(after.matches("pda_pay(").count(), 0, "one payment only");
    assert_eq!(v2.matches("rules.pot_to_organic = rules.pot_to_organic.saturating_add(amount)").count(), 1);
}
