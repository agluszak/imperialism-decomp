use super::*;
use crate::test_support::game_state;

const PLAYER: MajorNationId = MajorNationId::new(0);
const RIVAL: MajorNationId = MajorNationId::new(2);

/// The messages of a new edition of the same turn.
fn delivered(game: &mut GameState) -> Vec<TurnAdvice> {
    if let TurnContinuation::Newspaper { advice } = &mut game.continuation {
        *advice = None;
    }
    game.deliver_newspaper(true);
    game.newspaper_advice().to_vec()
}

#[test]
fn visits_accumulate_once_and_suppress_only_their_own_warnings() {
    use ManagementScreen::*;
    let mut game = crate::test_support::game_with_home_provinces();
    for (screen, expected) in [
        (Diplomacy, 1),
        (City, 17),
        (City, 17),
        (Transport, 4113),
        (Trade, 4369),
        (Technology, 4433),
    ] {
        game.visit_management_screen(screen);
        assert!(game.turn.visited(screen));
        assert_eq!(game.turn.turn_flow_status_flags, expected);
    }
    game.turn.economic_turn = 3;
    game.diplomacy.last_diplomatic_effort_turn = 0;
    assert_eq!(game.show_turn_alerts(true), vec![TurnAlert::Starvation]);
    game.advance_season_phase();
    game.enter_terrain_map();
    assert_eq!(game.turn.turn_flow_status_flags, 0);
    game.nations.set_country_status(
        PLAYER.nation(),
        CountryStatus::ProtectorateOf(RIVAL.nation()),
    );
    game.enter_terrain_map();
    assert_eq!(game.turn.turn_flow_status_flags, u32::MAX);
}

#[test]
fn voluntary_diplomacy_updates_effort_across_seasons_but_incoming_offers_do_not() {
    let mut game = game_state();
    game.visit_management_screen(ManagementScreen::Diplomacy);
    assert_eq!(game.diplomacy.last_diplomatic_effort_turn, 1);
    game.advance_season_phase();
    game.turn.economic_turn = 3;
    assert!(!game.turn.visited(ManagementScreen::Diplomacy));
    assert!(
        !game
            .show_turn_alerts(true)
            .iter()
            .any(|a| matches!(a, TurnAlert::Treasury { .. }))
    );
    game.turn.phase = PhaseCode::DIPLOMACY_OFFER;
    game.visit_management_screen(ManagementScreen::Diplomacy);
    assert_eq!(game.diplomacy.last_diplomatic_effort_turn, 1);
    assert!(game.turn.visited(ManagementScreen::Diplomacy));
}

#[test]
fn treasury_prompts_use_the_signed_effort_difference_and_inclusive_cash_boundary() {
    let mut game = game_state();
    for (tick, effort, cash, expected) in [
        (3, 0, 0, 37),
        (3, 1, 20000, 0),
        (8, 3, 20000, 0),
        (3, 7, 11000, 0),
        (3, 8, 9999, 0),
        (3, 8, 10000, 39),
    ] {
        game.turn.economic_turn = tick;
        game.turn.last_turn_alert_tick = 0;
        game.diplomacy.last_diplomatic_effort_turn = effort;
        game.nations.major_mut(PLAYER).common.treasury = cash;
        let actual = game
            .show_turn_alerts(true)
            .into_iter()
            .find_map(|alert| match alert {
                TurnAlert::Treasury { prompt_code } => Some(prompt_code),
                _ => None,
            });
        assert_eq!(actual.unwrap_or_default(), expected);
    }
}

#[test]
fn labor_metric_counts_available_workers_and_power() {
    let mut game = game_state();
    let pop = &mut game.nations.major_mut(PLAYER).city.population;
    for (low, medium, high, extra, expected) in [
        (7, 1, 3, 4, 25),
        (10, 2, 0, 0, 14),
        (0, 0, 1, 1, 5),
        (2, 2, 1, 1, 11),
        (i16::MAX, 1, 0, 0, i16::MIN + 1),
    ] {
        pop.production_labor = LaborPool::new(low, medium, high);
        pop.extra = extra;
        assert_eq!(pop.available_labor(), expected);
    }
}

fn set_capacity(game: &mut GameState, id: MajorNationId, value: i16) {
    let power = game.nations.major_mut(id);
    power.economy.capacities.transport = value;
    power.economy.capacities.trade_offer = value;
    power.city.population.production_labor = LaborPool::new(value, 0, 0);
    for slot in [
        CityFacilitySlot::TextileMill,
        CityFacilitySlot::SteelMill,
        CityFacilitySlot::LumberMill,
        CityFacilitySlot::OilRefinery,
    ] {
        power.city.production_orders[slot] = value;
    }
}

#[test]
fn city_compares_eligible_leaders_in_slot_order_without_rolling_ties() {
    use CityGap::*;
    let mut game = game_state();
    let second = MajorNationId::new(6);
    let rng = game.rng;
    set_capacity(&mut game, PLAYER, 5);
    for (tick, gap) in [
        (10, Transport),
        (3, MerchantFleet),
        (6, Labor),
        (2, Textiles),
        (5, Steel),
        (7, Lumber),
    ] {
        game.turn.economic_turn = tick;
        for id in MajorNationId::all().filter(|&id| id != PLAYER) {
            set_capacity(&mut game, id, 10);
        }
        assert_eq!(game.city_advice(), None);
        for id in [RIVAL, second] {
            set_capacity(&mut game, id, 11);
        }
        assert_eq!(
            game.city_advice(),
            Some(TurnAdvice::City { gap, leader: RIVAL })
        );
    }
    game.turn.economic_turn = 9;
    assert_eq!(game.city_advice(), None);
    game.turn.economic_turn = 20;
    for id in [RIVAL, second] {
        game.nations
            .set_country_status(id.nation(), CountryStatus::ProtectorateOf(PLAYER.nation()));
    }
    assert_eq!(game.city_advice(), None);
    assert_eq!(game.rng, rng);
}

#[test]
fn oil_requires_a_global_unlock_then_distinguishes_absent_and_undersized_refineries() {
    use CityGap::*;
    use TechnologyResearchStatus::*;
    let mut game = game_state();
    game.turn.economic_turn = 8;
    for (mine, theirs, unlocked, research, gap) in [
        (0, 5, false, NotStarted, None),
        (0, 4, true, NotStarted, None),
        (0, 5, true, NotStarted, Some(OilDrilling)),
        (0, 5, true, Pending, Some(MissingRefinery)),
        (0, 5, true, Researched, Some(MissingRefinery)),
        (3, 6, true, Researched, None),
        (3, 7, true, Researched, Some(Refining)),
    ] {
        set_capacity(&mut game, PLAYER, mine);
        set_capacity(&mut game, RIVAL, theirs);
        game.technology.global_unlocks_by_technology[Technology::OilDrilling] = unlocked;
        game.technology.research_status_by_nation[PLAYER][Technology::OilDrilling] = research;
        assert_eq!(
            game.city_advice(),
            gap.map(|gap| TurnAdvice::City { gap, leader: RIVAL })
        );
    }
}

#[test]
fn capability_reminder_checks_the_latest_unlock_every_fifth_turn() {
    use TechnologyResearchStatus::*;
    let mut game = game_state();
    game.turn.phase = PhaseCode::RETURN_TO_MAP;
    game.continuation = TurnContinuation::Newspaper { advice: None };
    for (tick, status, shown) in [
        (4, NotStarted, false),
        (5, NotStarted, true),
        (5, Pending, false),
        (10, Researched, false),
        (10, NotStarted, true),
        (11, NotStarted, false),
    ] {
        game.turn.economic_turn = tick;
        game.technology.research_status_by_nation[PLAYER][game.technology.latest_global_unlock] =
            status;
        assert_eq!(
            delivered(&mut game).contains(&TurnAdvice::TechnologyReminder),
            shown
        );
    }
}

#[test]
fn an_edition_draws_its_messages_once_and_only_when_alerts_are_enabled() {
    let minor = MinorNationId::new(7);
    let mut game = game_state();
    game.turn.phase = PhaseCode::RETURN_TO_MAP;
    game.continuation = TurnContinuation::Newspaper { advice: None };
    // Every great power ties, so finding the favorite takes a random draw.
    for id in MajorNationId::all() {
        game.diplomacy.standings[minor.nation()][id.nation()] = 1;
    }
    game.pending.nations[PLAYER].turn_events = vec![DiplomacyNotice {
        source: minor.nation(),
        code: 0x13a,
    }];

    let mut silent = game.clone();
    silent.deliver_newspaper(false);
    assert_eq!(silent.newspaper_advice(), &[]);
    assert_eq!(silent.rng, game.rng);

    let before = game.rng;
    game.deliver_newspaper(true);
    assert_ne!(game.rng, before);
    let delivered = game.clone();
    game.deliver_newspaper(true);
    silent.deliver_newspaper(true);
    assert_eq!(game, delivered);
    assert_eq!(silent.rng, before);
}

#[test]
fn newspaper_orders_reports_and_suppresses_reminders_after_two_warnings() {
    use TurnAdvice::*;
    let mut game = game_state();
    game.turn.economic_turn = 5;
    game.technology.research_status_by_nation[PLAYER][game.technology.latest_global_unlock] =
        TechnologyResearchStatus::NotStarted;
    let minor = MinorNationId::new(7);
    for id in MajorNationId::all() {
        game.diplomacy.standings[minor.nation()][id.nation()] = if id == RIVAL { 100 } else { 1 };
    }
    game.pending.nations[PLAYER].turn_events = vec![
        DiplomacyNotice {
            source: minor.nation(),
            code: 0x13b,
        },
        DiplomacyNotice {
            source: minor.nation(),
            code: 0x13a,
        },
        DiplomacyNotice {
            source: RIVAL.nation(),
            code: DiplomacyPolicy::DeclareWar.retail(),
        },
    ];
    game.nations.major_mut(PLAYER).city.food_substitution_count = 1;
    let rng = game.rng;
    assert!(delivered(&mut game).is_empty());
    game.turn.phase = PhaseCode::RETURN_TO_MAP;
    // A resume phase alone does not mean the newspaper was dispatched.
    assert!(delivered(&mut game).is_empty());
    game.continuation = TurnContinuation::Newspaper { advice: None };
    game.turn.turn_cooldown_defer_counter = 1;
    assert!(delivered(&mut game).is_empty());
    assert_eq!(game.rng, rng);
    game.turn.turn_cooldown_defer_counter = 0;
    assert_eq!(
        delivered(&mut game),
        vec![
            LostTrade {
                minor,
                favorite: RIVAL
            },
            LostInfluence {
                minor,
                favorite: RIVAL
            },
            WarDeclared(RIVAL.nation()),
            FoodSubstitution
        ]
    );
    game.pending.nations[PLAYER].turn_events.drain(0..2);
    assert_eq!(
        delivered(&mut game),
        vec![WarDeclared(RIVAL.nation()), FoodSubstitution]
    );
    game.nations
        .major_mut(PLAYER)
        .city
        .starvation_population_loss = 1;
    assert_eq!(
        delivered(&mut game),
        vec![WarDeclared(RIVAL.nation()), TechnologyReminder]
    );
}

fn frigate(nation: NationId, zone: OceanZoneId) -> ShipState {
    ShipState {
        ship_type: ShipType::Frigate,
        location: zone,
        aggression: NavalAggression::Cautious,
        nation,
        name: String::new(),
        strength: 100,
        experience: 0,
        selection: ShipSelection::Available,
    }
}

#[test]
fn military_comparisons_use_the_nations_army_and_navy_separately() {
    let mut game = game_state();
    game.map[TileId::new(1)].province = Some(ProvinceId::new(0));
    game.produce_military_recruits(RIVAL, MilitaryUnitKind::Skirmishers, 1);
    assert_eq!(
        game.city_advice(),
        Some(TurnAdvice::City {
            gap: CityGap::Army,
            leader: RIVAL
        })
    );
    game.turn.economic_turn = 4;
    assert_eq!(game.city_advice(), None);
    game.insert_ship(frigate(RIVAL.nation(), OceanZoneId::new(0)));
    assert_eq!(
        game.city_advice(),
        Some(TurnAdvice::City {
            gap: CityGap::Navy,
            leader: RIVAL
        })
    );
}

#[test]
fn wartime_reports_list_only_exposed_places_and_do_not_count_toward_reminder_limit() {
    use TurnAdvice::*;
    let mut game = game_state();
    game.turn.economic_turn = 10;
    game.turn.phase = PhaseCode::RETURN_TO_MAP;
    game.continuation = TurnContinuation::Newspaper { advice: None };
    game.technology.research_status_by_nation[PLAYER][game.technology.latest_global_unlock] =
        TechnologyResearchStatus::NotStarted;
    let tile = TileId::new(1);
    let province = ProvinceId::new(1);
    game.map[tile].province = Some(province);
    game.map.provinces[province].set_owner(Some(PLAYER.nation()));
    let town = &mut game.nations.major_mut(PLAYER).towns[&tile];
    town.enabled = 1;
    town.transport_linked = false;
    for id in 0..3 {
        game.ocean.zones.push(ZoneKind::Zone(Zone {
            display_name: String::new(),
            status_code: None,
            target_tile: None,
            seed_owner: None,
            active_tile: None,
            primary_neighbors: vec![],
            secondary_neighbors: vec![province],
        }));
        game.insert_ship(frigate(RIVAL.nation(), OceanZoneId::new(id)));
    }
    game.insert_ship(frigate(PLAYER.nation(), OceanZoneId::new(1)));
    assert_eq!(delivered(&mut game), vec![TechnologyReminder]);
    game.diplomacy.relationships[PLAYER.nation()][RIVAL.nation()] = DiplomaticRelationship::War;
    game.diplomacy.relationships[RIVAL.nation()][PLAYER.nation()] = DiplomaticRelationship::War;
    assert_eq!(
        delivered(&mut game),
        vec![
            UndefendedCoast(vec![OceanZoneId::new(2), OceanZoneId::new(0)]),
            DisconnectedTowns(vec![province]),
            TechnologyReminder,
        ]
    );
}

#[test]
fn sale_events_are_available_in_order_until_the_newspaper_closes() {
    let mut game = game_state();
    game.turn.phase = PhaseCode::RETURN_TO_MAP;
    game.continuation = TurnContinuation::Newspaper { advice: None };
    let sales = [3487, 991].map(|tile| LandSale {
        tile: TileId::new(tile),
        nation: NationId::new(5),
    });
    for sale in sales {
        game.pending.nations[PLAYER]
            .turn_start_events
            .push(TurnStartEvent::land_sale(sale));
    }
    assert!(game.pending_land_sales().eq(sales));
    game.close_newspaper(false);
    assert_eq!(game.pending_land_sales().count(), 0);
}
