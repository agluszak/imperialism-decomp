use super::*;
use crate::military::insert_ship;
use crate::order_cycle::enter_terrain_map;
use crate::recruitment::produce_military_recruits;
use crate::test_support::{WITHOUT_MUSIC, game_state};
use crate::turn_flow::answer;
use crate::turn_tail::{advance_season_phase, show_turn_alerts};
use bevy_ecs::prelude::Query;
use bevy_ecs::prelude::{Res, ResMut};

const PLAYER: MajorNationId = MajorNationId::new(0);
const RIVAL: MajorNationId = MajorNationId::new(2);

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
        visit_management_screen(screen, &mut game.turn, &mut game.diplomacy);
        assert!(game.turn.visited(screen));
        assert_eq!(game.turn.turn_flow_status_flags, expected);
    }
    game.turn.economic_turn = 3;
    game.diplomacy.last_diplomatic_effort_turn = 0;
    assert_eq!(
        game.access(
            |mut turn: ResMut<TurnState>,
             map: Res<MapMgr>,
             provinces: Res<ProvinceEntities>,
             owners: ProvinceOwners,
             forts: Query<&Fortification>,
             ocean: Res<Ocean>,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<Nations>,
             units: FightingUnits,
             navy: FightingShips,
             landings: Landings| show_turn_alerts(
                true,
                &mut turn,
                &map,
                &provinces,
                &owners,
                &forts,
                &ocean,
                &technology,
                &diplomacy,
                &nations,
                &units,
                &navy,
                &landings,
            )
        ),
        vec![TurnAlert::Starvation]
    );
    advance_season_phase(&mut game.turn);
    game.run(enter_terrain_map);
    assert_eq!(game.turn.turn_flow_status_flags, 0);
    game.nations.set_country_status(
        PLAYER.nation(),
        CountryStatus::ProtectorateOf(RIVAL.nation()),
    );
    game.run(enter_terrain_map);
    assert_eq!(game.turn.turn_flow_status_flags, u32::MAX);
}

#[test]
fn voluntary_diplomacy_updates_effort_across_seasons_but_incoming_offers_do_not() {
    let mut game = game_state();
    visit_management_screen(
        ManagementScreen::Diplomacy,
        &mut game.turn,
        &mut game.diplomacy,
    );
    assert_eq!(game.diplomacy.last_diplomatic_effort_turn, 1);
    advance_season_phase(&mut game.turn);
    game.turn.economic_turn = 3;
    assert!(!game.turn.visited(ManagementScreen::Diplomacy));
    assert!(
        !game
            .access(
                |mut turn: ResMut<TurnState>,
                 map: Res<MapMgr>,
                 provinces: Res<ProvinceEntities>,
                 owners: ProvinceOwners,
                 forts: Query<&Fortification>,
                 ocean: Res<Ocean>,
                 technology: Res<TechnologyState>,
                 diplomacy: Res<DiplomacyState>,
                 nations: Res<Nations>,
                 units: FightingUnits,
                 navy: FightingShips,
                 landings: Landings| show_turn_alerts(
                    true,
                    &mut turn,
                    &map,
                    &provinces,
                    &owners,
                    &forts,
                    &ocean,
                    &technology,
                    &diplomacy,
                    &nations,
                    &units,
                    &navy,
                    &landings,
                )
            )
            .iter()
            .any(|a| matches!(a, TurnAlert::Treasury { .. }))
    );
    game.turn.phase = PhaseCode::DIPLOMACY_OFFER;
    visit_management_screen(
        ManagementScreen::Diplomacy,
        &mut game.turn,
        &mut game.diplomacy,
    );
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
            .access(
                |mut turn: ResMut<TurnState>,
                 map: Res<MapMgr>,
                 provinces: Res<ProvinceEntities>,
                 owners: ProvinceOwners,
                 forts: Query<&Fortification>,
                 ocean: Res<Ocean>,
                 technology: Res<TechnologyState>,
                 diplomacy: Res<DiplomacyState>,
                 nations: Res<Nations>,
                 units: FightingUnits,
                 navy: FightingShips,
                 landings: Landings| {
                    show_turn_alerts(
                        true,
                        &mut turn,
                        &map,
                        &provinces,
                        &owners,
                        &forts,
                        &ocean,
                        &technology,
                        &diplomacy,
                        &nations,
                        &units,
                        &navy,
                        &landings,
                    )
                },
            )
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

fn set_capacity(game: &mut GameSnapshot, id: MajorNationId, value: i16) {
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
        assert_eq!(
            game.read(
                |turn: Res<TurnState>,
                 technology: Res<TechnologyState>,
                 nations: Res<Nations>,
                 units: FightingUnits,
                 navy: crate::FightingShips| city_advice(
                    &turn,
                    &technology,
                    &nations,
                    &units,
                    &navy
                )
            ),
            None
        );
        for id in [RIVAL, second] {
            set_capacity(&mut game, id, 11);
        }
        assert_eq!(
            game.read(
                |turn: Res<TurnState>,
                 technology: Res<TechnologyState>,
                 nations: Res<Nations>,
                 units: FightingUnits,
                 navy: crate::FightingShips| city_advice(
                    &turn,
                    &technology,
                    &nations,
                    &units,
                    &navy
                )
            ),
            Some(TurnAdvice::City { gap, leader: RIVAL })
        );
    }
    game.turn.economic_turn = 9;
    assert_eq!(
        game.read(
            |turn: Res<TurnState>,
             technology: Res<TechnologyState>,
             nations: Res<Nations>,
             units: FightingUnits,
             navy: crate::FightingShips| city_advice(
                &turn,
                &technology,
                &nations,
                &units,
                &navy
            )
        ),
        None
    );
    game.turn.economic_turn = 20;
    for id in [RIVAL, second] {
        game.nations
            .set_country_status(id.nation(), CountryStatus::ProtectorateOf(PLAYER.nation()));
    }
    assert_eq!(
        game.read(
            |turn: Res<TurnState>,
             technology: Res<TechnologyState>,
             nations: Res<Nations>,
             units: FightingUnits,
             navy: crate::FightingShips| city_advice(
                &turn,
                &technology,
                &nations,
                &units,
                &navy
            )
        ),
        None
    );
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
            game.read(
                |turn: Res<TurnState>,
                 technology: Res<TechnologyState>,
                 nations: Res<Nations>,
                 units: FightingUnits,
                 navy: crate::FightingShips| city_advice(
                    &turn,
                    &technology,
                    &nations,
                    &units,
                    &navy
                )
            ),
            gap.map(|gap| TurnAdvice::City { gap, leader: RIVAL })
        );
    }
}

#[test]
fn capability_reminder_checks_the_latest_unlock_every_fifth_turn() {
    use TechnologyResearchStatus::*;
    let mut game = game_state();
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
            game.access(
                |turn: Res<TurnState>,
                 map: Res<MapMgr>,
                 provinces: Res<ProvinceEntities>,
                 owners: ProvinceOwners,
                 ocean: Res<Ocean>,
                 mut rng: ResMut<RngState>,
                 technology: Res<TechnologyState>,
                 diplomacy: Res<DiplomacyState>,
                 nations: Res<Nations>,
                 navy: FightingShips,
                 pending: Res<PendingWorkState>| choose_newspaper_advice(
                    true,
                    &turn,
                    &map,
                    &provinces,
                    &owners,
                    &ocean,
                    &mut rng,
                    &technology,
                    &diplomacy,
                    &nations,
                    &navy,
                    &pending,
                )
            )
            .contains(&TurnAdvice::TechnologyReminder),
            shown
        );
    }
}

#[test]
fn the_ministers_draw_from_the_random_stream_only_when_alerts_are_enabled() {
    let minor = MinorNationId::new(7);
    let mut game = game_state();
    // Every great power ties, so finding the favorite takes a random draw.
    for id in MajorNationId::all() {
        game.diplomacy.standings[minor.nation()][id.nation()] = 1;
    }
    game.pending.nations[PLAYER].turn_events = vec![DiplomacyNotice {
        source: minor.nation(),
        code: 0x13a,
    }];

    let before = game.rng;
    assert_eq!(
        game.access(
            |turn: Res<TurnState>,
             map: Res<MapMgr>,
             provinces: Res<ProvinceEntities>,
             owners: ProvinceOwners,
             ocean: Res<Ocean>,
             mut rng: ResMut<RngState>,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<Nations>,
             navy: FightingShips,
             pending: Res<PendingWorkState>| choose_newspaper_advice(
                false,
                &turn,
                &map,
                &provinces,
                &owners,
                &ocean,
                &mut rng,
                &technology,
                &diplomacy,
                &nations,
                &navy,
                &pending,
            )
        ),
        []
    );
    assert_eq!(game.rng, before);
    game.access(
        |turn: Res<TurnState>,
         map: Res<MapMgr>,
         provinces: Res<ProvinceEntities>,
         owners: ProvinceOwners,
         ocean: Res<Ocean>,
         mut rng: ResMut<RngState>,
         technology: Res<TechnologyState>,
         diplomacy: Res<DiplomacyState>,
         nations: Res<Nations>,
         navy: FightingShips,
         pending: Res<PendingWorkState>| {
            choose_newspaper_advice(
                true,
                &turn,
                &map,
                &provinces,
                &owners,
                &ocean,
                &mut rng,
                &technology,
                &diplomacy,
                &nations,
                &navy,
                &pending,
            )
        },
    );
    assert_ne!(game.rng, before);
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
    game.turn.turn_cooldown_defer_counter = 1;
    assert!(
        game.access(
            |turn: Res<TurnState>,
             map: Res<MapMgr>,
             provinces: Res<ProvinceEntities>,
             owners: ProvinceOwners,
             ocean: Res<Ocean>,
             mut rng: ResMut<RngState>,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<Nations>,
             navy: FightingShips,
             pending: Res<PendingWorkState>| choose_newspaper_advice(
                true,
                &turn,
                &map,
                &provinces,
                &owners,
                &ocean,
                &mut rng,
                &technology,
                &diplomacy,
                &nations,
                &navy,
                &pending,
            )
        )
        .is_empty()
    );
    assert_eq!(game.rng, rng);
    game.turn.turn_cooldown_defer_counter = 0;
    assert_eq!(
        game.access(
            |turn: Res<TurnState>,
             map: Res<MapMgr>,
             provinces: Res<ProvinceEntities>,
             owners: ProvinceOwners,
             ocean: Res<Ocean>,
             mut rng: ResMut<RngState>,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<Nations>,
             navy: FightingShips,
             pending: Res<PendingWorkState>| choose_newspaper_advice(
                true,
                &turn,
                &map,
                &provinces,
                &owners,
                &ocean,
                &mut rng,
                &technology,
                &diplomacy,
                &nations,
                &navy,
                &pending,
            )
        ),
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
        game.access(
            |turn: Res<TurnState>,
             map: Res<MapMgr>,
             provinces: Res<ProvinceEntities>,
             owners: ProvinceOwners,
             ocean: Res<Ocean>,
             mut rng: ResMut<RngState>,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<Nations>,
             navy: FightingShips,
             pending: Res<PendingWorkState>| choose_newspaper_advice(
                true,
                &turn,
                &map,
                &provinces,
                &owners,
                &ocean,
                &mut rng,
                &technology,
                &diplomacy,
                &nations,
                &navy,
                &pending,
            )
        ),
        vec![WarDeclared(RIVAL.nation()), FoodSubstitution]
    );
    game.nations
        .major_mut(PLAYER)
        .city
        .starvation_population_loss = 1;
    assert_eq!(
        game.access(
            |turn: Res<TurnState>,
             map: Res<MapMgr>,
             provinces: Res<ProvinceEntities>,
             owners: ProvinceOwners,
             ocean: Res<Ocean>,
             mut rng: ResMut<RngState>,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<Nations>,
             navy: FightingShips,
             pending: Res<PendingWorkState>| choose_newspaper_advice(
                true,
                &turn,
                &map,
                &provinces,
                &owners,
                &ocean,
                &mut rng,
                &technology,
                &diplomacy,
                &nations,
                &navy,
                &pending,
            )
        ),
        vec![WarDeclared(RIVAL.nation()), TechnologyReminder]
    );
}

fn frigate(nation: NationId, zone: OceanZoneId) -> ShipRecord {
    ShipRecord {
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
    game.run(|world| produce_military_recruits(RIVAL, MilitaryUnitKind::Skirmishers, 1, world));
    assert_eq!(
        game.read(
            |turn: Res<TurnState>,
             technology: Res<TechnologyState>,
             nations: Res<Nations>,
             units: FightingUnits,
             navy: crate::FightingShips| city_advice(
                &turn,
                &technology,
                &nations,
                &units,
                &navy
            )
        ),
        Some(TurnAdvice::City {
            gap: CityGap::Army,
            leader: RIVAL
        })
    );
    game.turn.economic_turn = 4;
    assert_eq!(
        game.read(
            |turn: Res<TurnState>,
             technology: Res<TechnologyState>,
             nations: Res<Nations>,
             units: FightingUnits,
             navy: crate::FightingShips| city_advice(
                &turn,
                &technology,
                &nations,
                &units,
                &navy
            )
        ),
        None
    );
    game.run(|world| insert_ship(frigate(RIVAL.nation(), OceanZoneId::new(0)), world));
    assert_eq!(
        game.read(
            |turn: Res<TurnState>,
             technology: Res<TechnologyState>,
             nations: Res<Nations>,
             units: FightingUnits,
             navy: crate::FightingShips| city_advice(
                &turn,
                &technology,
                &nations,
                &units,
                &navy
            )
        ),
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
    game.technology.research_status_by_nation[PLAYER][game.technology.latest_global_unlock] =
        TechnologyResearchStatus::NotStarted;
    let tile = TileId::new(1);
    let province = ProvinceId::new(1);
    game.map[tile].province = Some(province);
    game.provinces[province].owner = Some(PLAYER.nation());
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
        game.run(|world| insert_ship(frigate(RIVAL.nation(), OceanZoneId::new(id)), world));
    }
    game.run(|world| insert_ship(frigate(PLAYER.nation(), OceanZoneId::new(1)), world));
    assert_eq!(
        game.access(
            |turn: Res<TurnState>,
             map: Res<MapMgr>,
             provinces: Res<ProvinceEntities>,
             owners: ProvinceOwners,
             ocean: Res<Ocean>,
             mut rng: ResMut<RngState>,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<Nations>,
             navy: FightingShips,
             pending: Res<PendingWorkState>| choose_newspaper_advice(
                true,
                &turn,
                &map,
                &provinces,
                &owners,
                &ocean,
                &mut rng,
                &technology,
                &diplomacy,
                &nations,
                &navy,
                &pending,
            )
        ),
        vec![TechnologyReminder]
    );
    game.diplomacy.relationships[PLAYER.nation()][RIVAL.nation()] = DiplomaticRelationship::War;
    game.diplomacy.relationships[RIVAL.nation()][PLAYER.nation()] = DiplomaticRelationship::War;
    assert_eq!(
        game.access(
            |turn: Res<TurnState>,
             map: Res<MapMgr>,
             provinces: Res<ProvinceEntities>,
             owners: ProvinceOwners,
             ocean: Res<Ocean>,
             mut rng: ResMut<RngState>,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<Nations>,
             navy: FightingShips,
             pending: Res<PendingWorkState>| choose_newspaper_advice(
                true,
                &turn,
                &map,
                &provinces,
                &owners,
                &ocean,
                &mut rng,
                &technology,
                &diplomacy,
                &nations,
                &navy,
                &pending,
            )
        ),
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
    game.continuation = TurnContinuation::Newspaper { advice: Vec::new() };
    let sales = [3487, 991].map(|tile| LandSale {
        tile: TileId::new(tile),
        nation: NationId::new(5),
    });
    for sale in sales {
        game.pending.nations[PLAYER]
            .turn_start_events
            .push(TurnStartEvent::land_sale(sale));
    }
    assert!(pending_land_sales(&game.turn, &game.nations, &game.pending).eq(sales));
    game.run(|world| answer(crate::TurnAnswer::CloseNewspaper, WITHOUT_MUSIC, world))
        .unwrap();
    assert_eq!(
        pending_land_sales(&game.turn, &game.nations, &game.pending).count(),
        0
    );
}
