//! Non-military turn-machine tail: pressure, elimination, the post-combat
//! diplomacy-offer gate, the quarter gate, season advance, return-to-map, and
//! turn alerts.
//!
//! Diplomacy-phase offer replies live in [`crate::GameSnapshot::do_diplomacy`].
//! Technology and newspaper are in their own modules.

use crate::army::disband;
use crate::battle_report::battle_reports_pending;
use crate::city::production::api::{city_order_limit, city_order_quantity};
use crate::city_transport_phase::liquidate_stock_to_cover_deficit;
use crate::civilians::{civilians_of, dismiss_civilian};
use crate::components::Owner;
use crate::diplomacy_phase::relationships::set_nation_pair_relationship;
use crate::diplomacy_phase::war::stop_being_enemies_with;
use crate::diplomacy_phase::{event_eligible, is_auto};
use crate::military::{land_capitol_threatened, navy_capitol_threatened};
use crate::missions::remove_mission;
use crate::navy_orders::execution::update_naval_occupants;
use crate::*;
use bevy_ecs::prelude::*;
use enum_map::EnumMap;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

const BASE_PRESSURE: EnumMap<Difficulty, i32> = EnumMap::from_array([1000, 500, 200, 100, 10]);
const PRESSURE_MIN_FLOOR: EnumMap<Difficulty, i32> = EnumMap::from_array([2, 3, 4, 6, 10]);
const PRESSURE_RISE_CAP: EnumMap<Difficulty, i32> = EnumMap::from_array([20, 35, 50, 75, 100]);
const PRESSURE_DECAY_STEP: EnumMap<Difficulty, i32> = EnumMap::from_array([2, 2, 1, 1, 1]);
const PRESSURE_RISE_STEP: EnumMap<Difficulty, i32> = EnumMap::from_array([1, 1, 1, 2, 3]);
const PRESSURE_HARD_ALERT: EnumMap<Difficulty, i32> = EnumMap::from_array([6, 6, 6, 6, 6]);
pub(crate) const LIQUIDATION_PRESSURE: i16 = 5;
const COMMODITY_ALERT_ITEMS: [ManufacturedItem; 5] = [
    ManufacturedItem::Fabric,
    ManufacturedItem::Lumber,
    ManufacturedItem::Paper,
    ManufacturedItem::Steel,
    ManufacturedItem::Fuel,
];

/// One retail turn-alert modal, in the order posted by
/// `ShowTurnAlertsForActiveNation`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnAlert {
    LandCapitolThreatened,
    NavalCapitolThreatened,
    Treasury { prompt_code: i16 },
    CommodityShortage,
    TransportShortage,
    Starvation,
}

/// Interior minister messages from `CheckBankruptcy` and `SellStockToCoverDebt`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DebtNotice {
    OverLimit,
    LiquidationWarning,
    ForcedSale,
    Sale {
        proceeds: i32,
        sold: Vec<(ResourceKind, i16)>,
    },
    Bankruptcy,
}

/// Outcome of turn-machine case `0x19`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EliminationOutcome {
    Continue,
    PlayerEliminated,
    Victory,
}

/// Outcome of the quarter-gate check in turn-machine case `0x0e`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarterGateResult {
    Continue,
    DecadeCinematic,
}

/// Retail `TGreatPower::CheckBankruptcy`. AI great powers override this to a no-op.
pub fn update_great_power_pressure(
    nation: MajorNationId,
    turn: &TurnState,
    market: &TradeMarketState,
    nations: &mut Nations,
) -> VecDeque<DebtNotice> {
    let mut notices = VecDeque::new();
    if is_auto(nation, nations) {
        return notices;
    }

    let difficulty = turn.difficulty;
    let treasury = nations.majors[&nation].common.treasury;
    let mut base_pressure = sum_aid_allocation(&nations.majors[&nation].economy);
    let need = &nations.majors[&nation].economy.need_target_by_type;
    for (resource, value) in ResourceKind::PRECIOUS_METALS {
        base_pressure += i32::from(need[resource]) * value;
    }
    base_pressure += nations.majors[&nation].economy.budget_pool_base;
    let floor = BASE_PRESSURE[difficulty];
    if base_pressure < floor {
        base_pressure = floor;
    }

    let smoothed =
        (nations.majors[&nation].economy.diplomacy_budget_base * 90 + base_pressure * 1000) / 100;
    nations.majors[&nation].economy.diplomacy_budget_base = smoothed;
    let pressure_band = smoothed / 100;

    if treasury < 0 {
        let half_band = pressure_band / 2;
        if -half_band == treasury || -treasury < half_band {
            nations.majors[&nation].economy.pressure_counter = 1;
        } else if -pressure_band == treasury || -treasury < pressure_band {
            if nations.majors[&nation].economy.pressure_counter > 1 {
                raise_escalation(&mut nations.majors[&nation].economy, difficulty);
            }
            nations.majors[&nation].economy.pressure_counter = 2;
        } else {
            raise_escalation(&mut nations.majors[&nation].economy, difficulty);
            let pressure = &mut nations.majors[&nation].economy.pressure_counter;
            if *pressure < 3 {
                *pressure = 3;
            } else {
                *pressure += 1;
            }
            if i32::from(*pressure) >= PRESSURE_HARD_ALERT[difficulty] {
                // Bankruptcy ends the game before any further interest is charged.
                notices.push_back(DebtNotice::Bankruptcy);
                return notices;
            } else if *pressure >= LIQUIDATION_PRESSURE {
                notices.push_back(DebtNotice::ForcedSale);
                notices.extend(liquidate_stock_to_cover_deficit(nation, market, nations));
            } else if *pressure == LIQUIDATION_PRESSURE - 1 {
                notices.push_back(DebtNotice::LiquidationWarning);
            } else {
                notices.push_back(DebtNotice::OverLimit);
            }
        }
    } else if nations.majors[&nation].economy.pressure_counter != 0 {
        let next = i32::from(nations.majors[&nation].economy.escalation_counter)
            - PRESSURE_DECAY_STEP[difficulty];
        nations.majors[&nation].economy.escalation_counter =
            next.max(PRESSURE_MIN_FLOOR[difficulty]) as i16;
        nations.majors[&nation].economy.pressure_counter = 0;
    }

    let treasury = nations.majors[&nation].common.treasury;
    if treasury >= 0 {
        nations.majors[&nation].economy.pending_commitment_cost = 0;
        return notices;
    }

    let drain =
        (199 - i32::from(nations.majors[&nation].economy.escalation_counter) * treasury) / 200;
    nations.majors[&nation].economy.pending_commitment_cost = drain;
    nations.majors[&nation].common.treasury = treasury - drain;
    notices
}

/// Turn-machine case `0x0b`: update every live great power from slot 6 down to 0.
pub fn do_great_power_pressure_phase(
    turn: &TurnState,
    market: &TradeMarketState,
    nations: &mut Nations,
) -> VecDeque<DebtNotice> {
    let mut notices = VecDeque::new();
    for nation in MajorNationId::all().rev() {
        if !nations.major_is_present(nation) {
            continue;
        }
        notices.extend(update_great_power_pressure(nation, turn, market, nations));
    }
    notices
}

/// Turn-machine case `0x0d`: post-combat diplomacy-offer screen, not the
/// diplomacy-phase offer replies.
pub fn diplomacy_offer_gate(
    turn: &TurnState,
    nations: &Nations,
    battle_reports: &BattleReports,
) -> bool {
    battle_reports_pending(battle_reports) && event_eligible(turn.active_nation, nations)
}

/// Turn-machine case `0x19`.
pub fn do_elimination_phase(world: &mut World) -> EliminationOutcome {
    world.resource_mut::<TurnState>().phase = PhaseCode::CITY_AND_TRANSPORT;
    for major in MajorNationId::all() {
        if world
            .resource::<Nations>()
            .owned_region_count(major.nation())
            == Some(0)
        {
            world.access(
                |turn: Res<TurnState>,
                 map: Res<MapMgr>,
                 ocean: Res<Ocean>,
                 mut diplomacy: ResMut<DiplomacyState>,
                 mut nations: ResMut<Nations>,
                 mut pending: ResMut<PendingWorkState>| {
                    notify_nation_eliminated(
                        major.nation(),
                        &turn,
                        &map,
                        &ocean,
                        &mut diplomacy,
                        &mut nations,
                        &mut pending,
                    )
                },
            );
            remove_major_nation(major, world);
        }
    }
    world.access(
        |turn: Res<TurnState>,
         map: Res<MapMgr>,
         ocean: Res<Ocean>,
         mut diplomacy: ResMut<DiplomacyState>,
         mut nations: ResMut<Nations>,
         mut pending: ResMut<PendingWorkState>| {
            for minor in MinorNationId::all() {
                if nations.owned_region_count(minor.nation()) == Some(0) {
                    notify_nation_eliminated(
                        minor.nation(),
                        &turn,
                        &map,
                        &ocean,
                        &mut diplomacy,
                        &mut nations,
                        &mut pending,
                    );
                }
            }
        },
    );

    if world.access(|turn: Res<TurnState>, nations: Res<Nations>| {
        !event_eligible(turn.active_nation, &nations)
    }) {
        return EliminationOutcome::PlayerEliminated;
    }

    let eligible = world.access(|nations: Res<Nations>| {
        MajorNationId::all()
            .filter(|&nation| event_eligible(nation.nation(), &nations))
            .count()
    });
    if eligible == 1 {
        EliminationOutcome::Victory
    } else {
        EliminationOutcome::Continue
    }
}

/// Turn-machine case `0x0e` decade check after any congress-result rewrite.
pub fn quarter_gate(turn: &mut TurnState, diplomacy: &DiplomacyState) -> QuarterGateResult {
    if let Some(last) = diplomacy.last_processed_nation {
        turn.phase = if last.nation() == turn.active_nation {
            PhaseCode::COUNCIL_VICTORY
        } else {
            PhaseCode::COUNCIL_DEFEAT
        };
    } else {
        turn.phase = PhaseCode::SEASON_ADVANCE;
    }

    if turn.council_this_turn().is_some() {
        QuarterGateResult::DecadeCinematic
    } else {
        QuarterGateResult::Continue
    }
}

/// Turn-machine case `0x10`: clear turn-flow flags, advance the season, and
/// post the technology phase.
pub fn advance_season_phase(turn: &mut TurnState) {
    // AdvanceGlobalTurnStateMachine decrements before dispatching this phase.
    if turn.turn_cooldown_defer_counter > 0 {
        turn.turn_cooldown_defer_counter -= 1;
    }
    turn.phase = PhaseCode::TECHNOLOGY_ADVANCES;
    turn.turn_flow_status_flags = 0;
    turn.advance_season();
}

/// Turn-machine case `0x12` reset work, then the strategic map.
pub fn return_to_map(
    mut turn: ResMut<TurnState>,
    mut map: ResMut<MapMgr>,
    provinces: Res<ProvinceEntities>,
    owners: ProvinceOwners,
    ocean: Res<Ocean>,
    nations: Res<Nations>,
    ships: Query<(&Owner, &SeaZone), With<ShipId>>,
    loose: LooseShips,
    mut news: ResMut<NewsState>,
    mut pending: ResMut<PendingWorkState>,
) {
    turn.phase = PhaseCode::STRATEGIC_MAP;
    // TMapUberPicture::DoPostCreate refreshes fleets on map entry,
    // including scenario ships placed before the first military phase.
    update_naval_occupants(&turn, &mut map, &provinces, &owners, &ocean, &ships, &loose);
    news.rewards.clear();
    for nation in MajorNationId::all() {
        if !event_eligible(nation.nation(), &nations) {
            continue;
        }
        pending.nations[nation].turn_events.clear();
        pending.nations[nation].turn_start_events.clear();
    }
}

/// Retail `ShowTurnAlertsForActiveNation`.
pub fn show_turn_alerts(
    turn_alerts_enabled: bool,
    turn: &mut TurnState,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    forts: &Query<&Fortification>,
    ocean: &Ocean,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &Nations,
    units: &FightingUnits,
    navy: &FightingShips,
    landings: &Landings,
) -> Vec<TurnAlert> {
    if !turn_alerts_enabled {
        return Vec::new();
    }
    if turn.turn_cooldown_defer_counter >= 1 {
        return Vec::new();
    }
    turn.turn_cooldown_defer_counter = 0;
    let tick = turn.economic_turn;
    if tick == 1 || turn.last_turn_alert_tick == tick {
        return Vec::new();
    }
    let Some(nation) = MajorNationId::from_nation(turn.active_nation) else {
        turn.last_turn_alert_tick = tick;
        return Vec::new();
    };

    turn.last_turn_alert_tick = tick;
    let mut alerts = Vec::new();
    if land_capitol_threatened(
        nation, map, provinces, owners, forts, diplomacy, nations, units, landings,
    ) {
        alerts.push(TurnAlert::LandCapitolThreatened);
    }
    if navy_capitol_threatened(nation, map, ocean, technology, diplomacy, navy) {
        alerts.push(TurnAlert::NavalCapitolThreatened);
    }
    // An immediate threat to the capital supersedes all economic warnings.
    if !alerts.is_empty() {
        return alerts;
    }

    if !turn.visited(ManagementScreen::Diplomacy) {
        let prompt_code = treasury_status_prompt_code(nation, turn, diplomacy, nations);
        if prompt_code != 0 {
            alerts.push(TurnAlert::Treasury { prompt_code });
        }
    }
    if !turn.visited(ManagementScreen::City) && commodity_record_below_step(nation, nations) {
        alerts.push(TurnAlert::CommodityShortage);
    }
    if !turn.visited(ManagementScreen::Transport) && need_current_exceeds_target(nation, nations) {
        alerts.push(TurnAlert::TransportShortage);
    }
    let major = nations.major(nation);
    if major
        .city
        .forecast_population_food(&major.economy.need_target_by_type)
        .starvation_count
        != 0
    {
        alerts.push(TurnAlert::Starvation);
    }
    alerts
}

fn treasury_status_prompt_code(
    nation: MajorNationId,
    turn: &TurnState,
    diplomacy: &DiplomacyState,
    nations: &Nations,
) -> i16 {
    let last_effort = diplomacy.last_diplomatic_effort_turn;
    let tick = turn.economic_turn as i16;
    if last_effort == 0 && tick == 3 {
        return 0x25;
    }
    if i32::from(last_effort) - turn.economic_turn > 4
        && nations.majors[&nation].common.treasury >= 10_000
    {
        return 0x27;
    }
    0
}

fn commodity_record_below_step(nation: MajorNationId, nations: &Nations) -> bool {
    let city = nations.city(nation);
    if city.population.strength <= 1 {
        return false;
    }
    COMMODITY_ALERT_ITEMS.into_iter().any(|item| {
        city_order_limit(nation, CityOrderId::Item(item), nations).maximum
            > city_order_quantity(nation, CityOrderId::Item(item), nations)
    })
}

fn need_current_exceeds_target(nation: MajorNationId, nations: &Nations) -> bool {
    let economy = &nations.majors[&nation].economy;
    if economy.capacities.transport == economy.capacities.reserved_transport {
        return false;
    }
    all_resources().any(|resource| {
        economy.need_current_by_type[resource] > economy.need_target_by_type[resource]
    })
}

/// `TGreatPower::NewStatusFor(target, 500)` cancels outstanding
/// commitments and ends hostilities, even for a landless minor whose
/// nation slot remains present.
fn notify_nation_eliminated(
    target: NationId,
    turn: &TurnState,
    map: &MapMgr,
    ocean: &Ocean,
    diplomacy: &mut DiplomacyState,
    nations: &mut Nations,
    pending: &mut PendingWorkState,
) {
    for peer in MajorNationId::all() {
        if peer.nation() == target || !event_eligible(peer.nation(), nations) {
            continue;
        }
        let major = nations.major_mut(peer);
        major.common.trade_policy_by_nation[target] = TradePolicyScore::NEUTRAL;
        // NewStatusFor removes the grant without a treasury refund.
        // Also release its reservation, which retail leaves in CanAfford
        // even though the grant can no longer be delivered.
        major.economy.cancel_pending_grant(target);
        major.economy.diplomacy_policy_by_nation[target] = None;
        set_nation_pair_relationship(
            peer.nation(),
            target,
            DiplomaticRelationship::Peace,
            true,
            turn,
            diplomacy,
            nations,
            pending,
        );
        // SetTreatyStatus returns early for pairs already at peace.
        if is_auto(peer, nations) {
            stop_being_enemies_with(peer, target, map, ocean, nations);
        }
    }
}

fn remove_major_nation(major: MajorNationId, world: &mut World) {
    let removed = major.nation();
    // TAutoGreatPower::Free releases missions before TGreatPower and
    // TCountry release their queues and unit lists. Published reports
    // and the independent naval roster belong to other managers.
    let missions: Vec<_> = world.access(
        |roster: Res<MissionRoster>, missions: Query<(Entity, &Owner)>| {
            missions
                .iter_many(roster.iter().rev())
                .flatten()
                .filter(|(_, owner)| owner.0 == removed)
                .map(|(mission, _)| mission)
                .collect()
        },
    );
    for mission in missions {
        remove_mission(mission, world);
    }
    world.access(
        |mut nations: ResMut<Nations>,
         units: Query<(Entity, &Owner), With<MilitaryUnitId>>,
         mut civilians: CivilianPlaces,
         mut missions: Query<&mut ArmyAssignment>,
         mut pending: ResMut<PendingWorkState>,
         mut commands: Commands| {
            pending.nations[major] = NationPendingWork::default();
            for civilian in civilians_of(removed, &civilians.as_readonly()) {
                dismiss_civilian(civilian, &mut civilians, &mut commands);
            }
            let army: Vec<_> = units
                .iter()
                .filter(|(_, owner)| owner.0 == removed)
                .map(|(unit, _)| unit)
                .collect();
            disband(&army, &mut missions, &mut commands);
            nations.remove_major(major);
        },
    );
    world.access(|mut diplomacy: ResMut<DiplomacyState>| {
        for other in NationId::all() {
            diplomacy.relationships[removed][other] = DiplomaticRelationship::Peace;
            diplomacy.relationships[other][removed] = DiplomaticRelationship::Peace;
            diplomacy.standings[removed][other] = 0x5a;
            diplomacy.standings[other][removed] = 0x5a;
        }
    })
}

fn sum_aid_allocation(economy: &GreatPowerState) -> i32 {
    let mut total = 0;
    for amounts in economy.aid_allocation_by_minor_nation.iter() {
        for resource in all_resources() {
            total += amounts[resource];
        }
    }
    total
}

fn raise_escalation(economy: &mut GreatPowerState, difficulty: Difficulty) {
    let next = i32::from(economy.escalation_counter) + PRESSURE_RISE_STEP[difficulty];
    economy.escalation_counter = next.min(PRESSURE_RISE_CAP[difficulty]) as i16;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MilitaryOrderRecord;
    use crate::army::raise_unit;
    use crate::battle_report::ReportedUnits;
    use crate::battle_report::append_land_battle_report;
    use crate::civilians::hire_civilian;
    use crate::diplomacy::{
        player_diplomacy_map_action_is_valid, toggle_player_colony_boycott,
        toggle_player_diplomacy_policy,
    };
    use crate::diplomacy_phase::diplomacy_phase_result;
    use crate::missions::plan_mission;
    use crate::territory::set_country_status;
    use crate::test_support::run_diplomacy;
    use crate::test_support::{OPTIONS, WITHOUT_MUSIC, game_state};
    use crate::test_support::{civilian_records, mission_records, unit_records};
    use crate::trade::set_diplomacy_grant;
    use crate::turn_flow::{advance_turn, answer};

    fn keep_all_majors_alive(state: &mut GameSnapshot) {
        for nation in MajorNationId::all() {
            state.nations.append_owned_region_during_construction(
                nation.nation(),
                ProvinceId::new(u16::from(nation.get())),
            );
        }
    }

    #[test]
    fn modest_debt_sets_pressure_one_and_drains_treasury() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        state.nations.majors[&nation].auto = None;
        state.nations.majors[&nation].common.treasury = -100;
        state.nations.majors[&nation].economy.army_movement_budget = 15;
        state.nations.majors[&nation].economy.diplomacy_budget_base = 50_000;
        state.nations.majors[&nation].economy.escalation_counter = 10;
        state.turn.difficulty = Difficulty::Easy;

        assert!(
            update_great_power_pressure(nation, &state.turn, &state.market, &mut state.nations)
                .is_empty()
        );
        assert_eq!(state.nations.majors[&nation].economy.pressure_counter, 1);
        assert_eq!(state.nations.majors[&nation].common.treasury, -105);
        assert_eq!(
            state.nations.majors[&nation].economy.army_movement_budget,
            15
        );
        assert_eq!(
            state.nations.majors[&nation]
                .economy
                .pending_commitment_cost,
            5
        );
    }

    #[test]
    fn pressure_five_sells_whole_stocks_in_order_until_the_deficit_is_covered() {
        let nation = MajorNationId::new(0);
        for pressure in [3, 4, 5, 6] {
            let mut state = game_state();
            let major = state.nations.major_mut(nation);
            major.economy.pressure_counter = pressure - 1;
            major.common.treasury = -100;
            major.city.stockpile[ResourceKind::Hardware] = 3;
            major.city.stockpile[ResourceKind::Furniture] = 1;
            major.city.stockpile[ResourceKind::Clothing] = 5;
            state.market.rows[TradeCommodity::Hardware].price = 101;
            state.market.rows[TradeCommodity::Furniture].price = 105;

            let expected = match pressure {
                3 => vec![DebtNotice::OverLimit],
                4 => vec![DebtNotice::LiquidationWarning],
                5 => vec![
                    DebtNotice::ForcedSale,
                    DebtNotice::Sale {
                        proceeds: 101,
                        sold: vec![(ResourceKind::Hardware, 3), (ResourceKind::Furniture, 1)],
                    },
                ],
                _ => vec![DebtNotice::Bankruptcy],
            };
            assert_eq!(
                update_great_power_pressure(nation, &state.turn, &state.market, &mut state.nations),
                expected
            );
            let major = state.nations.major(nation);
            assert_eq!(major.economy.pressure_counter, pressure);
            assert_eq!(major.city.stockpile[ResourceKind::Clothing], 5);
            if pressure == 5 {
                // Each sale is rounded down independently, crediting 75 + 26.
                assert_eq!(major.common.treasury, 1);
                assert_eq!(major.city.stockpile[ResourceKind::Hardware], 0);
                assert_eq!(major.city.stockpile[ResourceKind::Furniture], 0);
            } else {
                assert_eq!(major.city.stockpile[ResourceKind::Hardware], 3);
                assert_eq!(major.city.stockpile[ResourceKind::Furniture], 1);
            }
        }
    }

    #[test]
    fn forced_sale_without_proceeds_issues_only_the_warning() {
        let nation = MajorNationId::new(0);
        let mut state = game_state();
        let major = state.nations.major_mut(nation);
        major.economy.pressure_counter = 4;
        major.common.treasury = -100;
        major.city.stockpile[ResourceKind::Hardware] = 1;
        state.market.rows[TradeCommodity::Hardware].price = 3;

        assert_eq!(
            update_great_power_pressure(nation, &state.turn, &state.market, &mut state.nations),
            [DebtNotice::ForcedSale]
        );
        let major = state.nations.major(nation);
        assert_eq!(major.city.stockpile[ResourceKind::Hardware], 0);
        assert!(major.common.treasury < -100);
    }

    #[test]
    fn auto_great_power_pressure_is_a_noop() {
        let mut state = game_state();
        let nation = MajorNationId::new(1);
        state.nations.majors[&nation].auto = Some(AutoGreatPowerState::default());
        state.nations.majors[&nation].common.treasury = -10_000;
        state.nations.majors[&nation].economy.pressure_counter = 4;
        assert!(
            update_great_power_pressure(nation, &state.turn, &state.market, &mut state.nations)
                .is_empty()
        );
        assert_eq!(state.nations.majors[&nation].economy.pressure_counter, 4);
        assert_eq!(state.nations.majors[&nation].common.treasury, -10_000);
    }

    #[test]
    fn surplus_decays_existing_pressure() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        state.nations.majors[&nation].auto = None;
        state.nations.majors[&nation].common.treasury = 500;
        state.nations.majors[&nation].economy.pressure_counter = 2;
        state.nations.majors[&nation].economy.escalation_counter = 10;
        state.nations.majors[&nation]
            .economy
            .pending_commitment_cost = 12;
        state.turn.difficulty = Difficulty::Easy;

        assert!(
            update_great_power_pressure(nation, &state.turn, &state.market, &mut state.nations)
                .is_empty()
        );
        assert_eq!(state.nations.majors[&nation].economy.pressure_counter, 0);
        assert_eq!(state.nations.majors[&nation].economy.escalation_counter, 8);
        assert_eq!(
            state.nations.majors[&nation]
                .economy
                .pending_commitment_cost,
            0
        );
    }

    #[test]
    fn first_tick_skips_turn_alerts() {
        let mut state = game_state();
        state.turn.economic_turn = 1;
        let world = &mut state.start();
        assert!(
            world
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
                .is_empty()
        );
        assert_eq!(world.resource::<TurnState>().last_turn_alert_tick, 0);
    }

    #[test]
    fn turn_three_treasury_prompt_marks_alerts_shown() {
        let mut state = game_state();
        state.turn.economic_turn = 3;
        state.turn.turn_flow_status_flags = 0x1010;
        state.diplomacy.last_diplomatic_effort_turn = 0;
        let world = &mut state.start();
        assert_eq!(
            world.access(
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
            vec![
                TurnAlert::Treasury { prompt_code: 0x25 },
                TurnAlert::Starvation,
            ]
        );
        assert_eq!(world.resource::<TurnState>().last_turn_alert_tick, 3);
        assert!(
            world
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
                .is_empty()
        );
    }

    #[test]
    fn turn_alerts_respect_the_preference_and_cooldown_gates() {
        let mut state = game_state();
        state.turn.economic_turn = 3;
        state.diplomacy.last_diplomatic_effort_turn = 0;
        let world = &mut state.start();
        assert!(
            world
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
                        false,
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
                .is_empty()
        );
        assert_eq!(world.resource::<TurnState>().last_turn_alert_tick, 0);

        world
            .resource_mut::<TurnState>()
            .turn_cooldown_defer_counter = 2;
        assert!(
            world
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
                .is_empty()
        );
        assert_eq!(world.resource::<TurnState>().turn_cooldown_defer_counter, 2);
        assert_eq!(world.resource::<TurnState>().last_turn_alert_tick, 0);
    }

    #[test]
    fn diplomacy_offer_gate_follows_combat_reports_and_eligibility() {
        let state = game_state();
        assert!(!diplomacy_offer_gate(
            &state.turn,
            &state.nations,
            &state.battle_reports
        ));
        let world = &mut state.start();
        {
            let arg0 = world.resource::<TurnState>().active_nation;
            world.access(
                |units: ReportedUnits, mut battle_reports: ResMut<BattleReports>| {
                    append_land_battle_report(
                        LandBattleOutcome::UncontestedTakeover,
                        ProvinceId::new(0),
                        arg0,
                        NationId::new(1),
                        &[],
                        &[],
                        true,
                        &units,
                        &mut battle_reports,
                    )
                },
            )
        };
        assert!(diplomacy_offer_gate(
            world.resource(),
            world.resource(),
            world.resource()
        ));
        let player = world.resource::<TurnState>().active_nation;
        world
            .resource_mut::<Nations>()
            .set_country_status(player, CountryStatus::ProtectorateOf(NationId::new(1)));
        assert!(!diplomacy_offer_gate(
            world.resource(),
            world.resource(),
            world.resource()
        ));
    }

    #[test]
    fn quarter_gate_skips_off_decade_and_opens_on_enabled_decade() {
        let mut state = game_state();
        state.turn.economic_turn = 39;
        assert_eq!(
            quarter_gate(&mut state.turn, &state.diplomacy),
            QuarterGateResult::Continue
        );
        assert_eq!(state.turn.phase, PhaseCode::SEASON_ADVANCE);

        state.diplomacy.last_processed_nation = Some(MajorNationId::new(0));
        state.turn.active_nation = NationId::new(0);
        assert_eq!(
            quarter_gate(&mut state.turn, &state.diplomacy),
            QuarterGateResult::Continue
        );
        assert_eq!(state.turn.phase, PhaseCode::COUNCIL_VICTORY);

        state.turn.economic_turn = 40;
        state.turn.phase_state_by_decade[Decade::Second as usize] = 1;
        assert_eq!(
            quarter_gate(&mut state.turn, &state.diplomacy),
            QuarterGateResult::DecadeCinematic
        );

        state.turn.phase_state_by_decade[Decade::Second as usize] = 0;
        assert_eq!(
            quarter_gate(&mut state.turn, &state.diplomacy),
            QuarterGateResult::Continue
        );
    }

    #[test]
    fn season_advance_decrements_only_positive_cooldowns() {
        let mut state = game_state();
        for (before, after) in [(2, 1), (1, 0), (0, 0), (-1, -1)] {
            state.turn.turn_cooldown_defer_counter = before;
            advance_season_phase(&mut state.turn);
            assert_eq!(state.turn.turn_cooldown_defer_counter, after);
        }
    }

    #[test]
    fn season_advance_clears_flags_and_increments_the_tick() {
        let mut state = game_state();
        state.turn.economic_turn = 4;
        state.turn.turn_flow_status_flags = 0x51;
        advance_season_phase(&mut state.turn);
        assert_eq!(state.turn.economic_turn, 5);
        assert_eq!(state.turn.turn_flow_status_flags, 0);
        assert_eq!(state.turn.phase, PhaseCode::TECHNOLOGY_ADVANCES);
    }

    #[test]
    fn return_to_map_clears_eligible_notice_queues() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        state.pending.nations[nation]
            .turn_events
            .push(DiplomacyNotice {
                source: NationId::new(1),
                code: 3,
            });
        state.pending.nations[nation]
            .turn_start_events
            .push(TurnStartEvent::Tagged {
                class: "TTurnStartEvent".into(),
                tag: 1,
            });
        let world = &mut state.start();
        world
            .run_system_cached(return_to_map)
            .expect("the world runs a game");
        assert_eq!(
            world.resource::<TurnState>().phase,
            PhaseCode::STRATEGIC_MAP
        );
        assert!(
            world.resource::<PendingWorkState>().nations[nation]
                .turn_events
                .is_empty()
        );
        assert!(
            world.resource::<PendingWorkState>().nations[nation]
                .turn_start_events
                .is_empty()
        );
    }

    #[test]
    fn elimination_continues_when_every_great_power_still_holds_land() {
        let mut state = game_state();
        keep_all_majors_alive(&mut state);
        state.turn.phase = PhaseCode::ELIMINATION;
        let world = &mut state.start();
        assert_eq!(do_elimination_phase(world), EliminationOutcome::Continue);
        assert_eq!(
            world.resource::<TurnState>().phase,
            PhaseCode::CITY_AND_TRANSPORT
        );
    }

    #[test]
    fn elimination_releases_only_the_lost_recurring_grant_without_refunding_it() {
        let mut state = game_state();
        let player = MajorNationId::new(0);
        let ally = MajorNationId::new(1);
        let lost = MajorNationId::new(4);
        for id in [player, ally] {
            state.nations.append_owned_region_during_construction(
                id.nation(),
                ProvinceId::new(u16::from(id.get())),
            );
        }
        state.nations.major_mut(player).common.treasury = 20_000;
        for (target, amount) in [(lost, 1_000), (ally, 3_000)] {
            assert!(set_diplomacy_grant(
                player,
                target.nation(),
                Some(DiplomacyGrant {
                    amount,
                    recurring: true,
                }),
                &mut state.nations
            ));
        }
        // The first payment has settled and the next payment is already reserved.
        let world = &mut state.start();
        run_diplomacy(world);
        assert_eq!(
            diplomacy_phase_result(world.resource(), world.resource()),
            DiplomacyPhaseResult::Resolved
        );
        assert_eq!(
            world
                .resource::<Nations>()
                .major(player)
                .economy
                .grant_total_cost,
            4_000
        );
        assert_eq!(do_elimination_phase(world), EliminationOutcome::Continue);
        let major = world.resource::<Nations>().major(player);
        assert_eq!(major.common.treasury, 12_000);
        assert_eq!(
            major.economy.diplomacy_grants_by_nation[lost.nation()],
            None
        );
        assert_eq!(major.economy.grant_total_cost, 3_000);

        run_diplomacy(world);
        assert_eq!(
            diplomacy_phase_result(world.resource(), world.resource()),
            DiplomacyPhaseResult::Resolved
        );
        assert_eq!(
            world.resource::<Nations>().major(player).common.treasury,
            9_000
        );
        assert_eq!(
            world
                .resource::<Nations>()
                .major(player)
                .economy
                .grant_total_cost,
            3_000
        );
    }

    #[test]
    fn losing_the_last_player_province_ends_the_session_before_city_processing() {
        let mut state = game_state();
        state
            .nations
            .append_owned_region_during_construction(NationId::new(1), ProvinceId::new(0));
        state.turn.phase = PhaseCode::ELIMINATION;
        let world = &mut state.start();
        assert_eq!(advance_turn(OPTIONS, world), TurnStop::PlayerEliminated);
        assert!(
            !world
                .resource::<Nations>()
                .major_is_present(MajorNationId::new(0))
        );
        assert_eq!(
            answer(crate::TurnAnswer::CloseCinematic, OPTIONS, world).unwrap(),
            TurnStop::SessionEnded
        );
    }

    #[test]
    fn diplomacy_rejects_an_eliminated_power() {
        let mut state = game_state();
        let player = MajorNationId::new(0);
        let eliminated = NationId::new(1);
        for id in [player.nation(), NationId::new(2)] {
            state
                .nations
                .append_owned_region_during_construction(id, ProvinceId::new(u16::from(id.get())));
        }
        let world = &mut state.start();
        assert_eq!(do_elimination_phase(world), EliminationOutcome::Continue);
        assert!(!player_diplomacy_map_action_is_valid(
            player,
            eliminated,
            DiplomacyMapAction::InspectNation,
            world.resource(),
            world.resource(),
            world.resource()
        ));
        let rejected = Err(PlayerDiplomacyRefusal::Rejected(
            PlayerDiplomacyRejection::TargetIsNotIndependent,
        ));
        assert_eq!(
            world.access(
                |turn: Res<TurnState>,
                 mut map: ResMut<MapMgr>,
                 ocean: Res<Ocean>,
                 mut rng: ResMut<RngState>,
                 mut diplomacy: ResMut<DiplomacyState>,
                 mut nations: ResMut<Nations>,
                 mut units: Armies,
                 (mut civilians, mut commands): (CivilianPlaces, Commands),
                 mut pending: ResMut<PendingWorkState>| {
                    toggle_player_diplomacy_policy(
                        player,
                        eliminated,
                        DiplomacyPolicy::DeclareWar,
                        false,
                        &turn,
                        &mut map,
                        &ocean,
                        &mut rng,
                        &mut diplomacy,
                        &mut nations,
                        &mut units,
                        &mut civilians,
                        &mut commands,
                        &mut pending,
                    )
                }
            ),
            rejected
        );
        assert_eq!(
            toggle_player_colony_boycott(player, eliminated, &mut world.resource_mut()),
            rejected
        );
    }

    #[test]
    fn partial_elimination_runs_city_and_research_for_the_remaining_powers() {
        let mut state = game_state();
        let player = MajorNationId::new(1);
        let protectorate = MajorNationId::new(3);
        let rival = MajorNationId::new(5);
        for id in [player, protectorate, rival] {
            let tile = TileId::new(u16::from(id.get()));
            let province = ProvinceId::new(u16::from(id.get()));
            state
                .nations
                .append_owned_region_during_construction(id.nation(), province);
            state.map[tile].owner_nation = Some(TileOwnerTag::from_nation(id.nation()));
            state.map.provinces[province].region_class = Some(0);
            let power = state.nations.major_mut(id);
            power.common.home_tile = Some(tile);
            power.towns = [(tile, TownState::for_frog_city(tile, id.nation()))].into();
        }
        set_country_status(
            protectorate.nation(),
            CountryStatus::ProtectorateOf(player.nation()),
            &mut state.nations,
        );
        state.turn.active_nation = player.nation();
        state.turn.phase = PhaseCode::ELIMINATION;

        let world = &mut state.start();
        assert_eq!(advance_turn(OPTIONS, world), TurnStop::DealBook);
        assert!(
            !world
                .resource::<Nations>()
                .major_is_present(MajorNationId::new(0))
        );
        assert_eq!(world.resource::<Nations>().city(player).phase_counter, 1);
        assert_eq!(
            world.resource::<Nations>().city(protectorate).phase_counter,
            0
        );
        assert_eq!(world.resource::<Nations>().city(rival).phase_counter, 1);

        for id in [protectorate, rival] {
            world
                .resource_mut::<Nations>()
                .major_mut(id)
                .economy
                .diplomacy_eligible = false;
        }
        world
            .resource_mut::<TechnologyState>()
            .global_unlocks_by_technology[Technology::CottonGin] = true;
        // Existing pending research still completes silently for a protectorate.
        world
            .resource_mut::<TechnologyState>()
            .research_status_by_nation[protectorate][Technology::FeedGrasses] =
            TechnologyResearchStatus::Pending;
        assert_eq!(
            answer(crate::TurnAnswer::CloseDealBook, OPTIONS, world).unwrap(),
            TurnStop::Newspaper
        );
        assert!(
            world
                .resource::<TechnologyState>()
                .researched(rival, Technology::CottonGin)
        );
        assert!(
            !world
                .resource::<TechnologyState>()
                .researched(protectorate, Technology::CottonGin)
        );
        assert!(
            world
                .resource::<TechnologyState>()
                .researched(protectorate, Technology::FeedGrasses)
        );
        assert_eq!(
            answer(crate::TurnAnswer::CloseNewspaper, WITHOUT_MUSIC, world).unwrap(),
            TurnStop::PlayerOrders
        );
        assert_eq!(
            answer(crate::TurnAnswer::EndOrders, OPTIONS, world).unwrap(),
            TurnStop::DealBook
        );
    }

    #[test]
    fn elimination_removes_empty_major_slots_and_detects_victory() {
        let mut state = game_state();
        let survivor = MajorNationId::new(0);
        state.turn.active_nation = survivor.nation();
        state
            .nations
            .append_owned_region_during_construction(survivor.nation(), ProvinceId::new(0));

        let world = &mut state.start();
        assert_eq!(do_elimination_phase(world), EliminationOutcome::Victory);
        assert!(world.resource::<Nations>().major_is_present(survivor));
        for eliminated in MajorNationId::all().skip(1) {
            assert!(!world.resource::<Nations>().major_is_present(eliminated));
            assert!(!event_eligible(eliminated.nation(), world.resource()));
            assert_eq!(
                world
                    .resource::<Nations>()
                    .display_name(eliminated.nation()),
                None
            );
        }
    }

    #[test]
    fn elimination_releases_owned_units_missions_and_pending_work() {
        let mut state = game_state();
        let survivor = MajorNationId::new(0);
        let eliminated = MajorNationId::new(3);
        let province = ProvinceId::new(1);
        let tile = TileId::new(2);
        for major in MajorNationId::all().filter(|&id| id != eliminated) {
            state.nations.append_owned_region_during_construction(
                major.nation(),
                ProvinceId::new(u16::from(major.get())),
            );
        }
        let world = &mut state.start();
        for (number, nation) in [
            (1, survivor.nation()),
            (2, eliminated.nation()),
            (3, survivor.nation()),
        ] {
            hire_civilian(
                CivilianUnitId::new(number),
                CivilianUnitRecord {
                    registered: true,
                    ..CivilianUnitRecord::idle(
                        nation,
                        CivilianUnitKind::Miner,
                        CivilianLocation::OnMap(tile),
                    )
                },
                world,
            );
            raise_unit(
                MilitaryUnitId::new(number + 3),
                MilitaryUnitRecord {
                    nation,
                    unit_type: MilitaryUnitKind::Minutemen,
                    stationed_province: Some(province),
                    order: MilitaryOrderRecord::default(),
                    roster_id: 0,
                    registered: true,
                    name: String::new(),
                    strength: 500,
                    era: MilitaryEra::First,
                    experience: 0,
                    battle_flags: 0,
                },
                world,
            );
        }
        for major in [survivor, eliminated] {
            world.resource_mut::<PendingWorkState>().nations[major]
                .turn_summary
                .push(TurnSummary {
                    turn_tick: 1,
                    count: 1,
                    unit: ProducedUnit::Admiral,
                });
            let mut mission = crate::test_support::defend_mission(major.nation(), province);
            mission
                .data
                .army_mut()
                .unwrap()
                .units
                .extend(unit_records(world).keys().copied());
            let id = world.resource_mut::<ObjectIdAllocator>().mission();
            plan_mission(id, mission, world);
        }
        let rng = *world.resource::<RngState>();
        assert_eq!(do_elimination_phase(world), EliminationOutcome::Continue);
        assert_eq!(*world.resource::<RngState>(), rng);
        assert_eq!(world.resource::<Nations>().independent_major_count(), 6);
        assert_eq!(
            world.resource::<PendingWorkState>().nations[eliminated],
            NationPendingWork::default()
        );
        assert_eq!(
            world.resource::<PendingWorkState>().nations[survivor]
                .turn_summary
                .len(),
            1
        );
        let depth = |id| civilian_records(world)[&CivilianUnitId::new(id)].stack_depth;
        assert_eq!([1, 3].map(depth), [1, 0]);
        let remaining = [MilitaryUnitId::new(4), MilitaryUnitId::new(6)];
        assert!(unit_records(world).keys().copied().eq(remaining));
        assert_eq!(mission_records(world).len(), 1);
        let missions = mission_records(world);
        let mission = missions.values().next().unwrap();
        assert_eq!(mission.nation, survivor.nation());
        assert!(
            mission
                .data
                .army()
                .unwrap()
                .units
                .iter()
                .copied()
                .eq(remaining)
        );
        for other in NationId::all() {
            for (a, b) in [(eliminated.nation(), other), (other, eliminated.nation())] {
                assert_eq!(
                    world.resource::<DiplomacyState>().relationships[a][b],
                    DiplomaticRelationship::Peace
                );
                assert_eq!(world.resource::<DiplomacyState>().standings[a][b], 90);
            }
        }
    }

    #[test]
    fn pressure_phase_skips_eliminated_major_slots() {
        let mut state = game_state();
        let survivor = MajorNationId::new(0);
        state.turn.active_nation = survivor.nation();
        state
            .nations
            .append_owned_region_during_construction(survivor.nation(), ProvinceId::new(0));
        let world = &mut state.start();
        assert_eq!(do_elimination_phase(world), EliminationOutcome::Victory);

        assert!(
            !world
                .resource::<Nations>()
                .major_is_present(MajorNationId::new(1))
        );
        assert!(
            world
                .access(
                    |turn: Res<TurnState>,
                     market: Res<TradeMarketState>,
                     mut nations: ResMut<Nations>| {
                        do_great_power_pressure_phase(&turn, &market, &mut nations)
                    }
                )
                .is_empty()
        );
    }

    #[test]
    fn empty_minor_ends_hostilities_and_cancels_commitments_only_for_eligible_peers() {
        let mut state = game_state();
        keep_all_majors_alive(&mut state);
        let minor = MinorNationId::new(7);
        state.nations.minors.insert(
            minor,
            MinorNation {
                common: NationCommonState::from_parts(
                    "M".into(),
                    CountryStatus::Independent,
                    Vec::new(),
                    0,
                    None,
                    NationTable::default(),
                ),
                consortium_members: [minor; 4],
                trade: MinorTradeState::default(),
            },
        );
        let target = minor.nation();
        let rival = MajorNationId::new(1);
        let protectorate = MajorNationId::new(2);
        let peaceful = MajorNationId::new(3);
        state.nations.set_country_status(
            protectorate.nation(),
            CountryStatus::ProtectorateOf(rival.nation()),
        );
        let grant = Some(DiplomacyGrant {
            amount: 125,
            recurring: true,
        });
        for peer in [rival, protectorate, peaceful] {
            assert!(set_diplomacy_grant(peer, target, grant, &mut state.nations));
            let major = state.nations.major_mut(peer);
            major.auto = Some(AutoGreatPowerState::default());
            major.economy.candidate_nation_flags[target] = 1;
            major.economy.diplomacy_policy_by_nation[target] = Some(DiplomacyPolicy::DeclareWar);
            major.common.trade_policy_by_nation[target] = TradePolicyScore::BOYCOTT;
        }
        let unrelated = NationId::new(0);
        state.nations.major_mut(rival).common.trade_policy_by_nation[unrelated] =
            TradePolicyScore::new(75);
        for (first, second) in [(rival.nation(), target), (target, rival.nation())] {
            state.diplomacy.relationships[first][second] = DiplomaticRelationship::War;
            state.diplomacy.standings[first][second] = 10;
        }
        let rng = state.rng;
        let protected = state.nations.major(protectorate).clone();

        let world = &mut state.start();
        assert_eq!(do_elimination_phase(world), EliminationOutcome::Continue);
        assert!(world.resource::<Nations>().minor(minor).is_some());
        assert_eq!(world.resource::<Nations>().major(protectorate), &protected);
        assert_eq!(*world.resource::<RngState>(), rng);
        for peer in [rival, peaceful] {
            let major = world.resource::<Nations>().major(peer);
            assert_eq!(
                major.common.trade_policy_by_nation[target],
                TradePolicyScore::NEUTRAL
            );
            assert_eq!(major.economy.diplomacy_grants_by_nation[target], None);
            assert_eq!(major.economy.grant_total_cost, 0);
            assert_eq!(major.common.treasury, 875);
            assert_eq!(major.economy.diplomacy_policy_by_nation[target], None);
            assert_eq!(major.economy.candidate_nation_flags[target], 0);
        }
        assert_eq!(
            world
                .resource::<Nations>()
                .major(rival)
                .common
                .trade_policy_by_nation[unrelated],
            TradePolicyScore::new(75)
        );
        assert_eq!(
            world.resource::<DiplomacyState>().relationship_turns[peaceful.nation()][target],
            None
        );
        for (first, second) in [(rival.nation(), target), (target, rival.nation())] {
            assert_eq!(
                world.resource::<DiplomacyState>().relationships[first][second],
                DiplomaticRelationship::Peace
            );
            assert_eq!(
                world.resource::<DiplomacyState>().standings[first][second],
                50
            );
            assert_eq!(
                world.resource::<DiplomacyState>().relationship_turns[first][second],
                Some(1)
            );
        }
    }

    #[test]
    fn protectorate_active_nation_is_eliminated() {
        let mut state = game_state();
        state.nations.set_country_status(
            state.turn.active_nation,
            CountryStatus::ProtectorateOf(NationId::new(1)),
        );
        let world = &mut state.start();
        assert_eq!(
            do_elimination_phase(world),
            EliminationOutcome::PlayerEliminated
        );
    }
}
