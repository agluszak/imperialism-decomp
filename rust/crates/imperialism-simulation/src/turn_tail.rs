//! Non-military turn-machine tail: pressure, elimination, the post-combat
//! diplomacy-offer gate, the quarter gate, season advance, return-to-map, and
//! turn alerts.

use crate::army::disband;
use crate::battle_report::battle_reports_pending;
use crate::city_transport_phase::liquidate_stock_to_cover_deficit;
use crate::civilians::{civilians_of, dismiss_civilian};
use crate::diplomacy_phase::event_eligible;
use crate::diplomacy_phase::relationships::set_nation_pair_relationship;
use crate::military::{land_capitol_threatened, navy_capitol_threatened};
use crate::navy_orders::execution::update_naval_occupants;
use crate::*;
use bevy_ecs::prelude::*;
use bevy_ecs::query::QueryData;
use bevy_ecs::schedule::ScheduleConfigs;
use bevy_ecs::system::ScheduleSystem;
use enum_map::EnumMap;
use imperialism_model::*;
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

/// Outcome of the quarter-gate check in turn-machine case `0x0e`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarterGateResult {
    Continue,
    DecadeCinematic,
}

/// The accounts a great power uses to service its debt.
#[derive(QueryData)]
#[query_data(mutable)]
pub struct DebtAccount {
    treasury: &'static mut Treasury,
    credit: &'static mut Credit,
    stockpile: &'static mut Stockpile,
    aid: &'static AidAllocation,
    needs: &'static TransportNeeds,
    budget: &'static BudgetPool,
}

/// Case `0x0b` checks slots 6 down to 0. `TAutoGreatPower::CheckBankruptcy`
/// does nothing, so only human powers can change their accounts or send notices.
pub fn do_great_power_pressure_phase(
    turn: Res<TurnState>,
    market: Res<TradeMarket>,
    nations: Res<NationEntities>,
    mut accounts: Query<DebtAccount, Without<AutoGreatPowerState>>,
) -> VecDeque<DebtNotice> {
    let mut notices = VecDeque::new();
    let powers = MajorNationId::all()
        .rev()
        .filter_map(|nation| nations.nation(nation));
    let mut accounts = accounts.iter_many_mut(powers).matched();
    while let Some(account) = accounts.fetch_next() {
        account.check_bankruptcy(turn.difficulty, &market, &mut notices);
    }
    notices
}

/// The native AI comparison calls just one nation's implementation.
#[cfg(feature = "oracle")]
pub fn update_great_power_pressure(
    In(nation): In<MajorNationId>,
    turn: Res<TurnState>,
    market: Res<TradeMarket>,
    nations: Res<NationEntities>,
    mut accounts: Query<DebtAccount, Without<AutoGreatPowerState>>,
) -> VecDeque<DebtNotice> {
    let mut notices = VecDeque::new();
    if let Ok(account) = accounts.get_mut(nations.nation(nation).unwrap()) {
        account.check_bankruptcy(turn.difficulty, &market, &mut notices);
    }
    notices
}

impl DebtAccountItem<'_, '_> {
    /// `TGreatPower::CheckBankruptcy` applies any forced sale before interest.
    fn check_bankruptcy(
        self,
        difficulty: Difficulty,
        market: &TradeMarket,
        notices: &mut VecDeque<DebtNotice>,
    ) {
        let Self {
            mut treasury,
            mut credit,
            mut stockpile,
            aid,
            needs,
            budget,
        } = self;
        let mut base = sum_aid_allocation(aid);
        for (resource, value) in ResourceKind::PRECIOUS_METALS {
            base += i32::from(needs.need_target_by_type[resource]) * value;
        }
        base = (base + budget.budget_pool_base).max(BASE_PRESSURE[difficulty]);
        credit.diplomacy_budget_base = (credit.diplomacy_budget_base * 90 + base * 1000) / 100;
        let band = credit.diplomacy_budget_base / 100;

        if treasury.0 < 0 {
            if treasury.0 >= -(band / 2) {
                credit.pressure_counter = 1;
            } else if treasury.0 >= -band {
                if credit.pressure_counter > 1 {
                    raise_escalation(&mut credit, difficulty);
                }
                credit.pressure_counter = 2;
            } else {
                raise_escalation(&mut credit, difficulty);
                credit.pressure_counter = if credit.pressure_counter < 3 {
                    3
                } else {
                    credit.pressure_counter + 1
                };
                let pressure = credit.pressure_counter;
                if i32::from(pressure) >= PRESSURE_HARD_ALERT[difficulty] {
                    notices.push_back(DebtNotice::Bankruptcy);
                    return;
                }
                if pressure >= LIQUIDATION_PRESSURE {
                    notices.push_back(DebtNotice::ForcedSale);
                    notices.extend(liquidate_stock_to_cover_deficit(
                        market,
                        &mut treasury,
                        &credit,
                        &mut stockpile,
                    ));
                } else if pressure == LIQUIDATION_PRESSURE - 1 {
                    notices.push_back(DebtNotice::LiquidationWarning);
                } else {
                    notices.push_back(DebtNotice::OverLimit);
                }
            }
        } else if credit.pressure_counter != 0 {
            let next = i32::from(credit.escalation_counter) - PRESSURE_DECAY_STEP[difficulty];
            credit.escalation_counter = next.max(PRESSURE_MIN_FLOOR[difficulty]) as i16;
            credit.pressure_counter = 0;
        }

        if treasury.0 >= 0 {
            credit.pending_commitment_cost = 0;
        } else {
            let drain = (199 - i32::from(credit.escalation_counter) * treasury.0) / 200;
            credit.pending_commitment_cost = drain;
            treasury.0 -= drain;
        }
    }
}

/// Case `0x0d` opens battle reports for an eligible player.
pub fn diplomacy_offer_gate(
    turn: Res<TurnState>,
    nations: Res<NationEntities>,
    statuses: Query<&CountryStatus>,
    battle_reports: Res<BattleReports>,
) -> bool {
    battle_reports_pending(&battle_reports)
        && event_eligible(turn.active_nation, &nations, &statuses)
}

#[derive(Event)]
pub(crate) struct NationEliminated(NationId);

/// Case `0x19` removes great powers before notifying peers of landless minors.
/// Each notification and its despawns complete before the next country acts.
pub(crate) fn elimination_phase() -> ScheduleConfigs<ScheduleSystem> {
    (find_landless_nations, check_survivors).chain()
}

fn find_landless_nations(
    mut turn: ResMut<TurnState>,
    nations: Res<NationEntities>,
    countries: Query<(&NationId, &Holdings)>,
    mut commands: Commands,
) {
    turn.phase = PhaseCode::CITY_AND_TRANSPORT;
    for (&nation, holdings) in countries.iter_many(nations.in_slot_order()).matched() {
        if holdings.0.is_empty() {
            commands.trigger(NationEliminated(nation));
        }
    }
}

fn check_survivors(
    turn: Res<TurnState>,
    nations: Res<NationEntities>,
    statuses: Query<&CountryStatus>,
    mut continuation: ResMut<TurnContinuation>,
) {
    if !event_eligible(turn.active_nation, &nations, &statuses) {
        *continuation = TurnContinuation::PlayerEliminated;
    } else if nations
        .majors()
        .filter(|major| event_eligible(major.nation(), &nations, &statuses))
        .count()
        == 1
    {
        *continuation = TurnContinuation::Victory;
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

/// `TMapUberPicture::DoPostCreate` also refreshes scenario ships placed
/// before the first military phase.
pub(crate) fn return_to_map_phase() -> ScheduleConfigs<ScheduleSystem> {
    (return_to_map, update_naval_occupants).chain()
}

/// Case `0x12` starts the next strategic turn and clears the displayed notices.
pub fn return_to_map(
    mut turn: ResMut<TurnState>,
    nations: Res<NationEntities>,
    statuses: Query<&CountryStatus>,
    mut news: ResMut<NewsState>,
    mut pending: ResMut<PendingWorkState>,
) {
    turn.phase = PhaseCode::STRATEGIC_MAP;
    news.rewards.clear();
    for nation in nations.majors() {
        if event_eligible(nation.nation(), &nations, &statuses) {
            let work = &mut pending.nations[nation];
            work.turn_events.clear();
            work.turn_start_events.clear();
        }
    }
}

/// Retail `ShowTurnAlertsForActiveNation`.
pub fn show_turn_alerts(
    In(enabled): In<bool>,
    mut turn: ResMut<TurnState>,
    map: Res<MapMgr>,
    provinces: Res<ProvinceEntities>,
    owners: ProvinceOwners,
    forts: Query<&Fortification>,
    ocean: Res<Ocean>,
    technology: Res<TechnologyState>,
    diplomacy: Res<DiplomacyState>,
    units: FightingUnits,
    navy: FightingShips,
    landings: Landings,
    nations: Res<NationEntities>,
    homes: Query<&HomeTile>,
    cities: Query<(CityEconomyReadOnly, &NationCapacities, &TransportNeeds)>,
) -> Vec<TurnAlert> {
    let mut alerts = Vec::new();
    if !enabled || turn.turn_cooldown_defer_counter >= 1 {
        return alerts;
    }
    turn.turn_cooldown_defer_counter = 0;
    let tick = turn.economic_turn;
    if tick == 1 || turn.last_turn_alert_tick == tick {
        return alerts;
    }
    turn.last_turn_alert_tick = tick;
    let Some(nation) = MajorNationId::from_nation(turn.active_nation) else {
        return alerts;
    };

    if land_capitol_threatened(
        nation, &map, &provinces, &owners, &forts, &diplomacy, &nations, &homes, &units, &landings,
    ) {
        alerts.push(TurnAlert::LandCapitolThreatened);
    }
    if navy_capitol_threatened(nation, &map, &ocean, &technology, &diplomacy, &navy) {
        alerts.push(TurnAlert::NavalCapitolThreatened);
    }
    // An immediate threat to the capital supersedes all economic warnings.
    if !alerts.is_empty() {
        return alerts;
    }
    let (city, capacities, needs) = nations.read(nation, &cities);
    if !turn.visited(ManagementScreen::Diplomacy) {
        let last = diplomacy.last_diplomatic_effort_turn;
        if last == 0 && tick as i16 == 3 {
            alerts.push(TurnAlert::Treasury { prompt_code: 0x25 });
        } else if i32::from(last) - tick > 4 && city.treasury.0 >= 10_000 {
            alerts.push(TurnAlert::Treasury { prompt_code: 0x27 });
        }
    }
    if !turn.visited(ManagementScreen::City) && commodity_record_below_step(&city) {
        alerts.push(TurnAlert::CommodityShortage);
    }
    if !turn.visited(ManagementScreen::Transport)
        && capacities.transport != capacities.reserved_transport
        && all_resources().any(|resource| {
            needs.need_current_by_type[resource] > needs.need_target_by_type[resource]
        })
    {
        alerts.push(TurnAlert::TransportShortage);
    }
    if city
        .workforce
        .forecast_food_from(&needs.need_target_by_type, city.stockpile)
        .starvation_count
        != 0
    {
        alerts.push(TurnAlert::Starvation);
    }
    alerts
}

fn commodity_record_below_step(city: &CityEconomyReadOnlyItem<'_, '_>) -> bool {
    city.workforce.strength > 1
        && COMMODITY_ALERT_ITEMS.into_iter().any(|item| {
            let order = CityOrderId::Item(item);
            city.limit(order).maximum > city.quantity(order)
        })
}

/// `TGreatPower::NewStatusFor(target, 500)` cancels outstanding
/// commitments and ends hostilities even for a landless minor.
pub(crate) fn notify_nation_eliminated(
    event: On<NationEliminated>,
    turn: Res<TurnState>,
    nations: Res<NationEntities>,
    mut diplomacy: ResMut<DiplomacyState>,
    statuses: Query<&CountryStatus>,
    mut trade: Query<&mut TradePolicies>,
    mut peers: Query<(&mut ForeignPolicies, Has<AutoGreatPowerState>)>,
    mut rivals: Query<&mut Rivals>,
    consortiums: Query<&Consortium>,
    mut pending: ResMut<PendingWorkState>,
) -> Option<MajorNationId> {
    let target = event.event().0;
    for peer in nations.majors() {
        if peer.nation() == target || !event_eligible(peer.nation(), &nations, &statuses) {
            continue;
        }
        let entity = nations.nation(peer).unwrap();
        let (mut foreign, auto) = peers.get_mut(entity).unwrap();
        trade.get_mut(entity).unwrap().0[target] = TradePolicyScore::NEUTRAL;
        // Cancel the reservation without refunding the last grant.
        foreign.cancel_pending_grant(target);
        foreign.diplomacy_policy_by_nation[target] = None;
        set_nation_pair_relationship(
            peer.nation(),
            target,
            DiplomaticRelationship::Peace,
            true,
            &turn,
            &mut diplomacy,
            &nations,
            &statuses,
            &mut trade,
            &mut rivals,
            &consortiums,
            &mut pending,
        );
        // StopBeingEnemiesWith clears the rival even for pairs already at
        // peace. An empty country has no holdings to unmark at sea.
        if auto {
            rivals.get_mut(entity).unwrap().0[target] = 0;
        }
    }
    MajorNationId::from_nation(target)
}

pub(crate) fn remove_major_nation(
    In(major): In<Option<MajorNationId>>,
    mut nations: ResMut<NationEntities>,
    mut roster: ResMut<MissionRoster>,
    units: Query<(Entity, &Owner), With<MilitaryUnitId>>,
    mut civilians: CivilianPlaces,
    mut missions: Query<&mut ArmyAssignment>,
    mut pending: ResMut<PendingWorkState>,
    mut diplomacy: ResMut<DiplomacyState>,
    mut commands: Commands,
) {
    let Some(major) = major else { return };
    let removed = major.nation();
    // TAutoGreatPower::Free releases missions before the country and its units.
    // Published reports and the independent naval roster belong to other managers.
    for mission in roster.queues[removed].drain(..).rev() {
        commands.entity(mission).despawn();
    }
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
    let country = nations.nations[removed].take().unwrap();
    commands.entity(country).despawn();
    for other in NationId::all() {
        diplomacy.relationships[removed][other] = DiplomaticRelationship::Peace;
        diplomacy.relationships[other][removed] = DiplomaticRelationship::Peace;
        diplomacy.standings[removed][other] = 0x5a;
        diplomacy.standings[other][removed] = 0x5a;
    }
}

fn sum_aid_allocation(aid: &AidAllocation) -> i32 {
    let mut total = 0;
    for amounts in aid.aid_allocation_by_minor_nation.iter() {
        for resource in all_resources() {
            total += amounts[resource];
        }
    }
    total
}

fn raise_escalation(credit: &mut Credit, difficulty: Difficulty) {
    let next = i32::from(credit.escalation_counter) + PRESSURE_RISE_STEP[difficulty];
    credit.escalation_counter = next.min(PRESSURE_RISE_CAP[difficulty]) as i16;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::army::raise_unit;
    use crate::civilians::hire_civilian;
    use crate::diplomacy::toggle_player_diplomacy_policy;
    use crate::diplomacy_phase::diplomacy_phase_result;
    use crate::test_support::{
        OPTIONS, WITHOUT_MUSIC, civilian_records, game_state, mission_records, nation_records,
        run_diplomacy, unit_records,
    };
    use bevy_ecs::system::RunSystemOnce;
    use imperialism_model::MilitaryOrderRecord;

    use crate::turn_flow::{advance_turn, answer};

    fn player_diplomacy_map_action_is_valid(
        source: MajorNationId,
        target: NationId,
        action: DiplomacyMapAction,
        world: &mut World,
    ) -> bool {
        world
            .run_system_once(
                move |turn: Res<TurnState>,
                      diplomacy: Res<DiplomacyState>,
                      nations: Res<NationEntities>,
                      statuses: Query<&CountryStatus>,
                      treasuries: Query<&Treasury>,
                      foreign_policies: Query<&ForeignPolicies>,
                      credits: Query<&Credit>| {
                    crate::player_diplomacy_map_action_is_valid(
                        source,
                        target,
                        action,
                        &turn,
                        &diplomacy,
                        &nations,
                        &statuses,
                        &treasuries,
                        &foreign_policies,
                        &credits,
                    )
                },
            )
            .unwrap()
    }

    fn toggle_player_colony_boycott(
        source: MajorNationId,
        target: NationId,
        world: &mut World,
    ) -> Result<(), PlayerDiplomacyRefusal> {
        world
            .run_system_once(
                move |nations: Res<NationEntities>,
                      statuses: Query<&CountryStatus>,
                      mut trade_policies: Query<&mut TradePolicies>,
                      eligible: Query<&DiplomacyEligible>,
                      mut boycotts: Query<&mut ColonyBoycotts>| {
                    crate::toggle_player_colony_boycott(
                        source,
                        target,
                        &nations,
                        &statuses,
                        &mut trade_policies,
                        &eligible,
                        &mut boycotts,
                    )
                },
            )
            .unwrap()
    }

    fn set_diplomacy_grant(
        nation: MajorNationId,
        target: NationId,
        grant: Option<DiplomacyGrant>,
        world: &mut World,
    ) -> bool {
        world
            .run_system_once(
                move |nations: Res<NationEntities>,
                      mut treasuries: Query<&mut Treasury>,
                      mut foreign_policies: Query<&mut ForeignPolicies>,
                      credits: Query<&Credit>| {
                    crate::trade::set_diplomacy_grant(
                        nation,
                        target,
                        grant,
                        &nations,
                        &mut treasuries,
                        &mut foreign_policies,
                        &credits,
                    )
                },
            )
            .unwrap()
    }

    fn keep_all_majors_alive(state: &mut GameSnapshot) {
        for nation in MajorNationId::all() {
            state
                .nations
                .common_mut(nation.nation())
                .unwrap()
                .owned_regions
                .0
                .push(ProvinceId::new(u16::from(nation.get())));
        }
    }

    #[test]
    fn modest_debt_sets_pressure_one_and_drains_treasury() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        state.nations.majors[&nation].auto = None;
        state.nations.majors[&nation].common.treasury.0 = -100;
        state.nations.majors[&nation]
            .economy
            .military_budget
            .army_movement_budget = 15;
        state.nations.majors[&nation]
            .economy
            .credit
            .diplomacy_budget_base = 50_000;
        state.nations.majors[&nation]
            .economy
            .credit
            .escalation_counter = 10;
        state.turn.difficulty = Difficulty::Easy;

        let world = &mut state.start();
        assert!(
            world
                .run_system_once(do_great_power_pressure_phase)
                .unwrap()
                .is_empty()
        );
        assert_eq!(world.nation::<Credit>(nation).pressure_counter, 1);
        assert_eq!(world.nation::<Treasury>(nation).0, -105);
        assert_eq!(
            world.nation::<MilitaryBudget>(nation).army_movement_budget,
            15
        );
        assert_eq!(world.nation::<Credit>(nation).pending_commitment_cost, 5);
    }

    #[test]
    fn pressure_five_sells_whole_stocks_in_order_until_the_deficit_is_covered() {
        let nation = MajorNationId::new(0);
        for pressure in [3, 4, 5, 6] {
            let mut state = game_state();
            let major = state.nations.major_mut(nation);
            major.economy.credit.pressure_counter = pressure - 1;
            major.common.treasury.0 = -100;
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
            let world = &mut state.start();
            assert_eq!(
                world
                    .run_system_once(do_great_power_pressure_phase)
                    .unwrap(),
                expected
            );

            assert_eq!(world.nation::<Credit>(nation).pressure_counter, pressure);
            assert_eq!(world.nation::<Stockpile>(nation)[ResourceKind::Clothing], 5);
            if pressure == 5 {
                // Each sale is rounded down independently, crediting 75 + 26.
                assert_eq!(world.nation::<Treasury>(nation).0, 1);
                assert_eq!(world.nation::<Stockpile>(nation)[ResourceKind::Hardware], 0);
                assert_eq!(
                    world.nation::<Stockpile>(nation)[ResourceKind::Furniture],
                    0
                );
            } else {
                assert_eq!(world.nation::<Stockpile>(nation)[ResourceKind::Hardware], 3);
                assert_eq!(
                    world.nation::<Stockpile>(nation)[ResourceKind::Furniture],
                    1
                );
            }
        }
    }

    #[test]
    fn forced_sale_without_proceeds_issues_only_the_warning() {
        let nation = MajorNationId::new(0);
        let mut state = game_state();
        let major = state.nations.major_mut(nation);
        major.economy.credit.pressure_counter = 4;
        major.common.treasury.0 = -100;
        major.city.stockpile[ResourceKind::Hardware] = 1;
        state.market.rows[TradeCommodity::Hardware].price = 3;

        let world = &mut state.start();
        assert_eq!(
            world
                .run_system_once(do_great_power_pressure_phase)
                .unwrap(),
            [DebtNotice::ForcedSale]
        );

        assert_eq!(world.nation::<Stockpile>(nation)[ResourceKind::Hardware], 0);
        assert!(world.nation::<Treasury>(nation).0 < -100);
    }

    #[test]
    fn auto_great_power_pressure_is_a_noop() {
        let mut state = game_state();
        let nation = MajorNationId::new(1);
        state.nations.majors[&nation].auto = Some(AutoGreatPowerState::default());
        state.nations.majors[&nation].common.treasury.0 = -10_000;
        state.nations.majors[&nation]
            .economy
            .credit
            .pressure_counter = 4;
        let world = &mut state.start();
        assert!(
            world
                .run_system_once(do_great_power_pressure_phase)
                .unwrap()
                .is_empty()
        );
        assert_eq!(world.nation::<Credit>(nation).pressure_counter, 4);
        assert_eq!(world.nation::<Treasury>(nation).0, -10_000);
    }

    #[test]
    fn surplus_decays_existing_pressure() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        state.nations.majors[&nation].auto = None;
        state.nations.majors[&nation].common.treasury.0 = 500;
        state.nations.majors[&nation]
            .economy
            .credit
            .pressure_counter = 2;
        state.nations.majors[&nation]
            .economy
            .credit
            .escalation_counter = 10;
        state.nations.majors[&nation]
            .economy
            .credit
            .pending_commitment_cost = 12;
        state.turn.difficulty = Difficulty::Easy;

        let world = &mut state.start();
        assert!(
            world
                .run_system_once(do_great_power_pressure_phase)
                .unwrap()
                .is_empty()
        );
        assert_eq!(world.nation::<Credit>(nation).pressure_counter, 0);
        assert_eq!(world.nation::<Credit>(nation).escalation_counter, 8);
        assert_eq!(world.nation::<Credit>(nation).pending_commitment_cost, 0);
    }

    #[test]
    fn first_tick_skips_turn_alerts() {
        let mut state = game_state();
        state.turn.economic_turn = 1;
        let world = &mut state.start();
        assert!(
            world
                .run_system_once_with(show_turn_alerts, true)
                .unwrap()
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
            world.run_system_once_with(show_turn_alerts, true).unwrap(),
            vec![
                TurnAlert::Treasury { prompt_code: 0x25 },
                TurnAlert::Starvation,
            ]
        );
        assert_eq!(world.resource::<TurnState>().last_turn_alert_tick, 3);
        assert!(
            world
                .run_system_once_with(show_turn_alerts, true)
                .unwrap()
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
                .run_system_once_with(show_turn_alerts, false)
                .unwrap()
                .is_empty()
        );
        assert_eq!(world.resource::<TurnState>().last_turn_alert_tick, 0);

        world
            .resource_mut::<TurnState>()
            .turn_cooldown_defer_counter = 2;
        assert!(
            world
                .run_system_once_with(show_turn_alerts, true)
                .unwrap()
                .is_empty()
        );
        assert_eq!(world.resource::<TurnState>().turn_cooldown_defer_counter, 2);
        assert_eq!(world.resource::<TurnState>().last_turn_alert_tick, 0);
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
        world.run_schedule(crate::RetailStep::ReturnToMap);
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
        world.run_schedule(crate::RetailStep::Elimination);
        assert_eq!(
            *world.resource::<TurnContinuation>(),
            TurnContinuation::None
        );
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
            state
                .nations
                .common_mut(id.nation())
                .unwrap()
                .owned_regions
                .0
                .push(ProvinceId::new(u16::from(id.get())));
        }
        state.nations.major_mut(player).common.treasury.0 = 20_000;
        let state = &mut state.start();
        for (target, amount) in [(lost, 1_000), (ally, 3_000)] {
            assert!(set_diplomacy_grant(
                player,
                target.nation(),
                Some(DiplomacyGrant {
                    amount,
                    recurring: true,
                }),
                state
            ));
        }
        // The first payment has settled and the next payment is already reserved.
        run_diplomacy(state);
        assert_eq!(
            diplomacy_phase_result(state.resource(), state.resource()),
            DiplomacyPhaseResult::Resolved
        );
        assert_eq!(
            state.nation::<ForeignPolicies>(player).grant_total_cost,
            4_000
        );
        state.run_schedule(crate::RetailStep::Elimination);
        assert_eq!(
            *state.resource::<TurnContinuation>(),
            TurnContinuation::None
        );

        assert_eq!(state.nation::<Treasury>(player).0, 12_000);
        assert_eq!(
            state
                .nation::<ForeignPolicies>(player)
                .diplomacy_grants_by_nation[lost.nation()],
            None
        );
        assert_eq!(
            state.nation::<ForeignPolicies>(player).grant_total_cost,
            3_000
        );

        run_diplomacy(state);
        assert_eq!(
            diplomacy_phase_result(state.resource(), state.resource()),
            DiplomacyPhaseResult::Resolved
        );
        assert_eq!(state.nation::<Treasury>(player).0, 9_000);
        assert_eq!(
            state.nation::<ForeignPolicies>(player).grant_total_cost,
            3_000
        );
    }

    #[test]
    fn losing_the_last_player_province_ends_the_session_before_city_processing() {
        let mut state = game_state();
        state
            .nations
            .common_mut(NationId::new(1))
            .unwrap()
            .owned_regions
            .0
            .push(ProvinceId::new(0));
        state.turn.phase = PhaseCode::ELIMINATION;
        let world = &mut state.start();
        assert_eq!(advance_turn(OPTIONS, world), TurnStop::PlayerEliminated);
        assert!(
            !world
                .resource::<NationEntities>()
                .contains(MajorNationId::new(0))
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
                .common_mut(id)
                .unwrap()
                .owned_regions
                .0
                .push(ProvinceId::new(u16::from(id.get())));
        }
        let world = &mut state.start();
        world.run_schedule(crate::RetailStep::Elimination);
        assert_eq!(
            *world.resource::<TurnContinuation>(),
            TurnContinuation::None
        );
        assert!(!player_diplomacy_map_action_is_valid(
            player,
            eliminated,
            DiplomacyMapAction::InspectNation,
            world
        ));
        let rejected = Err(PlayerDiplomacyRefusal::Rejected(
            PlayerDiplomacyRejection::TargetIsNotIndependent,
        ));
        assert_eq!(
            toggle_player_diplomacy_policy(
                player,
                eliminated,
                DiplomacyPolicy::DeclareWar,
                false,
                world
            ),
            rejected
        );
        assert_eq!(
            toggle_player_colony_boycott(player, eliminated, world),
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
                .common_mut(id.nation())
                .unwrap()
                .owned_regions
                .0
                .push(province);
            state.map[tile].owner_nation = Some(TileOwnerTag::from_nation(id.nation()));
            state.map.provinces[province].region_class = Some(0);
            let power = state.nations.major_mut(id);
            power.common.home_tile.0 = Some(tile);
            power.towns = [(tile, TownState::for_frog_city(id.nation()))].into();
        }
        let state = &mut state.start();
        *state.nation_mut::<CountryStatus>(protectorate) =
            CountryStatus::ProtectorateOf(player.nation());
        state.resource_mut::<TurnState>().active_nation = player.nation();
        state.resource_mut::<TurnState>().phase = PhaseCode::ELIMINATION;

        assert_eq!(advance_turn(OPTIONS, state), TurnStop::DealBook);
        assert!(
            !state
                .resource::<NationEntities>()
                .contains(MajorNationId::new(0))
        );
        assert_eq!(state.nation::<CityPhase>(player).phase_counter, 1);
        assert_eq!(state.nation::<CityPhase>(protectorate).phase_counter, 0);
        assert_eq!(state.nation::<CityPhase>(rival).phase_counter, 1);

        for id in [protectorate, rival] {
            state.nation_mut::<DiplomacyEligible>(id).0 = false;
        }
        state
            .resource_mut::<TechnologyState>()
            .global_unlocks_by_technology[Technology::CottonGin] = true;
        // Existing pending research still completes silently for a protectorate.
        state
            .resource_mut::<TechnologyState>()
            .research_status_by_nation[protectorate][Technology::FeedGrasses] =
            TechnologyResearchStatus::Pending;
        assert_eq!(
            answer(crate::TurnAnswer::CloseDealBook, OPTIONS, state).unwrap(),
            TurnStop::Newspaper
        );
        assert!(
            state
                .resource::<TechnologyState>()
                .researched(rival, Technology::CottonGin)
        );
        assert!(
            !state
                .resource::<TechnologyState>()
                .researched(protectorate, Technology::CottonGin)
        );
        assert!(
            state
                .resource::<TechnologyState>()
                .researched(protectorate, Technology::FeedGrasses)
        );
        assert_eq!(
            answer(crate::TurnAnswer::CloseNewspaper, WITHOUT_MUSIC, state).unwrap(),
            TurnStop::PlayerOrders
        );
        assert_eq!(
            answer(crate::TurnAnswer::EndOrders, OPTIONS, state).unwrap(),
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
            .common_mut(survivor.nation())
            .unwrap()
            .owned_regions
            .0
            .push(ProvinceId::new(0));

        let world = &mut state.start();
        world.run_schedule(crate::RetailStep::Elimination);
        assert_eq!(
            *world.resource::<TurnContinuation>(),
            TurnContinuation::Victory
        );
        assert!(world.resource::<NationEntities>().contains(survivor));
        for eliminated in MajorNationId::all().skip(1) {
            assert!(!world.resource::<NationEntities>().contains(eliminated));
            assert!(
                !world
                    .run_system_once(
                        move |nations: Res<NationEntities>, statuses: Query<&CountryStatus>| {
                            event_eligible(eliminated.nation(), &nations, &statuses)
                        }
                    )
                    .unwrap()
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
            state
                .nations
                .common_mut(major.nation())
                .unwrap()
                .owned_regions
                .0
                .push(ProvinceId::new(u16::from(major.get())));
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
        let mut missions = MissionRecords::default();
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
            missions.insert(id, mission);
        }
        missions.install(world);
        let rng = *world.resource::<SimulationRng>();
        world.run_schedule(crate::RetailStep::Elimination);
        assert_eq!(
            *world.resource::<TurnContinuation>(),
            TurnContinuation::None
        );
        assert_eq!(*world.resource::<SimulationRng>(), rng);
        assert_eq!(
            nation_records(world)
                .majors()
                .filter(|major| major.common.status == CountryStatus::Independent)
                .count(),
            6
        );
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
            .common_mut(survivor.nation())
            .unwrap()
            .owned_regions
            .0
            .push(ProvinceId::new(0));
        let world = &mut state.start();
        world.run_schedule(crate::RetailStep::Elimination);
        assert_eq!(
            *world.resource::<TurnContinuation>(),
            TurnContinuation::Victory
        );

        assert!(
            !world
                .resource::<NationEntities>()
                .contains(MajorNationId::new(1))
        );
        assert!(
            world
                .run_system_once(do_great_power_pressure_phase)
                .unwrap()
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
                consortium_members: Consortium([minor; 4]),
                trade: MinorTradeState::default(),
            },
        );
        let target = minor.nation();
        let rival = MajorNationId::new(1);
        let protectorate = MajorNationId::new(2);
        let peaceful = MajorNationId::new(3);
        state
            .nations
            .common_mut(protectorate.nation())
            .unwrap()
            .status = CountryStatus::ProtectorateOf(rival.nation());
        let grant = Some(DiplomacyGrant {
            amount: 125,
            recurring: true,
        });
        for peer in [rival, protectorate, peaceful] {
            state.nations.major_mut(peer).auto = Some(AutoGreatPowerState::default());
        }
        let world = &mut state.start();
        for peer in [rival, protectorate, peaceful] {
            assert!(set_diplomacy_grant(peer, target, grant, world));

            world.nation_mut::<Rivals>(peer).0[target] = 1;
            world
                .nation_mut::<ForeignPolicies>(peer)
                .diplomacy_policy_by_nation[target] = Some(DiplomacyPolicy::DeclareWar);
            world.nation_mut::<TradePolicies>(peer).0[target] = TradePolicyScore::BOYCOTT;
        }
        let unrelated = NationId::new(0);
        world.nation_mut::<TradePolicies>(rival).0[unrelated] = TradePolicyScore::new(75);
        for (first, second) in [(rival.nation(), target), (target, rival.nation())] {
            world.resource_mut::<DiplomacyState>().relationships[first][second] =
                DiplomaticRelationship::War;
            world.resource_mut::<DiplomacyState>().standings[first][second] = 10;
        }
        let rng = *world.resource::<SimulationRng>();
        let protected = nation_records(world).major(protectorate).clone();

        world.run_schedule(crate::RetailStep::Elimination);
        assert_eq!(
            *world.resource::<TurnContinuation>(),
            TurnContinuation::None
        );
        assert!(world.resource::<NationEntities>().contains(minor));
        assert_eq!(nation_records(world).major(protectorate), &protected);
        assert_eq!(*world.resource::<SimulationRng>(), rng);
        for peer in [rival, peaceful] {
            assert_eq!(
                world.nation::<TradePolicies>(peer).0[target],
                TradePolicyScore::NEUTRAL
            );
            assert_eq!(
                world
                    .nation::<ForeignPolicies>(peer)
                    .diplomacy_grants_by_nation[target],
                None
            );
            assert_eq!(world.nation::<ForeignPolicies>(peer).grant_total_cost, 0);
            assert_eq!(world.nation::<Treasury>(peer).0, 875);
            assert_eq!(
                world
                    .nation::<ForeignPolicies>(peer)
                    .diplomacy_policy_by_nation[target],
                None
            );
            assert_eq!(world.nation::<Rivals>(peer).0[target], 0);
        }
        assert_eq!(
            world.nation::<TradePolicies>(rival).0[unrelated],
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
        state
            .nations
            .common_mut(state.turn.active_nation)
            .unwrap()
            .status = CountryStatus::ProtectorateOf(NationId::new(1));
        let world = &mut state.start();
        world.run_schedule(crate::RetailStep::Elimination);
        assert_eq!(
            *world.resource::<TurnContinuation>(),
            TurnContinuation::PlayerEliminated
        );
    }
}
