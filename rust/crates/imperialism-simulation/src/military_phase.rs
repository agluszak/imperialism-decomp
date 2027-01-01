//! Military maintenance and order-preparation (`TSimMgr::DoMilitary`).

use crate::advisory_missions::select_and_queue_advisory_map_missions_for;
use crate::army::raise_unit;
use crate::diplomacy_phase::planner::post_policy;
use crate::diplomacy_phase::war_stamp_stale;
use crate::military::{
    PROVINCE_UNIT_ORDER_WEIGHT, accumulate_unit_priority, charge_maintenance, military_arms,
};
use crate::navy_orders::execution::{
    carry_out_navy_orders_without_tactical_battles, give_navy_mission_orders,
    prepare_to_carry_out_navy_orders,
};
use crate::*;
use bevy_ecs::prelude::*;
use bevy_ecs::schedule::ScheduleConfigs;
use bevy_ecs::system::ScheduleSystem;
use imperialism_model::*;

const ATTACK_MISSION_READINESS_THRESHOLD: f32 = 1.0;

const HEATMAP_NEIGHBOR_DIFFUSION: f32 = 0.2;

/// `TSimMgr::DoMilitary` pays each power just before its orders. Orders neither
/// change the arms a later power owns nor consult its balance, so all charges
/// can follow militia growth together. AI decisions still share RNG and diplomacy.
pub(crate) fn military_phase() -> ScheduleConfigs<ScheduleSystem> {
    (
        recompute_tile_strategic_score_heatmap,
        grow_militia
            .run_if(|turn: Res<TurnState>| is_recruit_quarter_tick_gate(turn.economic_turn)),
        military_arms.pipe(charge_military_maintenance),
        set_player_movement_budgets,
        ai_military_powers.pipe(issue_ai_orders),
        clean_up_army_stacks,
        prepare_to_carry_out_navy_orders,
        execute_navy_orders,
    )
        .chain()
}

fn charge_military_maintenance(
    In(arms): In<NationTable<i32>>,
    mut powers: Query<(
        &NationId,
        &CountryStatus,
        &mut Treasury,
        &mut MilitaryBudget,
    )>,
) {
    for (&nation, status, mut treasury, mut budget) in &mut powers {
        if eligible_great_power(status) {
            charge_maintenance(arms[nation], &mut treasury, &mut budget);
        }
    }
}

fn set_player_movement_budgets(
    mut players: Query<
        (&CountryStatus, &NationCapacities, &mut MilitaryBudget),
        Without<AutoGreatPowerState>,
    >,
) {
    for (status, capacities, mut budget) in &mut players {
        if eligible_great_power(status) {
            budget.army_movement_budget = i32::from(capacities.transport) / 5;
        }
    }
}

pub(crate) fn ai_military_powers(
    powers: Query<(&NationId, &CountryStatus), With<AutoGreatPowerState>>,
) -> MajorNationTable<bool> {
    let mut active = MajorNationTable::default();
    for (&nation, status) in &powers {
        let major = MajorNationId::from_nation(nation).expect("only great powers have military AI");
        active[major] = eligible_great_power(status);
    }
    active
}

fn issue_ai_orders(In(active): In<MajorNationTable<bool>>, world: &mut World) {
    for nation in MajorNationId::all().filter(|&nation| active[nation]) {
        select_and_queue_advisory_map_missions_for(nation, world);
        give_auto_great_power_army_orders(nation.nation(), world);
    }
}

/// `TArmyMgr::CleanUpStacks` releases the map-context records before navy execution.
fn clean_up_army_stacks(mut reports: ResMut<BattleReports>) {
    reports.clear();
}

fn execute_navy_orders(world: &mut World) {
    // Windows clears preference slot 1 on startup. The turn path resolves
    // combat strategically, unlike the interactive navy-order path.
    if let Some(battle) = carry_out_navy_orders_without_tactical_battles(world) {
        *world.resource_mut::<TurnContinuation>() = TurnContinuation::NavalBattle(battle);
    }
}

/// Run the same systems in isolation for comparisons with `TSimMgr::DoMilitary`.
#[cfg(any(test, feature = "oracle"))]
pub fn run_military_phase(world: &mut World) -> Option<NavyOrdersContinuation> {
    Schedule::default()
        .set_executor(bevy_ecs::schedule::SingleThreadedExecutor::new())
        .add_systems(military_phase())
        .run(world);
    match world.resource::<TurnContinuation>() {
        TurnContinuation::NavalBattle(battle) => Some(battle.clone()),
        _ => None,
    }
}

/// Retail `TAutoGreatPower::MoveArmy` / mission `GiveOrders`.
#[cfg(feature = "oracle")]
pub(crate) fn do_army_movement(nation: MajorNationId, world: &mut World) {
    give_auto_great_power_army_orders(nation.nation(), world);
}

fn give_auto_great_power_army_orders(nation: NationId, world: &mut World) {
    let missions: Vec<_> = world.resource::<MissionRoster>().iter().collect();
    for mission in missions {
        // An order to one mission can end another.
        let Ok(mission_ref) = world.get_entity(mission) else {
            continue;
        };
        if mission_ref.get::<Owner>() != Some(&Owner(nation)) {
            continue;
        }
        let objective = *mission_ref
            .get::<MissionObjective>()
            .expect("a mission has an objective");
        match objective {
            MissionObjective::DefendProvince(province) => {
                world.access(
                    |provinces: Res<ProvinceEntities>,
                     missions: Query<&ArmyAssignment>,
                     mut units: Query<(Option<&StationedIn>, &mut MilitaryOrder)>| {
                        let army = missions.get(mission).expect("a defense has an army");
                        gather(army, provinces[province], &mut units);
                    },
                );
            }
            MissionObjective::AttackProvince(attack) => {
                give_attack_province_orders(nation, mission, attack, world);
            }
            MissionObjective::Invade(attack) => {
                give_navy_mission_orders(mission, world);
                let explored = MajorNationId::from_nation(nation).is_some_and(|major| {
                    let target = world.resource::<ProvinceEntities>()[attack.target_province];
                    world
                        .get::<ExploredBy>(target)
                        .is_some_and(|explored| explored.0[major])
                });
                if explored {
                    give_attack_province_orders(nation, mission, attack, world);
                }
            }
            MissionObjective::ControlSeaZone
            | MissionObjective::Escort
            | MissionObjective::ScatteredShips
            | MissionObjective::BlockadePort(_)
            | MissionObjective::Beachhead => give_navy_mission_orders(mission, world),
        }
    }
}

fn give_attack_province_orders(
    nation: NationId,
    mission: Entity,
    attack: Attack,
    world: &mut World,
) {
    let Some(present) = attack.present_province else {
        return;
    };
    let provinces = world.resource::<ProvinceEntities>();
    let (present, target) = (provinces[present], provinces[attack.target_province]);

    let readiness = world.access(
        |missions: Query<&ArmyAssignment>,
         units: Query<(&MilitaryUnitKind, &Strength, &Experience, &StationedIn)>| {
            let army = missions.get(mission).expect("an attack has an army");
            let mut projected = ActionClassScores::default();
            for (&kind, &strength, &experience, station) in
                units.iter_many(army.units.iter().rev()).flatten()
            {
                if station.0 == present {
                    accumulate_unit_priority(
                        (kind, strength, experience),
                        &mut projected,
                        1.0,
                        PROVINCE_UNIT_ORDER_WEIGHT,
                    );
                }
            }
            let projected = projected.components();
            let mut weighted = 0.0;
            let mut total = 0.0;
            for index in 0..5 {
                weighted += (army.required[index] * projected[index]).sqrt();
                total += army.required[index];
            }
            weighted / total
        },
    );
    if readiness > ATTACK_MISSION_READINESS_THRESHOLD
        && let Some(&ProvinceOwner(Some(owner))) = world.get(target)
    {
        if war_stamp_stale(nation, owner, world.resource(), world.resource()) {
            world.access(
                |missions: Query<&ArmyAssignment>,
                 mut units: Query<(&StationedIn, &mut MilitaryOrder)>| {
                    let army = missions.get(mission).expect("an attack has an army");
                    for &unit in &army.units {
                        if let Ok((station, mut order)) = units.get_mut(unit)
                            && station.0 == present
                        {
                            order.set_if_neq(MilitaryOrder::march(target));
                        }
                    }
                },
            );
        } else if !at_war(nation, owner, world.resource())
            && let Some(major) = MajorNationId::from_nation(nation)
            && world
                .nation::<ForeignPolicies>(major)
                .diplomacy_policy_by_nation[owner]
                != Some(DiplomacyPolicy::DeclareWar)
        {
            post_policy(major, owner, DiplomacyPolicy::DeclareWar, world);
        }
    }

    world.access(
        |missions: Query<&ArmyAssignment>,
         mut units: Query<(Option<&StationedIn>, &mut MilitaryOrder)>| {
            let army = missions.get(mission).expect("an attack has an army");
            gather(army, present, &mut units);
        },
    );
}

/// Order every unit that stands elsewhere to the province.
fn gather(
    army: &ArmyAssignment,
    province: Entity,
    units: &mut Query<(Option<&StationedIn>, &mut MilitaryOrder)>,
) {
    for &unit in &army.units {
        if let Ok((station, mut order)) = units.get_mut(unit)
            && station != Some(&StationedIn(province))
        {
            order.set_if_neq(MilitaryOrder::march(province));
        }
    }
}

/// Retail optional screens require a present nation. Only great-power
/// protectorates are excluded; the same status on a minor is allowed.
pub fn nation_is_eligible_for_optional_phase(
    nation: NationId,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
) -> bool {
    if !nations.contains(nation) {
        return false;
    }
    if MajorNationId::from_nation(nation).is_none() {
        return true;
    }
    eligible_great_power(nations.read(nation, statuses))
}

pub(crate) fn eligible_great_power(status: &CountryStatus) -> bool {
    !matches!(status, CountryStatus::ProtectorateOf(_))
}

pub(crate) fn recompute_tile_strategic_score_heatmap(
    mut map: ResMut<MapMgr>,
    mut provinces: Query<(&ProvinceId, &Development, &mut CityScore)>,
    market: Res<TradeMarket>,
    technology: Res<TechnologyState>,
    homes: Query<(&NationId, &HomeTile)>,
    mut region_scores: Local<ProvinceTable<i32>>,
) {
    let mut resource_weights = ResourceTable::<i32>::default();
    for resource in 0_i16..=16 {
        let commodity = TradeCommodity::from_retail(resource)
            .expect("manufactured heatmap weights use trade commodities");
        resource_weights[commodity.resource()] = market.rows[commodity].base_price;
    }
    for (resource, value) in ResourceKind::PRECIOUS_METALS {
        resource_weights[resource] = value;
    }
    let advanced_production_unlocked = technology.advanced_production_unlocked();

    for (&province, development, _) in &provinces {
        region_scores[province] = 200 + (i32::from(development.stage.retail()) + 3) * 1000;
        for &tile in &map.provinces[province].linked_tiles {
            for resource in map[tile].edge_resources.iter().flatten() {
                if *resource == ResourceKind::Oil && !advanced_production_unlocked {
                    continue;
                }
                region_scores[province] += i32::from(imperialism_model::resource_yield_at_offset(
                    *resource,
                    map[tile].development.packed_byte(),
                )) * resource_weights[*resource];
            }
        }
    }

    for (&nation, home) in &homes {
        let Some(home) = home.0 else {
            continue;
        };
        let Some(capitol) = map[home].province else {
            continue;
        };
        region_scores[capitol] += if MajorNationId::from_nation(nation).is_some() {
            10_000
        } else {
            8_000
        };
    }

    let mut total = 0;
    for (&province, _, mut score) in &mut provinces {
        let mut city_score = region_scores[province];
        for &adjacent in map.provinces[province].adjacency.iter().rev() {
            city_score = (region_scores[adjacent] as f32 * HEATMAP_NEIGHBOR_DIFFUSION
                + city_score as f32) as i32;
        }
        total += city_score;
        score.set_if_neq(CityScore(city_score));
    }

    map.city_score_total = total / PROVINCE_COUNT as i32;
}

fn grow_militia(
    mut commands: Commands,
    mut ids: ResMut<UnitIdAllocator>,
    technology: Res<TechnologyState>,
    nations: Query<(&NationId, &CountryStatus, &Holdings)>,
    provinces: Query<&ProvinceId>,
    units: Query<(&Seniority, &MilitaryUnitKind, Option<&StationedIn>)>,
) {
    let mut garrisons = [0_usize; PROVINCE_COUNT];
    let mut next = 0;
    for (seniority, kind, station) in &units {
        next = next.max(seniority.0 + 1);
        if kind.tactical_category() == ArmyUnitCategory::Garrison
            && let Some(station) = station
        {
            let province = provinces
                .get(station.0)
                .expect("a unit stands in a province");
            garrisons[usize::from(province.get())] += 1;
        }
    }

    // Unit IDs and seniority follow nation slots, then each nation's holdings.
    let mut holdings = NationTable::<&[ProvinceId]>::default();
    for (&nation, status, owned) in &nations {
        if MajorNationId::from_nation(nation).is_none() || eligible_great_power(status) {
            holdings[nation] = &owned.0;
        }
    }
    for nation in NationId::all() {
        let limit = if MajorNationId::from_nation(nation).is_some() {
            4
        } else {
            3
        };
        let kind = militia_kind(nation, &technology);
        for &province in holdings[nation] {
            let count = &mut garrisons[usize::from(province.get())];
            if *count >= limit {
                continue;
            }
            *count += 1;
            let id = ids.next_military();
            let seniority = Seniority(next);
            next += 1;
            commands.queue(move |world: &mut World| {
                let unit = MilitaryUnitRecord::spawn(
                    nation,
                    kind,
                    Some(province),
                    MilitaryOrderCode::Sleep,
                );
                insert_unit(id, seniority, unit, world);
            });
        }
    }
}

pub(crate) fn insert_land_unit(
    nation: NationId,
    unit_type: MilitaryUnitKind,
    province: Option<ProvinceId>,
    order_code: MilitaryOrderCode,
    world: &mut World,
) {
    let id = world.resource_mut::<UnitIdAllocator>().next_military();
    let mut unit = MilitaryUnitRecord::spawn(nation, unit_type, province, order_code);
    if unit_type.tactical_category() == ArmyUnitCategory::Generals {
        unit.name = crate::mapped_flavor_text::generate_ethnic_name(
            &mut world.resource_mut::<SimulationRng>().zone_status,
            nation,
        );
    }
    raise_unit(id, unit, world);
}

pub(crate) fn add_militia(nation: NationId, province: ProvinceId, world: &mut World) {
    let unit_type = militia_kind(nation, world.resource::<TechnologyState>());
    insert_land_unit(
        nation,
        unit_type,
        Some(province),
        MilitaryOrderCode::Sleep,
        world,
    );
}

pub(crate) fn militia_kind(nation: NationId, technology: &TechnologyState) -> MilitaryUnitKind {
    let Some(major) = MajorNationId::from_nation(nation) else {
        return MilitaryUnitKind::Minutemen;
    };
    let abilities = &technology.military_unit_ability_active_by_nation[major];
    if abilities[MilitaryUnitKind::Conscripts] {
        MilitaryUnitKind::Conscripts
    } else if abilities[MilitaryUnitKind::Militia] {
        MilitaryUnitKind::Militia
    } else {
        MilitaryUnitKind::Minutemen
    }
}

pub(crate) fn is_recruit_quarter_tick_gate(tick: i32) -> bool {
    let quarter_index = (tick + ((tick >> 31) & 3)) >> 2;
    if quarter_index & 1 == 0 {
        return false;
    }
    let sign = tick >> 31;
    let mut mod4 = tick;
    mod4 ^= sign;
    mod4 -= sign;
    mod4 &= 3;
    mod4 ^= sign;
    mod4 -= sign;
    mod4 == 2
}

pub(crate) fn strategic_combat_class(kind: MilitaryUnitKind) -> StrategicCombatClass {
    use StrategicCombatClass::*;

    const CLASS: MilitaryUnitTable<StrategicCombatClass> = MilitaryUnitTable::from_array([
        First, Second, First, First, Third, Second, Second, First, First, Second, First, First,
        Third, Second, Second, First, First, Second, First, First, Third, Third, Second, First,
        First, Second, Third, Second, Second, Second,
    ]);
    CLASS[kind]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::advisory_missions::queue_province_defense;
    use crate::test_support::{
        game_state, mission_records, nation_records, province_records, unit_records,
    };
    use imperialism_model::MilitaryOrderRecord;

    #[test]
    fn heatmap_on_an_empty_map_is_the_undeveloped_mean() {
        let world = &mut game_state().start();
        world
            .run_system_cached(recompute_tile_strategic_score_heatmap)
            .unwrap();
        for province in province_records(world).as_array() {
            assert_eq!(province.city_score, 3200);
        }
        assert_eq!(world.resource::<MapMgr>().city_score_total, 3200);
    }

    #[test]
    fn maintenance_charges_only_eligible_powers_and_only_players_get_movement_funds() {
        let mut state = game_state();
        let [player, ai, protected, empty] = [0, 1, 2, 3].map(MajorNationId::new);
        state.nations.majors.reverse();
        state.nations.majors.shift_remove(&MajorNationId::new(4));
        for power in state.nations.majors.values_mut() {
            power.economy.capacities.transport = 39;
            power.economy.military_budget = MilitaryBudget {
                military_expenses: 123,
                army_movement_budget: 9,
            };
        }
        state.nations.major_mut(player).common.treasury.0 = 100;
        state.nations.major_mut(ai).auto = Some(AutoGreatPowerState::default());
        state.nations.major_mut(ai).common.status = CountryStatus::ColonyOf(player.nation());
        state.nations.major_mut(protected).common.status =
            CountryStatus::ProtectorateOf(player.nation());

        add_armor(&mut state, player.nation(), ProvinceId::new(0));
        add_armor(&mut state, protected.nation(), ProvinceId::new(1));
        state.military_units.insert(
            state.unit_ids.next_military(),
            MilitaryUnitRecord::spawn(
                ai.nation(),
                MilitaryUnitKind::LightArtillery,
                None,
                MilitaryOrderCode::Idle,
            ),
        );
        crate::test_support::add_ship(
            &mut state,
            ShipRecord {
                ship_type: ShipType::Frigate,
                nation: player.nation(),
                strength: 1,
                experience: 0,
                location: OceanZoneId::new(0),
                aggression: NavalAggression::Cautious,
                selection: ShipSelection::Available,
                name: String::new(),
            },
        );

        let world = &mut state.start();
        run_military_phase(world);
        let finances = |nation: MajorNationId| {
            let budget = world.nation::<MilitaryBudget>(nation);
            (
                world.nation::<Treasury>(nation).0,
                budget.military_expenses,
                budget.army_movement_budget,
            )
        };
        assert_eq!(finances(player), (-200, 300, 7)); // Armor and a damaged frigate.
        assert_eq!(finances(ai), (950, 50, 9)); // Detached artillery.
        assert_eq!(finances(protected), (1000, 123, 9));
        assert_eq!(finances(empty), (1000, 0, 7));
    }

    #[test]
    fn militia_respects_garrison_limits_and_uses_slot_then_holdings_order() {
        let mut state = game_state();
        state.turn.economic_turn = 6;
        state.nations.majors.reverse();
        let [first, protected, last] = [0, 1, 2].map(MajorNationId::new);
        let protectorate = CountryStatus::ProtectorateOf(first.nation());
        state.nations.major_mut(protected).common.status = protectorate;
        for (province, nation) in [
            (0, last),
            (1, protected),
            (4, first),
            (3, first),
            (2, first),
        ] {
            set_owned_province(&mut state, province, nation.get(), &[]);
        }
        let minor = MinorNationId::new(7);
        let mut common = state.nations.major(protected).common.clone();
        common.owned_regions.0 = vec![ProvinceId::new(5), ProvinceId::new(6)];
        state.nations.minors.insert(
            minor,
            MinorNation {
                common,
                consortium_members: Consortium([minor; 4]),
                trade: Default::default(),
            },
        );
        for (province, owner, count) in [(4, 0, 4), (3, 0, 3), (5, 7, 3)] {
            for _ in 0..count {
                crate::test_support::push_unit(
                    &mut state,
                    owner,
                    province,
                    MilitaryUnitKind::Minutemen,
                    None,
                );
            }
        }
        let initial = state.military_units.len();
        let world = &mut state.start();
        run_military_phase(world);
        let raised: Vec<_> = unit_records(world)
            .values()
            .skip(initial)
            .map(|unit| (unit.nation.get(), unit.stationed_province.unwrap().get()))
            .collect();
        assert_eq!(raised, [(0, 3), (0, 2), (2, 0), (7, 6)]);
    }

    #[test]
    fn militia_quarter_gate_matches_retail_odd_quarter_mod_four() {
        assert!(!is_recruit_quarter_tick_gate(0));
        assert!(!is_recruit_quarter_tick_gate(2));
        assert!(is_recruit_quarter_tick_gate(6));
        assert!(!is_recruit_quarter_tick_gate(10));
        assert!(is_recruit_quarter_tick_gate(14));
    }

    #[test]
    fn grow_militia_on_the_quarter_gate_inserts_sleeping_minutemen() {
        let mut state = game_state();
        state.turn.economic_turn = 6;
        let nation = NationId::new(0);
        let province = ProvinceId::new(3);
        state
            .nations
            .common_mut(nation)
            .unwrap()
            .owned_regions
            .0
            .push(province);
        let world = &mut state.start();
        let _ = run_military_phase(world);
        assert_eq!(unit_records(world).len(), 1);
        let units = unit_records(world);
        let (_, unit) = units.first().expect("militia was created");
        assert_eq!(unit.nation, nation);
        assert_eq!(unit.unit_type, MilitaryUnitKind::Minutemen);
        assert_eq!(unit.stationed_province, Some(province));
        assert_eq!(unit.order.code, MilitaryOrderCode::Sleep);
        assert_eq!(unit.strength, 500);
        assert_eq!(
            world
                .nation::<MilitaryBudget>(MajorNationId::new(0))
                .army_movement_budget,
            0
        );
    }

    #[test]
    fn auto_great_power_defend_orders_redeploy_units_off_the_held_province() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        state.nations.majors[&nation].auto = Some(AutoGreatPowerState::default());
        let hold = ProvinceId::new(0);
        let away = ProvinceId::new(1);
        let id = state.unit_ids.next_military();
        state.military_units.insert(
            id,
            MilitaryUnitRecord::spawn(
                nation.nation(),
                MilitaryUnitKind::Minutemen,
                Some(away),
                MilitaryOrderCode::Idle,
            ),
        );
        let mission = state.object_ids.mission();
        state.missions.insert(
            mission,
            MissionRecord {
                nation: nation.nation(),
                data: MissionData::DefendProvince {
                    province: hold,
                    army: ArmyMissionState {
                        required_equipage_bits: [0; 5],
                        units: [id].into_iter().collect(),
                    },
                },
                path_nation: None,
                state: 2,
                importance_bits: 0,
                held: false,
                marker: 0,
            },
        );

        let world = &mut state.start();
        let _ = run_military_phase(world);

        assert_eq!(
            unit_records(world)[&id].order.code,
            MilitaryOrderCode::Redeploy
        );
        assert_eq!(unit_records(world)[&id].order.target, Some(hold));
    }

    fn set_owned_province(state: &mut GameSnapshot, province: u16, owner: u8, adjacent: &[u16]) {
        crate::test_support::seed_province(state, province, owner, adjacent);
        state
            .nations
            .common_mut(NationId::new(owner))
            .unwrap()
            .owned_regions
            .0
            .push(ProvinceId::new(province));
    }

    fn add_armor(state: &mut GameSnapshot, nation: NationId, province: ProvinceId) {
        let id = state.unit_ids.next_military();
        state.military_units.insert(
            id,
            MilitaryUnitRecord {
                nation,
                unit_type: MilitaryUnitKind::Armor,
                stationed_province: Some(province),
                order: MilitaryOrderRecord::at(MilitaryOrderCode::Idle, Some(province)),
                roster_id: 0,
                registered: true,
                name: String::new(),
                strength: 500,
                era: MilitaryEra::First,
                experience: 0,
                battle_flags: 0,
            },
        );
    }

    #[test]
    fn auto_great_power_queues_a_direct_attack_on_a_flagged_neighbor() {
        let mut state = game_state();
        let attacker = MajorNationId::new(0);
        let defender = MajorNationId::new(1);
        state.nations.majors[&attacker].auto = Some(AutoGreatPowerState::default());
        set_owned_province(&mut state, 0, 0, &[1]);
        set_owned_province(&mut state, 1, 1, &[0]);
        state.nations.majors[&attacker]
            .economy
            .candidate_nation_flags
            .0[defender.nation()] = 1;
        for _ in 0..20 {
            add_armor(&mut state, attacker.nation(), ProvinceId::new(0));
        }

        let world = &mut state.start();
        let _ = run_military_phase(world);

        assert_eq!(mission_records(world).len(), 1);
        let missions = mission_records(world);
        let (_, mission) = missions.first().expect("attack mission was queued");
        assert_eq!(mission.nation, attacker.nation());
        assert_eq!(mission.marker, 1);
        assert_eq!(mission.path_nation, Some(defender.nation()));
        assert_eq!(mission.state, 2);
        match &mission.data {
            MissionData::AttackProvince(attack) => {
                assert_eq!(attack.target_province, ProvinceId::new(1));
                assert_eq!(attack.present_province, None);
                assert_eq!(attack.amassing_province, None);
            }
            other => panic!("expected a direct attack mission, got {other:?}"),
        }
        assert_eq!(
            nation_records(world).majors[&attacker]
                .auto
                .as_ref()
                .unwrap()
                .province_targets[ProvinceId::new(1)],
            AiTargetState::MissionQueued
        );
    }

    fn overseas_candidate(owner: u8, adjacency: &[u16]) -> GameSnapshot {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        let target = ProvinceId::new(0);
        set_owned_province(&mut state, 0, owner, adjacency);
        state.provinces[target].city_score = 100;
        state.map.city_score_total = 100;
        state.ocean.zones = vec![
            ZoneKind::Zone(Zone {
                secondary_neighbors: vec![target],
                ..Default::default()
            });
            2
        ];
        let major = state.nations.major_mut(nation);
        major.auto = Some(AutoGreatPowerState {
            zone_targets: vec![AiTargetState::Unmarked; 2],
            ..Default::default()
        });
        major.economy.candidate_nation_flags.0[NationId::new(owner)] = 1;
        state.diplomacy.standings[nation.nation()][NationId::new(owner)] = 1;
        state
    }

    #[test]
    fn overseas_advice_uses_the_newest_zone_and_marks_only_the_province() {
        let mut state = overseas_candidate(1, &[]);
        let nation = MajorNationId::new(0);
        let owner = NationId::new(1);
        let target = ProvinceId::new(0);
        state.diplomacy.standings[nation.nation()][owner] = 100;
        let world = &mut state.start();
        select_and_queue_advisory_map_missions_for(nation, world);
        assert!(mission_records(world).is_empty());
        assert_eq!(
            nation_records(world)
                .major(nation)
                .auto
                .as_ref()
                .unwrap()
                .province_targets[target],
            AiTargetState::Candidate
        );

        world.resource_mut::<DiplomacyState>().standings[nation.nation()][owner] = 1;
        select_and_queue_advisory_map_missions_for(nation, world);
        let missions = mission_records(world);
        let mission = missions.first().unwrap().1;
        let MissionData::Invade {
            attack,
            beachhead: Some(navy),
        } = &mission.data
        else {
            panic!("expected an invasion")
        };
        assert_eq!(mission.marker, 3);
        assert_eq!(mission.path_nation, Some(owner));
        assert_eq!(attack.target_province, target);
        assert_eq!(navy.target_zone, Some(OceanZoneId::new(1)));
        let auto = world.nation::<AutoGreatPowerState>(nation);
        assert_eq!(auto.province_targets[target], AiTargetState::MissionQueued);
        assert_eq!(auto.zone_targets, [AiTargetState::Unmarked; 2]);
    }

    #[test]
    fn second_degree_link_keeps_a_candidate_but_blocks_an_overseas_attack() {
        let mut state = overseas_candidate(0, &[1]);
        let nation = MajorNationId::new(0);
        set_owned_province(&mut state, 1, 1, &[0]);
        let world = &mut state.start();
        select_and_queue_advisory_map_missions_for(nation, world);
        assert!(mission_records(world).is_empty());
        let target = ProvinceId::new(0);
        assert_eq!(
            nation_records(world)
                .major(nation)
                .auto
                .as_ref()
                .unwrap()
                .province_targets[target],
            AiTargetState::Candidate
        );
        world.resource_mut::<Ocean>().zones.clear();
        queue_province_defense(nation, target, world);
        assert!(
            matches!(mission_records(world).first().unwrap().1.data, MissionData::DefendProvince { province, .. } if province == target)
        );
    }

    #[test]
    fn human_great_power_does_not_queue_advisory_missions() {
        let mut state = game_state();
        let attacker = MajorNationId::new(0);
        let defender = MajorNationId::new(1);
        state.nations.majors[&attacker].auto = None;
        set_owned_province(&mut state, 0, 0, &[1]);
        set_owned_province(&mut state, 1, 1, &[0]);
        state.nations.majors[&attacker]
            .economy
            .candidate_nation_flags
            .0[defender.nation()] = 1;
        for _ in 0..20 {
            add_armor(&mut state, attacker.nation(), ProvinceId::new(0));
        }

        let world = &mut state.start();
        let _ = run_military_phase(world);

        assert!(mission_records(world).is_empty());
    }
}
