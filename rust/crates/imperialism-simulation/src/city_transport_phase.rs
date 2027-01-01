//! City and transport resolution (`TSimMgr::DoCityAndTransport`).

use crate::ai::interior::{plan_ai_orders, rebalance_ai_transport};
use crate::city::production::pipeline::{end_city_cycle, unit_production};
use crate::city_tasks::{fulfill_transport_requests, resume_city_tasks};
use crate::civilian_phase::count_resource_yields;
use crate::military::{insert_named_admiral, insert_named_ship};
use crate::military_phase::eligible_great_power;
use crate::news::announce_later;
use crate::ocean::first_port_zone_for_nation;
use crate::recruitment::{
    UnnamedUnits, find_reachable_recruit_spawn_tile, insert_idle_civilian, name_land_units,
};
use crate::trade::set_merchant_capacity;
use crate::transport::add_created_items;
use crate::*;
use bevy_ecs::prelude::*;
use bevy_ecs::schedule::{ScheduleConfigs, ScheduleLabel, SingleThreadedExecutor};
use bevy_ecs::system::ScheduleSystem;
use imperialism_model::*;

const LIQUIDATION_ORDER: [TradeCommodity; TradeCommodity::LENGTH] = [
    TradeCommodity::Hardware,
    TradeCommodity::Furniture,
    TradeCommodity::Clothing,
    TradeCommodity::Arms,
    TradeCommodity::Fuel,
    TradeCommodity::Fabric,
    TradeCommodity::Paper,
    TradeCommodity::Lumber,
    TradeCommodity::Steel,
    TradeCommodity::Oil,
    TradeCommodity::Coal,
    TradeCommodity::Iron,
    TradeCommodity::Horses,
    TradeCommodity::Cotton,
    TradeCommodity::Wool,
    TradeCommodity::Timber,
    TradeCommodity::Food,
];

/// One ordered pass per great power. Keep one copy of the systems and
/// their query state even when all seven slots are occupied.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, ScheduleLabel)]
struct CityTurn;

#[derive(Resource, Clone, Copy)]
pub(crate) struct CitySlot {
    pub entity: Entity,
    pub nation: MajorNationId,
    pub auto: bool,
    pub army_arms: i32,
    pub next_seniority: u32,
    pub naval_arms: i32,
}

pub(crate) fn city_phase() -> ScheduleConfigs<ScheduleSystem> {
    (
        city_slots.pipe(resolve_in_slot_order),
        refresh_merchant_capacities,
    )
        .chain()
}

// No city changes another country's forces. Count each population once,
// then apply the local AI upgrades, recruits and launches in retail order.
fn city_slots(
    armies: Query<(&Seniority, &Owner, &MilitaryUnitKind)>,
    powers: Query<(Entity, &NationId, &CountryStatus, Has<AutoGreatPowerState>), With<CityOrders>>,
    ships: Query<(&Owner, &ShipType)>,
) -> (MajorNationTable<Option<CitySlot>>, u32) {
    let mut slots = MajorNationTable::default();
    for (entity, &id, status, auto) in &powers {
        if eligible_great_power(status) {
            let nation = MajorNationId::from_nation(id).expect("only great powers have cities");
            slots[nation] = Some(CitySlot {
                entity,
                nation,
                auto,
                army_arms: 0,
                naval_arms: 0,
                next_seniority: 0,
            });
        }
    }
    let mut next_seniority = 0;
    for (seniority, owner, kind) in &armies {
        next_seniority = next_seniority.max(seniority.0 + 1);
        if let Some(nation) = MajorNationId::from_nation(owner.0)
            && let Some(slot) = &mut slots[nation]
        {
            slot.army_arms += kind.arms_required();
        }
    }
    for (owner, &kind) in &ships {
        if let Some(nation) = MajorNationId::from_nation(owner.0)
            && let Some(slot) = &mut slots[nation]
        {
            slot.naval_arms += i32::from(ship_order_costs(kind).arms);
        }
    }
    (slots, next_seniority)
}

// Minister decisions, global unit IDs and name draws interleave. Even a
// debt notice waits for every slot before the turn can pause for the UI.
fn resolve_in_slot_order(
    In((slots, mut next)): In<(MajorNationTable<Option<CitySlot>>, u32)>,
    world: &mut World,
) {
    world.schedule_scope(CityTurn, |world, schedule| {
        for mut slot in MajorNationId::all()
            .rev()
            .filter_map(|nation| slots[nation])
        {
            slot.next_seniority = next;
            world.insert_resource(slot);
            schedule.run(world);
            next = world.resource::<CitySlot>().next_seniority;
        }
        world.remove_resource::<CitySlot>();
    });
}

#[cfg(any(test, feature = "oracle"))]
pub(crate) fn run_city_step<M>(
    nation: MajorNationId,
    world: &mut World,
    step: impl IntoScheduleConfigs<ScheduleSystem, M>,
) {
    use bevy_ecs::system::RunSystemOnce;
    let (slots, next) = world.run_system_once(city_slots).unwrap();
    let mut slot = slots[nation].unwrap();
    slot.next_seniority = next;
    world.insert_resource(slot);
    Schedule::default()
        .set_executor(SingleThreadedExecutor::new())
        .add_systems(step)
        .run(world);
    world.remove_resource::<CitySlot>();
}

fn current_city(slot: Res<CitySlot>) -> Entity {
    slot.entity
}

pub(crate) fn city_turn_schedule() -> Schedule {
    let mut schedule = Schedule::new(CityTurn);
    schedule.set_executor(SingleThreadedExecutor::new());
    schedule.add_systems(
        (
            // The minister collects last turn's production before replacing orders.
            (
                current_city.pipe(rebalance_ai_transport),
                end_city_cycle(),
                plan_ai_orders,
            )
                .chain()
                .run_if(|slot: Res<CitySlot>| slot.auto),
            // Keep the port's existing replay point for saved tasks. Retail's
            // ProcessTasks loop establishes queue order, not its call site.
            current_city.pipe(resume_city_tasks),
            current_city.pipe(fulfill_transport_requests),
            refresh_potentials,
            units_and_rewards(),
            // Yields see the old counters. New villages and towns pay from next turn.
            count_resource_yields,
            current_city.pipe(advance_owned_regions),
            (settle_player_output, end_city_cycle())
                .chain()
                .run_if(|slot: Res<CitySlot>| !slot.auto),
        )
            .chain(),
    );
    schedule
}

fn refresh_potentials(
    slot: Res<CitySlot>,
    mut cities: Query<(&Production, &Workforce, &mut CityCondition)>,
) {
    let (production, workforce, mut condition) = cities.get_mut(slot.entity).unwrap();
    condition.refresh_summary_flags(production, workforce);
}

fn units_and_rewards() -> ScheduleConfigs<ScheduleSystem> {
    (
        unit_production(),
        spawn_pending_army_growth_unit.run_if(queued(PendingActionKind::ArmyGrowthReward)),
        spawn_pending_navy_growth_unit.run_if(queued(PendingActionKind::NavyGrowthReward)),
        spawn_pending_overseas_developer.run_if(needs_overseas_developer),
        grant_monument_ships.run_if(queued(PendingActionKind::ColonyMonumentMerchantCapacity)),
        name_recruits,
    )
        .chain()
}

fn queued(
    kind: PendingActionKind,
) -> impl Fn(Res<CitySlot>, Query<&PendingActions>) -> bool + Clone {
    move |slot, actions| {
        actions.get(slot.entity).unwrap().0[kind].status() == PendingActionStatus::QUEUED
    }
}

fn grant_monument_ships(
    slot: Res<CitySlot>,
    turn: Res<TurnState>,
    mut pending: ResMut<PendingWorkState>,
    mut cities: Query<&mut OutputCounts>,
) {
    let mut counts = cities.get_mut(slot.entity).unwrap();
    let count = &mut counts.ship_order_count_by_type[ShipType::Clipper];
    *count = count.wrapping_add(2);
    announce_later(
        slot.nation,
        ProducedUnit::Merchant(ShipType::Clipper),
        2,
        &turn,
        slot.auto,
        &mut pending,
    );
}

fn name_recruits(
    slot: Res<CitySlot>,
    mut rng: ResMut<SimulationRng>,
    nations: Res<NationEntities>,
    mut names: Query<&mut UnitNaming>,
    mut units: UnnamedUnits,
) {
    name_land_units(
        slot.nation.nation(),
        &mut rng,
        &nations,
        &mut names,
        &mut units,
    );
}

fn spawn_pending_army_growth_unit(
    mut slot: ResMut<CitySlot>,
    homes: Query<&HomeTile>,
    turn: Res<TurnState>,
    map: Res<MapMgr>,
    technology: Res<TechnologyState>,
    mut pending: ResMut<PendingWorkState>,
    mut rng: ResMut<SimulationRng>,
    mut ids: ResMut<UnitIdAllocator>,
    mut commands: Commands,
) {
    let home = homes
        .get(slot.entity)
        .unwrap()
        .0
        .expect("army growth requires a home");
    let province = map[home].province.expect("the home has a province");
    let kind = technology.selected_capability_slots[slot.nation][ArmyUnitCategory::Generals];
    let nation = slot.nation.nation();
    let mut unit = MilitaryUnitRecord::spawn(nation, kind, Some(province), MilitaryOrderCode::Idle);
    if kind.tactical_category() == ArmyUnitCategory::Generals {
        unit.name = crate::mapped_flavor_text::generate_ethnic_name(&mut rng.zone_status, nation);
    }
    slot.raise(unit, &mut ids, &mut commands);
    announce_later(
        slot.nation,
        ProducedUnit::MilitaryRecruit(kind),
        1,
        &turn,
        slot.auto,
        &mut pending,
    );
}

impl CitySlot {
    pub(crate) fn raise(
        &mut self,
        unit: MilitaryUnitRecord,
        ids: &mut UnitIdAllocator,
        commands: &mut Commands,
    ) {
        let id = ids.next_military();
        let seniority = Seniority(self.next_seniority);
        self.next_seniority += 1;
        commands.queue(move |world: &mut World| {
            insert_unit(id, seniority, unit, world);
        });
    }
}

fn needs_overseas_developer(
    slot: Res<CitySlot>,
    diplomacy: Res<DiplomacyState>,
    nations: Res<NationEntities>,
    statuses: Query<&CountryStatus>,
    actions: Query<&PendingActions>,
) -> bool {
    if actions.get(slot.entity).unwrap().0[PendingActionKind::OverseasDeveloperReward].status()
        >= PendingActionStatus::HANDLED
    {
        return false;
    }
    let nation_id = slot.nation.nation();
    for minor in MinorNationId::all() {
        let minor_id = minor.nation();
        if diplomacy.standings[nation_id][minor_id] <= 0xa9 {
            continue;
        }
        if nations.contains(minor_id)
            && matches!(
                *nations.read(minor_id, &statuses),
                CountryStatus::ProtectorateOf(master) if master == nation_id
            )
        {
            continue;
        }
        return true;
    }
    false
}

fn spawn_pending_overseas_developer(
    slot: Res<CitySlot>,
    mut cities: Query<(&HomeTile, &mut PendingActions)>,
    map: Res<MapMgr>,
    civilians: StandingCivilians,
    mut commands: Commands,
) {
    let (home, mut actions) = cities.get_mut(slot.entity).unwrap();
    actions.0[PendingActionKind::OverseasDeveloperReward].queue();
    let home = home
        .0
        .expect("overseas-developer pending requires a home tile");
    if let Some(tile) = find_reachable_recruit_spawn_tile(home, false, &map, &civilians) {
        let nation = slot.nation.nation();
        commands.queue(move |world: &mut World| {
            insert_idle_civilian(
                nation,
                CivilianUnitKind::Developer,
                CivilianLocation::OnMap(tile),
                world,
            );
        });
    }
}

fn settle_player_output(
    slot: Res<CitySlot>,
    market: Res<TradeMarket>,
    mut cities: Query<
        (&TransportNeeds, &Credit, &mut Treasury, &mut Stockpile),
        Without<AutoGreatPowerState>,
    >,
    mut continuation: ResMut<TurnContinuation>,
) {
    let (needs, credit, mut treasury, mut stockpile) = cities.get_mut(slot.entity).unwrap();
    add_created_items(&mut treasury, needs, &mut stockpile);
    if let Some(sale) =
        liquidate_stock_to_cover_deficit(&market, &mut treasury, credit, &mut stockpile)
    {
        match &mut *continuation {
            TurnContinuation::DebtNotices(notices) => notices.push_back(sale),
            TurnContinuation::None => *continuation = TurnContinuation::DebtNotices([sale].into()),
            _ => unreachable!("city phase starts without a pending decision"),
        }
    }
}

// Nothing in a later slot reads an earlier power's trade capacity.
fn refresh_merchant_capacities(
    mut cities: Query<(&CountryStatus, &OutputCounts, &mut NationCapacities)>,
) {
    for (status, counts, mut capacities) in &mut cities {
        if eligible_great_power(status) {
            set_merchant_capacity(&mut capacities, counts);
        }
    }
}

/// Retail `TGreatPower::AdvanceOwnedRegionDevelopmentCountersAndHandleEvents`.
pub fn advance_owned_regions(
    In(entity): In<Entity>,
    turn: Res<TurnState>,
    map: Res<MapMgr>,
    provinces: Res<ProvinceEntities>,
    mut development: Query<&mut Development>,
    technology: Res<TechnologyState>,
    mut cities: Query<(&HomeTile, &Holdings, &Production, &mut PendingActions)>,
) {
    let (home, holdings, production, mut pending_actions) = cities.get_mut(entity).unwrap();
    let home_tile = home.0;
    let economic_turn = turn.economic_turn;
    let advanced_production_unlocked = technology.advanced_production_unlocked();
    let orders = &production.production_orders;
    let clothing_limit = building_type_limit(orders[CityFacilitySlot::ClothingFactory]);
    let furniture_limit = building_type_limit(orders[CityFacilitySlot::FurnitureFactory]);
    let steel_limit = building_type_limit(orders[CityFacilitySlot::Metalworks]);

    for &province_id in &holdings.0 {
        let city_tile = map.provinces[province_id].city_tile;
        if city_tile == home_tile {
            continue;
        }

        let mut development = provinces.write(province_id, &mut development);
        let turn_delta = economic_turn.wrapping_sub(i32::from(development.last_turn_tick)) as u32;
        if turn_delta <= 4 {
            continue;
        }

        let mut pending_stage = ProvinceDevelopmentStage::None;
        if turn_delta & 1 == 0 {
            let mut resource_sums = ResourceTable::<i32>::default();
            for &tile in &map.provinces[province_id].linked_tiles {
                let tile = &map[tile];
                for resource in tile.edge_resources.into_iter().flatten() {
                    resource_sums[resource] +=
                        i32::from(tile.development.developed_yield(resource));
                }
            }

            use ResourceKind::*;
            for (product, supply, limit) in [
                (
                    Fabric,
                    resource_sums[Cotton] + resource_sums[Wool],
                    clothing_limit,
                ),
                (Lumber, resource_sums[Timber], furniture_limit),
                (Steel, resource_sums[Coal], steel_limit),
            ] {
                if supply != 0
                    && i32::from(development.by_resource[product]) < limit.min(supply / 2)
                {
                    pending_stage = ProvinceDevelopmentStage::Village;
                    development.by_resource[product] += 1;
                }
            }
            if advanced_production_unlocked
                && resource_sums[Oil] != 0
                && i32::from(development.by_resource[Fuel]) < resource_sums[Oil] / 2
            {
                pending_stage = ProvinceDevelopmentStage::Village;
                development.by_resource[Fuel] += 1;
            }
        } else if turn_delta > 9 {
            use ResourceKind::*;
            for (input, product) in [(Fabric, Clothing), (Lumber, Furniture), (Steel, Hardware)] {
                let made = &mut development.by_resource;
                if made[input] != 0 && made[product] < made[input] / 2 {
                    pending_stage = ProvinceDevelopmentStage::Town;
                    made[product] += 1;
                }
            }
        }

        if development.stage >= pending_stage {
            continue;
        }
        development.stage = pending_stage;

        if pending_stage == ProvinceDevelopmentStage::Town {
            pending_actions.0[PendingActionKind::TownDevelopment]
                .queue_with_payload(province_id.get() as i16);
        } else if pending_stage == ProvinceDevelopmentStage::Village {
            pending_actions.0[PendingActionKind::VillageDevelopment]
                .queue_with_payload(province_id.get() as i16);
            if pending_actions.0[PendingActionKind::RailyardExpansion].status()
                < PendingActionStatus::HANDLED
            {
                pending_actions.0[PendingActionKind::RailyardExpansion].queue();
            }
        }
    }
}

/// `TGreatPower::SellStockToCoverDebt`.
pub(crate) fn liquidate_stock_to_cover_deficit(
    market: &TradeMarket,
    treasury: &mut Treasury,
    credit: &Credit,
    stockpile: &mut Stockpile,
) -> Option<DebtNotice> {
    if credit.pressure_counter < turn_tail::LIQUIDATION_PRESSURE {
        return None;
    }
    let mut proceeds = 0;
    let mut sold = Vec::new();
    for commodity in LIQUIDATION_ORDER {
        if proceeds + treasury.0 >= 0 {
            break;
        }
        let resource = commodity.resource();
        let stock = stockpile[resource];
        if stock <= 0 {
            continue;
        }
        stockpile[resource] = 0;
        sold.push((resource, stock));
        stockpile.verify_stocks();
        // The whole stock is sold at a quarter of market value. Truncate
        // after each sale before checking whether the deficit is covered.
        let price = market.rows[commodity].price;
        proceeds = (proceeds as f32 + (price * i32::from(stock)) as f32 * 0.25) as i32;
    }
    treasury.0 += proceeds;
    (proceeds > 0).then_some(DebtNotice::Sale { proceeds, sold })
}

/// `CreateNavyPrimaryOrderNodeAndAssignDisplayName` plus `TAdmiral` assign.
fn spawn_pending_navy_growth_unit(
    slot: Res<CitySlot>,
    technology: Res<TechnologyState>,
    map: Res<MapMgr>,
    ocean: Res<Ocean>,
    turn: Res<TurnState>,
    mut pending: ResMut<PendingWorkState>,
    mut cities: Query<&mut OutputCounts>,
    mut commands: Commands,
) {
    let nation = slot.nation.nation();
    let ship_type = technology.navy_growth_ship_type;
    let ship = crate::city::ship_creates_navy_object(ship_type).then(|| ShipRecord {
        ship_type,
        location: first_port_zone_for_nation(nation, &map, &ocean)
            .expect("navy growth requires a port"),
        aggression: NavalAggression::Balanced,
        nation,
        name: String::new(),
        strength: crate::city::ship_stock_cap(ship_type),
        experience: 0,
        selection: ShipSelection::Available,
    });
    let mut counts = cities.get_mut(slot.entity).unwrap();
    let count = &mut counts.ship_order_count_by_type[ship_type];
    *count = count.wrapping_add(1);
    commands.queue(move |world: &mut World| {
        let flagship = ship.map(|ship| insert_named_ship(ship, world));
        insert_named_admiral(nation, flagship, world);
    });
    for unit in [ProducedUnit::Admiral, ProducedUnit::Warship(ship_type)] {
        announce_later(slot.nation, unit, 1, &turn, slot.auto, &mut pending);
    }
}

fn building_type_limit(production: i16) -> i32 {
    i32::from(production) / 4
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ai::interior;
    use crate::army::raise_unit;
    use crate::military_phase::insert_land_unit;
    use crate::test_support::navy_record;
    use crate::test_support::{game_state, province_records, unit_records};
    use bevy_ecs::system::RunSystemOnce;

    #[test]
    fn sales_follow_descending_slots_and_precede_new_output() {
        let mut game = game_state();
        game.turn.phase = PhaseCode::CITY_AND_TRANSPORT;
        game.market.rows[TradeCommodity::Hardware].price = 100;
        for id in [0, 3, 6] {
            let city = game.nations.major_mut(MajorNationId::new(id));
            city.common.treasury.0 = -500;
            city.economy.credit.pressure_counter = turn_tail::LIQUIDATION_PRESSURE;
            city.city.stockpile[ResourceKind::Hardware] = i16::from(id) + 1;
            city.city.orders.items[ManufacturedItem::Hardware]
                .progress
                .quantity = 2;
        }
        let inactive = MajorNationId::new(3);
        game.nations.major_mut(inactive).common.status =
            CountryStatus::ProtectorateOf(NationId::new(0));
        let world = &mut game.start();
        let options = TurnOptions {
            alerts: false,
            tactical_battles: false,
            music: false,
        };
        assert_eq!(advance_turn(options, world), TurnStop::DebtNotice);
        assert_eq!(
            world.resource::<TurnState>().phase(),
            PhaseCode::GREAT_POWER_PRESSURE
        );
        let TurnContinuation::DebtNotices(notices) = world.resource::<TurnContinuation>() else {
            panic!("expected city sales")
        };
        assert_eq!(
            notices.iter().cloned().collect::<Vec<_>>(),
            [7, 1].map(|amount| DebtNotice::Sale {
                proceeds: 25 * i32::from(amount),
                sold: vec![(ResourceKind::Hardware, amount)],
            })
        );
        for id in [0, 6] {
            assert_eq!(
                world.nation::<Stockpile>(MajorNationId::new(id))[ResourceKind::Hardware],
                2
            );
        }
        assert_eq!(
            world.nation::<Stockpile>(inactive)[ResourceKind::Hardware],
            4
        );
        assert_eq!(world.nation::<Treasury>(inactive).0, -500);
        assert!(!world.contains_resource::<CitySlot>());
    }

    #[test]
    fn ai_upgrade_and_recruit_unlock_the_general_before_the_next_power_musters() {
        use MilitaryUnitKind::{GeneralEra1, Regulars, RifleInfantry, Sharpshooters, Skirmishers};
        let mut game = game_state();
        game.turn.economic_turn = 16;
        game.map[TileId::new(1)].province = Some(ProvinceId::new(1));
        let ai = MajorNationId::new(6);
        let player = MajorNationId::new(0);
        let row = MilitaryRecruitmentCategory::RegularInfantry;
        let power = game.nations.major_mut(ai);
        power.auto = Some(AutoGreatPowerState::default());
        power.common.treasury.0 = 50_000;
        power.city.stockpile[ResourceKind::Arms] = 10;
        power.city.stockpile[ResourceKind::Food] = 20;
        power.city.population = Workforce::from_labor(LaborPool::new(8, 4, 2));
        power.city.orders.military_recruitment[row].unit_kind = Regulars;
        power
            .economy
            .interior_civilian
            .city_order_demand
            .military_recruitment[row] = 1;
        power
            .economy
            .interior_civilian
            .pending_development_actions
            .push(PendingDevelopmentAction::LandUnit {
                unit_type: Sharpshooters,
            });
        game.technology.military_unit_ability_active_by_nation[ai][RifleInfantry] = true;
        game.technology.military_unit_ability_active_by_nation[ai][Sharpshooters] = true;
        game.technology.selected_capability_slots[ai][ArmyUnitCategory::Generals] = GeneralEra1;
        for _ in 0..12 {
            crate::test_support::push_unit(&mut game, ai.get(), 1, Regulars, None);
        }
        crate::test_support::push_unit(&mut game, ai.get(), 1, Skirmishers, None);
        let order = &mut game
            .nations
            .major_mut(player)
            .city
            .orders
            .military_recruitment[row];
        order.unit_kind = Regulars;
        order.progress.quantity = 1;
        let world = &mut game.start();
        Schedule::default().add_systems(city_phase()).run(world);
        let records = unit_records(world);
        let tail = records
            .values()
            .skip(12)
            .map(|u| (u.nation, u.unit_type))
            .collect::<Vec<_>>();
        assert_eq!(
            tail,
            [
                (ai.nation(), Sharpshooters),
                (ai.nation(), Regulars),
                (ai.nation(), GeneralEra1),
                (player.nation(), Regulars)
            ]
        );
        assert!(records.values().all(|u| u.roster_id != 0));
    }

    fn city_order_quantity(nation: MajorNationId, order: CityOrderId, world: &mut World) -> i16 {
        world.access(
            |nations: Res<NationEntities>, cities: Query<CityEconomyReadOnly>| {
                nations.read(nation, &cities).quantity(order)
            },
        )
    }

    fn issue_ai_item_orders(nation: MajorNationId, low_skill_shortfall: i16, world: &mut World) {
        world.access(
            |turn: Res<TurnState>,
             technology: Res<TechnologyState>,
             nations: Res<NationEntities>,
             mut cities: Query<(
                CityEconomy,
                &mut InteriorCivilianState,
                &mut NationCapacities,
                &mut TransportNeeds,
            )>| {
                let (mut city, mut minister, mut capacities, mut needs) =
                    cities.get_mut(nations.nation(nation).unwrap()).unwrap();
                interior::issue_ai_item_orders(
                    nation,
                    &turn,
                    &technology,
                    low_skill_shortfall,
                    &mut city,
                    &mut minister,
                    &mut capacities,
                    &mut needs,
                );
            },
        );
    }

    fn process_ai_orders(nation: MajorNationId, world: &mut World) -> i32 {
        world.access(
            |turn: Res<TurnState>,
             technology: Res<TechnologyState>,
             nations: Res<NationEntities>,
             mut cities: Query<(
                CityEconomy,
                &mut InteriorCivilianState,
                &mut NationCapacities,
                &mut TransportNeeds,
                &mut PendingShip,
            )>,
             mut units: UpgradableUnits| {
                let (mut city, mut minister, mut capacities, mut needs, mut ship) =
                    cities.get_mut(nations.nation(nation).unwrap()).unwrap();
                interior::process_ai_city_orders(
                    nation,
                    &turn,
                    &technology,
                    &mut city,
                    &mut minister,
                    &mut capacities,
                    &mut needs,
                    &mut ship,
                    &mut units,
                )
            },
        )
    }

    fn develop(nation: MajorNationId, world: &mut World) {
        let entity = world.resource::<NationEntities>().nation(nation).unwrap();
        world
            .run_system_once_with(advance_owned_regions, entity)
            .unwrap();
    }

    fn seed_owned_province(
        state: &mut GameSnapshot,
        nation: MajorNationId,
        province: ProvinceId,
        city_tile: TileId,
        linked: TileId,
        last_turn_tick: i16,
    ) {
        state
            .nations
            .common_mut(nation.nation())
            .unwrap()
            .owned_regions
            .0
            .push(province);
        let mut development = ResourceTable::default();
        development[ResourceKind::Fabric] = 0;
        state.map.provinces[province] = ProvinceLand {
            former_owner: Some(nation.nation()),
            region_class: Some(0),
            city_tile: Some(city_tile),
            linked_tiles: vec![linked],
            ..ProvinceLand::default()
        };
        state.provinces[province] = ProvinceRecord {
            owner: Some(nation.nation()),
            last_turn_tick,
            resource_development_by_type: development,
            ..ProvinceRecord::default()
        };
        state.map[linked].province = Some(province);
        state.map[linked].edge_resources = [Some(ResourceKind::Cotton), None];
        state.map[linked].development.surface = imperialism_model::DevelopmentLevel::new(3);
    }

    #[test]
    fn ai_textile_roll_chooses_the_commodity_and_uses_the_cotton_amount() {
        let nation = MajorNationId::new(0);
        // The first CRT draws for 11 and 42 end in 74 and 75 respectively.
        for (seed, cotton, wool, expected) in
            [(11, 4, 0, (4, 0)), (42, 4, 1, (0, 4)), (42, 0, 3, (0, 0))]
        {
            let mut state = game_state();
            let major = state.nations.major_mut(nation);
            let metrics = &mut major.economy.interior_civilian.resource_order_metrics;
            metrics[ResourceKind::Cotton] = cotton;
            metrics[ResourceKind::Wool] = wool;
            state.rng.seed_crt(seed);
            let mut expected_rng = state.rng;
            expected_rng.next_crt_rand();
            let world = &mut state.start();
            world.access(
                |mut rng: ResMut<SimulationRng>,
                 nations: Res<NationEntities>,
                 mut cities: Query<(
                    &mut ForeignTradeState,
                    &TransportNeeds,
                    &InteriorCivilianState,
                    &Stockpile,
                    &Workforce,
                )>| {
                    let (mut trade, needs, minister, stockpile, workforce) =
                        cities.get_mut(nations.nation(nation).unwrap()).unwrap();
                    interior::determine_ai_trade_bid(
                        &mut rng, &mut trade, needs, minister, stockpile, workforce,
                    );
                },
            );

            let priority = &world.nation::<ForeignTradeState>(nation).purchase_priority;
            assert_eq!(
                (
                    priority[TradeCommodity::Cotton],
                    priority[TradeCommodity::Wool]
                ),
                expected
            );
            assert_eq!(*world.resource::<SimulationRng>(), expected_rng);
        }
    }

    #[test]
    fn ai_expansion_breaks_ties_after_each_swap() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        let major = state.nations.major_mut(nation);
        let deficits = &mut major.economy.interior_civilian.production_deficit_by_slot;
        deficits[CityFacilitySlot::SteelMill] = 1;
        deficits[CityFacilitySlot::LumberMill] = 1;
        deficits[CityFacilitySlot::FurnitureFactory] = 2;
        state.rng.seed_crt(1_053_939_610);
        let world = &mut state.start();
        world.access(
            |turn: Res<TurnState>,
             mut rng: ResMut<SimulationRng>,
             technology: Res<TechnologyState>,
             nations: Res<NationEntities>,
             mut cities: Query<(
                CityEconomy,
                &mut InteriorCivilianState,
                &mut NationCapacities,
                &mut TransportNeeds,
            )>| {
                let (mut city, mut minister, mut capacities, mut needs) =
                    cities.get_mut(nations.nation(nation).unwrap()).unwrap();
                interior::choose_ai_expansion(
                    nation,
                    &turn,
                    &mut rng,
                    &technology,
                    &mut city,
                    &mut minister,
                    &mut capacities,
                    &mut needs,
                );
            },
        );
        let minister = &world.nation::<InteriorCivilianState>(nation);
        assert_eq!(
            minister.city_order_demand.expansions[ExpandableFacility::LumberMill],
            1
        );
        assert_eq!(
            world.resource_mut::<SimulationRng>().next_crt_rand(),
            22_565
        );
    }

    #[test]
    fn ai_consumes_queued_army_and_ship_requests_at_the_first_eligible_turn() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        let major = state.nations.major_mut(nation);
        major.city.stockpile[ResourceKind::Arms] = 1;
        major.city.stockpile[ResourceKind::Horses] = 1;
        major.city.stockpile[ResourceKind::Lumber] = 4;
        major.city.stockpile[ResourceKind::Fabric] = 2;
        major.economy.interior_civilian.pending_development_actions = vec![
            PendingDevelopmentAction::LandUnit {
                unit_type: MilitaryUnitKind::Hussars,
            },
            PendingDevelopmentAction::Industry {
                slot: CityFacilitySlot::from_index(ShipType::Trader.retail()).unwrap(),
            },
        ];
        let cavalry = CityOrderId::MilitaryRecruit(MilitaryRecruitmentCategory::LightCavalry);
        let trader = CityOrderId::Ship(ShipOrderSlot::MerchantEarlyPrimary);
        state.turn.economic_turn = 15;
        let world = &mut state.start();
        process_ai_orders(nation, world);
        assert_eq!(city_order_quantity(nation, cavalry, world), 0);
        assert_eq!(city_order_quantity(nation, trader, world), 0);

        world.resource_mut::<TurnState>().economic_turn = 16;
        process_ai_orders(nation, world);
        assert_eq!(city_order_quantity(nation, cavalry, world), 1);
        assert_eq!(city_order_quantity(nation, trader, world), 1);

        assert!(
            world
                .nation::<InteriorCivilianState>(nation)
                .pending_development_actions
                .is_empty()
        );
        assert_eq!(world.nation::<Stockpile>(nation)[ResourceKind::Arms], 0);
        assert_eq!(world.nation::<Stockpile>(nation)[ResourceKind::Horses], 0);
        assert_eq!(world.nation::<Treasury>(nation).0, 900);
    }

    #[test]
    fn ai_prefers_an_exact_upgrade_even_when_too_small_to_recruit() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        state.turn.economic_turn = 16;
        let world = &mut state.start();
        for kind in [MilitaryUnitKind::Regulars, MilitaryUnitKind::Skirmishers] {
            insert_land_unit(nation.nation(), kind, None, MilitaryOrderCode::Idle, world);
        }
        let mut technology = world.resource_mut::<TechnologyState>();
        let enabled = &mut technology.military_unit_ability_active_by_nation[nation];
        enabled[MilitaryUnitKind::RifleInfantry] = true;
        enabled[MilitaryUnitKind::Sharpshooters] = true;

        world.nation_mut::<Workforce>(nation).count = 6;
        world.nation_mut::<Treasury>(nation).0 = 5_000;
        world.nation_mut::<Stockpile>(nation)[ResourceKind::Arms] = 2;
        world
            .nation_mut::<InteriorCivilianState>(nation)
            .pending_development_actions = vec![PendingDevelopmentAction::LandUnit {
            unit_type: MilitaryUnitKind::Sharpshooters,
        }];
        process_ai_orders(nation, world);
        assert!(
            unit_records(world)
                .values()
                .map(|unit| unit.unit_type)
                .eq([MilitaryUnitKind::Regulars, MilitaryUnitKind::Sharpshooters])
        );
        assert_eq!(world.nation::<Treasury>(nation).0, 2_000);
        assert_eq!(world.nation::<Stockpile>(nation)[ResourceKind::Arms], 0);
    }

    #[test]
    fn ai_preserves_orders_during_debt_and_retries_only_the_recruitment_shortfall() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        let category = MilitaryRecruitmentCategory::RegularInfantry;
        let major = state.nations.major_mut(nation);
        major.common.treasury.0 = -110_000;
        major.economy.pending_ship.0 = Some(ShipType::Trader);
        major
            .economy
            .interior_civilian
            .city_order_demand
            .military_recruitment[category] = 2;
        major.city.stockpile[ResourceKind::Arms] = 1;
        let world = &mut state.start();
        process_ai_orders(nation, world);

        assert_eq!(
            world.nation::<PendingShip>(nation).0,
            Some(ShipType::Trader)
        );
        world.nation_mut::<Treasury>(nation).0 = 2_000;
        process_ai_orders(nation, world);
        assert_eq!(
            city_order_quantity(nation, CityOrderId::MilitaryRecruit(category), world),
            1
        );

        assert_eq!(
            world
                .nation::<InteriorCivilianState>(nation)
                .city_order_demand
                .military_recruitment[category],
            1
        );
        assert_eq!(world.nation::<PendingShip>(nation).0, None);
    }

    #[test]
    fn ai_releases_reserved_arms_when_retrying_a_partial_ship_request() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        let slot = ShipOrderSlot::WarshipEarlyPrimary;
        let major = state.nations.major_mut(nation);
        major.city.stockpile[ResourceKind::Lumber] = 5;
        major.city.stockpile[ResourceKind::Fabric] = 2;
        major.city.stockpile[ResourceKind::Arms] = 2;
        major.economy.interior_civilian.city_order_demand.ships[slot] = 2;
        let world = &mut state.start();
        process_ai_orders(nation, world);
        let minister = world.nation::<InteriorCivilianState>(nation);
        assert_eq!(minister.temporarily_reserved_ship_arms, 2);
        assert_eq!(minister.city_order_demand.ships[slot], 1);
        assert_eq!(
            city_order_quantity(nation, CityOrderId::Ship(slot), world),
            0
        );

        process_ai_orders(nation, world);
        let minister = world.nation::<InteriorCivilianState>(nation);
        assert_eq!(minister.temporarily_reserved_ship_arms, 0);
        assert_eq!(minister.city_order_demand.ships[slot], 0);
        assert_eq!(
            city_order_quantity(nation, CityOrderId::Ship(slot), world),
            1
        );
    }

    #[test]
    fn ai_hardware_demand_below_zero_is_cleared_without_placing_an_order() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        state.turn.economic_turn = 3;
        let major = state.nations.major_mut(nation);
        major.city.stockpile[ResourceKind::Steel] = 20;
        let mut previous = ProductionTable::default();
        previous[CityFacilitySlot::LumberMill] = 40;
        major
            .economy
            .interior_civilian
            .previous_item_allocation_by_facility = Some(previous);

        let world = &mut state.start();
        world.access(
            |turn: Res<TurnState>,
             mut rng: ResMut<SimulationRng>,
             nations: Res<NationEntities>,
             mut cities: Query<(CityEconomy, &mut InteriorCivilianState)>| {
                let (city, mut minister) = cities.get_mut(nations.nation(nation).unwrap()).unwrap();
                interior::compute_ai_item_demands(&turn, &mut rng, &city, &mut minister);
            },
        );
        let metrics = &world
            .nation::<InteriorCivilianState>(nation)
            .resource_order_metrics;
        assert_eq!(metrics[ResourceKind::Arms], 2);
        assert_eq!(metrics[ResourceKind::Hardware], -1);
        issue_ai_item_orders(nation, 0, world);

        assert_eq!(
            world
                .nation::<InteriorCivilianState>(nation)
                .resource_order_metrics[ResourceKind::Hardware],
            0
        );
        assert_eq!(
            city_order_quantity(nation, CityOrderId::Item(ManufacturedItem::Hardware), world),
            0
        );
    }

    #[test]
    fn ai_orders_refined_fuel_only_after_oil_drilling() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        let order = CityOrderId::Item(ManufacturedItem::Fuel);
        let major = state.nations.major_mut(nation);
        major.city.stockpile[ResourceKind::Oil] = 4;
        major.city.production.production_accum[CityFacilitySlot::OilRefinery] = 2;
        major.economy.interior_civilian.resource_order_metrics[ResourceKind::Fuel] = 2;

        let world = &mut state.start();
        issue_ai_item_orders(nation, 0, world);
        assert_eq!(city_order_quantity(nation, order, world), 0);
        assert_eq!(world.nation::<Stockpile>(nation)[ResourceKind::Oil], 4);

        world
            .resource_mut::<TechnologyState>()
            .research_status_by_nation[nation][Technology::OilDrilling] =
            TechnologyResearchStatus::Researched;
        issue_ai_item_orders(nation, 0, world);
        assert_eq!(city_order_quantity(nation, order, world), 2);
        assert_eq!(world.nation::<Stockpile>(nation)[ResourceKind::Oil], 0);
        assert_eq!(world.nation::<Workforce>(nation).strength, 8);
    }

    #[test]
    fn ai_returns_only_whole_units_of_unused_power_plant_fuel() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        state.nations.major_mut(nation).city.stockpile[ResourceKind::Fuel] = 2;
        let world = &mut state.start();
        assert_eq!(
            world.access(
                |nations: Res<NationEntities>, mut cities: Query<CityEconomy>| {
                    cities
                        .get_mut(nations.nation(nation).unwrap())
                        .unwrap()
                        .set_quantity(CityOrderId::PowerPlant, 12)
                }
            ),
            Ok(())
        );
        world.nation_mut::<Workforce>(nation).strength = 8;
        world.access(
            |nations: Res<NationEntities>,
             mut cities: Query<(
                CityEconomy,
                &mut InteriorCivilianState,
                &mut NationCapacities,
                &mut TransportNeeds,
            )>| {
                let (mut city, mut minister, mut capacities, mut needs) =
                    cities.get_mut(nations.nation(nation).unwrap()).unwrap();
                interior::fill_ai_transport_capacity(
                    &mut city,
                    &mut minister,
                    &mut capacities,
                    &mut needs,
                );
            },
        );
        assert_eq!(
            city_order_quantity(nation, CityOrderId::PowerPlant, world),
            6
        );
        assert_eq!(world.nation::<Stockpile>(nation)[ResourceKind::Fuel], 1);
        assert_eq!(world.nation::<Workforce>(nation).strength, 2);
    }

    #[test]
    fn ai_transport_refreshes_and_publishes_needs_once_before_allocating() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        let major = state.nations.major_mut(nation);
        major.city.orders.population_growth.quantity = 1;
        major.city.phase.reserved_by_type[ResourceKind::Grain] = 1;
        major.city.phase.reserved_by_type[ResourceKind::Fish] = 1;
        major.city.population.predicted_need_by_resource[ResourceKind::Arms] = 6;
        major.city.phase.reserved_by_type[ResourceKind::Arms] = 2;
        major.economy.capacities.transport = 16;
        for kind in [
            ResourceKind::Grain,
            ResourceKind::Fruit,
            ResourceKind::Fish,
            ResourceKind::Livestock,
        ] {
            major.economy.needs.need_current_by_type[kind] = 5;
        }

        let world = &mut state.start();
        world.access(
            |nations: Res<NationEntities>,
             mut cities: Query<(
                CityEconomy,
                &mut InteriorCivilianState,
                &mut NationCapacities,
                &mut TransportNeeds,
                &CityPhase,
            )>| {
                let (mut city, mut minister, mut capacities, mut needs, phase) =
                    cities.get_mut(nations.nation(nation).unwrap()).unwrap();
                interior::rebalance_transport(
                    &mut city,
                    &mut minister,
                    &mut capacities,
                    &mut needs,
                    phase,
                );
            },
        );

        let cached = world
            .nation::<Workforce>(nation)
            .predicted_need_by_resource();
        assert_eq!(cached[ResourceKind::Grain], 3);
        assert_eq!(cached[ResourceKind::Fruit], 2);
        assert_eq!(cached[ResourceKind::Livestock], 1);
        assert_eq!(cached[ResourceKind::Arms], 4);
        let targets = &world.nation::<TransportNeeds>(nation).need_target_by_type;
        assert_eq!(targets[ResourceKind::Grain], 3);
        assert_eq!(targets[ResourceKind::Fruit], 2);
        assert_eq!(targets[ResourceKind::Fish], 1);
        assert_eq!(targets[ResourceKind::Livestock], 0);
        assert_eq!(
            world.nation::<NationCapacities>(nation).reserved_transport,
            6
        );
    }

    #[test]
    fn province_surface_development_includes_the_extractive_byte_contribution() {
        let mut game = game_state();
        let nation = MajorNationId::new(0);
        let province = ProvinceId::new(1);
        let tile = TileId::new(21);
        game.turn.economic_turn = 10;
        game.nations
            .major_mut(nation)
            .city
            .production
            .production_orders[CityFacilitySlot::ClothingFactory] = 4;
        seed_owned_province(&mut game, nation, province, TileId::new(50), tile, 4);
        game.map[tile].development.extractive = DevelopmentLevel::new(1);
        // A surface lookup at 0x10 reads the first iron column (zero).
        // At 0x11 that same row supplies exactly enough for one fabric.
        let world = &mut game.start();
        for (surface, cotton, fabric) in [(0, 0, 0), (1, 2, 1)] {
            world.resource_mut::<MapMgr>()[tile].development.surface =
                DevelopmentLevel::new(surface);
            assert_eq!(
                world.resource::<MapMgr>()[tile]
                    .development
                    .developed_yield(ResourceKind::Cotton),
                cotton
            );
            develop(nation, world);
            assert_eq!(
                province_records(world)[province].resource_development_by_type
                    [ResourceKind::Fabric],
                fabric
            );
        }
    }

    #[test]
    fn village_growth_respects_both_factory_and_local_supply_limits() {
        use ResourceKind::*;
        let mut game = game_state();
        let nation = MajorNationId::new(0);
        let province = ProvinceId::new(1);
        let tile = TileId::new(21);
        game.turn.economic_turn = 10;
        let orders = &mut game
            .nations
            .major_mut(nation)
            .city
            .production
            .production_orders;
        orders[CityFacilitySlot::FurnitureFactory] = 4;
        orders[CityFacilitySlot::Metalworks] = 12;
        seed_owned_province(&mut game, nation, province, TileId::new(50), tile, 4);
        game.map[tile].edge_resources = [Some(Timber), Some(Coal)];
        game.map[tile].development.extractive = DevelopmentLevel::new(1);

        // Timber provides enough for two lumber, but the factory limit is one.
        // Metalworks could take three steel, but coal provides only one.
        let world = &mut game.start();
        for _ in 0..2 {
            develop(nation, world);
        }
        let output = province_records(world)[province].resource_development_by_type;
        assert_eq!(output[Lumber], 1);
        assert_eq!(output[Steel], 1);
    }

    #[test]
    fn owned_region_development_skips_the_capital_and_leaves_last_turn_tick() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        let home = TileId::new(1);
        state.nations.majors[&nation].common.home_tile.0 = Some(home);
        state.turn.economic_turn = 10;
        state
            .nations
            .major_mut(nation)
            .city
            .production
            .production_orders[CityFacilitySlot::ClothingFactory] = 4;

        let capital = ProvinceId::new(0);
        let other = ProvinceId::new(1);
        seed_owned_province(&mut state, nation, capital, home, TileId::new(20), 0);
        seed_owned_province(
            &mut state,
            nation,
            other,
            TileId::new(50),
            TileId::new(21),
            4,
        );

        let world = &mut state.start();
        develop(nation, world);

        assert_eq!(province_records(world)[capital].last_turn_tick, 0);
        assert_eq!(
            province_records(world)[capital].resource_development_by_type[ResourceKind::Fabric],
            0
        );
        assert_eq!(province_records(world)[other].last_turn_tick, 4);
        assert_eq!(
            province_records(world)[other].resource_development_by_type[ResourceKind::Fabric],
            1
        );
        assert_eq!(
            province_records(world)[other].development_stage,
            ProvinceDevelopmentStage::Village
        );
        let village =
            world.nation::<PendingActions>(nation).0[PendingActionKind::VillageDevelopment];
        assert_eq!(village.status(), PendingActionStatus::QUEUED);
        assert_eq!(village.payload(), Some(1));
        let railyard =
            world.nation::<PendingActions>(nation).0[PendingActionKind::RailyardExpansion];
        assert_eq!(railyard.status(), PendingActionStatus::QUEUED);
        assert_eq!(railyard.payload(), None);
    }

    #[test]
    fn owned_region_development_odd_delta_advances_stage_two() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        let home = TileId::new(1);
        state.nations.majors[&nation].common.home_tile.0 = Some(home);
        state.turn.economic_turn = 20;

        let other = ProvinceId::new(1);
        seed_owned_province(
            &mut state,
            nation,
            other,
            TileId::new(50),
            TileId::new(21),
            9,
        );
        let input = &mut state.provinces[other].resource_development_by_type;
        input[ResourceKind::Fabric] = 2;
        input[ResourceKind::Lumber] = 1;
        input[ResourceKind::Steel] = 3;

        let world = &mut state.start();
        develop(nation, world);
        let output = province_records(world)[other].resource_development_by_type;
        assert_eq!(output[ResourceKind::Furniture], 0);
        assert_eq!(output[ResourceKind::Hardware], 1);

        assert_eq!(province_records(world)[other].last_turn_tick, 9);
        assert_eq!(
            province_records(world)[other].resource_development_by_type[ResourceKind::Clothing],
            1
        );
        assert_eq!(
            province_records(world)[other].development_stage,
            ProvinceDevelopmentStage::Town
        );
        let town = world.nation::<PendingActions>(nation).0[PendingActionKind::TownDevelopment];
        assert_eq!(town.status(), PendingActionStatus::QUEUED);
        assert_eq!(town.payload(), Some(1));
    }

    fn empty_zone() -> Zone {
        Zone {
            display_name: String::new(),
            status_code: None,
            target_tile: None,
            seed_owner: None,
            active_tile: None,
            primary_neighbors: Vec::new(),
            secondary_neighbors: Vec::new(),
        }
    }

    #[test]
    fn navy_growth_pending_creates_a_ship_of_the_line_and_an_admiral() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        let home = TileId::new(1);
        state.nations.majors[&nation].common.home_tile.0 = Some(home);
        state.map[home].former_owner_nation = Some(TileOwnerTag::from_nation(nation.nation()));
        state.ocean.zones = vec![
            ZoneKind::Zone(empty_zone()),
            ZoneKind::PortZone(PortZone {
                zone: empty_zone(),
                port_tile: home,
            }),
        ];
        state.nations.majors[&nation].economy.pending_actions.0
            [PendingActionKind::NavyGrowthReward]
            .queue();

        let world = &mut state.start();
        run_city_step(nation, world, units_and_rewards());

        assert_eq!(navy_record(world).ships().len(), 1);
        let navy = navy_record(world);
        let (ship_id, ship) = navy.ships().next().expect("ship was created");
        assert_eq!(ship.ship_type, ShipType::ShipOfTheLine);
        assert_eq!(ship.location, OceanZoneId::new(1));
        assert_eq!(ship.nation, nation.nation());
        assert_eq!(ship.strength, 1700);
        assert_eq!(
            world
                .nation::<OutputCounts>(nation)
                .ship_order_count_by_type[ShipType::ShipOfTheLine],
            1
        );
        assert_eq!(navy_record(world).admirals().len(), 1);
        let (_, admiral) = navy.admirals().next().expect("admiral was created");
        assert_eq!(admiral.nation, nation.nation());
        assert_eq!(admiral.ship, Some(ship_id));
        assert_eq!(
            world.resource::<PendingWorkState>().nations[nation].turn_summary,
            [
                TurnSummary {
                    turn_tick: 1,
                    unit: ProducedUnit::Warship(ShipType::ShipOfTheLine),
                    count: 1,
                },
                TurnSummary {
                    turn_tick: 1,
                    unit: ProducedUnit::Admiral,
                    count: 1,
                },
            ]
        );
    }

    #[test]
    fn navy_growth_pending_uses_the_unlocked_ironclad_hull() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        let home = TileId::new(1);
        state.nations.majors[&nation].common.home_tile.0 = Some(home);
        state.map[home].former_owner_nation = Some(TileOwnerTag::from_nation(nation.nation()));
        state.ocean.zones = vec![ZoneKind::PortZone(PortZone {
            zone: empty_zone(),
            port_tile: home,
        })];
        state.technology.navy_growth_ship_type = ShipType::Ironclad;
        state.nations.majors[&nation].economy.pending_actions.0
            [PendingActionKind::NavyGrowthReward]
            .queue();

        let world = &mut state.start();
        run_city_step(nation, world, units_and_rewards());

        assert_eq!(
            navy_record(world)
                .ships()
                .next()
                .expect("ship was created")
                .1
                .ship_type,
            ShipType::Ironclad
        );
        assert_eq!(
            world
                .nation::<OutputCounts>(nation)
                .ship_order_count_by_type[ShipType::Ironclad],
            1
        );
    }

    #[test]
    fn army_growth_pending_spawns_the_selected_general_capability() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        let home = TileId::new(1);
        let province = ProvinceId::new(0);
        state.nations.majors[&nation].common.home_tile.0 = Some(home);
        state.map[home].province = Some(province);
        state.technology.selected_capability_slots[nation][ArmyUnitCategory::Generals] =
            MilitaryUnitKind::GeneralEra2;
        state.nations.majors[&nation].economy.pending_actions.0
            [PendingActionKind::ArmyGrowthReward]
            .queue();

        let world = &mut state.start();
        run_city_step(nation, world, units_and_rewards());

        assert_eq!(unit_records(world).len(), 1);
        assert_eq!(
            unit_records(world)
                .first()
                .expect("unit was created")
                .1
                .unit_type,
            MilitaryUnitKind::GeneralEra2
        );
        assert_eq!(
            unit_records(world)
                .first()
                .expect("unit was created")
                .1
                .stationed_province,
            Some(province)
        );
    }

    #[test]
    fn naming_uses_persistent_country_counters_across_passes() {
        let state = game_state();
        let nation = MajorNationId::new(0);
        let province = ProvinceId::new(0);
        let unnamed = |world: &mut World| {
            let id = world.resource_mut::<UnitIdAllocator>().next_military();
            raise_unit(
                id,
                MilitaryUnitRecord::spawn(
                    nation.nation(),
                    MilitaryUnitKind::Regulars,
                    Some(province),
                    MilitaryOrderCode::Idle,
                ),
                world,
            );
        };

        let world = &mut state.start();
        unnamed(world);
        run_city_step(nation, world, units_and_rewards());
        let first = *unit_records(world).first().expect("first unit").0;
        assert_eq!(unit_records(world)[&first].name, "1st Regulars");
        assert_eq!(unit_records(world)[&first].roster_id, 1);
        assert_eq!(
            world.nation::<UnitNaming>(nation).unit_name_ordinal_by_type
                [MilitaryUnitKind::Regulars],
            2
        );
        assert_eq!(world.nation::<UnitNaming>(nation).unit_name_counter, 2);

        unnamed(world);
        run_city_step(nation, world, units_and_rewards());
        let second = *unit_records(world).last().expect("second unit").0;
        assert_eq!(unit_records(world)[&second].name, "2nd Regulars");
        assert_eq!(unit_records(world)[&second].roster_id, 2);
        assert_eq!(world.nation::<UnitNaming>(nation).unit_name_counter, 3);
        assert_eq!(unit_records(world)[&first].roster_id, 1);
    }
}
