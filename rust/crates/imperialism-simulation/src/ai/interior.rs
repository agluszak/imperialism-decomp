//! The interior minister supplies existing city orders and plans the next production cycle.

use crate::city_transport_phase::CitySlot;
use crate::technology::{UpgradableUnits, upgrade_military_unit, upgrade_type};
use crate::*;
use bevy_ecs::prelude::{Entity, In, Query, Res, ResMut, With};
use enum_map::Enum;
use imperialism_model::*;

const CITY_PRODUCTION_POLICY_BANDS: [[f32; 4]; 4] = [
    [-100_000_000.0, -100_000.0, -20_000.0, -10_000.0],
    [-15_000.0, -5_000.0, -5_000.0, 1_000.0],
    [0.0, 5_000.0, 10_000.0, 15_000.0],
    [10_000.0, 20_000.0, 1_000_000.0, 1_000_000_000.0],
];

const CITY_PRODUCTION_RESERVE_BY_POLICY_BAND: [i16; 4] = [0, 2, 6, 12];

#[allow(clippy::excessive_precision)]
fn select_city_production_policy_band(rng: &mut SimulationRng, treasury: f32) -> usize {
    let mut weights = [0.0_f32; 4];
    let mut total = 0.0_f32;
    for (index, [start, full_start, full_end, end]) in
        CITY_PRODUCTION_POLICY_BANDS.into_iter().enumerate()
    {
        let weight = if treasury <= start || treasury >= end {
            0.0
        } else if treasury < full_start {
            (treasury - start) / (full_start - start)
        } else if treasury <= full_end {
            1.0
        } else {
            (end - treasury) / (end - full_end)
        };
        weights[index] = weight;
        total += weight;
    }
    assert_ne!(total, 0.0, "retail city policy bands cover the treasury");
    for weight in &mut weights {
        *weight /= total;
    }

    let mut selection = (rng.next_crt_rand() & 0x3fff) as f32 * 0.000_061_035_156_25;
    for (index, weight) in weights.into_iter().enumerate() {
        if selection <= weight {
            return index;
        }
        selection -= weight;
    }
    unreachable!("normalized retail fuzzy weights select a policy band")
}

/// The minister first supplies the orders carried over from last turn.
/// Their production runs before the minister can place new orders.
pub(crate) fn rebalance_ai_transport(
    In(entity): In<Entity>,
    mut cities: Query<
        (
            CityEconomy,
            &mut InteriorCivilianState,
            &mut NationCapacities,
            &mut TransportNeeds,
            &CityPhase,
        ),
        With<AutoGreatPowerState>,
    >,
) {
    let (mut city, mut interior, mut capacities, mut needs, phase) =
        cities.get_mut(entity).expect("an AI city has a minister");
    for resource in all_resources() {
        needs.update_need_target(resource, 0, &mut capacities);
    }
    rebalance_transport(&mut city, &mut interior, &mut capacities, &mut needs, phase);
}

type MinisterOrders<'a> = (
    CityEconomy,
    &'a mut InteriorCivilianState,
    &'a mut NationCapacities,
    &'a mut TransportNeeds,
    &'a mut PendingShip,
    &'a mut ForeignTradeState,
);

/// TCityInteriorMinister::FillOrders after TCity::EndCityPhase. Order limits
/// change as each row reserves stock, transport, labor and cash.
pub(crate) fn plan_ai_orders(
    mut slot: ResMut<CitySlot>,
    turn: Res<TurnState>,
    technology: Res<TechnologyState>,
    mut rng: ResMut<SimulationRng>,
    mut cities: Query<MinisterOrders, With<AutoGreatPowerState>>,
    mut units: UpgradableUnits,
) {
    let (mut city, interior, capacities, needs, mut pending_ship, mut trade) = cities
        .get_mut(slot.entity)
        .expect("an AI city has a minister");
    let nation = slot.nation;
    let interior = interior.into_inner();
    let capacities = capacities.into_inner();
    let needs = needs.into_inner();
    clear_ai_city_orders(&mut city);
    slot.army_arms += process_ai_city_orders(
        nation,
        &turn,
        &technology,
        &mut city,
        interior,
        capacities,
        needs,
        &mut pending_ship,
        &mut units,
    );
    let (temporary_lumber, low_skill_shortfall) =
        rebalance_ai_labor(&mut city, interior, capacities, needs);
    choose_ai_expansion(
        nation,
        &turn,
        &mut rng,
        &technology,
        &mut city,
        interior,
        capacities,
        needs,
    );
    compute_ai_item_demands(&turn, &mut rng, &city, interior);
    if temporary_lumber != 0 {
        city.stockpile
            .wrapping_add(ResourceKind::Lumber, temporary_lumber);
    }
    issue_ai_item_orders(
        nation,
        &turn,
        &technology,
        low_skill_shortfall,
        &mut city,
        interior,
        capacities,
        needs,
    );
    fill_ai_transport_capacity(&mut city, interior, capacities, needs);
    rebuild_ai_allocation_average(interior, &city.orders);
    determine_ai_trade_bid(
        &mut rng,
        &mut trade,
        needs,
        interior,
        &city.stockpile,
        &city.workforce,
    );
}

pub(crate) fn rebalance_transport(
    city: &mut CityEconomyItem<'_, '_>,
    interior: &mut InteriorCivilianState,
    capacities: &mut NationCapacities,
    needs: &mut TransportNeeds,
    phase: &CityPhase,
) {
    city.workforce.refresh_unreserved_needs(&city.orders, phase);

    let mut unfilled = 0_i16;
    for resource in [ResourceKind::Grain, ResourceKind::Fruit] {
        let requested = city.workforce.predicted_need(resource);
        let allocated = SupplyPolicy::Production
            .allocate(resource, requested, city, interior, capacities, needs);
        unfilled += requested - allocated;
    }

    let animal_need = city.workforce.predicted_need(ResourceKind::Livestock);
    let fish = SupplyPolicy::Transport.allocate(
        ResourceKind::Fish,
        animal_need,
        city,
        interior,
        capacities,
        needs,
    );
    if fish < animal_need {
        let livestock = SupplyPolicy::Production.allocate(
            ResourceKind::Livestock,
            animal_need,
            city,
            interior,
            capacities,
            needs,
        );
        unfilled += animal_need - fish - livestock;
    }

    for resource in [
        ResourceKind::Grain,
        ResourceKind::Fruit,
        ResourceKind::Livestock,
        ResourceKind::Fish,
    ] {
        if unfilled == 0 {
            break;
        }
        unfilled -= SupplyPolicy::Supplement
            .allocate(resource, unfilled, city, interior, capacities, needs);
    }

    let gold = needs.need_current_by_type[ResourceKind::Gold];
    SupplyPolicy::Transport.allocate(ResourceKind::Gold, gold, city, interior, capacities, needs);
    for resource in ResourceKind::CITY_PRODUCTION {
        let requested =
            city.workforce.predicted_need(resource) + needs.need_current_by_type[resource];
        SupplyPolicy::Transport.allocate(resource, requested, city, interior, capacities, needs);
    }
}

/// What to do when stock or transport runs short.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SupplyPolicy {
    /// Count city stock, ask for more wagons, and record any unmet demand.
    Production,
    /// Count city stock and ask for more wagons, without recording a shortfall.
    Transport,
    /// Supplement existing supplies directly from the map.
    Supplement,
    /// Fill unused wagons without requesting more.
    SpareCapacity,
}

impl SupplyPolicy {
    fn allocate(
        self,
        resource: ResourceKind,
        requested: i16,
        city: &mut CityEconomyItem<'_, '_>,
        interior: &mut InteriorCivilianState,
        capacities: &mut NationCapacities,
        needs: &mut TransportNeeds,
    ) -> i16 {
        let mut remaining = requested;
        if matches!(self, Self::Production | Self::Transport) {
            if city.stockpile[resource] >= requested {
                return requested;
            }
            remaining = requested - city.stockpile[resource];
        }

        let available_capacity = capacities.transport - capacities.reserved_transport;
        let current_target = needs.need_target_by_type[resource];
        let available_supply =
            (needs.need_current_by_type[resource] - current_target).min(remaining);
        let amount = available_supply.min(available_capacity);
        let unavailable_supply = available_supply - amount;
        let value = if available_supply > available_capacity {
            if self != Self::SpareCapacity {
                interior.city_order_demand.transport_capacity += unavailable_supply;
            }
            resource.precious_metal_value()
        } else {
            // With enough wagons retail pays the gems price for gold and
            // puts gems themselves into the stockpile.
            (resource == ResourceKind::Gold).then_some(ResourceKind::GEMS_VALUE)
        };
        needs.update_need_target(resource, current_target + amount, capacities);
        if let Some(value) = value {
            city.treasury.0 += i32::from(amount) * value;
        } else {
            city.stockpile.wrapping_add(resource, amount);
        }
        remaining -= amount;

        if remaining != 0 && self == Self::Production {
            let shortfall = remaining - unavailable_supply;
            if shortfall > 0 {
                interior.resource_order_metrics[resource] += shortfall;
            }
        }
        requested - remaining
    }
}

fn clear_ai_city_orders(city: &mut CityEconomyItem<'_, '_>) {
    let _ = city.set_quantity(CityOrderId::FoodProcessing, 0);
    for output in ManufacturedItem::ALL {
        let _ = city.set_quantity(CityOrderId::Item(output), 0);
    }
    for level in (0..enum_map::enum_len::<TrainingLevel>()).map(TrainingLevel::from_usize) {
        let _ = city.set_quantity(CityOrderId::Training(level), 0);
    }
    for category in (0..enum_map::enum_len::<MilitaryRecruitmentCategory>())
        .map(MilitaryRecruitmentCategory::from_usize)
    {
        let _ = city.set_quantity(CityOrderId::MilitaryRecruit(category), 0);
    }
    for kind in (0..CivilianUnitKind::LENGTH).map(CivilianUnitKind::from_usize) {
        let _ = city.set_quantity(CityOrderId::CivilianRecruit(kind), 0);
    }
    for slot in (0..enum_map::enum_len::<ShipOrderSlot>()).map(ShipOrderSlot::from_usize) {
        let _ = city.set_quantity(CityOrderId::Ship(slot), 0);
    }
    let _ = city.set_quantity(CityOrderId::TransportCapacity, 0);
    let _ = city.set_quantity(CityOrderId::PowerPlant, 0);
    for facility in ExpandableFacility::ALL {
        let _ = city.set_quantity(CityOrderId::Expansion(facility), 0);
    }
    let _ = city.set_quantity(CityOrderId::PopulationGrowth, 0);
}

/// Return the change in arms already in service. Recruitment orders only
/// contribute to the growth calculation when their recruits arrive.
pub(crate) fn process_ai_city_orders(
    nation: MajorNationId,
    turn: &TurnState,
    technology: &TechnologyState,
    city: &mut CityEconomyItem<'_, '_>,
    interior: &mut InteriorCivilianState,
    capacities: &mut NationCapacities,
    needs: &mut TransportNeeds,
    pending_ship: &mut PendingShip,
    units: &mut UpgradableUnits,
) -> i32 {
    let recruitment_allowed = city.workforce.count >= 7;
    if !recruitment_allowed {
        let demand = &mut interior.city_order_demand.population_growth;
        if *demand == 0 {
            *demand = 2;
        }
    }

    let treasury_threshold = if turn.scenario_map.is_none() {
        [-20_000, -40_000, -60_000, -80_000, -100_000][usize::from(turn.difficulty.retail())]
    } else {
        -80_000
    };
    if city.treasury.0 < treasury_threshold {
        return 0;
    }

    if recruitment_allowed {
        process_ai_civilian_recruitment(city, interior, capacities, needs);
    }
    let reserved_arms = std::mem::take(&mut interior.temporarily_reserved_ship_arms);
    city.stockpile
        .wrapping_add(ResourceKind::Arms, reserved_arms);

    if turn.economic_turn == 0 {
        pending_ship.0 = Some(ShipType::Indiaman);
    }
    if let Some(ship_type) = pending_ship.0
        && let Some(slot) = (0..enum_map::enum_len::<ShipOrderSlot>())
            .map(ShipOrderSlot::from_usize)
            .find(|&slot| city.orders.ships[slot].ship_type == ship_type)
    {
        interior.city_order_demand.ships[slot] = 1;
        pending_ship.0 = None;
    }

    // ProcessCityOrders drains one-shot development requests from year five.
    let arms_delta = if turn.economic_turn / 4 > 3 {
        process_ai_development_requests(
            nation,
            recruitment_allowed,
            technology,
            city,
            interior,
            capacities,
            needs,
            units,
        )
    } else {
        0
    };

    for slot in (0..enum_map::enum_len::<ShipOrderSlot>()).map(ShipOrderSlot::from_usize) {
        let requested = interior.city_order_demand.ships[slot];
        if requested == 0 {
            continue;
        }
        let accepted = issue_ai_ship_order(slot, requested, city, interior, capacities, needs);
        interior.city_order_demand.ships[slot] -= accepted;
    }
    if recruitment_allowed {
        for category in (0..enum_map::enum_len::<MilitaryRecruitmentCategory>())
            .map(MilitaryRecruitmentCategory::from_usize)
        {
            let requested = interior.city_order_demand.military_recruitment[category];
            if requested > 0 {
                let accepted =
                    issue_ai_military_order(category, requested, city, interior, capacities, needs);
                interior.city_order_demand.military_recruitment[category] -= accepted;
            }
        }
    }
    arms_delta
}

fn process_ai_development_requests(
    nation: MajorNationId,
    recruitment_allowed: bool,
    technology: &TechnologyState,
    city: &mut CityEconomyItem<'_, '_>,
    interior: &mut InteriorCivilianState,
    capacities: &mut NationCapacities,
    needs: &mut TransportNeeds,
    units: &mut UpgradableUnits,
) -> i32 {
    let mut arms_delta = 0;
    let requests = std::mem::take(&mut interior.pending_development_actions);
    for request in requests {
        match request {
            PendingDevelopmentAction::LandUnit { unit_type } => {
                if let Some(delta) = attempt_ai_unit_upgrade(
                    nation, unit_type, technology, city, interior, capacities, needs, units,
                ) {
                    arms_delta += delta;
                    continue;
                }
                if !recruitment_allowed {
                    continue;
                }
                let row = city
                    .orders
                    .military_recruitment
                    .iter()
                    .find_map(|(category, order)| {
                        (order.unit_kind == unit_type).then_some(category)
                    });
                if let Some(category) = row {
                    issue_ai_military_order(category, 1, city, interior, capacities, needs);
                    interior.city_order_demand.military_recruitment[category] = 0;
                }
            }
            PendingDevelopmentAction::Industry { slot } => {
                // IndustryOrder queues the ship type in the industry capability slot.
                let row = city.orders.ships.iter().find_map(|(row, order)| {
                    (order.ship_type.retail() == slot.retail()).then_some(row)
                });
                if let Some(row) = row {
                    issue_ai_ship_order(row, 1, city, interior, capacities, needs);
                    interior.city_order_demand.ships[row] = 0;
                }
            }
        }
    }
    arms_delta
}

/// An upgrade can succeed without changing the amount of arms in service.
fn attempt_ai_unit_upgrade(
    nation: MajorNationId,
    requested: MilitaryUnitKind,
    technology: &TechnologyState,
    city: &mut CityEconomyItem<'_, '_>,
    interior: &mut InteriorCivilianState,
    capacities: &mut NationCapacities,
    needs: &mut TransportNeeds,
    units: &mut UpgradableUnits,
) -> Option<i32> {
    use imperialism_model::AI_CLASS;
    // An exact successor takes precedence over every fallback. Within
    // either group retail takes the first unit in the nation's roster.
    let (_, _, unit, candidate) = units
        .iter()
        .filter(|(_, _, owner, _)| owner.0 == nation.nation())
        .filter_map(|(unit, &seniority, _, &kind)| {
            let upgrade = upgrade_type(nation, kind, technology)?;
            let exact = upgrade == requested;
            let fallback = AI_CLASS[requested] != TacticalCombatClass::Support
                && !kind.is_militia_category()
                && AI_CLASS[kind] == AI_CLASS[requested];
            (exact || fallback).then_some((!exact, seniority, unit, upgrade))
        })
        .min_by_key(|&(fallback, seniority, ..)| (fallback, seniority))?;
    let (.., mut kind) = units.get_mut(unit).expect("the unit was just listed");
    let before = kind.arms_required();
    if upgrade_military_unit(
        nation,
        &mut kind,
        technology,
        &mut city.treasury,
        city.eligible,
        city.credit,
        &mut city.stockpile,
    ) {
        return Some(kind.arms_required() - before);
    }
    let (arms, _, fuel) = crate::technology::upgrade_resource_costs(candidate);
    for (resource, amount) in [(ResourceKind::Arms, arms), (ResourceKind::Fuel, fuel)] {
        SupplyPolicy::Production.allocate(resource, amount, city, interior, capacities, needs);
    }
    None
}

fn issue_ai_ship_order(
    slot: ShipOrderSlot,
    requested: i16,
    city: &mut CityEconomyItem<'_, '_>,
    interior: &mut InteriorCivilianState,
    capacities: &mut NationCapacities,
    needs: &mut TransportNeeds,
) -> i16 {
    let ship_type = city.orders.ships[slot].ship_type;
    let costs = ship_order_costs(ship_type);
    // UpdateProductionMetrics requests materials in resource order, which
    // determines what is transported if the wagons fill up.
    let mut materials = costs.iter();
    materials.sort_unstable_by_key(|(resource, _)| resource.retail());
    for (resource, amount) in materials {
        if amount != 0 {
            SupplyPolicy::Production.allocate(
                resource,
                amount * requested,
                city,
                interior,
                capacities,
                needs,
            );
        }
    }
    let accepted = requested.min(city.limit(CityOrderId::Ship(slot)).maximum);
    if accepted < requested {
        let reserved = costs.arms.min(city.stockpile[ResourceKind::Arms]);
        city.stockpile.wrapping_add(ResourceKind::Arms, -reserved);
        interior.temporarily_reserved_ship_arms += reserved;
    }
    // Reserving arms can invalidate the earlier limit. Retail still deducts
    // the capped quantity from demand if the shipyard rejects the order.
    let _ = city.set_quantity(CityOrderId::Ship(slot), accepted);
    accepted
}

fn process_ai_civilian_recruitment(
    city: &mut CityEconomyItem<'_, '_>,
    interior: &mut InteriorCivilianState,
    capacities: &mut NationCapacities,
    needs: &mut TransportNeeds,
) {
    if let Some(kind) = interior.pending_recruitment.take() {
        issue_ai_recruitment(
            CityOrderId::CivilianRecruit(kind),
            civilian_recruitment_spec(kind),
            1,
            city,
            interior,
            capacities,
            needs,
        );
    }
    for kind in (0..CivilianUnitKind::LENGTH).map(CivilianUnitKind::from_usize) {
        let requested = interior.city_order_demand.civilian_recruitment[kind];
        if requested == 0 {
            continue;
        }
        let accepted = issue_ai_recruitment(
            CityOrderId::CivilianRecruit(kind),
            civilian_recruitment_spec(kind),
            requested,
            city,
            interior,
            capacities,
            needs,
        );
        interior.city_order_demand.civilian_recruitment[kind] -= accepted;
    }
}

fn issue_ai_military_order(
    category: MilitaryRecruitmentCategory,
    requested: i16,
    city: &mut CityEconomyItem<'_, '_>,
    interior: &mut InteriorCivilianState,
    capacities: &mut NationCapacities,
    needs: &mut TransportNeeds,
) -> i16 {
    let kind = city.orders.military_recruitment[category].unit_kind;
    let spec = military_recruitment_spec(kind).expect("armory slot has a recruitment recipe");
    issue_ai_recruitment(
        CityOrderId::MilitaryRecruit(category),
        spec,
        requested,
        city,
        interior,
        capacities,
        needs,
    )
}

fn issue_ai_recruitment(
    order: CityOrderId,
    spec: RecruitmentOrderSpec,
    requested: i16,
    city: &mut CityEconomyItem<'_, '_>,
    interior: &mut InteriorCivilianState,
    capacities: &mut NationCapacities,
    needs: &mut TransportNeeds,
) -> i16 {
    // Order sheets are processed in resource order. Horses and fuel precede arms.
    for cost in spec.secondary.into_iter().chain([spec.primary]) {
        SupplyPolicy::Production.allocate(
            cost.resource,
            cost.per_unit() * requested,
            city,
            interior,
            capacities,
            needs,
        );
    }

    let workers = city.workforce.baseline_labor;
    let demand = &mut interior.city_order_demand;
    let (available, shortfall) = match spec.workforce {
        SkillBand::Low => (workers.low, &mut demand.population_growth),
        SkillBand::Medium => (workers.medium, &mut demand.training[TrainingLevel::Medium]),
        SkillBand::High => (workers.high, &mut demand.training[TrainingLevel::High]),
    };
    if requested > available {
        *shortfall = requested - available;
    }
    place_order(city, order, requested)
}

/// Place as many as the remaining budget and materials permit.
fn place_order(city: &mut CityEconomyItem<'_, '_>, order: CityOrderId, requested: i16) -> i16 {
    let accepted = requested.min(city.limit(order).maximum);
    city.set_quantity(order, accepted)
        .expect("the order fits its current limit");
    accepted
}

fn rebalance_ai_labor(
    city: &mut CityEconomyItem<'_, '_>,
    interior: &mut InteriorCivilianState,
    capacities: &mut NationCapacities,
    needs: &mut TransportNeeds,
) -> (i16, i16) {
    let average = interior.average_development_order_allocation;
    let target = average as i16 + 2;
    let baseline = city.workforce.baseline_labor;
    let capacity = city.production.production_accum[CityFacilitySlot::RegionalPopulation];

    let saved_medium = interior.city_order_demand.training[TrainingLevel::Medium];
    let saved_high = interior.city_order_demand.training[TrainingLevel::High];
    interior.city_order_demand.training[TrainingLevel::Medium] = 0;
    interior.city_order_demand.training[TrainingLevel::High] = 0;
    let mut available_support = capacity;
    if interior.deferred_labor_shortfall == 0 {
        if baseline.low < target {
            let growth = (target - baseline.low).min(available_support);
            interior.city_order_demand.population_growth = growth;
            available_support -= growth;
        }
        if baseline.medium < target {
            interior.city_order_demand.training[TrainingLevel::Medium] =
                (target - baseline.medium).min(available_support);
        }
    } else {
        let mut low = baseline.low;
        let mut medium = baseline.medium;
        while available_support > 0 {
            if low - saved_medium > target {
                interior.city_order_demand.training[TrainingLevel::Medium] += 1;
                low -= 1;
            } else if medium - saved_high > target {
                interior.city_order_demand.training[TrainingLevel::High] += 1;
                medium -= 1;
            } else {
                interior.city_order_demand.population_growth += 1;
            }
            available_support -= 1;
        }
        interior.deferred_labor_shortfall = 0;
    }
    interior.city_order_demand.training[TrainingLevel::Medium] += saved_medium;
    interior.city_order_demand.training[TrainingLevel::High] += saved_high;

    for level in (0..enum_map::enum_len::<TrainingLevel>()).map(TrainingLevel::from_usize) {
        let requested = interior.city_order_demand.training[level];
        let paper = match level {
            TrainingLevel::Medium => requested,
            TrainingLevel::High => requested * 2,
        };
        SupplyPolicy::Production.allocate(
            ResourceKind::Paper,
            paper,
            city,
            interior,
            capacities,
            needs,
        );
        place_order(city, CityOrderId::Training(level), requested);
        interior.city_order_demand.training[level] = 0;
    }
    let requested = interior.city_order_demand.population_growth;
    for resource in [
        ResourceKind::Food,
        ResourceKind::Clothing,
        ResourceKind::Furniture,
    ] {
        SupplyPolicy::Production.allocate(resource, requested, city, interior, capacities, needs);
    }
    let accepted = place_order(city, CityOrderId::PopulationGrowth, requested);
    interior.city_order_demand.population_growth = requested - accepted;

    let clothing = city.stockpile[ResourceKind::Clothing].min(2);
    let furniture = city.stockpile[ResourceKind::Furniture].min(2);
    city.stockpile
        .wrapping_add(ResourceKind::Clothing, -clothing);
    city.production.consumed_production_input_by_type[ResourceKind::Clothing] = clothing;
    city.stockpile
        .wrapping_add(ResourceKind::Furniture, -furniture);
    city.production.consumed_production_input_by_type[ResourceKind::Furniture] = furniture;
    if furniture == 0 && city.stockpile[ResourceKind::Lumber] > 1 {
        city.stockpile.wrapping_add(ResourceKind::Lumber, -2);
        interior.temporary_furniture_substitute_lumber = 2;
    }
    let temporary_lumber = interior.temporary_furniture_substitute_lumber;
    (temporary_lumber, requested - accepted)
}

pub(crate) fn choose_ai_expansion(
    nation: MajorNationId,
    turn: &TurnState,
    rng: &mut SimulationRng,
    technology: &TechnologyState,
    city: &mut CityEconomyItem<'_, '_>,
    interior: &mut InteriorCivilianState,
    capacities: &mut NationCapacities,
    needs: &mut TransportNeeds,
) {
    let mut priority = ExpandableFacility::ALL;
    let oil = technology.researched(nation, Technology::OilDrilling);
    let deficits = &mut interior.production_deficit_by_slot;
    if !oil {
        deficits[CityFacilitySlot::OilRefinery] = -1;
    }
    // Each swap changes the later ties and thus the number of CRT draws.
    for destination in 0..priority.len() {
        for candidate in destination + 1..priority.len() {
            let candidate_score = deficits[priority[candidate].slot()];
            let best_score = deficits[priority[destination].slot()];
            if candidate_score > best_score
                || (candidate_score == best_score && rng.next_crt_rand() & 1 != 0)
            {
                priority.swap(destination, candidate);
            }
        }
    }

    let best_facility = priority[0];
    let selected = if deficits[best_facility.slot()] == 0 && turn.economic_turn & 1 != 0 {
        let choice = rng.next_crt_rand() % if oil { 4 } else { 3 };
        let selected = if choice == 3 {
            ExpandableFacility::OilRefinery
        } else {
            let left = ExpandableFacility::ALL[choice as usize];
            let right = ExpandableFacility::ALL[choice as usize + 1];
            let left_level = city.production.production_orders[left.slot()];
            let right_level = city.production.production_orders[right.slot()];
            let ratio = left_level as f32 / right_level as f32;
            // VC5's x87 comparison selects the left member when 0/0 is unordered.
            if (left_level == 0 && right_level == 0) || ratio <= 2.0 {
                left
            } else {
                right
            }
        };
        interior
            .previous_item_allocation_by_facility
            .as_ref()
            .is_none_or(|allocation| {
                allocation[selected.slot()] + 2
                    >= city.production.production_orders[selected.slot()]
            })
            .then_some(selected)
    } else {
        let mut selected = best_facility;
        let index = selected as usize;
        if index & 1 != 0
            && city.production.production_orders[selected.slot()]
                >= city.production.production_orders[ExpandableFacility::ALL[index - 1].slot()]
        {
            selected = ExpandableFacility::ALL[index - 1];
        }
        Some(selected)
    };
    if let Some(selected) = selected {
        interior.city_order_demand.expansions[selected] = 1;
    }

    for facility in ExpandableFacility::ALL {
        let requested = interior.city_order_demand.expansions[facility];
        if requested == 0 {
            continue;
        }
        let (primary, secondary) = EXPANSION_INPUTS;
        for resource in [primary, secondary] {
            SupplyPolicy::Production
                .allocate(resource, requested, city, interior, capacities, needs);
        }
        let accepted = place_order(city, CityOrderId::Expansion(facility), requested);

        interior.city_order_demand.expansions[facility] -= accepted;
        if interior.city_order_demand.expansions[facility] < 2 {
            interior.production_deficit_by_slot[facility.slot()] = 0;
        }
    }
}

pub(crate) fn compute_ai_item_demands(
    turn: &TurnState,
    rng: &mut SimulationRng,
    city: &CityEconomyItem<'_, '_>,
    interior: &mut InteriorCivilianState,
) {
    let capacity = &city.production.production_orders;
    let metrics = &mut interior.resource_order_metrics;
    metrics[ResourceKind::Lumber] = capacity[CityFacilitySlot::LumberMill] + 1;
    metrics[ResourceKind::Fabric] = capacity[CityFacilitySlot::TextileMill] + 1;
    metrics[ResourceKind::Steel] = capacity[CityFacilitySlot::SteelMill] + 1;
    if city.stockpile[ResourceKind::Paper] < 3 && metrics[ResourceKind::Paper] == 0 {
        metrics[ResourceKind::Paper] = 1;
    }
    if turn.economic_turn <= 2 {
        return;
    }

    let policy_band = select_city_production_policy_band(rng, city.treasury.0 as f32);
    let reserve = CITY_PRODUCTION_RESERVE_BY_POLICY_BAND[policy_band];

    let furniture = ((city.stockpile[ResourceKind::Lumber] - reserve) / 2)
        .min(city.production.production_orders[CityFacilitySlot::FurnitureFactory] + 1);
    let clothing = ((city.stockpile[ResourceKind::Fabric] - reserve) / 2)
        .min(city.production.production_orders[CityFacilitySlot::ClothingFactory] + 1);
    let metal = ((city.stockpile[ResourceKind::Steel] - reserve) / 2)
        .min(city.production.production_orders[CityFacilitySlot::Metalworks] + 1);
    if furniture > 0 {
        metrics[ResourceKind::Furniture] = furniture;
    }
    if clothing > 0 {
        metrics[ResourceKind::Clothing] = clothing;
    }
    if metal > 0 {
        if metrics[ResourceKind::Arms] != 0 {
            metrics[ResourceKind::Arms] = metal;
            return;
        }
        let average = interior
            .previous_item_allocation_by_facility
            .as_ref()
            .map_or(0, average_allocation);
        metrics[ResourceKind::Arms] = average;
        metrics[ResourceKind::Hardware] = metal - average;
    }
}

pub(crate) fn issue_ai_item_orders(
    nation: MajorNationId,
    turn: &TurnState,
    technology: &TechnologyState,
    low_skill_shortfall: i16,
    city: &mut CityEconomyItem<'_, '_>,
    interior: &mut InteriorCivilianState,
    capacities: &mut NationCapacities,
    needs: &mut TransportNeeds,
) {
    use ManufacturedItem::{
        Arms, Clothing, Fabric, Fuel, Furniture, Hardware, Lumber, Paper, Steel,
    };
    let oil = technology.researched(nation, Technology::OilDrilling);
    let finishing_order = match turn.economic_turn % 3 {
        0 => [Arms, Hardware, Clothing, Furniture],
        1 => [Clothing, Furniture, Arms, Hardware],
        _ => [Furniture, Clothing, Arms, Hardware],
    };
    for output in finishing_order {
        issue_ai_item_order(output, oil, city, interior, capacities, needs);
    }
    if oil {
        issue_ai_item_order(Fuel, oil, city, interior, capacities, needs);
    }
    let support_ready =
        low_skill_shortfall > 0 && interior.resource_order_metrics[ResourceKind::Clothing] > 0;
    issue_ai_food_order(city, interior);
    if support_ready {
        issue_ai_item_order(Fabric, oil, city, interior, capacities, needs);
    }
    issue_ai_item_order(Paper, oil, city, interior, capacities, needs);
    // Compare stocks only once paper has consumed its inputs.
    let materials = if city.stockpile[ResourceKind::Lumber] < city.stockpile[ResourceKind::Steel] {
        [Lumber, Steel]
    } else {
        [Steel, Lumber]
    };
    for output in materials {
        issue_ai_item_order(output, oil, city, interior, capacities, needs);
    }
    if !support_ready {
        issue_ai_item_order(Fabric, oil, city, interior, capacities, needs);
    }
}

fn issue_ai_food_order(city: &mut CityEconomyItem<'_, '_>, interior: &mut InteriorCivilianState) {
    let requested = interior.resource_order_metrics[ResourceKind::Food];
    let accepted = place_order(city, CityOrderId::FoodProcessing, requested);
    let metric = &mut interior.resource_order_metrics[ResourceKind::Food];
    *metric = (*metric - accepted).max(0);
}

fn issue_ai_item_order(
    output: ManufacturedItem,
    oil: bool,
    city: &mut CityEconomyItem<'_, '_>,
    interior: &mut InteriorCivilianState,
    capacities: &mut NationCapacities,
    needs: &mut TransportNeeds,
) {
    let resource = output.resource();
    let mut requested = interior.resource_order_metrics[resource];
    let facility = output.facility();
    let production_limit = city.production.production_orders[facility] * 2 + 2;
    requested = requested.min(production_limit);
    interior.resource_order_metrics[resource] = requested;

    let target_labor = requested * 2;
    let available_labor =
        raise_ai_power_plant_order_to_reach_labor_target(target_labor, oil, city, interior);
    let labor_shortfall = target_labor.saturating_sub(available_labor);
    if available_labor < target_labor {
        requested = available_labor / 2;
    }

    match output.inputs() {
        ItemInputs::Double(primary) => {
            SupplyPolicy::Production.allocate(
                primary,
                requested * 2,
                city,
                interior,
                capacities,
                needs,
            );
        }
        ItemInputs::Both(primary, secondary) => {
            for resource in [primary, secondary] {
                SupplyPolicy::Production
                    .allocate(resource, requested, city, interior, capacities, needs);
            }
        }
        ItemInputs::Either(_, _) => {
            let material_need = requested * 2;
            SupplyPolicy::Production.allocate(
                ResourceKind::Cotton,
                material_need,
                city,
                interior,
                capacities,
                needs,
            );
            let stock = city.stockpile[ResourceKind::Cotton] + city.stockpile[ResourceKind::Wool];
            if stock < material_need {
                SupplyPolicy::Production.allocate(
                    ResourceKind::Wool,
                    material_need - stock,
                    city,
                    interior,
                    capacities,
                    needs,
                );
            }
        }
    }

    let limit = city.limit(CityOrderId::Item(output));
    let accepted = requested.min(limit.maximum);
    if accepted < requested && limit.constraint == ProductionConstraint::Capacity {
        interior.production_deficit_by_slot[facility] += requested - accepted;
    }
    if accepted == requested && labor_shortfall > 0 {
        interior.deferred_labor_shortfall += labor_shortfall;
    }
    // The previous arms allocation can exceed this season's metal output.
    // TItemOrder rejects negative quantities, but the minister still clears the metric.
    if accepted >= 0 {
        assert_eq!(
            city.set_quantity(CityOrderId::Item(output), accepted),
            Ok(())
        );
    }
    let metric = &mut interior.resource_order_metrics[resource];
    *metric = (*metric - accepted).max(0);
}

fn raise_ai_power_plant_order_to_reach_labor_target(
    target_labor: i16,
    oil: bool,
    city: &mut CityEconomyItem<'_, '_>,
    interior: &mut InteriorCivilianState,
) -> i16 {
    let current_labor = city.workforce.strength;
    if current_labor >= target_labor {
        return target_labor;
    }
    if !oil {
        return current_labor;
    }

    let order = CityOrderId::PowerPlant;
    let current_quantity = city.quantity(order);
    let maximum_quantity = city.limit(order).maximum;
    let mut increment = ((target_labor - current_labor) / 6 + 1) * 6;
    if maximum_quantity < current_quantity + increment {
        interior.resource_order_metrics[ResourceKind::Fuel] +=
            current_quantity - maximum_quantity + increment;
        increment = maximum_quantity - current_quantity;
    }
    assert_eq!(
        city.set_quantity(order, current_quantity + increment),
        Ok(())
    );
    city.workforce.strength.min(target_labor)
}

pub(crate) fn fill_ai_transport_capacity(
    city: &mut CityEconomyItem<'_, '_>,
    interior: &mut InteriorCivilianState,
    capacities: &mut NationCapacities,
    needs: &mut TransportNeeds,
) {
    let horses = city.stockpile[ResourceKind::Horses];
    if horses < 5 {
        SupplyPolicy::SpareCapacity.allocate(
            ResourceKind::Horses,
            5 - horses,
            city,
            interior,
            capacities,
            needs,
        );
    }

    let mut remaining = capacities.transport - capacities.reserved_transport;
    let mut previous = -1_i16;
    while remaining > 0 && previous != remaining {
        previous = remaining;
        for resource in all_resources() {
            remaining -= SupplyPolicy::SpareCapacity
                .allocate(resource, 1, city, interior, capacities, needs);
        }
    }

    // FillRemainingCapacity returns unused power in whole units of fuel.
    let spare_fuel = city.workforce.strength.min(city.production.power_available) / 6;
    if spare_fuel > 0 {
        let order = CityOrderId::PowerPlant;
        let quantity = city.quantity(order) - spare_fuel * 6;
        let _ = city.set_quantity(order, quantity);
    }
}

fn rebuild_ai_allocation_average(interior: &mut InteriorCivilianState, orders: &CityOrders) {
    let mut allocation = ProductionTable::<i16>::default();
    for output in ManufacturedItem::ALL {
        let order = &orders.items[output];
        allocation[output.facility()] += order.progress.quantity;
    }
    interior.average_development_order_allocation = i32::from(average_allocation(&allocation));
    interior.previous_item_allocation_by_facility = Some(allocation);
}

fn average_allocation(allocation: &ProductionTable<i16>) -> i16 {
    (0..CityFacilitySlot::COUNT)
        .map(CityFacilitySlot::from_usize)
        .map(|slot| allocation[slot])
        .fold(0_i16, i16::wrapping_add)
        / 20
}

pub(crate) fn determine_ai_trade_bid(
    rng: &mut SimulationRng,
    foreign_trade: &mut ForeignTradeState,
    needs: &TransportNeeds,
    interior: &InteriorCivilianState,
    stockpile: &Stockpile,
    workforce: &Workforce,
) {
    let metrics = &interior.resource_order_metrics;
    let priority = &mut foreign_trade.purchase_priority;
    let cotton = metrics[ResourceKind::Cotton];
    if cotton != 0 || metrics[ResourceKind::Wool] != 0 {
        // Both choices use the cotton metric, even when only wool triggered the roll.
        let commodity = if rng.next_crt_rand() % 100 >= 75 {
            TradeCommodity::Wool
        } else {
            TradeCommodity::Cotton
        };
        priority[commodity] = priority[commodity].wrapping_add(cotton);
    }
    for resource in ResourceKind::INDUSTRIAL_RAW {
        let delta = metrics[resource];
        if delta != 0 {
            let commodity = TradeCommodity::from_resource(resource)
                .expect("industrial raw resource has a trade row");
            priority[commodity] = priority[commodity].wrapping_add(delta);
        }
    }

    let food = workforce.forecast_food_from(&needs.need_target_by_type, stockpile);
    let bid = if food.substitution_count != 0 || food.starvation_count != 0 {
        Some(ForeignTradeBid {
            commodity: TradeCommodity::Food,
            amount: food.substitution_count + food.starvation_count,
        })
    } else if stockpile[ResourceKind::Steel] == 0 {
        Some(ForeignTradeBid {
            commodity: TradeCommodity::Steel,
            amount: 4,
        })
    } else if stockpile[ResourceKind::Lumber] == 0 {
        Some(ForeignTradeBid {
            commodity: TradeCommodity::Lumber,
            amount: 4,
        })
    } else {
        let need = workforce.count / 2;
        (stockpile[ResourceKind::Food] < need).then(|| ForeignTradeBid {
            commodity: TradeCommodity::Food,
            amount: (workforce.count - stockpile[ResourceKind::Food]).min(6),
        })
    };
    if let Some(bid) = bid {
        foreign_trade.interior_bid = Some(bid);
    }
}
