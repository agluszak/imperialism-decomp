//! AI city interior-minister orders issued during [`crate::do_city_and_transport`].

use crate::city::production::api::{
    city_order_limit, city_order_quantity, set_city_order_quantity,
};
use crate::technology::{UpgradableUnits, upgrade_military_unit, upgrade_type};
use crate::*;
use bevy_ecs::prelude::Query;
use enum_map::Enum;
use imperialism_model::*;

const CITY_PRODUCTION_POLICY_BANDS: [[f32; 4]; 4] = [
    [-100_000_000.0, -100_000.0, -20_000.0, -10_000.0],
    [-15_000.0, -5_000.0, -5_000.0, 1_000.0],
    [0.0, 5_000.0, 10_000.0, 15_000.0],
    [10_000.0, 20_000.0, 1_000_000.0, 1_000_000_000.0],
];

const CITY_PRODUCTION_RESERVE_BY_POLICY_BAND: [i16; 4] = [0, 2, 6, 12];

/// How [`request_ai_resource`] spends city stock, transport, and order metrics.
#[derive(Clone, Copy)]
struct AiResourcePolicy {
    deduct_city_stock: bool,
    request_extra_transport: bool,
    record_order_shortfall: bool,
}

impl AiResourcePolicy {
    /// Draw from stock first; request wagons and remember unmet amounts for later city orders.
    const FOR_PRODUCTION: Self = Self {
        deduct_city_stock: true,
        request_extra_transport: true,
        record_order_shortfall: true,
    };

    /// Draw from stock first and request wagons, without recording a production shortfall.
    const FOR_TRANSPORT: Self = Self {
        deduct_city_stock: true,
        request_extra_transport: true,
        record_order_shortfall: false,
    };

    /// Ignore stock and request wagons so leftover need can still come from the map.
    const SUPPLEMENT_FROM_MAP: Self = Self {
        deduct_city_stock: false,
        request_extra_transport: true,
        record_order_shortfall: false,
    };

    /// Ignore stock and do not request extra wagons; soak remaining transport capacity.
    const FILL_SPARE_CAPACITY: Self = Self {
        deduct_city_stock: false,
        request_extra_transport: false,
        record_order_shortfall: false,
    };
}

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

pub(crate) fn rebalance_ai_transport(
    nation: MajorNationId,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    capacities: &mut Query<&mut NationCapacities>,
    needs: &mut Query<&mut TransportNeeds>,
    interior: &mut Query<&mut InteriorCivilianState>,
    city_orders: &Query<&CityOrders>,
    stockpiles: &mut Query<&mut Stockpile>,
    workforces: &mut Query<&mut Workforce>,
    city_phases: &Query<&CityPhase>,
) {
    nations
        .city_mut(nation, workforces)
        .refresh_unreserved_needs(
            nations.city(nation, city_orders),
            nations.city(nation, city_phases),
        );

    let mut unfilled = 0_i16;
    for resource in [ResourceKind::Grain, ResourceKind::Fruit] {
        let requested = nations.city(nation, workforces).predicted_need(resource);
        let allocated = request_ai_resource(
            nation,
            resource,
            requested,
            AiResourcePolicy::FOR_PRODUCTION,
            nations,
            treasuries,
            capacities,
            needs,
            interior,
            stockpiles,
        );
        unfilled += requested - allocated;
    }

    let animal_need = nations
        .city(nation, workforces)
        .predicted_need(ResourceKind::Livestock);
    let fish = request_ai_resource(
        nation,
        ResourceKind::Fish,
        animal_need,
        AiResourcePolicy::FOR_TRANSPORT,
        nations,
        treasuries,
        capacities,
        needs,
        interior,
        stockpiles,
    );
    if fish < animal_need {
        let livestock = request_ai_resource(
            nation,
            ResourceKind::Livestock,
            animal_need,
            AiResourcePolicy::FOR_PRODUCTION,
            nations,
            treasuries,
            capacities,
            needs,
            interior,
            stockpiles,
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
        unfilled -= request_ai_resource(
            nation,
            resource,
            unfilled,
            AiResourcePolicy::SUPPLEMENT_FROM_MAP,
            nations,
            treasuries,
            capacities,
            needs,
            interior,
            stockpiles,
        );
    }

    let gold = nations.read(nation, needs).need_current_by_type[ResourceKind::Gold];
    request_ai_resource(
        nation,
        ResourceKind::Gold,
        gold,
        AiResourcePolicy::FOR_TRANSPORT,
        nations,
        treasuries,
        capacities,
        needs,
        interior,
        stockpiles,
    );
    for resource in ResourceKind::CITY_PRODUCTION {
        let requested = nations.city(nation, workforces).predicted_need(resource)
            + nations.read(nation, needs).need_current_by_type[resource];
        request_ai_resource(
            nation,
            resource,
            requested,
            AiResourcePolicy::FOR_TRANSPORT,
            nations,
            treasuries,
            capacities,
            needs,
            interior,
            stockpiles,
        );
    }
}

fn request_ai_resource(
    nation: MajorNationId,
    resource: ResourceKind,
    requested: i16,
    policy: AiResourcePolicy,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    capacities: &mut Query<&mut NationCapacities>,
    needs: &mut Query<&mut TransportNeeds>,
    interior: &mut Query<&mut InteriorCivilianState>,
    stockpiles: &mut Query<&mut Stockpile>,
) -> i16 {
    let mut remaining = requested;
    if policy.deduct_city_stock {
        if nations.city(nation, stockpiles)[resource] >= requested {
            return requested;
        }
        remaining = requested - nations.city(nation, stockpiles)[resource];
    }

    let available_capacity = nations.read(nation, capacities).transport
        - nations.read(nation, capacities).reserved_transport;
    let current_target = nations.read(nation, needs).need_target_by_type[resource];
    let available_supply = (nations.read(nation, needs).need_current_by_type[resource]
        - current_target)
        .min(remaining);
    let mut unavailable_supply = 0_i16;
    if available_supply > available_capacity {
        unavailable_supply = available_supply - available_capacity;
        if policy.request_extra_transport {
            nations
                .write(nation, interior)
                .city_order_demand
                .transport_capacity += unavailable_supply;
        }
        nations.write(nation, needs).update_need_target(
            resource,
            current_target + available_capacity,
            &mut nations.write(nation, capacities),
        );
        if let Some(value) = resource.precious_metal_value() {
            nations.write(nation, treasuries).0 += i32::from(available_capacity) * value;
        } else {
            nations
                .city_mut(nation, stockpiles)
                .wrapping_add(resource, available_capacity);
        }
        remaining -= available_capacity;
    } else {
        nations.write(nation, needs).update_need_target(
            resource,
            current_target + available_supply,
            &mut nations.write(nation, capacities),
        );
        if resource == ResourceKind::Gold {
            // Retail's short branch uses the Gems value here.
            nations.write(nation, treasuries).0 +=
                i32::from(available_supply) * ResourceKind::GEMS_VALUE;
        } else {
            nations
                .city_mut(nation, stockpiles)
                .wrapping_add(resource, available_supply);
        }
        remaining -= available_supply;
    }

    if remaining != 0 && policy.record_order_shortfall {
        let shortfall = remaining - unavailable_supply;
        if shortfall > 0 {
            nations.write(nation, interior).resource_order_metrics[resource] += shortfall;
        }
    }
    requested - remaining
}

pub(crate) fn clear_ai_city_orders(
    nation: MajorNationId,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    eligible: &Query<&DiplomacyEligible>,
    credits: &Query<&Credit>,
    city_orders: &mut Query<&mut CityOrders>,
    production: &mut Query<&mut Production>,
    stockpiles: &mut Query<&mut Stockpile>,
    workforces: &mut Query<&mut Workforce>,
) {
    let _ = set_city_order_quantity(
        nation,
        CityOrderId::FoodProcessing,
        0,
        nations,
        treasuries,
        eligible,
        credits,
        city_orders,
        production,
        stockpiles,
        workforces,
    );
    for output in ManufacturedItem::ALL {
        let _ = set_city_order_quantity(
            nation,
            CityOrderId::Item(output),
            0,
            nations,
            treasuries,
            eligible,
            credits,
            city_orders,
            production,
            stockpiles,
            workforces,
        );
    }
    for level in (0..enum_map::enum_len::<TrainingLevel>()).map(TrainingLevel::from_usize) {
        let _ = set_city_order_quantity(
            nation,
            CityOrderId::Training(level),
            0,
            nations,
            treasuries,
            eligible,
            credits,
            city_orders,
            production,
            stockpiles,
            workforces,
        );
    }
    for category in (0..enum_map::enum_len::<MilitaryRecruitmentCategory>())
        .map(MilitaryRecruitmentCategory::from_usize)
    {
        let _ = set_city_order_quantity(
            nation,
            CityOrderId::MilitaryRecruit(category),
            0,
            nations,
            treasuries,
            eligible,
            credits,
            city_orders,
            production,
            stockpiles,
            workforces,
        );
    }
    for kind in (0..CivilianUnitKind::LENGTH).map(CivilianUnitKind::from_usize) {
        let _ = set_city_order_quantity(
            nation,
            CityOrderId::CivilianRecruit(kind),
            0,
            nations,
            treasuries,
            eligible,
            credits,
            city_orders,
            production,
            stockpiles,
            workforces,
        );
    }
    for slot in (0..enum_map::enum_len::<ShipOrderSlot>()).map(ShipOrderSlot::from_usize) {
        let _ = set_city_order_quantity(
            nation,
            CityOrderId::Ship(slot),
            0,
            nations,
            treasuries,
            eligible,
            credits,
            city_orders,
            production,
            stockpiles,
            workforces,
        );
    }
    let _ = set_city_order_quantity(
        nation,
        CityOrderId::TransportCapacity,
        0,
        nations,
        treasuries,
        eligible,
        credits,
        city_orders,
        production,
        stockpiles,
        workforces,
    );
    let _ = set_city_order_quantity(
        nation,
        CityOrderId::PowerPlant,
        0,
        nations,
        treasuries,
        eligible,
        credits,
        city_orders,
        production,
        stockpiles,
        workforces,
    );
    for facility in ExpandableFacility::ALL {
        let _ = set_city_order_quantity(
            nation,
            CityOrderId::Expansion(facility),
            0,
            nations,
            treasuries,
            eligible,
            credits,
            city_orders,
            production,
            stockpiles,
            workforces,
        );
    }
    let _ = set_city_order_quantity(
        nation,
        CityOrderId::PopulationGrowth,
        0,
        nations,
        treasuries,
        eligible,
        credits,
        city_orders,
        production,
        stockpiles,
        workforces,
    );
}

pub(crate) fn process_ai_city_orders(
    nation: MajorNationId,
    turn: &TurnState,
    technology: &TechnologyState,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    eligible: &Query<&DiplomacyEligible>,
    capacities: &mut Query<&mut NationCapacities>,
    needs: &mut Query<&mut TransportNeeds>,
    credits: &Query<&Credit>,
    interior: &mut Query<&mut InteriorCivilianState>,
    pending_ships: &mut Query<&mut PendingShip>,
    city_orders: &mut Query<&mut CityOrders>,
    production: &mut Query<&mut Production>,
    stockpiles: &mut Query<&mut Stockpile>,
    workforces: &mut Query<&mut Workforce>,
    units: &mut UpgradableUnits,
) {
    let recruitment_allowed = nations.city(nation, workforces).count >= 7;
    if !recruitment_allowed {
        let demand = &mut nations
            .write(nation, interior)
            .into_inner()
            .city_order_demand
            .population_growth;
        if *demand == 0 {
            *demand = 2;
        }
    }

    let treasury_threshold = if turn.scenario_map.is_none() {
        [-20_000, -40_000, -60_000, -80_000, -100_000][usize::from(turn.difficulty.retail())]
    } else {
        -80_000
    };
    if nations.read(nation, treasuries).0 < treasury_threshold {
        return;
    }

    if recruitment_allowed {
        process_ai_civilian_recruitment(
            nation,
            nations,
            treasuries,
            eligible,
            capacities,
            needs,
            credits,
            interior,
            city_orders,
            production,
            stockpiles,
            workforces,
        );
    }
    let reserved_arms = {
        let interior = nations.write(nation, interior).into_inner();
        std::mem::take(&mut interior.temporarily_reserved_ship_arms)
    };
    nations
        .city_mut(nation, stockpiles)
        .wrapping_add(ResourceKind::Arms, reserved_arms);

    if turn.economic_turn == 0 {
        nations.write(nation, pending_ships).0 = Some(ShipType::Indiaman);
    }
    if let Some(ship_type) = nations.read(nation, pending_ships).0
        && let Some(slot) = (0..enum_map::enum_len::<ShipOrderSlot>())
            .map(ShipOrderSlot::from_usize)
            .find(|&slot| nations.city(nation, city_orders).ships[slot].ship_type == ship_type)
    {
        nations.write(nation, interior).city_order_demand.ships[slot] = 1;
        nations.write(nation, pending_ships).0 = None;
    }

    // ProcessCityOrders drains one-shot development requests from year five.
    if turn.economic_turn / 4 > 3 {
        process_ai_development_requests(
            nation,
            recruitment_allowed,
            technology,
            nations,
            treasuries,
            eligible,
            capacities,
            needs,
            credits,
            interior,
            city_orders,
            production,
            stockpiles,
            workforces,
            units,
        );
    }

    for slot in (0..enum_map::enum_len::<ShipOrderSlot>()).map(ShipOrderSlot::from_usize) {
        let requested = nations.read(nation, interior).city_order_demand.ships[slot];
        if requested == 0 {
            continue;
        }
        let accepted = issue_ai_ship_order(
            nation,
            slot,
            requested,
            nations,
            treasuries,
            eligible,
            capacities,
            needs,
            credits,
            interior,
            city_orders,
            production,
            stockpiles,
            workforces,
        );
        nations.write(nation, interior).city_order_demand.ships[slot] -= accepted;
    }
    if recruitment_allowed {
        for category in (0..enum_map::enum_len::<MilitaryRecruitmentCategory>())
            .map(MilitaryRecruitmentCategory::from_usize)
        {
            let requested = nations
                .read(nation, interior)
                .city_order_demand
                .military_recruitment[category];
            if requested > 0 {
                let accepted = issue_ai_military_order(
                    nation,
                    category,
                    requested,
                    nations,
                    treasuries,
                    eligible,
                    capacities,
                    needs,
                    credits,
                    interior,
                    city_orders,
                    production,
                    stockpiles,
                    workforces,
                );
                nations
                    .write(nation, interior)
                    .city_order_demand
                    .military_recruitment[category] -= accepted;
            }
        }
    }
}

fn process_ai_development_requests(
    nation: MajorNationId,
    recruitment_allowed: bool,
    technology: &TechnologyState,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    eligible: &Query<&DiplomacyEligible>,
    capacities: &mut Query<&mut NationCapacities>,
    needs: &mut Query<&mut TransportNeeds>,
    credits: &Query<&Credit>,
    interior: &mut Query<&mut InteriorCivilianState>,
    city_orders: &mut Query<&mut CityOrders>,
    production: &mut Query<&mut Production>,
    stockpiles: &mut Query<&mut Stockpile>,
    workforces: &mut Query<&mut Workforce>,
    units: &mut UpgradableUnits,
) {
    let requests = std::mem::take(&mut nations.write(nation, interior).pending_development_actions);
    for request in requests {
        match request {
            PendingDevelopmentAction::LandUnit { unit_type } => {
                if attempt_ai_unit_upgrade(
                    nation, unit_type, technology, nations, treasuries, eligible, capacities,
                    needs, credits, interior, stockpiles, units,
                ) || !recruitment_allowed
                {
                    continue;
                }
                let row = nations
                    .city(nation, city_orders)
                    .military_recruitment
                    .iter()
                    .find_map(|(category, order)| {
                        (order.unit_kind == unit_type).then_some(category)
                    });
                if let Some(category) = row {
                    issue_ai_military_order(
                        nation,
                        category,
                        1,
                        nations,
                        treasuries,
                        eligible,
                        capacities,
                        needs,
                        credits,
                        interior,
                        city_orders,
                        production,
                        stockpiles,
                        workforces,
                    );
                    nations
                        .write(nation, interior)
                        .city_order_demand
                        .military_recruitment[category] = 0;
                }
            }
            PendingDevelopmentAction::Industry { slot } => {
                // IndustryOrder queues the ship type in the industry capability slot.
                let row =
                    nations
                        .city(nation, city_orders)
                        .ships
                        .iter()
                        .find_map(|(row, order)| {
                            (order.ship_type.retail() == slot.retail()).then_some(row)
                        });
                if let Some(row) = row {
                    issue_ai_ship_order(
                        nation,
                        row,
                        1,
                        nations,
                        treasuries,
                        eligible,
                        capacities,
                        needs,
                        credits,
                        interior,
                        city_orders,
                        production,
                        stockpiles,
                        workforces,
                    );
                    nations.write(nation, interior).city_order_demand.ships[row] = 0;
                }
            }
        }
    }
}

fn attempt_ai_unit_upgrade(
    nation: MajorNationId,
    requested: MilitaryUnitKind,
    technology: &TechnologyState,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    eligible: &Query<&DiplomacyEligible>,
    capacities: &mut Query<&mut NationCapacities>,
    needs: &mut Query<&mut TransportNeeds>,
    credits: &Query<&Credit>,
    interior: &mut Query<&mut InteriorCivilianState>,
    stockpiles: &mut Query<&mut Stockpile>,
    units: &mut UpgradableUnits,
) -> bool {
    use imperialism_model::AI_CLASS;
    // g_cityActionCapabilityGroupBySlot uses the same five families as combat scoring.
    let mut fallback = None;
    let mut exact = None;
    for (unit, _, owner, &kind) in units.iter().sort::<&Seniority>() {
        if owner.0 != nation.nation() {
            continue;
        }
        let Some(upgrade) = upgrade_type(nation, kind, technology) else {
            continue;
        };
        if upgrade == requested {
            exact = Some((unit, upgrade));
            break;
        }
        if fallback.is_none()
            && AI_CLASS[requested] != TacticalCombatClass::Support
            && !kind.is_militia_category()
            && AI_CLASS[kind] == AI_CLASS[requested]
        {
            fallback = Some((unit, upgrade));
        }
    }
    let Some((unit, candidate)) = exact.or(fallback) else {
        return false;
    };
    let (.., mut kind) = units.get_mut(unit).expect("the unit was just listed");
    if upgrade_military_unit(
        nation, &mut kind, technology, nations, treasuries, eligible, credits, stockpiles,
    ) {
        return true;
    }
    let (arms, _, fuel) = crate::technology::upgrade_resource_costs(candidate);
    request_ai_resource(
        nation,
        ResourceKind::Arms,
        arms,
        AiResourcePolicy::FOR_PRODUCTION,
        nations,
        treasuries,
        capacities,
        needs,
        interior,
        stockpiles,
    );
    request_ai_resource(
        nation,
        ResourceKind::Fuel,
        fuel,
        AiResourcePolicy::FOR_PRODUCTION,
        nations,
        treasuries,
        capacities,
        needs,
        interior,
        stockpiles,
    );
    false
}

fn issue_ai_ship_order(
    nation: MajorNationId,
    slot: ShipOrderSlot,
    requested: i16,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    eligible: &Query<&DiplomacyEligible>,
    capacities: &mut Query<&mut NationCapacities>,
    needs: &mut Query<&mut TransportNeeds>,
    credits: &Query<&Credit>,
    interior: &mut Query<&mut InteriorCivilianState>,
    city_orders: &mut Query<&mut CityOrders>,
    production: &mut Query<&mut Production>,
    stockpiles: &mut Query<&mut Stockpile>,
    workforces: &mut Query<&mut Workforce>,
) -> i16 {
    let ship_type = nations.city(nation, city_orders).ships[slot].ship_type;
    let costs = ship_order_costs(ship_type);
    // UpdateProductionMetrics requests materials in resource order, which
    // determines what is transported if the wagons fill up.
    let mut materials = costs.iter();
    materials.sort_unstable_by_key(|(resource, _)| resource.retail());
    for (resource, amount) in materials {
        if amount != 0 {
            request_ai_resource(
                nation,
                resource,
                amount * requested,
                AiResourcePolicy::FOR_PRODUCTION,
                nations,
                treasuries,
                capacities,
                needs,
                interior,
                stockpiles,
            );
        }
    }
    let accepted = requested.min(
        city_order_limit(
            nation,
            CityOrderId::Ship(slot),
            nations,
            &treasuries.as_readonly(),
            eligible,
            credits,
            &city_orders.as_readonly(),
            &production.as_readonly(),
            &stockpiles.as_readonly(),
            &workforces.as_readonly(),
        )
        .maximum,
    );
    if accepted < requested {
        let reserved = costs
            .arms
            .min(nations.city(nation, stockpiles)[ResourceKind::Arms]);
        nations
            .city_mut(nation, stockpiles)
            .wrapping_add(ResourceKind::Arms, -reserved);
        nations
            .write(nation, interior)
            .temporarily_reserved_ship_arms += reserved;
    }
    // Reserving arms can invalidate the earlier limit. Retail still deducts
    // the capped quantity from demand if the shipyard rejects the order.
    let _ = set_city_order_quantity(
        nation,
        CityOrderId::Ship(slot),
        accepted,
        nations,
        treasuries,
        eligible,
        credits,
        city_orders,
        production,
        stockpiles,
        workforces,
    );
    accepted
}

fn process_ai_civilian_recruitment(
    nation: MajorNationId,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    eligible: &Query<&DiplomacyEligible>,
    capacities: &mut Query<&mut NationCapacities>,
    needs: &mut Query<&mut TransportNeeds>,
    credits: &Query<&Credit>,
    interior: &mut Query<&mut InteriorCivilianState>,
    city_orders: &mut Query<&mut CityOrders>,
    production: &mut Query<&mut Production>,
    stockpiles: &mut Query<&mut Stockpile>,
    workforces: &mut Query<&mut Workforce>,
) {
    if let Some(kind) = nations.write(nation, interior).pending_recruitment.take() {
        issue_ai_recruitment(
            nation,
            CityOrderId::CivilianRecruit(kind),
            civilian_recruitment_spec(kind),
            1,
            nations,
            treasuries,
            eligible,
            capacities,
            needs,
            credits,
            interior,
            city_orders,
            production,
            stockpiles,
            workforces,
        );
    }
    for kind in (0..CivilianUnitKind::LENGTH).map(CivilianUnitKind::from_usize) {
        let requested = nations
            .read(nation, interior)
            .city_order_demand
            .civilian_recruitment[kind];
        if requested == 0 {
            continue;
        }
        let accepted = issue_ai_recruitment(
            nation,
            CityOrderId::CivilianRecruit(kind),
            civilian_recruitment_spec(kind),
            requested,
            nations,
            treasuries,
            eligible,
            capacities,
            needs,
            credits,
            interior,
            city_orders,
            production,
            stockpiles,
            workforces,
        );
        nations
            .write(nation, interior)
            .city_order_demand
            .civilian_recruitment[kind] -= accepted;
    }
}

fn issue_ai_military_order(
    nation: MajorNationId,
    category: MilitaryRecruitmentCategory,
    requested: i16,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    eligible: &Query<&DiplomacyEligible>,
    capacities: &mut Query<&mut NationCapacities>,
    needs: &mut Query<&mut TransportNeeds>,
    credits: &Query<&Credit>,
    interior: &mut Query<&mut InteriorCivilianState>,
    city_orders: &mut Query<&mut CityOrders>,
    production: &mut Query<&mut Production>,
    stockpiles: &mut Query<&mut Stockpile>,
    workforces: &mut Query<&mut Workforce>,
) -> i16 {
    let kind = nations.city(nation, city_orders).military_recruitment[category].unit_kind;
    let spec = military_recruitment_spec(kind).expect("armory slot has a recruitment recipe");
    issue_ai_recruitment(
        nation,
        CityOrderId::MilitaryRecruit(category),
        spec,
        requested,
        nations,
        treasuries,
        eligible,
        capacities,
        needs,
        credits,
        interior,
        city_orders,
        production,
        stockpiles,
        workforces,
    )
}

fn issue_ai_recruitment(
    nation: MajorNationId,
    order: CityOrderId,
    spec: RecruitmentOrderSpec,
    requested: i16,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    eligible: &Query<&DiplomacyEligible>,
    capacities: &mut Query<&mut NationCapacities>,
    needs: &mut Query<&mut TransportNeeds>,
    credits: &Query<&Credit>,
    interior: &mut Query<&mut InteriorCivilianState>,
    city_orders: &mut Query<&mut CityOrders>,
    production: &mut Query<&mut Production>,
    stockpiles: &mut Query<&mut Stockpile>,
    workforces: &mut Query<&mut Workforce>,
) -> i16 {
    // Order sheets are processed in resource order. Horses and fuel precede arms.
    for cost in spec.secondary.into_iter().chain([spec.primary]) {
        request_ai_resource(
            nation,
            cost.resource,
            cost.per_unit() * requested,
            AiResourcePolicy::FOR_PRODUCTION,
            nations,
            treasuries,
            capacities,
            needs,
            interior,
            stockpiles,
        );
    }

    let workers = nations.city(nation, workforces).baseline_labor;
    let demand = &mut nations
        .write(nation, interior)
        .into_inner()
        .city_order_demand;
    let (available, shortfall) = match spec.workforce {
        SkillBand::Low => (workers.low, &mut demand.population_growth),
        SkillBand::Medium => (workers.medium, &mut demand.training[TrainingLevel::Medium]),
        SkillBand::High => (workers.high, &mut demand.training[TrainingLevel::High]),
    };
    if requested > available {
        *shortfall = requested - available;
    }
    let accepted = requested.min(
        city_order_limit(
            nation,
            order,
            nations,
            &treasuries.as_readonly(),
            eligible,
            credits,
            &city_orders.as_readonly(),
            &production.as_readonly(),
            &stockpiles.as_readonly(),
            &workforces.as_readonly(),
        )
        .maximum,
    );
    assert_eq!(
        set_city_order_quantity(
            nation,
            order,
            accepted,
            nations,
            treasuries,
            eligible,
            credits,
            city_orders,
            production,
            stockpiles,
            workforces
        ),
        Ok(())
    );
    accepted
}

pub(crate) fn rebalance_ai_labor(
    nation: MajorNationId,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    eligible: &Query<&DiplomacyEligible>,
    capacities: &mut Query<&mut NationCapacities>,
    needs: &mut Query<&mut TransportNeeds>,
    credits: &Query<&Credit>,
    interior: &mut Query<&mut InteriorCivilianState>,
    city_orders: &mut Query<&mut CityOrders>,
    production: &mut Query<&mut Production>,
    stockpiles: &mut Query<&mut Stockpile>,
    workforces: &mut Query<&mut Workforce>,
) -> (i16, i16) {
    let average = nations
        .read(nation, interior)
        .average_development_order_allocation;
    let target = average as i16 + 2;
    let baseline = nations.city(nation, workforces).baseline_labor;
    let capacity =
        nations.city(nation, production).production_accum[CityFacilitySlot::RegionalPopulation];
    let plans = nations.write(nation, interior).into_inner();
    let saved_medium = plans.city_order_demand.training[TrainingLevel::Medium];
    let saved_high = plans.city_order_demand.training[TrainingLevel::High];
    plans.city_order_demand.training[TrainingLevel::Medium] = 0;
    plans.city_order_demand.training[TrainingLevel::High] = 0;
    let mut available_support = capacity;
    if plans.deferred_labor_shortfall == 0 {
        if baseline.low < target {
            let growth = (target - baseline.low).min(available_support);
            plans.city_order_demand.population_growth = growth;
            available_support -= growth;
        }
        if baseline.medium < target {
            plans.city_order_demand.training[TrainingLevel::Medium] =
                (target - baseline.medium).min(available_support);
        }
    } else {
        let mut low = baseline.low;
        let mut medium = baseline.medium;
        while available_support > 0 {
            if low - saved_medium > target {
                plans.city_order_demand.training[TrainingLevel::Medium] += 1;
                low -= 1;
            } else if medium - saved_high > target {
                plans.city_order_demand.training[TrainingLevel::High] += 1;
                medium -= 1;
            } else {
                plans.city_order_demand.population_growth += 1;
            }
            available_support -= 1;
        }
        plans.deferred_labor_shortfall = 0;
    }
    plans.city_order_demand.training[TrainingLevel::Medium] += saved_medium;
    plans.city_order_demand.training[TrainingLevel::High] += saved_high;

    for level in (0..enum_map::enum_len::<TrainingLevel>()).map(TrainingLevel::from_usize) {
        let requested = nations.read(nation, interior).city_order_demand.training[level];
        let paper = match level {
            TrainingLevel::Medium => requested,
            TrainingLevel::High => requested * 2,
        };
        request_ai_resource(
            nation,
            ResourceKind::Paper,
            paper,
            AiResourcePolicy::FOR_PRODUCTION,
            nations,
            treasuries,
            capacities,
            needs,
            interior,
            stockpiles,
        );
        let maximum = city_order_limit(
            nation,
            CityOrderId::Training(level),
            nations,
            &treasuries.as_readonly(),
            eligible,
            credits,
            &city_orders.as_readonly(),
            &production.as_readonly(),
            &stockpiles.as_readonly(),
            &workforces.as_readonly(),
        )
        .maximum;
        let accepted = requested.min(maximum);
        assert_eq!(
            set_city_order_quantity(
                nation,
                CityOrderId::Training(level),
                accepted,
                nations,
                treasuries,
                eligible,
                credits,
                city_orders,
                production,
                stockpiles,
                workforces
            ),
            Ok(())
        );
        nations.write(nation, interior).city_order_demand.training[level] = 0;
    }
    let requested = nations
        .read(nation, interior)
        .city_order_demand
        .population_growth;
    for resource in [
        ResourceKind::Food,
        ResourceKind::Clothing,
        ResourceKind::Furniture,
    ] {
        request_ai_resource(
            nation,
            resource,
            requested,
            AiResourcePolicy::FOR_PRODUCTION,
            nations,
            treasuries,
            capacities,
            needs,
            interior,
            stockpiles,
        );
    }
    let maximum = city_order_limit(
        nation,
        CityOrderId::PopulationGrowth,
        nations,
        &treasuries.as_readonly(),
        eligible,
        credits,
        &city_orders.as_readonly(),
        &production.as_readonly(),
        &stockpiles.as_readonly(),
        &workforces.as_readonly(),
    )
    .maximum;
    let accepted = requested.min(maximum);
    assert_eq!(
        set_city_order_quantity(
            nation,
            CityOrderId::PopulationGrowth,
            accepted,
            nations,
            treasuries,
            eligible,
            credits,
            city_orders,
            production,
            stockpiles,
            workforces
        ),
        Ok(())
    );
    nations
        .write(nation, interior)
        .city_order_demand
        .population_growth = requested - accepted;

    let clothing = nations.city(nation, stockpiles)[ResourceKind::Clothing].min(2);
    let furniture = nations.city(nation, stockpiles)[ResourceKind::Furniture].min(2);
    nations
        .city_mut(nation, stockpiles)
        .wrapping_add(ResourceKind::Clothing, -clothing);
    nations
        .city_mut(nation, production)
        .consumed_production_input_by_type[ResourceKind::Clothing] = clothing;
    nations
        .city_mut(nation, stockpiles)
        .wrapping_add(ResourceKind::Furniture, -furniture);
    nations
        .city_mut(nation, production)
        .consumed_production_input_by_type[ResourceKind::Furniture] = furniture;
    let reserved_lumber =
        furniture == 0 && nations.city(nation, stockpiles)[ResourceKind::Lumber] > 1;
    if reserved_lumber {
        nations
            .city_mut(nation, stockpiles)
            .wrapping_add(ResourceKind::Lumber, -2);
    }
    let interior = nations.write(nation, interior).into_inner();
    if reserved_lumber {
        interior.temporary_furniture_substitute_lumber = 2;
    }
    let temporary_lumber = interior.temporary_furniture_substitute_lumber;
    (temporary_lumber, requested - accepted)
}

pub(crate) fn choose_ai_expansion(
    nation: MajorNationId,
    previous_allocation: Option<&ProductionTable<i16>>,
    turn: &TurnState,
    rng: &mut SimulationRng,
    technology: &TechnologyState,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    eligible: &Query<&DiplomacyEligible>,
    capacities: &mut Query<&mut NationCapacities>,
    needs: &mut Query<&mut TransportNeeds>,
    credits: &Query<&Credit>,
    interior: &mut Query<&mut InteriorCivilianState>,
    city_orders: &mut Query<&mut CityOrders>,
    production: &mut Query<&mut Production>,
    stockpiles: &mut Query<&mut Stockpile>,
    workforces: &mut Query<&mut Workforce>,
) {
    let mut priority = ExpandableFacility::ALL;
    let oil = technology.researched(nation, Technology::OilDrilling);
    let deficits = &mut nations
        .write(nation, interior)
        .into_inner()
        .production_deficit_by_slot;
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
            let left_level = nations.city(nation, production).production_orders[left.slot()];
            let right_level = nations.city(nation, production).production_orders[right.slot()];
            let ratio = left_level as f32 / right_level as f32;
            // VC5's x87 comparison selects the left member when 0/0 is unordered.
            if (left_level == 0 && right_level == 0) || ratio <= 2.0 {
                left
            } else {
                right
            }
        };
        previous_allocation
            .is_none_or(|allocation| {
                allocation[selected.slot()] + 2
                    >= nations.city(nation, production).production_orders[selected.slot()]
            })
            .then_some(selected)
    } else {
        let mut selected = best_facility;
        let index = selected as usize;
        if index & 1 != 0
            && nations.city(nation, production).production_orders[selected.slot()]
                >= nations.city(nation, production).production_orders
                    [ExpandableFacility::ALL[index - 1].slot()]
        {
            selected = ExpandableFacility::ALL[index - 1];
        }
        Some(selected)
    };
    if let Some(selected) = selected {
        nations.write(nation, interior).city_order_demand.expansions[selected] = 1;
    }

    for facility in ExpandableFacility::ALL {
        let requested = nations.read(nation, interior).city_order_demand.expansions[facility];
        if requested == 0 {
            continue;
        }
        let (primary, secondary) = EXPANSION_INPUTS;
        request_ai_resource(
            nation,
            primary,
            requested,
            AiResourcePolicy::FOR_PRODUCTION,
            nations,
            treasuries,
            capacities,
            needs,
            interior,
            stockpiles,
        );
        request_ai_resource(
            nation,
            secondary,
            requested,
            AiResourcePolicy::FOR_PRODUCTION,
            nations,
            treasuries,
            capacities,
            needs,
            interior,
            stockpiles,
        );
        let maximum = city_order_limit(
            nation,
            CityOrderId::Expansion(facility),
            nations,
            &treasuries.as_readonly(),
            eligible,
            credits,
            &city_orders.as_readonly(),
            &production.as_readonly(),
            &stockpiles.as_readonly(),
            &workforces.as_readonly(),
        )
        .maximum;
        let accepted = requested.min(maximum);
        assert_eq!(
            set_city_order_quantity(
                nation,
                CityOrderId::Expansion(facility),
                accepted,
                nations,
                treasuries,
                eligible,
                credits,
                city_orders,
                production,
                stockpiles,
                workforces
            ),
            Ok(())
        );
        let interior = nations.write(nation, interior).into_inner();
        interior.city_order_demand.expansions[facility] -= accepted;
        if interior.city_order_demand.expansions[facility] < 2 {
            interior.production_deficit_by_slot[facility.slot()] = 0;
        }
    }
}

pub(crate) fn compute_ai_item_demands(
    nation: MajorNationId,
    turn: &TurnState,
    rng: &mut SimulationRng,
    nations: &NationEntities,
    treasuries: &Query<&Treasury>,
    interior: &mut Query<&mut InteriorCivilianState>,
    production: &Query<&Production>,
    stockpiles: &Query<&Stockpile>,
) {
    let (lumber, fabric, steel, needs_paper) = {
        (
            nations.city(nation, production).production_orders[CityFacilitySlot::LumberMill] + 1,
            nations.city(nation, production).production_orders[CityFacilitySlot::TextileMill] + 1,
            nations.city(nation, production).production_orders[CityFacilitySlot::SteelMill] + 1,
            nations.city(nation, stockpiles)[ResourceKind::Paper] < 3,
        )
    };
    let metrics = &mut nations
        .write(nation, interior)
        .into_inner()
        .resource_order_metrics;
    metrics[ResourceKind::Lumber] = lumber;
    metrics[ResourceKind::Fabric] = fabric;
    metrics[ResourceKind::Steel] = steel;
    if needs_paper && metrics[ResourceKind::Paper] == 0 {
        metrics[ResourceKind::Paper] = 1;
    }
    if turn.economic_turn <= 2 {
        return;
    }

    let policy_band =
        select_city_production_policy_band(rng, nations.read(nation, treasuries).0 as f32);
    let reserve = CITY_PRODUCTION_RESERVE_BY_POLICY_BAND[policy_band];

    let furniture = ((nations.city(nation, stockpiles)[ResourceKind::Lumber] - reserve) / 2).min(
        nations.city(nation, production).production_orders[CityFacilitySlot::FurnitureFactory] + 1,
    );
    let clothing = ((nations.city(nation, stockpiles)[ResourceKind::Fabric] - reserve) / 2).min(
        nations.city(nation, production).production_orders[CityFacilitySlot::ClothingFactory] + 1,
    );
    let metal = ((nations.city(nation, stockpiles)[ResourceKind::Steel] - reserve) / 2)
        .min(nations.city(nation, production).production_orders[CityFacilitySlot::Metalworks] + 1);
    let previous_allocation = nations
        .read(nation, interior)
        .previous_item_allocation_by_facility;
    let metrics = &mut nations
        .write(nation, interior)
        .into_inner()
        .resource_order_metrics;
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
        let average = previous_allocation.map_or(0, |allocation| {
            (0..CityFacilitySlot::COUNT)
                .map(CityFacilitySlot::from_usize)
                .map(|slot| allocation[slot])
                .fold(0_i16, i16::wrapping_add)
                / 20
        });
        metrics[ResourceKind::Arms] = average;
        metrics[ResourceKind::Hardware] = metal - average;
    }
}

pub(crate) fn issue_ai_item_orders(
    nation: MajorNationId,
    low_skill_shortfall: i16,
    turn: &TurnState,
    technology: &TechnologyState,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    eligible: &Query<&DiplomacyEligible>,
    capacities: &mut Query<&mut NationCapacities>,
    needs: &mut Query<&mut TransportNeeds>,
    credits: &Query<&Credit>,
    interior: &mut Query<&mut InteriorCivilianState>,
    city_orders: &mut Query<&mut CityOrders>,
    production: &mut Query<&mut Production>,
    stockpiles: &mut Query<&mut Stockpile>,
    workforces: &mut Query<&mut Workforce>,
) {
    let finishing_order = match turn.economic_turn % 3 {
        0 => [
            ManufacturedItem::Arms,
            ManufacturedItem::Hardware,
            ManufacturedItem::Clothing,
            ManufacturedItem::Furniture,
        ],
        1 => [
            ManufacturedItem::Clothing,
            ManufacturedItem::Furniture,
            ManufacturedItem::Arms,
            ManufacturedItem::Hardware,
        ],
        _ => [
            ManufacturedItem::Furniture,
            ManufacturedItem::Clothing,
            ManufacturedItem::Arms,
            ManufacturedItem::Hardware,
        ],
    };
    for output in finishing_order {
        issue_ai_item_order(
            nation,
            output,
            technology,
            nations,
            treasuries,
            eligible,
            capacities,
            needs,
            credits,
            interior,
            city_orders,
            production,
            stockpiles,
            workforces,
        );
    }
    if technology.researched(nation, Technology::OilDrilling) {
        issue_ai_item_order(
            nation,
            ManufacturedItem::Fuel,
            technology,
            nations,
            treasuries,
            eligible,
            capacities,
            needs,
            credits,
            interior,
            city_orders,
            production,
            stockpiles,
            workforces,
        );
    }
    let support_ready = low_skill_shortfall > 0
        && nations.read(nation, interior).resource_order_metrics[ResourceKind::Clothing] > 0;
    issue_ai_food_order(
        nation,
        nations,
        treasuries,
        eligible,
        credits,
        interior,
        city_orders,
        production,
        stockpiles,
        workforces,
    );
    if support_ready {
        issue_ai_item_order(
            nation,
            ManufacturedItem::Fabric,
            technology,
            nations,
            treasuries,
            eligible,
            capacities,
            needs,
            credits,
            interior,
            city_orders,
            production,
            stockpiles,
            workforces,
        );
    }
    issue_ai_item_order(
        nation,
        ManufacturedItem::Paper,
        technology,
        nations,
        treasuries,
        eligible,
        capacities,
        needs,
        credits,
        interior,
        city_orders,
        production,
        stockpiles,
        workforces,
    );
    if nations.city(nation, stockpiles)[ResourceKind::Lumber]
        < nations.city(nation, stockpiles)[ResourceKind::Steel]
    {
        issue_ai_item_order(
            nation,
            ManufacturedItem::Lumber,
            technology,
            nations,
            treasuries,
            eligible,
            capacities,
            needs,
            credits,
            interior,
            city_orders,
            production,
            stockpiles,
            workforces,
        );
        issue_ai_item_order(
            nation,
            ManufacturedItem::Steel,
            technology,
            nations,
            treasuries,
            eligible,
            capacities,
            needs,
            credits,
            interior,
            city_orders,
            production,
            stockpiles,
            workforces,
        );
    } else {
        issue_ai_item_order(
            nation,
            ManufacturedItem::Steel,
            technology,
            nations,
            treasuries,
            eligible,
            capacities,
            needs,
            credits,
            interior,
            city_orders,
            production,
            stockpiles,
            workforces,
        );
        issue_ai_item_order(
            nation,
            ManufacturedItem::Lumber,
            technology,
            nations,
            treasuries,
            eligible,
            capacities,
            needs,
            credits,
            interior,
            city_orders,
            production,
            stockpiles,
            workforces,
        );
    }
    if !support_ready {
        issue_ai_item_order(
            nation,
            ManufacturedItem::Fabric,
            technology,
            nations,
            treasuries,
            eligible,
            capacities,
            needs,
            credits,
            interior,
            city_orders,
            production,
            stockpiles,
            workforces,
        );
    }
}

fn issue_ai_food_order(
    nation: MajorNationId,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    eligible: &Query<&DiplomacyEligible>,
    credits: &Query<&Credit>,
    interior: &mut Query<&mut InteriorCivilianState>,
    city_orders: &mut Query<&mut CityOrders>,
    production: &mut Query<&mut Production>,
    stockpiles: &mut Query<&mut Stockpile>,
    workforces: &mut Query<&mut Workforce>,
) {
    let requested = nations.read(nation, interior).resource_order_metrics[ResourceKind::Food];
    let maximum = city_order_limit(
        nation,
        CityOrderId::FoodProcessing,
        nations,
        &treasuries.as_readonly(),
        eligible,
        credits,
        &city_orders.as_readonly(),
        &production.as_readonly(),
        &stockpiles.as_readonly(),
        &workforces.as_readonly(),
    )
    .maximum;
    let accepted = requested.min(maximum);
    assert_eq!(
        set_city_order_quantity(
            nation,
            CityOrderId::FoodProcessing,
            accepted,
            nations,
            treasuries,
            eligible,
            credits,
            city_orders,
            production,
            stockpiles,
            workforces
        ),
        Ok(())
    );
    let metric = &mut nations
        .write(nation, interior)
        .into_inner()
        .resource_order_metrics[ResourceKind::Food];
    *metric = (*metric - accepted).max(0);
}

fn issue_ai_item_order(
    nation: MajorNationId,
    output: ManufacturedItem,
    technology: &TechnologyState,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    eligible: &Query<&DiplomacyEligible>,
    capacities: &mut Query<&mut NationCapacities>,
    needs: &mut Query<&mut TransportNeeds>,
    credits: &Query<&Credit>,
    interior: &mut Query<&mut InteriorCivilianState>,
    city_orders: &mut Query<&mut CityOrders>,
    production: &mut Query<&mut Production>,
    stockpiles: &mut Query<&mut Stockpile>,
    workforces: &mut Query<&mut Workforce>,
) {
    let resource = output.resource();
    let mut requested = nations.read(nation, interior).resource_order_metrics[resource];
    let facility = output.facility();
    let production_limit = nations.city(nation, production).production_orders[facility] * 2 + 2;
    requested = requested.min(production_limit);
    nations.write(nation, interior).resource_order_metrics[resource] = requested;

    let target_labor = requested * 2;
    let available_labor = raise_ai_power_plant_order_to_reach_labor_target(
        nation,
        target_labor,
        technology,
        nations,
        treasuries,
        eligible,
        credits,
        interior,
        city_orders,
        production,
        stockpiles,
        workforces,
    );
    let labor_shortfall = target_labor.saturating_sub(available_labor);
    if available_labor < target_labor {
        requested = available_labor / 2;
    }

    match output.inputs() {
        ItemInputs::Double(primary) => {
            request_ai_resource(
                nation,
                primary,
                requested * 2,
                AiResourcePolicy::FOR_PRODUCTION,
                nations,
                treasuries,
                capacities,
                needs,
                interior,
                stockpiles,
            );
        }
        ItemInputs::Both(primary, secondary) => {
            request_ai_resource(
                nation,
                primary,
                requested,
                AiResourcePolicy::FOR_PRODUCTION,
                nations,
                treasuries,
                capacities,
                needs,
                interior,
                stockpiles,
            );
            request_ai_resource(
                nation,
                secondary,
                requested,
                AiResourcePolicy::FOR_PRODUCTION,
                nations,
                treasuries,
                capacities,
                needs,
                interior,
                stockpiles,
            );
        }
        ItemInputs::Either(_, _) => {
            let material_need = requested * 2;
            request_ai_resource(
                nation,
                ResourceKind::Cotton,
                material_need,
                AiResourcePolicy::FOR_PRODUCTION,
                nations,
                treasuries,
                capacities,
                needs,
                interior,
                stockpiles,
            );
            let stock = nations.city(nation, stockpiles)[ResourceKind::Cotton]
                + nations.city(nation, stockpiles)[ResourceKind::Wool];
            if stock < material_need {
                request_ai_resource(
                    nation,
                    ResourceKind::Wool,
                    material_need - stock,
                    AiResourcePolicy::FOR_PRODUCTION,
                    nations,
                    treasuries,
                    capacities,
                    needs,
                    interior,
                    stockpiles,
                );
            }
        }
    }

    let limit = city_order_limit(
        nation,
        CityOrderId::Item(output),
        nations,
        &treasuries.as_readonly(),
        eligible,
        credits,
        &city_orders.as_readonly(),
        &production.as_readonly(),
        &stockpiles.as_readonly(),
        &workforces.as_readonly(),
    );
    let accepted = requested.min(limit.maximum);
    if accepted < requested && limit.constraint == ProductionConstraint::Capacity {
        nations.write(nation, interior).production_deficit_by_slot[facility] +=
            requested - accepted;
    }
    if accepted == requested && labor_shortfall > 0 {
        nations.write(nation, interior).deferred_labor_shortfall += labor_shortfall;
    }
    // The previous arms allocation can exceed this season's metal output.
    // TItemOrder rejects negative quantities, but the minister still clears the metric.
    if accepted >= 0 {
        assert_eq!(
            set_city_order_quantity(
                nation,
                CityOrderId::Item(output),
                accepted,
                nations,
                treasuries,
                eligible,
                credits,
                city_orders,
                production,
                stockpiles,
                workforces
            ),
            Ok(())
        );
    }
    let metric = &mut nations
        .write(nation, interior)
        .into_inner()
        .resource_order_metrics[resource];
    *metric = (*metric - accepted).max(0);
}

fn raise_ai_power_plant_order_to_reach_labor_target(
    nation: MajorNationId,
    target_labor: i16,
    technology: &TechnologyState,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    eligible: &Query<&DiplomacyEligible>,
    credits: &Query<&Credit>,
    interior: &mut Query<&mut InteriorCivilianState>,
    city_orders: &mut Query<&mut CityOrders>,
    production: &mut Query<&mut Production>,
    stockpiles: &mut Query<&mut Stockpile>,
    workforces: &mut Query<&mut Workforce>,
) -> i16 {
    let current_labor = nations.city(nation, workforces).strength;
    if current_labor >= target_labor {
        return target_labor;
    }
    if !technology.researched(nation, Technology::OilDrilling) {
        return current_labor;
    }

    let order = CityOrderId::PowerPlant;
    let current_quantity = city_order_quantity(nation, order, nations, &city_orders.as_readonly());
    let maximum_quantity = city_order_limit(
        nation,
        order,
        nations,
        &treasuries.as_readonly(),
        eligible,
        credits,
        &city_orders.as_readonly(),
        &production.as_readonly(),
        &stockpiles.as_readonly(),
        &workforces.as_readonly(),
    )
    .maximum;
    let mut increment = ((target_labor - current_labor) / 6 + 1) * 6;
    if maximum_quantity < current_quantity + increment {
        nations.write(nation, interior).resource_order_metrics[ResourceKind::Fuel] +=
            current_quantity - maximum_quantity + increment;
        increment = maximum_quantity - current_quantity;
    }
    assert_eq!(
        set_city_order_quantity(
            nation,
            order,
            current_quantity + increment,
            nations,
            treasuries,
            eligible,
            credits,
            city_orders,
            production,
            stockpiles,
            workforces
        ),
        Ok(())
    );
    nations.city(nation, workforces).strength.min(target_labor)
}

pub(crate) fn fill_ai_transport_capacity(
    nation: MajorNationId,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    eligible: &Query<&DiplomacyEligible>,
    capacities: &mut Query<&mut NationCapacities>,
    needs: &mut Query<&mut TransportNeeds>,
    credits: &Query<&Credit>,
    interior: &mut Query<&mut InteriorCivilianState>,
    city_orders: &mut Query<&mut CityOrders>,
    production: &mut Query<&mut Production>,
    stockpiles: &mut Query<&mut Stockpile>,
    workforces: &mut Query<&mut Workforce>,
) {
    let horses = nations.city(nation, stockpiles)[ResourceKind::Horses];
    if horses < 5 {
        request_ai_resource(
            nation,
            ResourceKind::Horses,
            5 - horses,
            AiResourcePolicy::FILL_SPARE_CAPACITY,
            nations,
            treasuries,
            capacities,
            needs,
            interior,
            stockpiles,
        );
    }

    let mut remaining = nations.read(nation, capacities).transport
        - nations.read(nation, capacities).reserved_transport;
    let mut previous = -1_i16;
    while remaining > 0 && previous != remaining {
        previous = remaining;
        for resource in all_resources() {
            remaining -= request_ai_resource(
                nation,
                resource,
                1,
                AiResourcePolicy::FILL_SPARE_CAPACITY,
                nations,
                treasuries,
                capacities,
                needs,
                interior,
                stockpiles,
            );
        }
    }

    // FillRemainingCapacity returns unused power in whole units of fuel.

    let spare_fuel = nations
        .city(nation, workforces)
        .strength
        .min(nations.city(nation, production).power_available)
        / 6;
    if spare_fuel > 0 {
        let order = CityOrderId::PowerPlant;
        let quantity = city_order_quantity(nation, order, nations, &city_orders.as_readonly())
            - spare_fuel * 6;
        let _ = set_city_order_quantity(
            nation,
            order,
            quantity,
            nations,
            treasuries,
            eligible,
            credits,
            city_orders,
            production,
            stockpiles,
            workforces,
        );
    }
}

pub(crate) fn rebuild_ai_allocation_average(
    nation: MajorNationId,
    nations: &NationEntities,
    interior: &mut Query<&mut InteriorCivilianState>,
    city_orders: &Query<&CityOrders>,
) {
    let mut allocation = ProductionTable::<i16>::default();
    for output in ManufacturedItem::ALL {
        let order = &nations.city(nation, city_orders).items[output];
        allocation[output.facility()] += order.progress.quantity;
    }
    let total = (0..CityFacilitySlot::COUNT)
        .map(CityFacilitySlot::from_usize)
        .map(|slot| allocation[slot])
        .fold(0_i16, i16::wrapping_add);
    nations
        .write(nation, interior)
        .average_development_order_allocation = i32::from(total / 20);
    nations
        .write(nation, interior)
        .previous_item_allocation_by_facility = Some(allocation);
}

pub(crate) fn determine_ai_trade_bid(
    nation: MajorNationId,
    rng: &mut SimulationRng,
    nations: &NationEntities,
    foreign_trade: &mut Query<&mut ForeignTradeState>,
    needs: &Query<&TransportNeeds>,
    interior: &Query<&InteriorCivilianState>,
    stockpiles: &Query<&Stockpile>,
    workforces: &Query<&Workforce>,
) {
    let metrics = &nations.read(nation, interior).resource_order_metrics;
    let priority = &mut nations
        .write(nation, foreign_trade)
        .into_inner()
        .purchase_priority;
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

    let food = {
        nations.city(nation, workforces).forecast_food_from(
            &nations.read(nation, needs).need_target_by_type,
            nations.city(nation, stockpiles),
        )
    };
    let bid = if food.substitution_count != 0 || food.starvation_count != 0 {
        Some(ForeignTradeBid {
            commodity: TradeCommodity::Food,
            amount: food.substitution_count + food.starvation_count,
        })
    } else {
        if nations.city(nation, stockpiles)[ResourceKind::Steel] == 0 {
            Some(ForeignTradeBid {
                commodity: TradeCommodity::Steel,
                amount: 4,
            })
        } else if nations.city(nation, stockpiles)[ResourceKind::Lumber] == 0 {
            Some(ForeignTradeBid {
                commodity: TradeCommodity::Lumber,
                amount: 4,
            })
        } else {
            let need = nations.city(nation, workforces).count / 2;
            (nations.city(nation, stockpiles)[ResourceKind::Food] < need).then(|| ForeignTradeBid {
                commodity: TradeCommodity::Food,
                amount: (nations.city(nation, workforces).count
                    - nations.city(nation, stockpiles)[ResourceKind::Food])
                    .min(6),
            })
        }
    };
    if let Some(bid) = bid {
        nations.write(nation, foreign_trade).interior_bid = Some(bid);
    }
}
