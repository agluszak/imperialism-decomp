//! Resumption of retail `TCityTask` and `TShipBuildingTask` records.

use crate::city::production::api::{
    city_order_limit, city_order_quantity, set_city_order_quantity,
};
use crate::transport::direct_transport;
use crate::*;
use bevy_ecs::prelude::Query;
use enum_map::Enum;

/// Retail `TTaskList::ProcessTasks`, preserving list order and processing tasks
/// appended by an incomplete parent during the same pass.
pub(crate) fn process_city_tasks(
    nation: MajorNationId,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    eligible: &Query<&DiplomacyEligible>,
    foreign_trade: &mut Query<&mut ForeignTradeState>,
    capacities: &mut Query<&mut NationCapacities>,
    needs: &mut Query<&mut TransportNeeds>,
    credits: &Query<&Credit>,
    city_orders: &mut Query<&mut CityOrders>,
    city_tasks: &mut Query<&mut CityTasks>,
    production: &mut Query<&mut Production>,
    stockpiles: &mut Query<&mut Stockpile>,
    workforces: &mut Query<&mut Workforce>,
) {
    let mut tasks = std::mem::take(&mut nations.city_mut(nation, city_tasks).tasks);
    let mut ordinal = 0;
    while ordinal < tasks.len() {
        let complete = match tasks[ordinal].operation {
            CityTaskOperation::ProductionOrder => execute_city_production_task(
                nation,
                &mut tasks,
                ordinal,
                nations,
                treasuries,
                eligible,
                foreign_trade,
                capacities,
                needs,
                credits,
                city_orders,
                city_tasks,
                production,
                stockpiles,
                workforces,
            ),
            CityTaskOperation::ShipConstruction { .. } => execute_ship_building_task(
                nation,
                &mut tasks,
                ordinal,
                nations,
                &treasuries.as_readonly(),
                eligible,
                credits,
                city_orders,
                &production.as_readonly(),
                stockpiles,
                &workforces.as_readonly(),
            ),
        };
        if complete {
            tasks.remove(ordinal);
        } else {
            ordinal += 1;
        }
    }
    nations.city_mut(nation, city_tasks).tasks = tasks;
}

fn execute_city_production_task(
    nation: MajorNationId,
    tasks: &mut Vec<CityTaskState>,
    ordinal: usize,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    eligible: &Query<&DiplomacyEligible>,
    foreign_trade: &mut Query<&mut ForeignTradeState>,
    capacities: &mut Query<&mut NationCapacities>,
    needs: &mut Query<&mut TransportNeeds>,
    credits: &Query<&Credit>,
    city_orders: &mut Query<&mut CityOrders>,
    city_tasks: &mut Query<&mut CityTasks>,
    production: &mut Query<&mut Production>,
    stockpiles: &mut Query<&mut Stockpile>,
    workforces: &mut Query<&mut Workforce>,
) -> bool {
    let slot = tasks[ordinal].order_slot;
    if (0..=6).contains(&slot) {
        let resource = ResourceKind::from_index(slot as u8).expect("basic resource slot");
        let transported = direct_transport(
            nation,
            resource,
            tasks[ordinal].requested_amount,
            nations,
            capacities,
            needs,
            stockpiles,
        );
        tasks[ordinal].requested_amount -= transported;
        tasks[ordinal].remaining_attempts -= 1;
        return tasks[ordinal].requested_amount <= 0 || tasks[ordinal].remaining_attempts == 0;
    }

    let Some(order) = city_order_for_retail_slot(slot) else {
        return true;
    };
    let requested = tasks[ordinal].requested_amount;
    let mut limit = city_order_limit(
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
    );
    let mut headroom =
        limit.maximum - city_order_quantity(nation, order, nations, &city_orders.as_readonly());
    if headroom < requested && limit.constraint == ProductionConstraint::Resources {
        for (resource, amount) in city_order_sheet(
            nation,
            order,
            requested,
            nations,
            &city_orders.as_readonly(),
        ) {
            direct_transport(
                nation, resource, amount, nations, capacities, needs, stockpiles,
            );
        }
        limit = city_order_limit(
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
        );
        headroom =
            limit.maximum - city_order_quantity(nation, order, nations, &city_orders.as_readonly());
    }

    if headroom >= requested {
        let quantity =
            city_order_quantity(nation, order, nations, &city_orders.as_readonly()) + requested;
        assert_eq!(
            set_city_order_quantity(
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
                workforces
            ),
            Ok(())
        );
        return true;
    }

    assert_eq!(
        set_city_order_quantity(
            nation,
            order,
            limit.maximum,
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
    tasks[ordinal].requested_amount -= headroom;
    match slot {
        8..=12 => incomplete_material_task(
            nation,
            order,
            tasks[ordinal].requested_amount,
            nations,
            foreign_trade,
            &city_orders.as_readonly(),
            city_tasks,
        ),
        13..=16 => incomplete_goods_task(
            nation,
            tasks,
            ordinal,
            order,
            nations,
            &treasuries.as_readonly(),
            eligible,
            credits,
            &city_orders.as_readonly(),
            &production.as_readonly(),
            &stockpiles.as_readonly(),
            &workforces.as_readonly(),
        ),
        23..=24 => incomplete_training_task(
            nation,
            tasks,
            ordinal,
            order,
            nations,
            &treasuries.as_readonly(),
            eligible,
            foreign_trade,
            credits,
            &city_orders.as_readonly(),
            &production.as_readonly(),
            &stockpiles.as_readonly(),
            &workforces.as_readonly(),
        ),
        25..=28 | 34..=38 => queue_missing_materials(
            nation,
            tasks,
            ordinal,
            order,
            nations,
            &treasuries.as_readonly(),
            eligible,
            credits,
            &city_orders.as_readonly(),
            &production.as_readonly(),
            &stockpiles.as_readonly(),
            &workforces.as_readonly(),
        ),
        51 | 53..=59 => {
            queue_missing_materials(
                nation,
                tasks,
                ordinal,
                order,
                nations,
                &treasuries.as_readonly(),
                eligible,
                credits,
                &city_orders.as_readonly(),
                &production.as_readonly(),
                &stockpiles.as_readonly(),
                &workforces.as_readonly(),
            );
            // Construction waits for materials without spending a retry.
            return tasks[ordinal].remaining_attempts == 0;
        }
        _ => {}
    }
    tasks[ordinal].remaining_attempts -= 1;
    tasks[ordinal].remaining_attempts == 0
}

fn incomplete_training_task(
    nation: MajorNationId,
    tasks: &mut Vec<CityTaskState>,
    ordinal: usize,
    order: CityOrderId,
    nations: &NationEntities,
    treasuries: &Query<&Treasury>,
    eligible: &Query<&DiplomacyEligible>,
    foreign_trade: &mut Query<&mut ForeignTradeState>,
    credits: &Query<&Credit>,
    city_orders: &Query<&CityOrders>,
    production: &Query<&Production>,
    stockpiles: &Query<&Stockpile>,
    workforces: &Query<&Workforce>,
) {
    let limit = city_order_limit(
        nation,
        order,
        nations,
        treasuries,
        eligible,
        credits,
        city_orders,
        production,
        stockpiles,
        workforces,
    );
    if limit.constraint == ProductionConstraint::Resources {
        let amount = if tasks[ordinal].order_slot == 23 {
            tasks[ordinal].requested_amount
        } else {
            tasks[ordinal].requested_amount << 1
        };
        tasks.push(city_resource_task(ResourceKind::Paper, amount, 1));
        tasks[ordinal].already_queued = true;
    }
    if limit.constraint == ProductionConstraint::Treasury {
        nations.write(nation, foreign_trade).capability_flag_14 = 1;
    }
}

fn queue_missing_materials(
    nation: MajorNationId,
    tasks: &mut Vec<CityTaskState>,
    ordinal: usize,
    order: CityOrderId,
    nations: &NationEntities,
    treasuries: &Query<&Treasury>,
    eligible: &Query<&DiplomacyEligible>,
    credits: &Query<&Credit>,
    city_orders: &Query<&CityOrders>,
    production: &Query<&Production>,
    stockpiles: &Query<&Stockpile>,
    workforces: &Query<&Workforce>,
) {
    let limit = city_order_limit(
        nation,
        order,
        nations,
        treasuries,
        eligible,
        credits,
        city_orders,
        production,
        stockpiles,
        workforces,
    );
    if limit.constraint != ProductionConstraint::Resources || tasks[ordinal].already_queued {
        return;
    }
    let requested = tasks[ordinal].requested_amount;
    let mut queued = false;
    for (resource, amount) in city_order_sheet(nation, order, requested, nations, city_orders) {
        let deficit = amount - nations.city(nation, stockpiles)[resource];
        if deficit > 0 {
            tasks.push(city_resource_task(
                resource,
                deficit,
                if resource == ResourceKind::Horses {
                    3
                } else {
                    4
                },
            ));
            queued = true;
        }
    }
    tasks[ordinal].already_queued = queued;
}

fn incomplete_material_task(
    nation: MajorNationId,
    order: CityOrderId,
    requested: i16,
    nations: &NationEntities,
    foreign_trade: &mut Query<&mut ForeignTradeState>,
    city_orders: &Query<&CityOrders>,
    city_tasks: &mut Query<&mut CityTasks>,
) {
    for (resource, amount) in city_order_sheet(nation, order, requested, nations, city_orders) {
        if let Some(commodity) = TradeCommodity::from_resource(resource) {
            nations.write(nation, foreign_trade).purchase_priority[commodity] += amount;
        }
        nations
            .city_mut(nation, city_tasks)
            .transport_requests
            .push(CityTransportRequest {
                resource,
                requested_amount: amount,
            });
    }
}

fn incomplete_goods_task(
    nation: MajorNationId,
    tasks: &mut Vec<CityTaskState>,
    ordinal: usize,
    order: CityOrderId,
    nations: &NationEntities,
    treasuries: &Query<&Treasury>,
    eligible: &Query<&DiplomacyEligible>,
    credits: &Query<&Credit>,
    city_orders: &Query<&CityOrders>,
    production: &Query<&Production>,
    stockpiles: &Query<&Stockpile>,
    workforces: &Query<&Workforce>,
) {
    let limit = city_order_limit(
        nation,
        order,
        nations,
        treasuries,
        eligible,
        credits,
        city_orders,
        production,
        stockpiles,
        workforces,
    );
    if limit.constraint != ProductionConstraint::Resources || tasks[ordinal].already_queued {
        return;
    }
    let (resource, amount) = city_order_sheet(
        nation,
        order,
        tasks[ordinal].requested_amount,
        nations,
        city_orders,
    )[0];
    tasks.push(city_resource_task(
        resource,
        amount,
        if resource == ResourceKind::Horses {
            3
        } else {
            4
        },
    ));
    tasks[ordinal].already_queued = true;
}

fn execute_ship_building_task(
    nation: MajorNationId,
    tasks: &mut Vec<CityTaskState>,
    ordinal: usize,
    nations: &NationEntities,
    treasuries: &Query<&Treasury>,
    eligible: &Query<&DiplomacyEligible>,
    credits: &Query<&Credit>,
    city_orders: &mut Query<&mut CityOrders>,
    production: &Query<&Production>,
    stockpiles: &mut Query<&mut Stockpile>,
    workforces: &Query<&Workforce>,
) -> bool {
    let CityTaskOperation::ShipConstruction {
        ship_type,
        waiting_for_order_advance,
    } = tasks[ordinal].operation
    else {
        unreachable!()
    };
    let slot = ShipOrderSlot::MerchantEarlyPrimary;
    let current_type = nations.city(nation, city_orders).ships[slot].ship_type;
    if waiting_for_order_advance {
        if current_type != ship_type {
            return true;
        }
        tasks[ordinal].remaining_attempts += 1;
        return false;
    }

    let can_make = city_order_limit(
        nation,
        CityOrderId::Ship(slot),
        nations,
        treasuries,
        eligible,
        credits,
        &city_orders.as_readonly(),
        production,
        &stockpiles.as_readonly(),
        workforces,
    )
    .maximum
        > city_order_quantity(
            nation,
            CityOrderId::Ship(slot),
            nations,
            &city_orders.as_readonly(),
        );
    if can_make {
        if tasks[ordinal].remaining_attempts < 0 {
            tasks[ordinal].remaining_attempts = 1;
        }
        tasks[ordinal].remaining_attempts += 1;
        tasks[ordinal].operation = CityTaskOperation::ShipConstruction {
            ship_type,
            waiting_for_order_advance: true,
        };
        return false;
    }

    let costs = ship_order_costs(ship_type);
    let materials = nations.city(nation, city_orders).ships[slot].materials;
    let mut deficits = Vec::new();
    for (resource, required) in costs.iter() {
        let mut deficit = required - materials[resource];
        if deficit > 0 {
            let available = nations.city(nation, stockpiles)[resource].min(deficit);
            if available > 0 {
                nations
                    .city_mut(nation, stockpiles)
                    .wrapping_add_and_verify(resource, -available);
                nations.city_mut(nation, city_orders).ships[slot].materials[resource] += available;
                deficit -= available;
            }
        }
        if deficit > 0 {
            deficits.push((resource, deficit));
        }
    }
    if !tasks[ordinal].already_queued {
        for (resource, deficit) in deficits {
            tasks.push(city_resource_task(
                resource,
                deficit,
                if resource == ResourceKind::Horses {
                    3
                } else {
                    4
                },
            ));
        }
        tasks[ordinal].remaining_attempts += 1;
        tasks[ordinal].already_queued = true;
        return false;
    }
    tasks[ordinal].remaining_attempts += 1;
    false
}

pub(crate) fn process_city_transport_requests(
    nation: MajorNationId,
    nations: &NationEntities,
    capacities: &mut Query<&mut NationCapacities>,
    needs: &mut Query<&mut TransportNeeds>,
    city_tasks: &mut Query<&mut CityTasks>,
    stockpiles: &mut Query<&mut Stockpile>,
) {
    let requests = std::mem::take(&mut nations.city_mut(nation, city_tasks).transport_requests);
    let mut remaining = Vec::new();
    for mut request in requests {
        let transported = direct_transport(
            nation,
            request.resource,
            request.requested_amount,
            nations,
            capacities,
            needs,
            stockpiles,
        );
        request.requested_amount -= transported;
        if request.requested_amount > 0
            && nations.read(nation, capacities).transport
                > nations.read(nation, capacities).reserved_transport
        {
            remaining.push(request);
        }
    }
    nations.city_mut(nation, city_tasks).transport_requests = remaining;
}

fn city_resource_task(
    resource: ResourceKind,
    amount: i16,
    remaining_attempts: i16,
) -> CityTaskState {
    CityTaskState {
        order_slot: i16::from(resource.retail()),
        remaining_attempts,
        requested_amount: amount,
        already_queued: false,
        operation: CityTaskOperation::ProductionOrder,
    }
}

fn city_order_for_retail_slot(slot: i16) -> Option<CityOrderId> {
    Some(match slot {
        7 => CityOrderId::FoodProcessing,
        8..=16 => CityOrderId::Item(ManufacturedItem::ALL[(slot - 8) as usize]),
        23 => CityOrderId::Training(TrainingLevel::Medium),
        24 => CityOrderId::Training(TrainingLevel::High),
        25..=31 => CityOrderId::MilitaryRecruit(MilitaryRecruitmentCategory::from_usize(
            (slot - 25) as usize,
        )),
        32 => CityOrderId::MilitaryRecruit(MilitaryRecruitmentCategory::Demolitionist),
        34..=42 => CityOrderId::CivilianRecruit(CivilianUnitKind::from_usize((slot - 34) as usize)),
        43..=50 => CityOrderId::Ship(ShipOrderSlot::from_usize((slot - 43) as usize)),
        51 => CityOrderId::TransportCapacity,
        52 => CityOrderId::PowerPlant,
        53..=59 => CityOrderId::Expansion(ExpandableFacility::ALL[(slot - 53) as usize]),
        60 => CityOrderId::PopulationGrowth,
        _ => return None,
    })
}

fn city_order_sheet(
    nation: MajorNationId,
    order: CityOrderId,
    quantity: i16,
    nations: &NationEntities,
    city_orders: &Query<&CityOrders>,
) -> Vec<(ResourceKind, i16)> {
    match order {
        CityOrderId::Item(item) => item.inputs().sheet(quantity),
        CityOrderId::Training(TrainingLevel::Medium) => vec![(ResourceKind::Paper, quantity)],
        CityOrderId::Training(TrainingLevel::High) => vec![(ResourceKind::Paper, quantity * 2)],
        CityOrderId::CivilianRecruit(kind) => {
            recruitment_sheet(civilian_recruitment_spec(kind), quantity)
        }
        CityOrderId::MilitaryRecruit(category) => {
            let kind = nations.city(nation, city_orders).military_recruitment[category].unit_kind;
            recruitment_sheet(
                military_recruitment_spec(kind).expect("recruitable military task"),
                quantity,
            )
        }
        CityOrderId::Expansion(_) | CityOrderId::TransportCapacity => {
            ItemInputs::CONSTRUCTION.sheet(quantity)
        }
        _ => Vec::new(),
    }
}

impl ItemInputs {
    fn sheet(self, quantity: i16) -> Vec<(ResourceKind, i16)> {
        match self {
            Self::Double(resource) => vec![(resource, quantity * 2)],
            Self::Both(primary, secondary) | Self::Either(primary, secondary) => {
                vec![(primary, quantity), (secondary, quantity)]
            }
        }
    }
}

fn recruitment_sheet(spec: RecruitmentOrderSpec, quantity: i16) -> Vec<(ResourceKind, i16)> {
    let mut sheet = vec![(spec.primary.resource, spec.primary.per_unit() * quantity)];
    if let Some(secondary) = spec.secondary {
        sheet.push((secondary.resource, secondary.per_unit() * quantity));
    }
    sheet
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::game_state;
    use bevy_ecs::prelude::{Res, World};

    fn process_city_tasks(nation: MajorNationId, world: &mut World) {
        world.access(
            |nations: Res<NationEntities>,
             mut treasuries: Query<&mut Treasury>,
             eligible: Query<&DiplomacyEligible>,
             mut foreign_trade: Query<&mut ForeignTradeState>,
             mut capacities: Query<&mut NationCapacities>,
             mut needs: Query<&mut TransportNeeds>,
             credits: Query<&Credit>,
             mut city_orders: Query<&mut CityOrders>,
             mut city_tasks: Query<&mut CityTasks>,
             mut production: Query<&mut Production>,
             mut stockpiles: Query<&mut Stockpile>,
             mut workforces: Query<&mut Workforce>| {
                super::process_city_tasks(
                    nation,
                    &nations,
                    &mut treasuries,
                    &eligible,
                    &mut foreign_trade,
                    &mut capacities,
                    &mut needs,
                    &credits,
                    &mut city_orders,
                    &mut city_tasks,
                    &mut production,
                    &mut stockpiles,
                    &mut workforces,
                )
            },
        )
    }

    #[test]
    fn resource_task_retries_direct_transport_and_then_completes() {
        let mut game = game_state();
        let nation = MajorNationId::new(0);
        let economy = &mut game.nations.majors[&nation].economy;
        economy.capacities.transport = 2;
        economy.needs.need_current_by_type[ResourceKind::Iron] = 4;
        game.nations
            .major_mut(nation)
            .city
            .tasks
            .tasks
            .push(city_resource_task(ResourceKind::Iron, 4, 4));

        let world = &mut game.start();
        process_city_tasks(nation, world);
        assert_eq!(world.city::<Stockpile>(nation)[ResourceKind::Iron], 2);
        assert_eq!(world.city::<CityTasks>(nation).tasks[0].requested_amount, 2);
        assert_eq!(
            world.city::<CityTasks>(nation).tasks[0].remaining_attempts,
            3
        );

        world.nation_mut::<NationCapacities>(nation).transport = 4;
        process_city_tasks(nation, world);
        assert!(world.city::<CityTasks>(nation).tasks.is_empty());
        assert_eq!(world.city::<Stockpile>(nation)[ResourceKind::Iron], 4);
    }

    #[test]
    fn incomplete_goods_appends_and_executes_its_material_task_in_the_same_pass() {
        let mut game = game_state();
        let nation = MajorNationId::new(0);
        game.nations
            .major_mut(nation)
            .city
            .production
            .production_accum[CityFacilitySlot::ClothingFactory] = 3;
        game.nations
            .major_mut(nation)
            .city
            .tasks
            .tasks
            .push(CityTaskState {
                order_slot: 13,
                remaining_attempts: 4,
                requested_amount: 1,
                already_queued: false,
                operation: CityTaskOperation::ProductionOrder,
            });

        let world = &mut game.start();
        process_city_tasks(nation, world);

        assert_eq!(world.city::<CityTasks>(nation).tasks.len(), 2);
        assert!(world.city::<CityTasks>(nation).tasks[0].already_queued);
        assert_eq!(
            world.city::<CityTasks>(nation).tasks[1].order_slot,
            i16::from(ResourceKind::Fabric.retail())
        );
        assert_eq!(world.city::<CityTasks>(nation).tasks[1].requested_amount, 2);
        assert_eq!(
            world.city::<CityTasks>(nation).tasks[1].remaining_attempts,
            3
        );
    }

    #[test]
    fn construction_queues_each_missing_material_without_spending_a_retry() {
        let mut game = game_state();
        let nation = MajorNationId::new(0);
        let city = &mut game.nations.major_mut(nation).city;
        city.production.production_accum[CityFacilitySlot::Transport] = 2;
        city.stockpile[ResourceKind::Lumber] = 1;
        city.tasks.tasks.push(CityTaskState {
            order_slot: 51,
            remaining_attempts: 1,
            requested_amount: 2,
            already_queued: false,
            operation: CityTaskOperation::ProductionOrder,
        });

        let world = &mut game.start();
        process_city_tasks(nation, world);

        let tasks = &world.city::<CityTasks>(nation).tasks;
        assert_eq!(tasks[0].remaining_attempts, 1);
        assert!(tasks[0].already_queued);
        assert_eq!(
            &tasks[1..],
            &[
                city_resource_task(ResourceKind::Lumber, 1, 3),
                city_resource_task(ResourceKind::Steel, 2, 3),
            ]
        );
    }

    #[test]
    fn transport_request_is_removed_when_capacity_is_exhausted() {
        let mut game = game_state();
        let nation = MajorNationId::new(0);
        let economy = &mut game.nations.majors[&nation].economy;
        economy.capacities.transport = 1;
        economy.needs.need_current_by_type[ResourceKind::Coal] = 4;
        game.nations.major_mut(nation).city.tasks.transport_requests = vec![CityTransportRequest {
            resource: ResourceKind::Coal,
            requested_amount: 3,
        }];

        let world = &mut game.start();
        world.access(
            |nations: Res<NationEntities>,
             mut capacities: Query<&mut NationCapacities>,
             mut needs: Query<&mut TransportNeeds>,
             mut city_tasks: Query<&mut CityTasks>,
             mut stockpiles: Query<&mut Stockpile>| {
                process_city_transport_requests(
                    nation,
                    &nations,
                    &mut capacities,
                    &mut needs,
                    &mut city_tasks,
                    &mut stockpiles,
                )
            },
        );

        assert_eq!(world.city::<Stockpile>(nation)[ResourceKind::Coal], 1);
        assert!(
            world
                .city::<CityTasks>(nation)
                .transport_requests
                .is_empty()
        );
    }
}
