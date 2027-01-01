//! Resumption of retail `TCityTask` and `TShipBuildingTask` records.

use crate::city_economy::transport_directly;
use crate::{CityEconomy, CityEconomyItem, CityOrderId, ship_order_costs};
use bevy_ecs::prelude::{Entity, In, Query};
use enum_map::Enum;
use imperialism_model::*;

pub(crate) fn resume_city_tasks(
    In(entity): In<Entity>,
    mut cities: Query<(
        CityEconomy,
        &mut CityTasks,
        &mut NationCapacities,
        &mut TransportNeeds,
        &mut ForeignTradeState,
    )>,
) {
    let (mut city, mut tasks, mut capacities, mut needs, mut trade) = cities
        .get_mut(entity)
        .expect("a great power has a capital economy");
    if tasks.tasks.is_empty() {
        return;
    }
    tasks.process(|task, append, requests| {
        if let CityTaskOperation::ShipConstruction {
            ship_type,
            waiting_for_order_advance,
        } = task.operation
        {
            return build_ship(
                &mut city,
                task,
                ship_type,
                waiting_for_order_advance,
                append,
            );
        }

        let mut deliver = |resource, amount, stock: &mut Stockpile| {
            transport_directly(resource, amount, &mut capacities, &mut needs, stock)
        };
        let slot = task.order_slot;
        let requested = task.requested_amount;
        if (0..=6).contains(&slot) {
            let resource = ResourceKind::from_index(slot as u8).expect("basic resource slot");
            task.requested_amount -= deliver(resource, requested, &mut city.stockpile);
            task.remaining_attempts -= 1;
            return task.requested_amount <= 0 || task.remaining_attempts == 0;
        }

        let Some(order) = city_order_for_retail_slot(slot) else {
            return true;
        };
        let current = city.quantity(order);
        let mut limit = city.limit(order);
        if limit.maximum - current < requested
            && limit.constraint == ProductionConstraint::Resources
        {
            for (resource, amount) in city_order_sheet(order, requested, &city.orders) {
                deliver(resource, amount, &mut city.stockpile);
            }
            limit = city.limit(order);
        }

        let filled = requested.min(limit.maximum - current);
        city.set_quantity(order, current + filled)
            .expect("order within the current limit");
        task.requested_amount -= filled;
        if task.requested_amount == 0 {
            return true;
        }

        // Reserving the partial order can change the limiting constraint.
        match order {
            CityOrderId::Item(_) if slot <= 12 => {
                for (resource, amount) in
                    city_order_sheet(order, task.requested_amount, &city.orders)
                {
                    if let Some(commodity) = TradeCommodity::from_resource(resource) {
                        trade.purchase_priority[commodity] += amount;
                    }
                    requests.push(CityTransportRequest {
                        resource,
                        requested_amount: amount,
                    });
                }
            }
            CityOrderId::Training(level) => match city.limit(order).constraint {
                // Training requests paper again even if an earlier attempt queued it.
                ProductionConstraint::Resources => {
                    let paper = task.requested_amount.wrapping_mul(level.paper_cost());
                    append(CityTaskState {
                        remaining_attempts: 1,
                        ..resource_task(ResourceKind::Paper, paper)
                    });
                    task.already_queued = true;
                }
                ProductionConstraint::Treasury => trade.capability_flag_14 = 1,
                _ => {}
            },
            CityOrderId::Expansion(_) | CityOrderId::TransportCapacity => {
                queue_materials(&city, task, order, append);
                // Construction waits for materials without spending a retry.
                return task.remaining_attempts == 0;
            }
            _ if matches!(slot, 13..=16 | 25..=28 | 34..=38) => {
                queue_materials(&city, task, order, append);
            }
            _ => {}
        }
        task.remaining_attempts -= 1;
        task.remaining_attempts == 0
    });
}

fn queue_materials(
    city: &CityEconomyItem<'_, '_>,
    task: &mut CityTaskState,
    order: CityOrderId,
    append: &mut dyn FnMut(CityTaskState),
) {
    if task.already_queued || city.limit(order).constraint != ProductionConstraint::Resources {
        return;
    }
    for (resource, required) in city_order_sheet(order, task.requested_amount, &city.orders) {
        // Finished goods request the full input. Recruits and construction
        // take account of materials already in stock.
        let deficit = match order {
            CityOrderId::Item(_) => required,
            _ => required - city.stockpile[resource],
        };
        if deficit > 0 {
            append(resource_task(resource, deficit));
            task.already_queued = true;
        }
    }
}

fn build_ship(
    city: &mut CityEconomyItem<'_, '_>,
    task: &mut CityTaskState,
    ship_type: ShipType,
    waiting_for_order_advance: bool,
    append: &mut dyn FnMut(CityTaskState),
) -> bool {
    let slot = ShipOrderSlot::MerchantEarlyPrimary;
    let order = CityOrderId::Ship(slot);
    if waiting_for_order_advance {
        if city.orders.ships[slot].ship_type != ship_type {
            return true;
        }
    } else if city.limit(order).maximum > city.quantity(order) {
        if task.remaining_attempts < 0 {
            task.remaining_attempts = 1;
        }
        task.operation = CityTaskOperation::ShipConstruction {
            ship_type,
            waiting_for_order_advance: true,
        };
    } else {
        for (resource, required) in ship_order_costs(ship_type).iter() {
            let mut deficit = required - city.orders.ships[slot].materials[resource];
            if deficit > 0 {
                let available = city.stockpile[resource].min(deficit);
                if available > 0 {
                    city.stockpile.wrapping_add_and_verify(resource, -available);
                    city.orders.ships[slot].materials[resource] += available;
                    deficit -= available;
                }
            }
            if deficit > 0 && !task.already_queued {
                append(resource_task(resource, deficit));
            }
        }
        task.already_queued = true;
    }
    task.remaining_attempts += 1;
    false
}

pub(crate) fn fulfill_transport_requests(
    In(entity): In<Entity>,
    mut cities: Query<(
        &mut CityTasks,
        &mut NationCapacities,
        &mut TransportNeeds,
        &mut Stockpile,
    )>,
) {
    let (mut tasks, mut capacities, mut needs, mut stockpile) = cities
        .get_mut(entity)
        .expect("a great power has transport accounts");
    if tasks.transport_requests.is_empty() {
        return;
    }
    tasks.transport_requests.retain_mut(|request| {
        request.requested_amount -= transport_directly(
            request.resource,
            request.requested_amount,
            &mut capacities,
            &mut needs,
            &mut stockpile,
        );
        request.requested_amount > 0 && capacities.transport > capacities.reserved_transport
    });
}

fn resource_task(resource: ResourceKind, amount: i16) -> CityTaskState {
    CityTaskState {
        order_slot: i16::from(resource.retail()),
        remaining_attempts: if resource == ResourceKind::Horses {
            3
        } else {
            4
        },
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
    order: CityOrderId,
    quantity: i16,
    orders: &CityOrders,
) -> impl Iterator<Item = (ResourceKind, i16)> + use<> {
    let recruitment = |spec: RecruitmentOrderSpec| {
        [Some(spec.primary), spec.secondary]
            .map(|cost| cost.map(|cost| (cost.resource, cost.per_unit() * quantity)))
    };
    let inputs = match order {
        CityOrderId::Item(item) => item.inputs().sheet(quantity),
        CityOrderId::Training(level) => [
            Some((ResourceKind::Paper, quantity * level.paper_cost())),
            None,
        ],
        CityOrderId::CivilianRecruit(kind) => recruitment(civilian_recruitment_spec(kind)),
        CityOrderId::MilitaryRecruit(category) => {
            let kind = orders.military_recruitment[category].unit_kind;
            recruitment(military_recruitment_spec(kind).expect("recruitable military task"))
        }
        CityOrderId::Expansion(_) | CityOrderId::TransportCapacity => {
            ItemInputs::CONSTRUCTION.sheet(quantity)
        }
        _ => [None, None],
    };
    inputs.into_iter().flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{StartGame, test_support::game_state};
    use bevy_ecs::prelude::World;

    fn start(game: GameSnapshot, nation: MajorNationId) -> (World, Entity) {
        let world = game.start();
        let entity = world.resource::<NationEntities>().nation(nation).unwrap();
        (world, entity)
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
            .push(resource_task(ResourceKind::Iron, 4));

        let (mut world, entity) = start(game, nation);
        world
            .run_system_cached_with(resume_city_tasks, entity)
            .unwrap();
        assert_eq!(
            world.get::<Stockpile>(entity).unwrap()[ResourceKind::Iron],
            2
        );
        let task = world.get::<CityTasks>(entity).unwrap().tasks[0];
        assert_eq!(task.requested_amount, 2);
        assert_eq!(task.remaining_attempts, 3);

        world.get_mut::<NationCapacities>(entity).unwrap().transport = 4;
        world
            .run_system_cached_with(resume_city_tasks, entity)
            .unwrap();
        assert!(world.get::<CityTasks>(entity).unwrap().tasks.is_empty());
        assert_eq!(
            world.get::<Stockpile>(entity).unwrap()[ResourceKind::Iron],
            4
        );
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

        let (mut world, entity) = start(game, nation);
        world
            .run_system_cached_with(resume_city_tasks, entity)
            .unwrap();

        let tasks = &world.get::<CityTasks>(entity).unwrap().tasks;
        assert_eq!(tasks.len(), 2);
        assert!(tasks[0].already_queued);
        assert_eq!(
            tasks[1].order_slot,
            i16::from(ResourceKind::Fabric.retail())
        );
        assert_eq!(tasks[1].requested_amount, 2);
        assert_eq!(tasks[1].remaining_attempts, 3);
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

        let (mut world, entity) = start(game, nation);
        world
            .run_system_cached_with(resume_city_tasks, entity)
            .unwrap();

        let tasks = &world.get::<CityTasks>(entity).unwrap().tasks;
        assert_eq!(tasks[0].remaining_attempts, 1);
        assert!(tasks[0].already_queued);
        assert_eq!(
            &tasks[1..],
            &[
                CityTaskState {
                    remaining_attempts: 3,
                    ..resource_task(ResourceKind::Lumber, 1)
                },
                CityTaskState {
                    remaining_attempts: 3,
                    ..resource_task(ResourceKind::Steel, 2)
                },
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

        let (mut world, entity) = start(game, nation);
        world
            .run_system_cached_with(fulfill_transport_requests, entity)
            .unwrap();

        assert_eq!(
            world.get::<Stockpile>(entity).unwrap()[ResourceKind::Coal],
            1
        );
        assert!(
            world
                .get::<CityTasks>(entity)
                .unwrap()
                .transport_requests
                .is_empty()
        );
    }

    #[test]
    fn expired_parent_leaves_its_child_behind_older_survivors() {
        let mut game = game_state();
        let nation = MajorNationId::new(0);
        let city = &mut game.nations.major_mut(nation).city;
        city.production.production_accum[CityFacilitySlot::ClothingFactory] = 3;
        let last_attempt = |resource| CityTaskState {
            remaining_attempts: 1,
            ..resource_task(resource, 1)
        };
        city.tasks.tasks = vec![
            last_attempt(ResourceKind::Clothing),
            resource_task(ResourceKind::Iron, 2),
            last_attempt(ResourceKind::Oil),
            resource_task(ResourceKind::Coal, 3),
        ];
        let (mut world, entity) = start(game, nation);
        world
            .run_system_cached_with(resume_city_tasks, entity)
            .unwrap();

        let tasks = &world.get::<CityTasks>(entity).unwrap().tasks;
        let retried = |resource, amount| CityTaskState {
            remaining_attempts: 3,
            ..resource_task(resource, amount)
        };
        assert_eq!(
            tasks.as_slice(),
            &[
                retried(ResourceKind::Iron, 2),
                retried(ResourceKind::Coal, 3),
                retried(ResourceKind::Fabric, 2),
            ]
        );
    }

    #[test]
    fn earlier_unfilled_request_survives_when_later_request_exhausts_capacity() {
        let mut game = game_state();
        let nation = MajorNationId::new(0);
        let power = game.nations.major_mut(nation);
        power.economy.capacities.transport = 3;
        power.economy.needs.need_current_by_type[ResourceKind::Iron] = 1;
        power.economy.needs.need_current_by_type[ResourceKind::Coal] = 2;
        power.city.tasks.transport_requests = vec![
            CityTransportRequest {
                resource: ResourceKind::Iron,
                requested_amount: 3,
            },
            CityTransportRequest {
                resource: ResourceKind::Coal,
                requested_amount: 3,
            },
        ];

        let (mut world, entity) = start(game, nation);
        world
            .run_system_cached_with(fulfill_transport_requests, entity)
            .unwrap();
        let stock = world.get::<Stockpile>(entity).unwrap();
        assert_eq!(stock[ResourceKind::Iron], 1);
        assert_eq!(stock[ResourceKind::Coal], 2);
        assert_eq!(
            world.get::<CityTasks>(entity).unwrap().transport_requests,
            [CityTransportRequest {
                resource: ResourceKind::Iron,
                requested_amount: 2,
            }]
        );
    }
}
