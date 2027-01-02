use crate::*;
use imperialism_model::*;

pub const POWER_PLANT_UPGRADE_COST: i32 = 5_000;

/// Current terms for building an industry or increasing its capacity by one step.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FacilityExpansion {
    pub next_capacity: i16,
    pub next_level: u8,
    pub can_reserve: bool,
}

/// The capacity of a facility after its next step, and what the step adds.
fn next_capacity(facility: ExpandableFacility, production: &Production) -> (i16, i16) {
    let slot = facility.slot();
    let capacity = production.max_expandable_capacity(slot);
    (capacity, capacity - production.production_orders[slot])
}

pub fn facility_expansion(
    facility: ExpandableFacility,
    city: &CityEconomyReadOnlyItem<'_, '_>,
) -> FacilityExpansion {
    let (next_capacity, additional) = next_capacity(facility, city.production);
    FacilityExpansion {
        next_capacity,
        next_level: building_level(facility.slot(), next_capacity),
        can_reserve: additional <= city.limit(CityOrderId::Expansion(facility)).maximum,
    }
}

/// Reserve the whole next step or release the existing reservation on cancel.
pub fn set_facility_expansion(
    facility: ExpandableFacility,
    enabled: bool,
    city: &mut CityEconomyItem<'_, '_>,
) -> Result<(), OrderLimit> {
    let quantity = if enabled {
        next_capacity(facility, &city.production).1
    } else {
        0
    };
    city.set_quantity(CityOrderId::Expansion(facility), quantity)
}

pub fn can_afford_power_plant_upgrade(treasury: &Treasury, credit: &Credit) -> bool {
    credit.available_diplomacy_budget(treasury.0) >= POWER_PLANT_UPGRADE_COST
}

/// Apply the charge or refund exactly once when the reservation changes.
pub fn set_power_plant_upgrade(
    enabled: bool,
    treasury: &mut Treasury,
    production: &mut Production,
) {
    if production.power_plant_upgrade_queued == enabled {
        return;
    }
    if enabled {
        treasury.0 -= POWER_PLANT_UPGRADE_COST;
    } else {
        treasury.0 += POWER_PLANT_UPGRADE_COST;
    }
    production.power_plant_upgrade_queued = enabled;
}

fn building_level(slot: CityFacilitySlot, capacity: i16) -> u8 {
    if matches!(
        slot,
        CityFacilitySlot::ClothingFactory
            | CityFacilitySlot::Metalworks
            | CityFacilitySlot::FurnitureFactory
    ) {
        if capacity < 4 {
            1
        } else if capacity < 8 {
            2
        } else {
            u8::from(capacity > 15) + 3
        }
    } else if capacity < 8 {
        1
    } else if capacity < 16 {
        2
    } else {
        u8::from(capacity > 31) + 3
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::city::player_city;
    use crate::test_support::{city, game_state};

    fn slot(value: u8) -> CityFacilitySlot {
        CityFacilitySlot::from_index(value).unwrap()
    }

    #[test]
    fn advances_even_odd_and_linear_capacity_ladders() {
        let mut production = city().production;
        let pending_actions = PendingActions::default();

        for (current, expected) in [(0, 2), (2, 4), (4, 8), (5, 13)] {
            production.production_orders[slot(0)] = current;
            assert_eq!(
                production.max_building_capacity(slot(0), &pending_actions, 0),
                expected
            );
        }
        for (current, expected) in [(0, 1), (1, 2), (2, 4), (3, 7)] {
            production.production_orders[slot(1)] = current;
            assert_eq!(
                production.max_building_capacity(slot(1), &pending_actions, 0),
                expected
            );
        }
        production.production_orders[slot(9)] = 12;
        assert_eq!(
            production.max_building_capacity(slot(9), &pending_actions, 0),
            13
        );
    }

    #[test]
    fn derives_region_capacity_from_the_retail_status_threshold() {
        let production = city().production;
        let mut pending_actions = PendingActions::default();
        pending_actions.0[PendingActionKind::AnnexedGreatPowerCapitalExpansion] =
            imperialism_model::PendingActionState::new(
                imperialism_model::PendingActionStatus::QUEUED,
                None,
            );
        assert_eq!(
            production.max_building_capacity(slot(15), &pending_actions, 12),
            3
        );
        pending_actions.0[PendingActionKind::AnnexedGreatPowerCapitalExpansion] =
            imperialism_model::PendingActionState::new(
                imperialism_model::PendingActionStatus::HANDLED,
                None,
            );
        assert_eq!(
            production.max_building_capacity(slot(15), &pending_actions, 12),
            4
        );
        assert_eq!(
            production.max_building_capacity(slot(15), &pending_actions, 2),
            1
        );
    }

    #[test]
    fn classifies_next_building_levels_at_retail_boundaries() {
        let mut world = game_state().start();
        let mut city = player_city(&mut world);
        let mut level = |facility: ExpandableFacility, current| {
            city.production.production_orders[facility.slot()] = current;
            facility_expansion(facility, &city.as_readonly()).next_level
        };
        for (current, expected) in [(0, 1), (4, 2), (8, 3), (24, 4)] {
            assert_eq!(level(ExpandableFacility::TextileMill, current), expected);
        }
        for (current, expected) in [(0, 1), (2, 2), (4, 3), (12, 4)] {
            assert_eq!(
                level(ExpandableFacility::ClothingFactory, current),
                expected
            );
        }
    }

    #[test]
    fn projects_building_types_from_orders_technology_and_action_status() {
        let mut production = city().production;
        let mut pending_actions = PendingActions::default();
        production.production_orders[slot(0)] = 32;
        production.production_orders[slot(1)] = 8;
        production.production_orders[slot(6)] = 1;
        assert_eq!(
            production.next_building_type(slot(0), &pending_actions, 0, false),
            3
        );
        assert_eq!(
            production.next_building_type(slot(1), &pending_actions, 0, false),
            2
        );
        assert_eq!(
            production.next_building_type(slot(6), &pending_actions, 0, false),
            1
        );
        assert_eq!(
            production.next_building_type(slot(7), &pending_actions, 0, true),
            2
        );

        pending_actions.0[PendingActionKind::ConquestMonumentArmory] =
            imperialism_model::PendingActionState::new(
                imperialism_model::PendingActionStatus::HANDLED,
                None,
            );
        pending_actions.0[PendingActionKind::UniversityExpansion] =
            imperialism_model::PendingActionState::new(
                imperialism_model::PendingActionStatus::from_retail(0x34),
                None,
            );
        pending_actions.0[PendingActionKind::RailyardExpansion] =
            imperialism_model::PendingActionState::new(
                imperialism_model::PendingActionStatus::HANDLED,
                None,
            );
        pending_actions.0[PendingActionKind::AnnexedGreatPowerCapitalExpansion] =
            imperialism_model::PendingActionState::new(
                imperialism_model::PendingActionStatus::HANDLED,
                None,
            );
        assert_eq!(
            production.next_building_type(slot(8), &pending_actions, 0, false),
            3
        );
        assert_eq!(
            production.next_building_type(slot(10), &pending_actions, 0, false),
            3
        );
        assert_eq!(
            production.next_building_type(slot(14), &pending_actions, 0, false),
            2
        );
        assert_eq!(
            production.next_building_type(slot(15), &pending_actions, 9, false),
            2
        );
    }

    #[test]
    fn construction_and_expansion_reserve_the_exact_step_until_cancelled() {
        let mut world = game_state().start();
        let mut city = player_city(&mut world);
        let facility = ExpandableFacility::SteelMill;
        let order = CityOrderId::Expansion(facility);
        for (current, expected) in [(0, 2), (4, 8), (8, 16)] {
            let quantity = expected - current;
            city.production.production_orders[facility.slot()] = current;
            city.stockpile[ResourceKind::Lumber] = quantity;
            city.stockpile[ResourceKind::Steel] = quantity - 1;
            let terms = facility_expansion(facility, &city.as_readonly());
            assert_eq!(terms.next_capacity, expected);
            assert!(!terms.can_reserve);
            assert!(set_facility_expansion(facility, true, &mut city).is_err());
            assert_eq!(city.quantity(order), 0);

            city.stockpile[ResourceKind::Steel] = quantity;
            assert!(facility_expansion(facility, &city.as_readonly()).can_reserve);
            assert_eq!(set_facility_expansion(facility, true, &mut city), Ok(()));
            assert_eq!(city.quantity(order), quantity);
            assert!(facility_expansion(facility, &city.as_readonly()).can_reserve);
            for input in [ResourceKind::Lumber, ResourceKind::Steel] {
                assert_eq!(city.stockpile[input], 0);
            }

            assert_eq!(set_facility_expansion(facility, false, &mut city), Ok(()));
            assert_eq!(city.quantity(order), 0);
            for input in [ResourceKind::Lumber, ResourceKind::Steel] {
                assert_eq!(city.stockpile[input], quantity);
            }
        }
    }

    #[test]
    fn power_plant_upgrade_checks_available_budget_and_only_charges_or_refunds_once() {
        let mut world = game_state().start();
        let nation = world.resource::<TurnState>().active_major_nation();
        let affordable = |world: &bevy_ecs::world::World| {
            can_afford_power_plant_upgrade(world.nation(nation), world.nation(nation))
        };
        world.nation_mut::<Treasury>(nation).0 = 4_999;
        assert!(!affordable(&world));
        let refused = GameSnapshot::capture(&world);
        world.trigger(UpgradePowerPlant { upgrade: true });
        assert_eq!(GameSnapshot::capture(&world), refused);

        world.nation_mut::<Credit>(nation).diplomacy_budget_base = 100;
        assert!(affordable(&world));
        world.trigger(UpgradePowerPlant { upgrade: true });
        assert!(!affordable(&world));

        // A second affordable request must not be charged again.
        world.nation_mut::<Credit>(nation).diplomacy_budget_base = 500_100;
        assert!(affordable(&world));
        world.trigger(UpgradePowerPlant { upgrade: true });
        assert_eq!(world.nation::<Treasury>(nation).0, -1);
        assert!(
            world
                .nation::<Production>(nation)
                .power_plant_upgrade_queued
        );

        world.nation_mut::<Credit>(nation).diplomacy_budget_base = 100;
        world.trigger(UpgradePowerPlant { upgrade: false });
        world.trigger(UpgradePowerPlant { upgrade: false });
        assert_eq!(world.nation::<Treasury>(nation).0, 4_999);
        assert!(
            !world
                .nation::<Production>(nation)
                .power_plant_upgrade_queued
        );
        assert!(affordable(&world));
    }
}
