use crate::city::production::api::{city_order_limit, set_city_order_quantity};
use crate::*;
use bevy_ecs::prelude::Query;
use enum_map::{Enum, EnumMap};
use serde::{Deserialize, Serialize};

/// A fixed building position on the city production screen.
///
#[derive(
    Clone, Copy, Debug, Deserialize, Enum, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize,
)]
#[repr(u8)]
#[serde(rename_all = "snake_case")]
pub enum CityFacilitySlot {
    TextileMill,
    ClothingFactory,
    SteelMill,
    Metalworks,
    LumberMill,
    FurnitureFactory,
    OilRefinery,
    Shipyard,
    Armory,
    TradeSchool,
    University,
    PowerPlant,
    FoodProcessing,
    Warehouse,
    Transport,
    RegionalPopulation,
}

/// The fourteen city facilities represented by retail's industry-capability array.
#[derive(Clone, Copy, Debug, Deserialize, Enum, Eq, Hash, PartialEq, Serialize)]
#[repr(u8)]
pub enum IndustryCapabilitySlot {
    TextileMill,
    ClothingFactory,
    SteelMill,
    Metalworks,
    LumberMill,
    FurnitureFactory,
    OilRefinery,
    Shipyard,
    Armory,
    TradeSchool,
    University,
    PowerPlant,
    FoodProcessing,
    Warehouse,
}

pub type IndustryCapabilityTable<T> = EnumMap<IndustryCapabilitySlot, T>;

impl IndustryCapabilitySlot {
    pub const ALL: [Self; 14] = [
        Self::TextileMill,
        Self::ClothingFactory,
        Self::SteelMill,
        Self::Metalworks,
        Self::LumberMill,
        Self::FurnitureFactory,
        Self::OilRefinery,
        Self::Shipyard,
        Self::Armory,
        Self::TradeSchool,
        Self::University,
        Self::PowerPlant,
        Self::FoodProcessing,
        Self::Warehouse,
    ];

    pub const fn facility(self) -> CityFacilitySlot {
        match self {
            Self::TextileMill => CityFacilitySlot::TextileMill,
            Self::ClothingFactory => CityFacilitySlot::ClothingFactory,
            Self::SteelMill => CityFacilitySlot::SteelMill,
            Self::Metalworks => CityFacilitySlot::Metalworks,
            Self::LumberMill => CityFacilitySlot::LumberMill,
            Self::FurnitureFactory => CityFacilitySlot::FurnitureFactory,
            Self::OilRefinery => CityFacilitySlot::OilRefinery,
            Self::Shipyard => CityFacilitySlot::Shipyard,
            Self::Armory => CityFacilitySlot::Armory,
            Self::TradeSchool => CityFacilitySlot::TradeSchool,
            Self::University => CityFacilitySlot::University,
            Self::PowerPlant => CityFacilitySlot::PowerPlant,
            Self::FoodProcessing => CityFacilitySlot::FoodProcessing,
            Self::Warehouse => CityFacilitySlot::Warehouse,
        }
    }

    pub const fn retail(self) -> u8 {
        self as u8
    }
}

impl CityFacilitySlot {
    pub const COUNT: usize = enum_map::enum_len::<Self>();

    pub const fn retail(self) -> u8 {
        self as u8
    }

    pub fn from_index(value: u8) -> Option<Self> {
        let index = usize::from(value);
        (index < Self::COUNT).then(|| Self::from_usize(index))
    }

    pub const fn is_capacity_center(self) -> bool {
        matches!(self, Self::PowerPlant) || ExpandableFacility::try_from_slot(self).is_some()
    }
}

pub const POWER_PLANT_UPGRADE_COST: i32 = 5_000;

impl Production {
    pub fn max_building_capacity(
        &self,
        slot: CityFacilitySlot,
        pending_actions: &PendingActions,
        owned_region_count: usize,
    ) -> i16 {
        if slot == CityFacilitySlot::RegionalPopulation {
            return region_capacity(pending_actions, owned_region_count);
        }

        self.max_expandable_capacity(slot)
    }

    fn max_expandable_capacity(&self, slot: CityFacilitySlot) -> i16 {
        let capacity = self.production_orders[slot];
        match slot {
            CityFacilitySlot::TextileMill
            | CityFacilitySlot::SteelMill
            | CityFacilitySlot::LumberMill
            | CityFacilitySlot::OilRefinery => match capacity {
                0 => 2,
                2 => 4,
                4 => 8,
                _ => capacity + 8,
            },
            CityFacilitySlot::ClothingFactory
            | CityFacilitySlot::Metalworks
            | CityFacilitySlot::FurnitureFactory => match capacity {
                0 => 1,
                1 => 2,
                2 => 4,
                _ => capacity + 4,
            },
            _ => capacity + 1,
        }
    }

    pub fn building_type(
        &self,
        slot: CityFacilitySlot,
        pending_actions: &PendingActions,
        owned_region_count: usize,
    ) -> i16 {
        if slot == CityFacilitySlot::RegionalPopulation {
            region_capacity(pending_actions, owned_region_count)
        } else {
            self.production_orders[slot]
        }
    }

    pub fn next_building_type(
        &self,
        slot: CityFacilitySlot,
        pending_actions: &PendingActions,
        owned_region_count: usize,
        active_nation_has_technology_15: bool,
    ) -> i16 {
        let building_type = self.building_type(slot, pending_actions, owned_region_count);
        let status = &pending_actions.0;
        match slot {
            CityFacilitySlot::TextileMill
            | CityFacilitySlot::SteelMill
            | CityFacilitySlot::LumberMill => {
                if building_type == 0 {
                    0
                } else if building_type < 16 {
                    1
                } else {
                    i16::from(building_type >= 32) + 2
                }
            }
            CityFacilitySlot::ClothingFactory
            | CityFacilitySlot::Metalworks
            | CityFacilitySlot::FurnitureFactory => {
                if building_type == 0 {
                    0
                } else if building_type < 8 {
                    1
                } else {
                    i16::from(building_type >= 16) + 2
                }
            }
            CityFacilitySlot::OilRefinery | CityFacilitySlot::PowerPlant => {
                i16::from(building_type != 0)
            }
            CityFacilitySlot::Shipyard => i16::from(active_nation_has_technology_15) + 1,
            CityFacilitySlot::Armory => {
                if status[PendingActionKind::ConquestMonumentArmory].status()
                    == crate::PendingActionStatus::HANDLED
                {
                    3
                } else {
                    i16::from(
                        status[PendingActionKind::ConqueredCapitalArmoryUpgrade].status()
                            == crate::PendingActionStatus::HANDLED,
                    ) + 1
                }
            }
            CityFacilitySlot::University => {
                if status[PendingActionKind::UniversityExpansion].status()
                    < crate::PendingActionStatus::HANDLED
                {
                    1
                } else {
                    i16::from(
                        status[PendingActionKind::UniversityExpansion].status()
                            != crate::PendingActionStatus::HANDLED,
                    ) + 2
                }
            }
            CityFacilitySlot::Transport => {
                i16::from(
                    status[PendingActionKind::RailyardExpansion]
                        .status()
                        .has_reached(crate::PendingActionStatus::HANDLED),
                ) + 1
            }
            CityFacilitySlot::RegionalPopulation => {
                i16::from(
                    status[PendingActionKind::AnnexedGreatPowerCapitalExpansion]
                        .status()
                        .has_reached(crate::PendingActionStatus::HANDLED),
                ) + 1
            }
            _ => 0,
        }
    }
}

/// Current terms for building an industry or increasing its capacity by one step.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FacilityExpansion {
    pub next_capacity: i16,
    pub next_level: u8,
    pub can_reserve: bool,
}

/// The capacity of a facility after its next step, and what the step adds.
fn next_capacity(
    nation: MajorNationId,
    facility: ExpandableFacility,
    nations: &NationEntities,
    production: &Query<&Production>,
) -> (i16, i16) {
    let production = nations.city(nation, production);
    let slot = facility.slot();
    let capacity = production.max_expandable_capacity(slot);
    (capacity, capacity - production.production_orders[slot])
}

pub fn facility_expansion(
    nation: MajorNationId,
    facility: ExpandableFacility,
    nations: &NationEntities,
    treasuries: &Query<&Treasury>,
    eligible: &Query<&DiplomacyEligible>,
    credits: &Query<&Credit>,
    city_orders: &Query<&CityOrders>,
    production: &Query<&Production>,
    stockpiles: &Query<&Stockpile>,
    workforces: &Query<&Workforce>,
) -> FacilityExpansion {
    let (next_capacity, additional) = next_capacity(nation, facility, nations, production);
    let limit = city_order_limit(
        nation,
        CityOrderId::Expansion(facility),
        nations,
        treasuries,
        eligible,
        credits,
        city_orders,
        production,
        stockpiles,
        workforces,
    );
    FacilityExpansion {
        next_capacity,
        next_level: building_level(facility.slot(), next_capacity),
        can_reserve: additional <= limit.maximum,
    }
}

/// Reserve the whole next step or release the existing reservation on cancel.
pub fn set_facility_expansion(
    nation: MajorNationId,
    facility: ExpandableFacility,
    enabled: bool,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    eligible: &Query<&DiplomacyEligible>,
    credits: &Query<&Credit>,
    city_orders: &mut Query<&mut CityOrders>,
    production: &mut Query<&mut Production>,
    stockpiles: &mut Query<&mut Stockpile>,
    workforces: &mut Query<&mut Workforce>,
) -> Result<(), OrderLimit> {
    let quantity = if enabled {
        next_capacity(nation, facility, nations, &production.as_readonly()).1
    } else {
        0
    };
    set_city_order_quantity(
        nation,
        CityOrderId::Expansion(facility),
        quantity,
        nations,
        treasuries,
        eligible,
        credits,
        city_orders,
        production,
        stockpiles,
        workforces,
    )
}

pub fn can_afford_power_plant_upgrade(
    nation: MajorNationId,
    nations: &NationEntities,
    treasuries: &Query<&Treasury>,
    credits: &Query<&Credit>,
) -> bool {
    let treasury = nations.read(nation, treasuries);
    let credit = nations.read(nation, credits);
    credit.available_diplomacy_budget(treasury.0) >= POWER_PLANT_UPGRADE_COST
}

/// Queue the upgrade from the building dialog, which cannot be confirmed
/// without the funds.
pub fn order_power_plant_upgrade(
    nation: MajorNationId,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    credits: &Query<&Credit>,
    production: &mut Query<&mut Production>,
) -> Result<(), OrderRefused> {
    if !can_afford_power_plant_upgrade(nation, nations, &treasuries.as_readonly(), credits) {
        return Err(OrderRefused);
    }
    set_power_plant_upgrade(nation, true, nations, treasuries, production);
    Ok(())
}

/// Queues or cancels the city's power-plant upgrade and applies its
/// corresponding treasury charge or refund.
pub fn set_power_plant_upgrade(
    nation: MajorNationId,
    enabled: bool,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    production: &mut Query<&mut Production>,
) {
    if nations.city(nation, production).power_plant_upgrade_queued == enabled {
        return;
    }
    let mut treasury = nations.write(nation, treasuries);
    if enabled {
        treasury.0 -= POWER_PLANT_UPGRADE_COST;
    } else {
        treasury.0 += POWER_PLANT_UPGRADE_COST;
    }
    nations
        .city_mut(nation, production)
        .power_plant_upgrade_queued = enabled;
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

pub(super) fn region_capacity(pending_actions: &PendingActions, owned_region_count: usize) -> i16 {
    let divisor = if pending_actions.0[PendingActionKind::AnnexedGreatPowerCapitalExpansion]
        .status()
        .has_reached(crate::PendingActionStatus::HANDLED)
    {
        3
    } else {
        4
    };
    (owned_region_count / divisor).max(1) as i16
}

#[cfg(test)]
mod tests {
    use super::*;
    use bevy_ecs::prelude::{Res, World};

    use crate::test_support::city;

    fn can_afford_power_plant_upgrade(nation: MajorNationId, world: &mut World) -> bool {
        world.access(
            |nations: Res<NationEntities>,
             treasuries: Query<&Treasury>,
             credits: Query<&Credit>| {
                super::can_afford_power_plant_upgrade(nation, &nations, &treasuries, &credits)
            },
        )
    }

    fn city_order_quantity(nation: MajorNationId, order: CityOrderId, world: &mut World) -> i16 {
        world.access(
            |nations: Res<NationEntities>, city_orders: Query<&CityOrders>| {
                crate::city::production::api::city_order_quantity(
                    nation,
                    order,
                    &nations,
                    &city_orders,
                )
            },
        )
    }

    fn facility_expansion(
        nation: MajorNationId,
        facility: ExpandableFacility,
        world: &mut World,
    ) -> FacilityExpansion {
        world.access(
            |nations: Res<NationEntities>,
             treasuries: Query<&Treasury>,
             eligible: Query<&DiplomacyEligible>,
             credits: Query<&Credit>,
             city_orders: Query<&CityOrders>,
             production: Query<&Production>,
             stockpiles: Query<&Stockpile>,
             workforces: Query<&Workforce>| {
                super::facility_expansion(
                    nation,
                    facility,
                    &nations,
                    &treasuries,
                    &eligible,
                    &credits,
                    &city_orders,
                    &production,
                    &stockpiles,
                    &workforces,
                )
            },
        )
    }

    fn order_power_plant_upgrade(
        nation: MajorNationId,
        world: &mut World,
    ) -> Result<(), OrderRefused> {
        world.access(
            |nations: Res<NationEntities>,
             mut treasuries: Query<&mut Treasury>,
             credits: Query<&Credit>,
             mut production: Query<&mut Production>| {
                super::order_power_plant_upgrade(
                    nation,
                    &nations,
                    &mut treasuries,
                    &credits,
                    &mut production,
                )
            },
        )
    }

    fn set_facility_expansion(
        nation: MajorNationId,
        facility: ExpandableFacility,
        enabled: bool,
        world: &mut World,
    ) -> Result<(), OrderLimit> {
        world.access(
            |nations: Res<NationEntities>,
             mut treasuries: Query<&mut Treasury>,
             eligible: Query<&DiplomacyEligible>,
             credits: Query<&Credit>,
             mut city_orders: Query<&mut CityOrders>,
             mut production: Query<&mut Production>,
             mut stockpiles: Query<&mut Stockpile>,
             mut workforces: Query<&mut Workforce>| {
                super::set_facility_expansion(
                    nation,
                    facility,
                    enabled,
                    &nations,
                    &mut treasuries,
                    &eligible,
                    &credits,
                    &mut city_orders,
                    &mut production,
                    &mut stockpiles,
                    &mut workforces,
                )
            },
        )
    }

    fn set_power_plant_upgrade(nation: MajorNationId, enabled: bool, world: &mut World) {
        world.access(
            |nations: Res<NationEntities>,
             mut treasuries: Query<&mut Treasury>,
             mut production: Query<&mut Production>| {
                super::set_power_plant_upgrade(
                    nation,
                    enabled,
                    &nations,
                    &mut treasuries,
                    &mut production,
                )
            },
        )
    }

    fn slot(value: u8) -> CityFacilitySlot {
        CityFacilitySlot::from_index(value).unwrap()
    }

    #[test]
    fn identifies_only_the_retail_capacity_center_slots() {
        let actual: Vec<CityFacilitySlot> = (0..CityFacilitySlot::COUNT)
            .map(CityFacilitySlot::from_usize)
            .filter(|slot| slot.is_capacity_center())
            .collect();
        assert_eq!(
            actual,
            [
                CityFacilitySlot::TextileMill,
                CityFacilitySlot::ClothingFactory,
                CityFacilitySlot::SteelMill,
                CityFacilitySlot::Metalworks,
                CityFacilitySlot::LumberMill,
                CityFacilitySlot::FurnitureFactory,
                CityFacilitySlot::OilRefinery,
                CityFacilitySlot::PowerPlant,
            ]
        );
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
            crate::PendingActionState::new(crate::PendingActionStatus::QUEUED, None);
        assert_eq!(
            production.max_building_capacity(slot(15), &pending_actions, 12),
            3
        );
        pending_actions.0[PendingActionKind::AnnexedGreatPowerCapitalExpansion] =
            crate::PendingActionState::new(crate::PendingActionStatus::HANDLED, None);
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
        let game = crate::test_support::game_state();
        let nation = MajorNationId::new(0);
        let world = &mut game.start();
        let mut level = |facility: ExpandableFacility, current| {
            world.city_mut::<Production>(nation).production_orders[facility.slot()] = current;
            facility_expansion(nation, facility, world).next_level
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
            crate::PendingActionState::new(crate::PendingActionStatus::HANDLED, None);
        pending_actions.0[PendingActionKind::UniversityExpansion] =
            crate::PendingActionState::new(crate::PendingActionStatus::from_retail(0x34), None);
        pending_actions.0[PendingActionKind::RailyardExpansion] =
            crate::PendingActionState::new(crate::PendingActionStatus::HANDLED, None);
        pending_actions.0[PendingActionKind::AnnexedGreatPowerCapitalExpansion] =
            crate::PendingActionState::new(crate::PendingActionStatus::HANDLED, None);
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
        let game = crate::test_support::game_state();
        let nation = MajorNationId::new(0);
        let facility = ExpandableFacility::SteelMill;
        let order = CityOrderId::Expansion(facility);

        let world = &mut game.start();
        for (current, expected) in [(0, 2), (4, 8), (8, 16)] {
            let quantity = expected - current;

            world.city_mut::<Production>(nation).production_orders[facility.slot()] = current;
            world.city_mut::<Stockpile>(nation)[ResourceKind::Lumber] = quantity;
            world.city_mut::<Stockpile>(nation)[ResourceKind::Steel] = quantity - 1;
            let terms = facility_expansion(nation, facility, world);
            assert_eq!(terms.next_capacity, expected);
            assert!(!terms.can_reserve);
            assert!(set_facility_expansion(nation, facility, true, world).is_err());
            assert_eq!(city_order_quantity(nation, order, world), 0);

            world.city_mut::<Stockpile>(nation)[ResourceKind::Steel] = quantity;
            assert!(facility_expansion(nation, facility, world).can_reserve);
            assert_eq!(
                set_facility_expansion(nation, facility, true, world),
                Ok(())
            );
            assert_eq!(city_order_quantity(nation, order, world), quantity);
            assert!(facility_expansion(nation, facility, world).can_reserve);
            for input in [ResourceKind::Lumber, ResourceKind::Steel] {
                assert_eq!(world.city::<Stockpile>(nation)[input], 0);
            }

            assert_eq!(
                set_facility_expansion(nation, facility, false, world),
                Ok(())
            );
            assert_eq!(city_order_quantity(nation, order, world), 0);
            for input in [ResourceKind::Lumber, ResourceKind::Steel] {
                assert_eq!(world.city::<Stockpile>(nation)[input], quantity);
            }
        }
    }

    #[test]
    fn power_plant_upgrade_checks_available_budget_and_only_charges_or_refunds_once() {
        let mut game = crate::test_support::game_state();
        let nation = MajorNationId::new(0);
        game.nations.major_mut(nation).common.treasury.0 = 4_999;
        let world = &mut game.start();
        assert!(!can_afford_power_plant_upgrade(nation, world));
        let refused = GameSnapshot::capture(world);
        assert_eq!(order_power_plant_upgrade(nation, world), Err(OrderRefused));
        assert_eq!(GameSnapshot::capture(world), refused);
        world.nation_mut::<Credit>(nation).diplomacy_budget_base = 100;
        assert!(can_afford_power_plant_upgrade(nation, world));

        assert_eq!(order_power_plant_upgrade(nation, world), Ok(()));
        set_power_plant_upgrade(nation, true, world);
        assert_eq!(world.nation::<Treasury>(nation).0, -1);
        assert!(world.city::<Production>(nation).power_plant_upgrade_queued);
        assert!(!can_afford_power_plant_upgrade(nation, world));

        set_power_plant_upgrade(nation, false, world);
        set_power_plant_upgrade(nation, false, world);
        assert_eq!(world.nation::<Treasury>(nation).0, 4_999);
        assert!(!world.city::<Production>(nation).power_plant_upgrade_queued);
        assert!(can_afford_power_plant_upgrade(nation, world));
    }
}
