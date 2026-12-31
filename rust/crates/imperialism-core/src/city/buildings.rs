use crate::city::production::api::{city_order_limit, set_city_order_quantity};
use crate::*;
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

impl CityState {
    pub const POWER_PLANT_UPGRADE_COST: i32 = 5_000;

    pub fn max_building_capacity(
        &self,
        slot: CityFacilitySlot,
        owner: &GreatPowerState,
        owned_region_count: usize,
    ) -> i16 {
        if slot == CityFacilitySlot::RegionalPopulation {
            return region_capacity(owner, owned_region_count);
        }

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
        owner: &GreatPowerState,
        owned_region_count: usize,
    ) -> i16 {
        if slot == CityFacilitySlot::RegionalPopulation {
            region_capacity(owner, owned_region_count)
        } else {
            self.production_orders[slot]
        }
    }

    pub fn next_building_type(
        &self,
        slot: CityFacilitySlot,
        owner: &GreatPowerState,
        owned_region_count: usize,
        active_nation_has_technology_15: bool,
    ) -> i16 {
        let building_type = self.building_type(slot, owner, owned_region_count);
        let status = &owner.pending_actions;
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

impl MajorNation {
    fn expansion_capacity(&self, facility: ExpandableFacility) -> (i16, i16) {
        let slot = facility.slot();
        let capacity =
            self.city
                .max_building_capacity(slot, &self.economy, self.common.owned_region_count());
        (capacity, capacity - self.city.production_orders[slot])
    }
}

pub fn facility_expansion(
    nation: MajorNationId,
    facility: ExpandableFacility,
    nations: &Nations,
) -> FacilityExpansion {
    let (next_capacity, additional) = nations.major(nation).expansion_capacity(facility);
    let limit = city_order_limit(nation, CityOrderId::Expansion(facility), nations);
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
    nations: &mut Nations,
) -> Result<(), OrderLimit> {
    let quantity = if enabled {
        let (_, additional) = nations.major(nation).expansion_capacity(facility);
        additional
    } else {
        0
    };
    set_city_order_quantity(nation, CityOrderId::Expansion(facility), quantity, nations)
}

pub fn can_afford_power_plant_upgrade(nation: MajorNationId, nations: &Nations) -> bool {
    let major = nations.major(nation);
    major
        .economy
        .available_diplomacy_budget(major.common.treasury)
        >= CityState::POWER_PLANT_UPGRADE_COST
}

/// Queue the upgrade from the building dialog, which cannot be confirmed
/// without the funds.
pub fn order_power_plant_upgrade(
    nation: MajorNationId,
    nations: &mut Nations,
) -> Result<(), OrderRefused> {
    if !can_afford_power_plant_upgrade(nation, nations) {
        return Err(OrderRefused);
    }
    set_power_plant_upgrade(nation, true, nations);
    Ok(())
}

/// Queues or cancels the city's power-plant upgrade and applies its
/// corresponding treasury charge or refund.
pub fn set_power_plant_upgrade(nation: MajorNationId, enabled: bool, nations: &mut Nations) {
    let MajorNation { common, city, .. } = nations.major_mut(nation);
    if enabled == city.power_plant_upgrade_queued {
        return;
    }
    if enabled {
        common.treasury -= CityState::POWER_PLANT_UPGRADE_COST;
    } else {
        common.treasury += CityState::POWER_PLANT_UPGRADE_COST;
    }
    city.power_plant_upgrade_queued = enabled;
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

pub(super) fn region_capacity(owner: &GreatPowerState, owned_region_count: usize) -> i16 {
    let divisor = if owner.pending_actions[PendingActionKind::AnnexedGreatPowerCapitalExpansion]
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
    use crate::city::production::api::city_order_quantity;
    use crate::test_support::{city, great_power_state};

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
        let mut state = city();
        let owner = great_power_state();

        for (current, expected) in [(0, 2), (2, 4), (4, 8), (5, 13)] {
            state.production_orders[slot(0)] = current;
            assert_eq!(state.max_building_capacity(slot(0), &owner, 0), expected);
        }
        for (current, expected) in [(0, 1), (1, 2), (2, 4), (3, 7)] {
            state.production_orders[slot(1)] = current;
            assert_eq!(state.max_building_capacity(slot(1), &owner, 0), expected);
        }
        state.production_orders[slot(9)] = 12;
        assert_eq!(state.max_building_capacity(slot(9), &owner, 0), 13);
    }

    #[test]
    fn derives_region_capacity_from_the_retail_status_threshold() {
        let state = city();
        let mut owner = great_power_state();
        owner.pending_actions[PendingActionKind::AnnexedGreatPowerCapitalExpansion] =
            crate::PendingActionState::new(crate::PendingActionStatus::QUEUED, None);
        assert_eq!(state.max_building_capacity(slot(15), &owner, 12), 3);
        owner.pending_actions[PendingActionKind::AnnexedGreatPowerCapitalExpansion] =
            crate::PendingActionState::new(crate::PendingActionStatus::HANDLED, None);
        assert_eq!(state.max_building_capacity(slot(15), &owner, 12), 4);
        assert_eq!(state.max_building_capacity(slot(15), &owner, 2), 1);
    }

    #[test]
    fn classifies_next_building_levels_at_retail_boundaries() {
        let mut game = crate::test_support::game_state();
        let nation = MajorNationId::new(0);
        let mut level = |facility: ExpandableFacility, current| {
            game.nations.city_mut(nation).production_orders[facility.slot()] = current;
            facility_expansion(nation, facility, &game.nations).next_level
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
        let mut state = city();
        let mut owner = great_power_state();
        state.production_orders[slot(0)] = 32;
        state.production_orders[slot(1)] = 8;
        state.production_orders[slot(6)] = 1;
        assert_eq!(state.next_building_type(slot(0), &owner, 0, false), 3);
        assert_eq!(state.next_building_type(slot(1), &owner, 0, false), 2);
        assert_eq!(state.next_building_type(slot(6), &owner, 0, false), 1);
        assert_eq!(state.next_building_type(slot(7), &owner, 0, true), 2);

        owner.pending_actions[PendingActionKind::ConquestMonumentArmory] =
            crate::PendingActionState::new(crate::PendingActionStatus::HANDLED, None);
        owner.pending_actions[PendingActionKind::UniversityExpansion] =
            crate::PendingActionState::new(crate::PendingActionStatus::from_retail(0x34), None);
        owner.pending_actions[PendingActionKind::RailyardExpansion] =
            crate::PendingActionState::new(crate::PendingActionStatus::HANDLED, None);
        owner.pending_actions[PendingActionKind::AnnexedGreatPowerCapitalExpansion] =
            crate::PendingActionState::new(crate::PendingActionStatus::HANDLED, None);
        assert_eq!(state.next_building_type(slot(8), &owner, 0, false), 3);
        assert_eq!(state.next_building_type(slot(10), &owner, 0, false), 3);
        assert_eq!(state.next_building_type(slot(14), &owner, 0, false), 2);
        assert_eq!(state.next_building_type(slot(15), &owner, 9, false), 2);
    }

    #[test]
    fn construction_and_expansion_reserve_the_exact_step_until_cancelled() {
        let mut game = crate::test_support::game_state();
        let nation = MajorNationId::new(0);
        let facility = ExpandableFacility::SteelMill;
        let order = CityOrderId::Expansion(facility);

        for (current, expected) in [(0, 2), (4, 8), (8, 16)] {
            let quantity = expected - current;
            let city = game.nations.city_mut(nation);
            city.production_orders[facility.slot()] = current;
            city.stockpile[ResourceKind::Lumber] = quantity;
            city.stockpile[ResourceKind::Steel] = quantity - 1;
            let terms = facility_expansion(nation, facility, &game.nations);
            assert_eq!(terms.next_capacity, expected);
            assert!(!terms.can_reserve);
            assert!(set_facility_expansion(nation, facility, true, &mut game.nations).is_err());
            assert_eq!(city_order_quantity(nation, order, &game.nations), 0);

            game.nations.city_mut(nation).stockpile[ResourceKind::Steel] = quantity;
            assert!(facility_expansion(nation, facility, &game.nations).can_reserve);
            assert_eq!(
                set_facility_expansion(nation, facility, true, &mut game.nations),
                Ok(())
            );
            assert_eq!(city_order_quantity(nation, order, &game.nations), quantity);
            assert!(facility_expansion(nation, facility, &game.nations).can_reserve);
            for input in [ResourceKind::Lumber, ResourceKind::Steel] {
                assert_eq!(game.nations.city(nation).stockpile[input], 0);
            }

            assert_eq!(
                set_facility_expansion(nation, facility, false, &mut game.nations),
                Ok(())
            );
            assert_eq!(city_order_quantity(nation, order, &game.nations), 0);
            for input in [ResourceKind::Lumber, ResourceKind::Steel] {
                assert_eq!(game.nations.city(nation).stockpile[input], quantity);
            }
        }
    }

    #[test]
    fn power_plant_upgrade_checks_available_budget_and_only_charges_or_refunds_once() {
        let mut game = crate::test_support::game_state();
        let nation = MajorNationId::new(0);
        game.nations.major_mut(nation).common.treasury = 4_999;
        assert!(!can_afford_power_plant_upgrade(nation, &game.nations));
        let refused = game.clone();
        assert_eq!(
            order_power_plant_upgrade(nation, &mut game.nations),
            Err(OrderRefused)
        );
        assert_eq!(game, refused);
        game.nations.major_mut(nation).economy.diplomacy_budget_base = 100;
        assert!(can_afford_power_plant_upgrade(nation, &game.nations));

        assert_eq!(order_power_plant_upgrade(nation, &mut game.nations), Ok(()));
        set_power_plant_upgrade(nation, true, &mut game.nations);
        assert_eq!(game.nations.major(nation).common.treasury, -1);
        assert!(game.nations.city(nation).power_plant_upgrade_queued);
        assert!(!can_afford_power_plant_upgrade(nation, &game.nations));

        set_power_plant_upgrade(nation, false, &mut game.nations);
        set_power_plant_upgrade(nation, false, &mut game.nations);
        assert_eq!(game.nations.major(nation).common.treasury, 4_999);
        assert!(!game.nations.city(nation).power_plant_upgrade_queued);
        assert!(can_afford_power_plant_upgrade(nation, &game.nations));
    }
}
