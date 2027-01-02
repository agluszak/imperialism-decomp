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

    pub fn max_expandable_capacity(&self, slot: CityFacilitySlot) -> i16 {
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

pub fn region_capacity(pending_actions: &PendingActions, owned_region_count: usize) -> i16 {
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
}
