use crate::*;
use serde::{Deserialize, Serialize};

/// TSimMgr::SetFlags persists these visits until the next season.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManagementScreen {
    Diplomacy,
    City,
    Technology,
    Trade,
    Transport,
}

impl ManagementScreen {
    pub const fn flag(self) -> u32 {
        match self {
            Self::Diplomacy => 1,
            Self::City => 0x10,
            Self::Technology => 0x40,
            Self::Trade => 0x100,
            Self::Transport => 0x1000,
        }
    }
}

impl TurnState {
    pub fn visited(&self, screen: ManagementScreen) -> bool {
        self.turn_flow_status_flags & screen.flag() != 0
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum CityGap {
    Transport,
    Army,
    Textiles,
    MerchantFleet,
    Navy,
    Steel,
    Labor,
    Lumber,
    OilDrilling,
    MissingRefinery,
    Refining,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum TurnAdvice {
    City {
        gap: CityGap,
        leader: MajorNationId,
    },
    LostInfluence {
        minor: MinorNationId,
        favorite: MajorNationId,
    },
    LostTrade {
        minor: MinorNationId,
        favorite: MajorNationId,
    },
    WarDeclared(NationId),
    UndefendedCoast(Vec<OceanZoneId>),
    DisconnectedTowns(Vec<ProvinceId>),
    FoodSubstitution,
    TechnologyReminder,
}
