use crate::{MapMgr, NationId, ProvinceId};
use enum_map::{Enum, EnumMap};
use serde::{Deserialize, Serialize};

#[derive(
    Clone, Copy, Debug, Default, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ProvinceDevelopmentStage {
    #[default]
    None,
    Village,
    Town,
}

impl ProvinceDevelopmentStage {
    pub const fn from_retail(value: i8) -> Option<Self> {
        match value {
            0 => Some(Self::None),
            1 => Some(Self::Village),
            2 => Some(Self::Town),
            _ => None,
        }
    }

    pub const fn retail(self) -> i8 {
        match self {
            Self::None => 0,
            Self::Village => 1,
            Self::Town => 2,
        }
    }
}

/// Retail province fort levels.
#[derive(
    Clone, Copy, Debug, Default, Deserialize, Enum, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum FortLevel {
    #[default]
    None,
    One,
    Two,
    Three,
}

pub type FortLevelTable<T> = EnumMap<FortLevel, T>;

impl FortLevel {
    pub const fn from_retail(value: i8) -> Option<Self> {
        match value {
            0 => Some(Self::None),
            1 => Some(Self::One),
            2 => Some(Self::Two),
            3 => Some(Self::Three),
            _ => None,
        }
    }

    pub const fn retail(self) -> i8 {
        match self {
            Self::None => 0,
            Self::One => 1,
            Self::Two => 2,
            Self::Three => 3,
        }
    }

    pub const fn next(self) -> Option<Self> {
        match self {
            Self::None => Some(Self::One),
            Self::One => Some(Self::Two),
            Self::Two => Some(Self::Three),
            Self::Three => None,
        }
    }
}

/// A country's current relationship to an imperial master.
#[derive(
    bevy_ecs::component::Component,
    Clone,
    Copy,
    Debug,
    Default,
    Deserialize,
    Eq,
    PartialEq,
    Serialize,
)]
#[serde(tag = "kind", content = "nation", rename_all = "snake_case")]
pub enum CountryStatus {
    #[default]
    Independent,
    ProtectorateOf(NationId),
    ColonyOf(NationId),
}

impl CountryStatus {
    pub fn is_colony_of(self, nation: NationId) -> bool {
        matches!(self, Self::ColonyOf(master) if master == nation)
    }
}

impl MapMgr {
    /// Index a newly built map in retail tile and direction order. Each edge
    /// keeps the first tile reached in the neighboring province as its anchor.
    /// Saved games already carry their own ordered lists.
    pub fn index_province_neighbors(&mut self, max_neighbors: usize) {
        let geometry = self.geometry();
        for province in ProvinceId::all() {
            let record = &mut self.provinces[province];
            record.adjacency.clear();
            record.adjacency_anchor_tiles.clear();
            for &tile in &record.linked_tiles {
                for neighbor in geometry.neighbors(tile).into_iter().flatten() {
                    let Some(other) = self.tiles[usize::from(neighbor.get())].province else {
                        continue;
                    };
                    if other != province
                        && record.adjacency.len() < max_neighbors
                        && !record.adjacency.contains(&other)
                    {
                        record.adjacency.push(other);
                        record.adjacency_anchor_tiles.push(neighbor);
                    }
                }
            }
        }
    }
}
