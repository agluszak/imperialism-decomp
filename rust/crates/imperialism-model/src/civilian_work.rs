use crate::*;
use bevy_ecs::prelude::*;

/// One-shot feedback delivered when TCivMgr::Cycle activates an idle unit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CivilianCompletion {
    MineralsDiscovered,
    Rail,
    Depot,
    Port,
    Development(CivilianUnitKind),
}

/// A recovered civilian work-order kind.
#[derive(Clone, Component, Debug, serde::Deserialize, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CivilianWorkOrder {
    Idle,
    Redeploy { source: TileId, turns: i16 },
    Sleep,
    Later,
    Done,
    LayRail { segment: RailSegment, turns: i16 },
    BuildDepot { source: TileId, turns: i16 },
    BuildPort { source: TileId, turns: i16 },
    Prospect { source: TileId, turns: i16 },
    DevelopResource { source: TileId, turns: i16 },
    BuildFort { source: TileId, turns: i16 },
    PurchaseLand { source: TileId, turns: i16 },
}

impl CivilianWorkOrder {
    pub fn is_selectable(&self) -> bool {
        matches!(self, Self::Idle | Self::Sleep | Self::Later)
    }

    /// True when this order becomes idle on this turn.
    pub fn advance(&mut self) -> bool {
        let turns = match self {
            Self::LayRail { turns, .. }
            | Self::BuildDepot { turns, .. }
            | Self::BuildPort { turns, .. }
            | Self::Prospect { turns, .. }
            | Self::DevelopResource { turns, .. }
            | Self::BuildFort { turns, .. }
            | Self::PurchaseLand { turns, .. } => turns,
            Self::Sleep | Self::Idle => return false,
            Self::Redeploy { .. } | Self::Later | Self::Done => return true,
        };
        // TCivUnit::ContinueOrders decrements a signed short before testing
        // it. A loaded order can already be at zero.
        *turns = turns.wrapping_sub(1);
        *turns < 1
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
pub struct RailSegment {
    origin: TileId,
    destination: TileId,
    direction: HexDirection,
}

impl<'de> serde::Deserialize<'de> for RailSegment {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(serde::Deserialize)]
        struct SerializedRailSegment {
            origin: TileId,
            destination: TileId,
            direction: HexDirection,
        }

        let segment = SerializedRailSegment::deserialize(deserializer)?;
        let valid = Self::between(
            crate::MapTopology::Wrapping,
            segment.origin,
            segment.destination,
        )
        .is_some_and(|valid| valid.direction == segment.direction);
        valid
            .then_some(Self {
                origin: segment.origin,
                destination: segment.destination,
                direction: segment.direction,
            })
            .ok_or_else(|| serde::de::Error::custom("rail segment is not an adjacent direction"))
    }
}

impl RailSegment {
    pub fn between(
        topology: crate::MapTopology,
        origin: TileId,
        destination: TileId,
    ) -> Option<Self> {
        let direction = crate::MapGeometry::new(topology).direction_to(origin, destination)?;
        Some(Self {
            origin,
            destination,
            direction,
        })
    }
    pub const fn origin(self) -> TileId {
        self.origin
    }
    pub const fn destination(self) -> TileId {
        self.destination
    }
    pub const fn direction(self) -> HexDirection {
        self.direction
    }
}
