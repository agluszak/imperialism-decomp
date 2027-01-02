use crate::*;
use bevy_ecs::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

/// Land battle that retail would open as a modal tactical view.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PendingLandBattle {
    pub province: ProvinceId,
    pub attacker_nation: NationId,
    pub defender_nation: NationId,
    pub attacker_units: Vec<MilitaryUnitId>,
    pub defender_units: Vec<MilitaryUnitId>,
}

/// Remaining `DoCombatMoves` work after a tactical battle stop.
///
/// Preserve retail's stack order without reforming or re-rolling sort keys.
/// The current battle owns the attackers, so only their retreat source is
/// needed from the interrupted stack.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct CombatMovesContinuation {
    pub remaining: VecDeque<ArmyStack<MilitaryUnitId>>,
    pub retreat_source: Option<ProvinceId>,
    pub owner_cache: ProvinceTable<Option<NationId>>,
    pub battle: PendingLandBattle,
    pub army_battle: Option<Box<ArmyBattle>>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ArmyStack<Unit = Entity> {
    pub dest: ProvinceId,
    pub owner: NationId,
    pub source: ProvinceId,
    pub units: Vec<Unit>,
    pub sort_key: i16,
}

impl<Unit> ArmyStack<Unit> {
    pub fn with_units<Other>(self, units: impl FnMut(Unit) -> Option<Other>) -> ArmyStack<Other> {
        ArmyStack {
            dest: self.dest,
            owner: self.owner,
            source: self.source,
            units: self.units.into_iter().filter_map(units).collect(),
            sort_key: self.sort_key,
        }
    }
}
