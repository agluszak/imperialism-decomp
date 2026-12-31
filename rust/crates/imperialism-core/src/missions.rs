//! The missions of the computer players. Each one is an entity listed in a
//! [`Roster`], where a nation's missions stay together in planning order.
//!
//! [`Missions`] reads them and [`MissionsMut`] changes their facts. Planning and
//! ending a mission needs the world.

use crate::components::Owner;
use crate::navy_orders::roster::free_task_force;
use crate::roster::{GameObject, Records, Roster, insert_object_at, remove_object};
use crate::{MilitaryUnitId, MissionData, MissionId, NationId, WorldAccess};
use bevy_ecs::prelude::*;
use bevy_ecs::query::QueryData;
use bevy_ecs::system::SystemParam;
use serde::{Deserialize, Serialize};

/// The nation that held an attack's target when it was planned.
#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct PathNation(pub Option<NationId>);

/// Open retail lifecycle code; currently produced as 2 and preserved from saves.
#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct MissionStage(pub u8);

/// Exact IEEE-754 bits of the importance score.
#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct Importance(pub u32);

/// Whether retail's AI assignment pass is currently holding a mission.
#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct Held(pub bool);

/// Open retail status byte; bit zero is consumed by current retail AI logic.
#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct MissionMarker(pub u8);

#[derive(QueryData)]
#[query_data(mutable)]
pub struct MissionParts {
    id: &'static MissionId,
    pub(crate) nation: &'static Owner,
    pub(crate) data: &'static mut MissionData,
    path_nation: &'static PathNation,
    pub(crate) state: &'static mut MissionStage,
    pub(crate) importance_bits: &'static mut Importance,
    pub(crate) held: &'static mut Held,
    marker: &'static MissionMarker,
}

/// What the rules read about one mission.
#[derive(Clone, Copy, Debug)]
pub struct Mission<'a> {
    pub id: MissionId,
    pub nation: NationId,
    pub data: &'a MissionData,
    pub path_nation: Option<NationId>,
    pub state: u8,
    pub importance_bits: u32,
    pub held: bool,
    pub marker: u8,
}

/// Reads the missions.
#[derive(SystemParam)]
pub struct Missions<'w, 's> {
    roster: Res<'w, Roster<MissionId>>,
    missions: Query<'w, 's, MissionPartsReadOnly>,
}

macro_rules! read_missions {
    ($param:ident) => {
        impl $param<'_, '_> {
            fn view<'a>(mission: MissionPartsReadOnlyItem<'a, '_>) -> Mission<'a> {
                Mission {
                    id: *mission.id,
                    nation: mission.nation.0,
                    data: mission.data,
                    path_nation: mission.path_nation.0,
                    state: mission.state.0,
                    importance_bits: mission.importance_bits.0,
                    held: mission.held.0,
                    marker: mission.marker.0,
                }
            }

            pub fn iter(&self) -> impl DoubleEndedIterator<Item = Mission<'_>> {
                self.missions
                    .iter_many(self.roster.entities())
                    .map(|mission| Self::view(mission.expect("the roster lists missions")))
            }

            pub fn get(&self, id: MissionId) -> Option<Mission<'_>> {
                Some(Self::view(self.missions.get(self.roster.get(id)?).ok()?))
            }

            /// A mission known to exist.
            pub fn mission(&self, id: MissionId) -> Mission<'_> {
                self.get(id).expect("the mission exists")
            }
        }
    };
}

read_missions!(Missions);
read_missions!(MissionsMut);

/// Changes facts about existing missions.
#[derive(SystemParam)]
pub struct MissionsMut<'w, 's> {
    roster: Res<'w, Roster<MissionId>>,
    missions: Query<'w, 's, MissionParts>,
}

impl<'s> MissionsMut<'_, 's> {
    pub fn as_readonly(&self) -> Missions<'_, 's> {
        Missions {
            roster: Res::clone(&self.roster),
            missions: self.missions.as_readonly(),
        }
    }

    pub(crate) fn iter_mut(&mut self) -> impl Iterator<Item = MissionPartsItem<'_, 's>> {
        self.missions
            .iter_many_unique_mut(self.roster.entity_set())
            .map(|mission| mission.expect("the roster lists missions"))
    }

    pub(crate) fn get_mut(&mut self, id: MissionId) -> Option<MissionPartsItem<'_, 's>> {
        self.missions.get_mut(self.roster.get(id)?).ok()
    }

    /// A mission known to exist.
    pub(crate) fn mission_mut(&mut self, id: MissionId) -> MissionPartsItem<'_, 's> {
        self.get_mut(id).expect("the mission exists")
    }

    /// Take units off every army assignment, keeping the order of the others.
    pub(crate) fn release_units(&mut self, released: impl Fn(MilitaryUnitId) -> bool) {
        for mut mission in &mut self.missions {
            if mission
                .data
                .army()
                .is_some_and(|army| army.units.iter().any(|&unit| released(unit)))
                && let Some(army) = mission.data.army_mut()
            {
                army.units.retain(|&unit| !released(unit));
            }
        }
    }
}

/// Plan a mission after the others of its nation.
pub(crate) fn insert_mission(id: MissionId, mission: MissionRecord, world: &mut World) {
    let nation = mission.nation;
    let position = world.access(|missions: Missions| {
        missions
            .iter()
            .enumerate()
            .filter_map(|(index, queued)| (queued.nation == nation).then_some(index + 1))
            .last()
            .unwrap_or_else(|| {
                missions
                    .iter()
                    .position(|queued| queued.nation.get() > nation.get())
                    .unwrap_or(missions.iter().count())
            })
    });
    insert_object_at(position, id, mission, world);
}

/// TNavyMission::Free also retires its task force. Invasion missions
/// own their naval assignment through the beachhead.
pub(crate) fn remove_mission(id: MissionId, world: &mut World) {
    if let Some(mission) = remove_object(id, world)
        && let Some(force) = mission.data.navy().and_then(|navy| navy.task_force)
    {
        free_task_force(force, world);
    }
}

/// A mission outside a running game.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MissionRecord {
    pub nation: NationId,
    pub data: MissionData,
    pub path_nation: Option<NationId>,
    pub state: u8,
    pub importance_bits: u32,
    pub held: bool,
    pub marker: u8,
}

pub type MissionRecords = Records<MissionId>;

impl GameObject for MissionId {
    type Record = MissionRecord;

    fn components(mission: MissionRecord) -> impl Bundle {
        (
            Owner(mission.nation),
            mission.data,
            PathNation(mission.path_nation),
            MissionStage(mission.state),
            Importance(mission.importance_bits),
            Held(mission.held),
            MissionMarker(mission.marker),
        )
    }

    fn record(entity: EntityRef<'_>) -> MissionRecord {
        let mission = entity
            .get_components::<MissionPartsReadOnly>()
            .expect("a mission has all its components");
        MissionRecord {
            nation: mission.nation.0,
            data: mission.data.clone(),
            path_nation: mission.path_nation.0,
            state: mission.state.0,
            importance_bits: mission.importance_bits.0,
            held: mission.held.0,
            marker: mission.marker.0,
        }
    }
}
