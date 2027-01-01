//! The missions of the computer players. Each one is an entity with an
//! objective and the forces assigned to it.

use crate::components::Owner;
use crate::game::GamePart;
use crate::navy_orders::roster::free_task_force;
use crate::{
    ArmyMissionState, AttackMissionState, MilitaryUnitId, MissionData, MissionId, MissionRecord,
    MissionRecords, NationId, NavyMissionSelection, NavyMissionState, OceanZoneId, ProvinceId,
    ShipId, TaskForceId, WorldAccess,
};
use bevy_ecs::prelude::*;
use indexmap::{IndexMap, IndexSet};
use std::collections::HashMap;

/// Every mission in planning order. Those of one nation stay together.
#[derive(Default, Resource)]
pub struct MissionRoster(Vec<Entity>);

impl MissionRoster {
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = Entity> + '_ {
        self.0.iter().copied()
    }

    /// Changes the order in which the missions are planned.
    pub(crate) fn sort_by_cached_key<K: Ord>(&mut self, key: impl FnMut(&Entity) -> K) {
        self.0.sort_by_cached_key(key);
    }
}

/// Where an army attacks and where it gathers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Attack {
    pub present_province: Option<ProvinceId>,
    pub target_province: ProvinceId,
    pub amassing_province: Option<ProvinceId>,
}

#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub enum MissionObjective {
    AttackProvince(Attack),
    Invade(Attack),
    DefendProvince(ProvinceId),
    ControlSeaZone,
    Escort,
    ScatteredShips,
    BlockadePort(OceanZoneId),
    Beachhead,
}

/// The land units that carry out a mission.
#[derive(Clone, Component, Debug, PartialEq)]
pub struct ArmyAssignment {
    pub required: [f32; 5],
    pub units: IndexSet<Entity>,
}

/// The ships that carry out a mission, and where they go.
#[derive(Clone, Component, Debug, PartialEq)]
pub struct NavyAssignment {
    pub target_zone: Option<OceanZoneId>,
    pub resolved_port_zone: Option<OceanZoneId>,
    pub selected_ship: Option<Entity>,
    pub task_force: Option<Entity>,
    pub selection: NavyMissionSelection,
    pub required: [f32; 4],
    pub ships: IndexMap<Entity, bool>,
}

impl NavyAssignment {
    /// Where the ships go next.
    pub(crate) fn destination(&self) -> Option<OceanZoneId> {
        match self.selection {
            NavyMissionSelection::AssembleAtPort => self.resolved_port_zone,
            NavyMissionSelection::EvadeAtTarget | NavyMissionSelection::ExecuteAtTarget => {
                self.target_zone
            }
        }
    }
}

/// The nation that held an attack's target when it was planned.
#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct PathNation(pub Option<NationId>);

/// Open retail lifecycle code; currently produced as 2 and preserved from saves.
#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct MissionStage(pub u8);

#[derive(Clone, Copy, Component, Debug, PartialEq)]
pub struct Importance(pub f32);

/// Whether retail's AI assignment pass is currently holding a mission.
#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct Held(pub bool);

/// Open retail status byte; bit zero is consumed by current retail AI logic.
#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct MissionMarker(pub u8);

/// What the review of the missions changes, and what it goes by.
pub(crate) type ReviewedMissions<'w, 's> = Query<
    'w,
    's,
    (
        &'static Owner,
        &'static MissionObjective,
        &'static mut MissionStage,
        &'static mut Importance,
        Option<&'static mut ArmyAssignment>,
        Option<&'static mut NavyAssignment>,
    ),
>;

/// Plan a mission after the others of its nation.
pub(crate) fn plan_mission(id: MissionId, mission: MissionRecord, world: &mut World) {
    let nation = mission.nation;
    let position = world.access(|roster: Res<MissionRoster>, nations: Query<&Owner>| {
        let nations: Vec<_> = nations
            .iter_many(roster.iter())
            .flatten()
            .map(|owner| owner.0)
            .collect();
        nations
            .iter()
            .rposition(|&queued| queued == nation)
            .map(|last| last + 1)
            .or_else(|| {
                nations
                    .iter()
                    .position(|queued| queued.get() > nation.get())
            })
            .unwrap_or(nations.len())
    });
    let links = Links::of(world);
    let mission = spawn_mission(id, mission, &links, world);
    world
        .resource_mut::<MissionRoster>()
        .0
        .insert(position, mission);
}

/// TNavyMission::Free also retires its task force. Invasion missions
/// own their naval assignment through the beachhead.
pub(crate) fn remove_mission(mission: Entity, world: &mut World) {
    world
        .resource_mut::<MissionRoster>()
        .0
        .retain(|&other| other != mission);
    let force = world
        .get::<NavyAssignment>(mission)
        .and_then(|navy| navy.task_force);
    world.despawn(mission);
    if let Some(force) = force {
        free_task_force(force, world);
    }
}

/// The entities of the units, ships and forces that a saved mission names.
struct Links {
    units: HashMap<MilitaryUnitId, Entity>,
    ships: HashMap<ShipId, Entity>,
    forces: HashMap<TaskForceId, Entity>,
}

impl Links {
    fn of(world: &mut World) -> Self {
        world.access(
            |units: Query<(Entity, &MilitaryUnitId)>,
             ships: Query<(Entity, &ShipId)>,
             forces: Query<(Entity, &TaskForceId)>| Self {
                units: crate::army::units_by_id(&units),
                ships: ships.iter().map(|(ship, &id)| (id, ship)).collect(),
                forces: forces.iter().map(|(force, &id)| (id, force)).collect(),
            },
        )
    }

    fn army(&self, army: ArmyMissionState) -> ArmyAssignment {
        ArmyAssignment {
            required: army.required_equipage_bits.map(f32::from_bits),
            units: army.units.iter().map(|unit| self.units[unit]).collect(),
        }
    }

    fn navy(&self, navy: NavyMissionState) -> NavyAssignment {
        NavyAssignment {
            target_zone: navy.target_zone,
            resolved_port_zone: navy.resolved_port_zone,
            selected_ship: navy.selected_ship.map(|ship| self.ships[&ship]),
            task_force: navy.task_force.map(|force| self.forces[&force]),
            selection: navy.state,
            required: navy.required_equipage_bits.map(f32::from_bits),
            ships: navy
                .ships
                .into_iter()
                .map(|(ship, selected)| (self.ships[&ship], selected))
                .collect(),
        }
    }
}

fn spawn_mission(
    id: MissionId,
    mission: MissionRecord,
    links: &Links,
    world: &mut World,
) -> Entity {
    let split = |attack: AttackMissionState| {
        (
            Attack {
                present_province: attack.present_province,
                target_province: attack.target_province,
                amassing_province: attack.amassing_province,
            },
            Some(attack.army),
        )
    };
    let (objective, army, navy) = match mission.data {
        MissionData::AttackProvince(attack) => {
            let (attack, army) = split(attack);
            (MissionObjective::AttackProvince(attack), army, None)
        }
        MissionData::Invade { attack, beachhead } => {
            let (attack, army) = split(attack);
            (MissionObjective::Invade(attack), army, beachhead)
        }
        MissionData::DefendProvince { province, army } => {
            (MissionObjective::DefendProvince(province), Some(army), None)
        }
        MissionData::ControlSeaZone(navy) => (MissionObjective::ControlSeaZone, None, Some(navy)),
        MissionData::Escort(navy) => (MissionObjective::Escort, None, Some(navy)),
        MissionData::ScatteredShips(navy) => (MissionObjective::ScatteredShips, None, Some(navy)),
        MissionData::BlockadePort { navy, port_zone } => {
            (MissionObjective::BlockadePort(port_zone), None, Some(navy))
        }
        MissionData::Beachhead(navy) => (MissionObjective::Beachhead, None, Some(navy)),
    };
    let mut entity = world.spawn((
        id,
        Owner(mission.nation),
        objective,
        PathNation(mission.path_nation),
        MissionStage(mission.state),
        Importance(f32::from_bits(mission.importance_bits)),
        Held(mission.held),
        MissionMarker(mission.marker),
    ));
    if let Some(army) = army {
        entity.insert(links.army(army));
    }
    if let Some(navy) = navy {
        entity.insert(links.navy(navy));
    }
    entity.id()
}

impl GamePart for MissionRecords {
    fn install(self, world: &mut World) {
        Self::remove(world);
        let links = Links::of(world);
        let missions = self
            .into_iter()
            .map(|(id, mission)| spawn_mission(id, mission, &links, world))
            .collect();
        world.insert_resource(MissionRoster(missions));
    }

    fn capture(world: &World) -> Self {
        world
            .resource::<MissionRoster>()
            .iter()
            .map(|mission| record(world.entity(mission), world))
            .collect()
    }

    fn remove(world: &mut World) {
        if let Some(MissionRoster(missions)) = world.remove_resource() {
            for mission in missions {
                world.despawn(mission);
            }
        }
    }
}

fn army_record(army: &ArmyAssignment, world: &World) -> ArmyMissionState {
    ArmyMissionState {
        required_equipage_bits: army.required.map(f32::to_bits),
        units: army.units.iter().map(|&unit| id(unit, world)).collect(),
    }
}

fn navy_record(navy: &NavyAssignment, world: &World) -> NavyMissionState {
    NavyMissionState {
        target_zone: navy.target_zone,
        resolved_port_zone: navy.resolved_port_zone,
        selected_ship: navy.selected_ship.map(|ship| id(ship, world)),
        task_force: navy.task_force.map(|force| id(force, world)),
        state: navy.selection,
        required_equipage_bits: navy.required.map(f32::to_bits),
        ships: navy
            .ships
            .iter()
            .map(|(&ship, &selected)| (id(ship, world), selected))
            .collect(),
    }
}

fn id<Id: Component + Copy>(entity: Entity, world: &World) -> Id {
    *world
        .get(entity)
        .expect("a mission lets go of what is removed")
}

fn record(mission: EntityRef, world: &World) -> (MissionId, MissionRecord) {
    let (&id, nation, &objective, path_nation, stage, importance, held, marker) = mission
        .get_components::<(
            &MissionId,
            &Owner,
            &MissionObjective,
            &PathNation,
            &MissionStage,
            &Importance,
            &Held,
            &MissionMarker,
        )>()
        .expect("a mission has all its components");
    let army = mission.get().map(|army| army_record(army, world));
    let navy = mission.get().map(|navy| navy_record(navy, world));
    let attack = |attack: Attack, army: Option<ArmyMissionState>| AttackMissionState {
        army: army.expect("an attack has an army"),
        present_province: attack.present_province,
        target_province: attack.target_province,
        amassing_province: attack.amassing_province,
    };
    const NAVAL: &str = "a naval mission has ships assigned";
    let data = match objective {
        MissionObjective::AttackProvince(target) => {
            MissionData::AttackProvince(attack(target, army))
        }
        MissionObjective::Invade(target) => MissionData::Invade {
            attack: attack(target, army),
            beachhead: navy,
        },
        MissionObjective::DefendProvince(province) => MissionData::DefendProvince {
            province,
            army: army.expect("a defense has an army"),
        },
        MissionObjective::ControlSeaZone => MissionData::ControlSeaZone(navy.expect(NAVAL)),
        MissionObjective::Escort => MissionData::Escort(navy.expect(NAVAL)),
        MissionObjective::ScatteredShips => MissionData::ScatteredShips(navy.expect(NAVAL)),
        MissionObjective::BlockadePort(port_zone) => MissionData::BlockadePort {
            navy: navy.expect(NAVAL),
            port_zone,
        },
        MissionObjective::Beachhead => MissionData::Beachhead(navy.expect(NAVAL)),
    };
    let record = MissionRecord {
        nation: nation.0,
        data,
        path_nation: path_nation.0,
        state: stage.0,
        importance_bits: importance.0.to_bits(),
        held: held.0,
        marker: marker.0,
    };
    (id, record)
}
