//! Military units. Each one is an entity that stands in a province, unless it was
//! detached in battle and awaits removal.

mod commands;

pub(crate) use commands::observe as observe_commands;
pub use commands::{
    AdjustAvailability, ArmyAvailabilityChange, DismissMarked, RenameUnit, ToggleReady, UpgradeUnit,
};

use crate::TaskForceOrder;
use crate::civilians::CycleOrder;
use crate::components::{Experience, Owner, Strength, UnitName};
use crate::game::GamePart;
use crate::{
    ArmyAssignment, MilitaryEra, MilitaryOrderCode, MilitaryOrderRecord, MilitaryUnitId,
    MilitaryUnitKind, MilitaryUnitRecord, MilitaryUnitRecords, ProvinceEntities, ProvinceId,
    ShipType, WorldAccess,
};
use bevy_ecs::prelude::*;
use std::cmp::Reverse;
use std::collections::HashMap;

/// When a unit was raised, compared with the others. Rules that go through the
/// units in order follow it.
#[derive(Clone, Copy, Component, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Seniority(u32);

/// The province a unit stands in.
#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct StationedIn(pub Entity);

/// The unit's number in its nation's naming sequence, or zero before it is named.
#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct RosterNumber(pub i16);

#[derive(Clone, Copy, Component, Debug, Default, Eq, PartialEq)]
pub struct MilitaryOrder {
    pub code: MilitaryOrderCode,
    /// The province that the unit marches to.
    pub target: Option<Entity>,
}

impl MilitaryOrder {
    pub(crate) fn new(code: MilitaryOrderCode) -> Self {
        Self { code, target: None }
    }

    pub(crate) fn march(target: Entity) -> Self {
        Self {
            code: MilitaryOrderCode::Redeploy,
            target: Some(target),
        }
    }

    /// Whether the unit waits for an order that it can carry out.
    pub(crate) fn awaits(&self, kind: MilitaryUnitKind) -> bool {
        self.code == MilitaryOrderCode::Idle && !kind.is_militia_category()
    }
}

/// The units in the provinces and what they were told to do.
pub type ArmyOrders<'w, 's> = Query<
    'w,
    's,
    (
        &'static Seniority,
        &'static Owner,
        &'static MilitaryUnitKind,
        &'static StationedIn,
        &'static mut MilitaryOrder,
    ),
>;

/// The same facts for rules that give no orders.
pub type StandingOrders<'w, 's> = Query<
    'w,
    's,
    (
        &'static Seniority,
        &'static Owner,
        &'static MilitaryUnitKind,
        &'static StationedIn,
        &'static MilitaryOrder,
    ),
>;

/// Fields of a unit that no rule reads. Saves keep them.
#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub(crate) struct RetailUnitFields {
    registered: bool,
    era: MilitaryEra,
    battle_flags: i16,
    paths: [[Option<ProvinceId>; 3]; 2],
}

impl RetailUnitFields {
    pub(crate) fn clear_paths(&mut self) {
        self.paths = Default::default();
    }
}

/// What a unit counts for in a fight, and where.
pub type FightingUnit<'a> = (
    &'a Seniority,
    &'a Owner,
    &'a MilitaryUnitKind,
    &'a Strength,
    &'a Experience,
    Option<&'a StationedIn>,
);

/// Ships, task forces and civilians have owners too. Ruling them out lets a rule
/// that changes the owners of an army look at them.
type OnlyArmies = (
    Without<ShipType>,
    Without<TaskForceOrder>,
    Without<CycleOrder>,
);

/// Rules that weigh whole armies use this query.
pub type FightingUnits<'w, 's> = Query<'w, 's, FightingUnit<'static>, OnlyArmies>;

/// The same facts for rules that can hand an army over to another nation.
pub type Armies<'w, 's> = Query<
    'w,
    's,
    (
        &'static Seniority,
        &'static mut Owner,
        &'static MilitaryUnitKind,
        &'static Strength,
        &'static Experience,
        Option<&'static StationedIn>,
    ),
    OnlyArmies,
>;

/// The units of a province for rules in which the order of addition matters.
pub(crate) fn garrison<'a>(
    province: Entity,
    army: &'a FightingUnits,
) -> impl Iterator<Item = (MilitaryUnitKind, Strength, Experience)> + use<'a> {
    let mut garrison: Vec<_> = army
        .iter()
        .filter(|(.., stationed)| stationed.is_some_and(|stationed| stationed.0 == province))
        .map(|(&seniority, _, &kind, &strength, &experience, _)| {
            (seniority, (kind, strength, experience))
        })
        .collect();
    garrison.sort_unstable_by_key(|&(seniority, _)| seniority);
    garrison.into_iter().map(|(_, unit)| unit)
}

/// Every stationed unit with the facts that order the units of a province.
pub type StationedUnits<'w, 's> = Query<
    'w,
    's,
    (
        Entity,
        &'static Seniority,
        &'static MilitaryUnitKind,
        &'static StationedIn,
    ),
>;

/// The units of a province as retail links them: by category, newest first.
pub(crate) fn garrison_chain(province: Entity, units: &StationedUnits) -> Vec<Entity> {
    let mut chain: Vec<_> = units
        .iter()
        .filter(|(.., stationed)| stationed.0 == province)
        .map(|(unit, &seniority, kind, _)| (kind.tactical_category(), Reverse(seniority), unit))
        .collect();
    chain.sort_unstable();
    chain.into_iter().map(|(.., unit)| unit).collect()
}

/// The entities of units that a save or a paused battle names.
pub(crate) fn units_by_id(
    units: &Query<(Entity, &MilitaryUnitId)>,
) -> HashMap<MilitaryUnitId, Entity> {
    units.iter().map(|(unit, &id)| (id, unit)).collect()
}

/// Take units off the assignments they are on, keeping the order of the others.
pub(crate) fn release_from_army_missions(
    units: &[Entity],
    missions: &mut Query<&mut ArmyAssignment>,
) {
    for mut army in missions {
        if units.iter().any(|unit| army.units.contains(unit)) {
            army.units.retain(|unit| !units.contains(unit));
        }
    }
}

/// Casualties, detached troops and eliminated armies leave their missions too.
pub(crate) fn disband(
    units: &[Entity],
    missions: &mut Query<&mut ArmyAssignment>,
    commands: &mut Commands,
) {
    release_from_army_missions(units, missions);
    for &unit in units {
        commands.entity(unit).despawn();
    }
}

/// Add a unit at the end of the roster.
pub(crate) fn raise_unit(
    id: MilitaryUnitId,
    unit: MilitaryUnitRecord,
    world: &mut World,
) -> Entity {
    let seniority = world.access(|units: Query<&Seniority>| {
        Seniority(units.iter().max().map_or(0, |latest| latest.0 + 1))
    });
    insert_unit(id, seniority, unit, world)
}

fn insert_unit(
    id: MilitaryUnitId,
    seniority: Seniority,
    unit: MilitaryUnitRecord,
    world: &mut World,
) -> Entity {
    let provinces = world.resource::<ProvinceEntities>();
    let stationed = unit.stationed_province.map(|id| StationedIn(provinces[id]));
    let order = MilitaryOrder {
        code: unit.order.code,
        target: unit.order.target.map(|id| provinces[id]),
    };
    let mut entity = world.spawn((
        (id, seniority),
        Owner(unit.nation),
        unit.unit_type,
        order,
        RosterNumber(unit.roster_id),
        UnitName(unit.name),
        Strength(unit.strength),
        Experience(unit.experience),
        RetailUnitFields {
            registered: unit.registered,
            era: unit.era,
            battle_flags: unit.battle_flags,
            paths: [unit.order.targets, unit.order.target_mirrors],
        },
    ));
    if let Some(stationed) = stationed {
        entity.insert(stationed);
    }
    entity.id()
}

impl GamePart for MilitaryUnitRecords {
    fn install(self, world: &mut World) {
        Self::remove(world);
        for (place, (id, unit)) in self.into_iter().enumerate() {
            insert_unit(id, Seniority(place as u32), unit, world);
        }
    }

    fn capture(world: &World) -> Self {
        let mut units: Vec<_> = world
            .try_query::<(&Seniority, EntityRef)>()
            .map(|mut units| units.iter(world).collect())
            .unwrap_or_default();
        units.sort_unstable_by_key(|&(&seniority, _)| seniority);
        units
            .into_iter()
            .map(|(_, unit)| record(unit, world))
            .collect()
    }

    fn remove(world: &mut World) {
        let units: Vec<_> = world
            .query_filtered::<Entity, With<MilitaryUnitId>>()
            .iter(world)
            .collect();
        for unit in units {
            world.despawn(unit);
        }
    }
}

fn record(unit: EntityRef, world: &World) -> (MilitaryUnitId, MilitaryUnitRecord) {
    let province = |entity| *world.get(entity).expect("units stand in provinces");
    let ((&id, &unit_type), nation, order, number, name, strength, experience, retail) = unit
        .get_components::<(
            (&MilitaryUnitId, &MilitaryUnitKind),
            &Owner,
            &MilitaryOrder,
            &RosterNumber,
            &UnitName,
            &Strength,
            &Experience,
            &RetailUnitFields,
        )>()
        .expect("a unit has all its components");
    let [targets, target_mirrors] = retail.paths;
    let record = MilitaryUnitRecord {
        nation: nation.0,
        unit_type,
        stationed_province: unit
            .get::<StationedIn>()
            .map(|stationed| province(stationed.0)),
        order: MilitaryOrderRecord {
            code: order.code,
            target: order.target.map(province),
            targets,
            target_mirrors,
        },
        roster_id: number.0,
        registered: retail.registered,
        name: name.0.clone(),
        strength: strength.0,
        era: retail.era,
        experience: experience.0,
        battle_flags: retail.battle_flags,
    };
    (id, record)
}
