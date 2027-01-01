mod commands;
use crate::WorldAccess;
use bevy_ecs::prelude::*;
pub(crate) use commands::observe as observe_commands;
pub use commands::{
    AdjustAvailability, ArmyAvailabilityChange, DismissMarked, RenameUnit, ToggleReady, UpgradeUnit,
};
use imperialism_model::{
    ArmyAssignment, CycleOrder, Experience, MilitaryOrder, MilitaryUnitId, MilitaryUnitKind,
    MilitaryUnitRecord, Owner, Seniority, ShipType, StationedIn, Strength, TaskForceOrder,
    insert_unit,
};
use std::cmp::Reverse;
use std::collections::HashMap;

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
