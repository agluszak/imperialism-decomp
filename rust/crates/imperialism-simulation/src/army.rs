mod commands;
use bevy_ecs::prelude::*;
pub(crate) use commands::observe as observe_commands;
pub use commands::{
    AdjustAvailability, ArmyAvailabilityChange, DismissMarked, RenameUnit, ToggleReady, UpgradeUnit,
};
use imperialism_model::{
    ArmyAssignment, CountryStatus, CycleOrder, Experience, MilitaryUnitKind, NationId, Owner,
    Seniority, ShipType, StationedIn, Strength, TaskForceOrder,
};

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

/// A colony's armies answer to its master. Protectorates keep command.
pub(crate) fn controller(owner: NationId, status: Option<&CountryStatus>) -> NationId {
    match status {
        Some(CountryStatus::ColonyOf(master)) => *master,
        _ => owner,
    }
}

/// Casualties and detached troops leave their assignments together. Detached
/// units remain available to battle reports until FinishArmyMoves.
#[derive(Event, Default)]
pub(crate) struct ArmyLosses {
    pub disbanded: Vec<Entity>,
    pub detached: Vec<Entity>,
}

impl ArmyLosses {
    pub(crate) fn disband(units: Vec<Entity>) -> Self {
        Self {
            disbanded: units,
            ..Self::default()
        }
    }
}

fn apply_losses(
    losses: On<ArmyLosses>,
    mut missions: Query<&mut ArmyAssignment>,
    mut commands: Commands,
) {
    if losses.disbanded.is_empty() && losses.detached.is_empty() {
        return;
    }
    let lost: bevy_ecs::entity::EntityHashSet = losses
        .disbanded
        .iter()
        .chain(&losses.detached)
        .copied()
        .collect();
    for mut army in &mut missions {
        if army.units.iter().any(|unit| lost.contains(unit)) {
            army.units.retain(|unit| !lost.contains(unit));
        }
    }
    for &unit in &losses.disbanded {
        commands.entity(unit).despawn();
    }
}

#[cfg(test)]
pub(crate) fn raise_unit(
    id: imperialism_model::MilitaryUnitId,
    unit: imperialism_model::MilitaryUnitRecord,
    world: &mut World,
) -> Entity {
    let next = world
        .query::<&Seniority>()
        .iter(world)
        .max()
        .map_or(0, |last| last.0 + 1);
    imperialism_model::insert_unit(id, Seniority(next), unit, world)
}
