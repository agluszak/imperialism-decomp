//! What the player tells an army to do. Each command is one event, and its
//! observer checks the command before it changes anything.

use super::disband;
use crate::ProvinceOwners;
use crate::combat_moves::normalized_province_owner;
use crate::technology::upgrade_military_unit;
use bevy_ecs::prelude::*;
use imperialism_model::{
    ArmyAssignment, ArmyUnitCategory, CountryStatus, Credit, DiplomacyEligible, MajorNationId,
    MilitaryOrder, MilitaryOrderCode, MilitaryUnitKind, NationEntities, Owner, ProvinceEntities,
    ProvinceId, Seniority, StationedIn, Stockpile, TechnologyState, Treasury, TurnState, UnitName,
};

/// `TArmyUnitView::DoEvent`. Ctrl marks a unit for dismissal. An ordinary click
/// on that unit restores it to idle before the garrison closes.
#[derive(Clone, Copy, Debug, EntityEvent)]
pub struct ToggleReady {
    #[event_target]
    pub unit: Entity,
    pub dismiss: bool,
}

/// `TArmyUnitLine` accepts a name of up to 24 characters.
#[derive(Clone, Debug, EntityEvent)]
pub struct RenameUnit {
    #[event_target]
    pub unit: Entity,
    pub name: String,
}

/// Give a unit the next weapon that its nation has developed.
#[derive(Clone, Copy, Debug, EntityEvent)]
pub struct UpgradeUnit {
    #[event_target]
    pub unit: Entity,
}

/// `TGarrisonView::Close` dismisses the marked units of a province.
#[derive(Clone, Copy, Debug, EntityEvent)]
pub struct DismissMarked {
    #[event_target]
    pub province: Entity,
}

/// Change the number of idle units in one tactical category.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArmyAvailabilityChange {
    Increase,
    Decrease,
}

/// `TArmyMgr::DeSelectUnitType` and `SelectUnitType` change the first eligible
/// unit of the province in chain order.
#[derive(Clone, Copy, Debug, EntityEvent)]
pub struct AdjustAvailability {
    #[event_target]
    pub province: Entity,
    pub category: ArmyUnitCategory,
    pub change: ArmyAvailabilityChange,
}

pub(crate) fn observe(world: &mut World) {
    world.add_observer(toggle_ready);
    world.add_observer(rename_unit);
    world.add_observer(upgrade_unit);
    world.add_observer(dismiss_marked);
    world.add_observer(adjust_availability);
}

fn toggle_ready(
    command: On<ToggleReady>,
    turn: Res<TurnState>,
    mut units: Query<(&Owner, &MilitaryUnitKind, &mut MilitaryOrder), With<StationedIn>>,
) {
    let Ok((owner, kind, mut order)) = units.get_mut(command.unit) else {
        return;
    };
    if owner.0 != turn.active_nation
        || order.code == MilitaryOrderCode::Redeploy
        || kind.tactical_category() == ArmyUnitCategory::Garrison
    {
        return;
    }
    let next = if command.dismiss {
        MilitaryOrderCode::Dismiss
    } else if order.code == MilitaryOrderCode::Idle {
        MilitaryOrderCode::Latr
    } else {
        MilitaryOrderCode::Idle
    };
    order.set_if_neq(MilitaryOrder::new(next));
}

fn rename_unit(
    command: On<RenameUnit>,
    turn: Res<TurnState>,
    mut units: Query<(&Owner, &MilitaryOrder, &mut UnitName), With<StationedIn>>,
) {
    if let Ok((owner, order, mut name)) = units.get_mut(command.unit)
        && owner.0 == turn.active_nation
        && order.code != MilitaryOrderCode::Redeploy
    {
        name.set_if_neq(UnitName(command.name.chars().take(24).collect()));
    }
}

fn upgrade_unit(
    command: On<UpgradeUnit>,
    turn: Res<TurnState>,
    provinces: Res<ProvinceEntities>,
    province_ids: Query<&ProvinceId>,
    province_owners: ProvinceOwners,
    technology: Res<TechnologyState>,
    nations: Res<NationEntities>,
    statuses: Query<&CountryStatus>,
    mut budgets: Query<(&mut Treasury, &DiplomacyEligible, &Credit, &mut Stockpile)>,
    mut units: Query<(&Owner, &StationedIn, &mut MilitaryUnitKind)>,
) {
    if let Some(nation) = MajorNationId::from_nation(turn.active_nation)
        && let Ok((owner, station, mut kind)) = units.get_mut(command.unit)
        && owner.0 == nation.nation()
        && let Ok(&province) = province_ids.get(station.0)
        && normalized_province_owner(province, &provinces, &province_owners, &nations, &statuses)
            == Some(nation.nation())
    {
        let (mut treasury, eligible, credit, mut stockpile) =
            budgets.get_mut(nations.nation(nation).unwrap()).unwrap();
        upgrade_military_unit(
            nation,
            &mut kind,
            &technology,
            &mut treasury,
            eligible,
            credit,
            &mut stockpile,
        );
    }
}

fn dismiss_marked(
    command: On<DismissMarked>,
    turn: Res<TurnState>,
    units: Query<(Entity, &Owner, &StationedIn, &MilitaryOrder)>,
    mut missions: Query<&mut ArmyAssignment>,
    mut commands: Commands,
) {
    let marked: Vec<_> = units
        .iter()
        .filter(|(_, owner, station, order)| {
            owner.0 == turn.active_nation
                && station.0 == command.province
                && order.code == MilitaryOrderCode::Dismiss
        })
        .map(|(unit, ..)| unit)
        .collect();
    disband(&marked, &mut missions, &mut commands);
}

fn adjust_availability(
    command: On<AdjustAvailability>,
    mut units: Query<(
        &Seniority,
        &MilitaryUnitKind,
        &StationedIn,
        &mut MilitaryOrder,
    )>,
) {
    use MilitaryOrderCode::{Done, Idle, Latr, Sleep};

    // Retail links the newest unit of a category first.
    let first = units
        .iter_mut()
        .filter(|(_, kind, station, order)| {
            station.0 == command.province
                && kind.tactical_category() == command.category
                && match command.change {
                    ArmyAvailabilityChange::Increase => matches!(order.code, Sleep | Latr | Done),
                    ArmyAvailabilityChange::Decrease => order.code == Idle,
                }
        })
        .max_by_key(|&(&seniority, ..)| seniority);
    if let Some((.., mut order)) = first {
        order.set_if_neq(MilitaryOrder::new(match command.change {
            ArmyAvailabilityChange::Increase => Idle,
            ArmyAvailabilityChange::Decrease => Done,
        }));
    }
}
