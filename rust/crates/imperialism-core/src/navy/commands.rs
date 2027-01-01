//! What the player tells a fleet to do. Each command is one event, and its
//! observer checks the command before it changes anything.

use super::{FleetMembers, JoinsOrder, MemberOf};
use crate::components::{Owner, UnitName};
use crate::navy_orders::NAVY_DESCRIPTORS;
use crate::{NavalAggression, NavyToolbarClass, ShipSelection, ShipType, TaskForceId, TurnState};
use bevy_ecs::prelude::*;

/// `TTaskForce::SetAggression`.
#[derive(Clone, Copy, Debug, EntityEvent)]
pub struct SetAggression {
    #[event_target]
    pub force: Entity,
    pub aggression: NavalAggression,
}

/// `TTaskForce::Select(TShip*, activeFlag)` for the opposite of the ship's
/// current flag. The roster may stay open while the ship leaves the force.
#[derive(Clone, Copy, Debug, EntityEvent)]
pub struct ToggleShip {
    #[event_target]
    pub ship: Entity,
    pub force: Entity,
}

/// `TTaskForce::Select(toolbarSlot, activeFlag)`: the first ship of the class
/// that is not yet in the wanted state changes over.
#[derive(Clone, Copy, Debug, EntityEvent)]
pub struct SelectToolbarClass {
    #[event_target]
    pub force: Entity,
    pub class: NavyToolbarClass,
    pub selected: bool,
}

/// `TShipView::RenameShip` accepts only the confirmed text of the 16-character
/// MapView 3508 field. A stale dialog cannot rename a ship that left its force.
#[derive(Clone, Debug, EntityEvent)]
pub struct RenameShip {
    #[event_target]
    pub ship: Entity,
    pub force: Entity,
    pub name: String,
}

pub(crate) fn observe(world: &mut World) {
    world.add_observer(set_aggression);
    world.add_observer(toggle_ship);
    world.add_observer(select_toolbar_class);
    world.add_observer(rename_ship);
}

fn set_aggression(
    order: On<SetAggression>,
    mut forces: Query<&mut NavalAggression, With<TaskForceId>>,
) {
    if let Ok(mut aggression) = forces.get_mut(order.force) {
        aggression.set_if_neq(order.aggression);
    }
}

/// Selecting a reserved ship frees it.
fn select(selected: bool, mut joins: Mut<JoinsOrder>, mut selection: Mut<ShipSelection>) {
    joins.set_if_neq(JoinsOrder(selected));
    if selected {
        selection.set_if_neq(ShipSelection::Available);
    }
}

fn toggle_ship(
    order: On<ToggleShip>,
    mut ships: Query<(&MemberOf, &mut JoinsOrder, &mut ShipSelection)>,
) {
    if let Ok((member, joins, selection)) = ships.get_mut(order.ship)
        && member.0 == order.force
    {
        select(!joins.0, joins, selection);
    }
}

fn select_toolbar_class(
    order: On<SelectToolbarClass>,
    forces: Query<&FleetMembers>,
    mut ships: Query<(&ShipType, &mut JoinsOrder, &mut ShipSelection)>,
) {
    let Ok(members) = forces.get(order.force) else {
        return;
    };
    let ship = members.iter().find(|&ship| {
        ships.get(ship).is_ok_and(|(&kind, joins, _)| {
            NAVY_DESCRIPTORS[kind].toolbar_class == Some(order.class) && joins.0 != order.selected
        })
    });
    if let Some(ship) = ship
        && let Ok((_, joins, selection)) = ships.get_mut(ship)
    {
        select(order.selected, joins, selection);
    }
}

fn rename_ship(
    order: On<RenameShip>,
    turn: Res<TurnState>,
    forces: Query<&Owner, With<TaskForceId>>,
    mut ships: Query<(&MemberOf, &Owner, &mut UnitName)>,
) {
    let Ok((member, owner, mut name)) = ships.get_mut(order.ship) else {
        return;
    };
    let player = Owner(turn.active_nation);
    if member.0 == order.force && *owner == player && forces.get(order.force) == Ok(&player) {
        name.set_if_neq(UnitName(order.name.chars().take(16).collect()));
    }
}
