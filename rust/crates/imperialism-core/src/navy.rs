//! The fleet: ships, their admirals and the task forces they sail in.
//!
//! Every ship, admiral and task force is an entity. A ship sails in at most one
//! force, which lists its ships in retail's toolbar order, and an admiral
//! commands at most one ship. [`Navy`] reads the fleet and [`NavyMut`] changes
//! its facts. The functions here change who belongs where, and keep every
//! flagship a member of its force.

mod record;

pub use record::{AdmiralRecord, InvalidNavy, NavyRecord, ShipRecord, TaskForceRecord};

use crate::components::{Experience, Owner, Strength, UnitName};
use crate::navy_orders::NAVY_DESCRIPTORS;
use crate::{
    AdmiralId, NationId, NavalAggression, OceanZoneId, ShipId, ShipSelection, ShipType,
    TaskForceId, TaskForceOrder, TaskForceTarget, TileId, WorldAccess,
};
use bevy_ecs::prelude::*;
use bevy_ecs::query::QueryData;
use bevy_ecs::system::SystemParam;
use indexmap::IndexMap;

/// The sea zone of a ship or task force.
#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct SeaZone(pub OceanZoneId);

/// The task force a ship sails in.
#[derive(Component)]
#[relationship(relationship_target = FleetMembers)]
pub struct MemberOf(Entity);

/// The ships of a task force in toolbar order. A force without ships has none.
#[derive(Component)]
#[relationship_target(relationship = MemberOf)]
pub struct FleetMembers(Vec<Entity>);

/// Whether a ship takes part in the next order given to its task force.
#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct JoinsOrder(pub bool);

/// The ship an admiral leads. An admiral without one waits ashore.
#[derive(Component)]
#[relationship(relationship_target = LedBy)]
pub struct Leads(Entity);

/// The admirals of a ship. The first one leads.
#[derive(Component)]
#[relationship_target(relationship = Leads)]
pub struct LedBy(Vec<Entity>);

/// The ship that leads a task force. Battle damage does not replace it.
#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct Flagship(Option<Entity>);

/// Whether a task force lost a battle this turn.
#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct Defeated(pub bool);

/// The map tile that shows a task force's order.
#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct OrderMarker(pub Option<TileId>);

/// Every ship, admiral and task force in the order it was created.
#[derive(Default, Resource)]
pub struct FleetRoster {
    ships: IndexMap<ShipId, Entity>,
    admirals: IndexMap<AdmiralId, Entity>,
    task_forces: IndexMap<TaskForceId, Entity>,
}

#[derive(QueryData)]
#[query_data(mutable)]
pub struct ShipParts {
    id: &'static ShipId,
    pub(crate) ship_type: &'static ShipType,
    owner: &'static Owner,
    pub(crate) name: &'static mut UnitName,
    pub(crate) zone: &'static mut SeaZone,
    member_of: Option<&'static MemberOf>,
    led_by: Option<&'static LedBy>,
    pub(crate) joins_order: &'static mut JoinsOrder,
    pub(crate) aggression: &'static mut NavalAggression,
    pub(crate) strength: &'static mut Strength,
    pub(crate) experience: &'static mut Experience,
    pub(crate) selection: &'static mut ShipSelection,
}

#[derive(QueryData)]
#[query_data(mutable)]
pub struct AdmiralParts {
    id: &'static AdmiralId,
    owner: &'static Owner,
    name: &'static UnitName,
    leads: Option<&'static Leads>,
    pub(crate) experience: &'static mut Experience,
}

#[derive(QueryData)]
#[query_data(mutable)]
pub struct TaskForceParts {
    entity: Entity,
    id: &'static TaskForceId,
    owner: &'static Owner,
    zone: &'static SeaZone,
    members: Option<&'static FleetMembers>,
    flagship: &'static mut Flagship,
    pub(crate) aggression: &'static mut NavalAggression,
    pub(crate) order: &'static mut TaskForceOrder,
    pub(crate) target: &'static mut TaskForceTarget,
    pub(crate) defeated: &'static mut Defeated,
    pub(crate) order_marker: &'static mut OrderMarker,
}

/// What the rules read about one ship.
#[derive(Clone, Copy, Debug)]
pub struct Ship<'a> {
    pub id: ShipId,
    pub ship_type: ShipType,
    pub location: OceanZoneId,
    pub aggression: NavalAggression,
    pub nation: NationId,
    pub name: &'a str,
    pub strength: i16,
    pub experience: i16,
    pub selection: ShipSelection,
}

/// What the rules read about one admiral.
#[derive(Clone, Copy, Debug)]
pub struct Admiral<'a> {
    pub id: AdmiralId,
    pub nation: NationId,
    pub name: &'a str,
    pub experience: i16,
    pub ship: Option<ShipId>,
}

/// What the rules read about one task force.
#[derive(Clone, Copy)]
pub struct TaskForce<'a> {
    pub id: TaskForceId,
    pub aggression: NavalAggression,
    pub order: TaskForceOrder,
    pub target: TaskForceTarget,
    pub location: OceanZoneId,
    pub nation: NationId,
    pub defeated: bool,
    pub order_marker: Option<TileId>,
    pub flagship: Option<ShipId>,
    entity: Entity,
    members: &'a [Entity],
    navy: &'a Navy<'a, 'a>,
}

impl<'a> TaskForce<'a> {
    /// Whether this ship joins the next order, or `None` if it left the force.
    pub fn ship_selected(&self, ship: ShipId) -> Option<bool> {
        self.ships()
            .find_map(|(id, selected)| (id == ship).then_some(selected))
    }

    pub fn ships(&self) -> impl ExactSizeIterator<Item = (ShipId, bool)> + use<'a> {
        let navy = self.navy;
        self.members.iter().map(|&ship| {
            let ship = navy.ships.get(ship).expect("a member is a ship");
            (*ship.id, ship.joins_order.0)
        })
    }

    pub(crate) fn ship_ids(&self) -> impl ExactSizeIterator<Item = ShipId> + use<'a> {
        self.ships().map(|(ship, _)| ship)
    }

    pub(crate) fn selected_ships(&self) -> impl Iterator<Item = ShipId> + use<'a> {
        self.ships()
            .filter_map(|(ship, selected)| selected.then_some(ship))
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.members.is_empty()
    }
}

/// Ships share some components with admirals and task forces.
type OnlyShips = (Without<AdmiralId>, Without<TaskForceId>);

/// Reads the fleet.
#[derive(SystemParam)]
pub struct Navy<'w, 's> {
    roster: Res<'w, FleetRoster>,
    ships: Query<'w, 's, ShipPartsReadOnly, OnlyShips>,
    admirals: Query<'w, 's, AdmiralPartsReadOnly>,
    task_forces: Query<'w, 's, TaskForcePartsReadOnly>,
    ship_ids: Query<'w, 's, &'static ShipId>,
}

impl Navy<'_, '_> {
    /// Ships are listed in creation order. Retail visits the newest first.
    pub fn ships(&self) -> impl DoubleEndedIterator<Item = (ShipId, Ship<'_>)> {
        self.ships
            .iter_many(self.roster.ships.values())
            .map(|ship| Self::ship_view(ship.expect("the roster lists ships")))
            .map(|ship| (ship.id, ship))
    }

    fn ship_view<'a>(ship: ShipPartsReadOnlyItem<'a, '_>) -> Ship<'a> {
        Ship {
            id: *ship.id,
            ship_type: *ship.ship_type,
            location: ship.zone.0,
            aggression: *ship.aggression,
            nation: ship.owner.0,
            name: &ship.name.0,
            strength: ship.strength.0,
            experience: ship.experience.0,
            selection: *ship.selection,
        }
    }

    pub fn find_ship(&self, id: ShipId) -> Option<Ship<'_>> {
        let entity = *self.roster.ships.get(&id)?;
        Some(Self::ship_view(self.ships.get(entity).ok()?))
    }

    /// A ship known to exist.
    pub fn ship(&self, id: ShipId) -> Ship<'_> {
        self.find_ship(id).expect("the ship exists")
    }

    /// The identifier of a ship that another object links to.
    fn ship_id(&self, ship: Entity) -> ShipId {
        *self.ship_ids.get(ship).expect("the link leads to a ship")
    }

    pub fn admirals(&self) -> impl DoubleEndedIterator<Item = (AdmiralId, Admiral<'_>)> {
        self.admirals
            .iter_many(self.roster.admirals.values())
            .map(|admiral| self.admiral_view(admiral.expect("the roster lists admirals")))
            .map(|admiral| (admiral.id, admiral))
    }

    fn admiral_view<'a>(&self, admiral: AdmiralPartsReadOnlyItem<'a, '_>) -> Admiral<'a> {
        Admiral {
            id: *admiral.id,
            nation: admiral.owner.0,
            name: &admiral.name.0,
            experience: admiral.experience.0,
            ship: admiral.leads.map(|ship| self.ship_id(ship.0)),
        }
    }

    pub(crate) fn admiral_assigned_to(&self, ship: ShipId) -> Option<Admiral<'_>> {
        let ship = self.ships.get(*self.roster.ships.get(&ship)?).ok()?;
        let leader = *ship.led_by?.0.first()?;
        Some(self.admiral_view(self.admirals.get(leader).ok()?))
    }

    pub fn task_forces(&self) -> impl DoubleEndedIterator<Item = (TaskForceId, TaskForce<'_>)> {
        self.task_forces
            .iter_many(self.roster.task_forces.values())
            .map(|force| self.task_force_view(force.expect("the roster lists task forces")))
            .map(|force| (force.id, force))
    }

    fn task_force_view<'a>(&'a self, force: TaskForcePartsReadOnlyItem<'a, '_>) -> TaskForce<'a> {
        TaskForce {
            id: *force.id,
            aggression: *force.aggression,
            order: *force.order,
            target: *force.target,
            location: force.zone.0,
            nation: force.owner.0,
            defeated: force.defeated.0,
            order_marker: force.order_marker.0,
            flagship: force.flagship.0.map(|ship| self.ship_id(ship)),
            entity: force.entity,
            members: force.members.map_or(&[], |members| &members.0),
            navy: self,
        }
    }

    /// The forces that exist now, for passes that can release them as they go.
    pub(crate) fn task_force_ids(&self) -> Vec<TaskForceId> {
        self.roster.task_forces.keys().copied().collect()
    }

    pub fn find_task_force(&self, id: TaskForceId) -> Option<TaskForce<'_>> {
        let entity = *self.roster.task_forces.get(&id)?;
        Some(self.task_force_view(self.task_forces.get(entity).ok()?))
    }

    /// A task force known to exist.
    pub fn task_force(&self, id: TaskForceId) -> TaskForce<'_> {
        self.find_task_force(id).expect("the task force exists")
    }

    pub(crate) fn task_force_of_ship(&self, ship: ShipId) -> Option<TaskForceId> {
        let ship = self.ships.get(*self.roster.ships.get(&ship)?).ok()?;
        let force = self.task_forces.get(ship.member_of?.0).ok()?;
        Some(*force.id)
    }

    pub(crate) fn ship_rank(&self, id: ShipId) -> impl Ord + use<> {
        let ship = self.ship(id);
        finest(
            self.admiral_assigned_to(id)
                .map(|admiral| admiral.experience),
            ship.ship_type,
            ship.experience,
            ship.strength,
        )
    }

    fn flagship_rank(&self, id: ShipId) -> impl Ord + use<> {
        // Keep the creation-order tie break independent of toolbar ordering.
        (self.ship_rank(id), id)
    }

    fn toolbar_class(&self, id: ShipId) -> impl Ord + use<> {
        NAVY_DESCRIPTORS[self.ship(id).ship_type].toolbar_class
    }
}

/// `TShip::Finest` compares these facts in order. Callers break exact ties
/// according to the list they are traversing.
fn finest(
    admiral_experience: Option<i16>,
    ship_type: ShipType,
    experience: i16,
    strength: i16,
) -> impl Ord {
    (
        admiral_experience,
        ship_type.retail(),
        experience / 100,
        strength,
    )
}

/// Changes facts about existing ships and task forces.
#[derive(SystemParam)]
pub struct NavyMut<'w, 's> {
    roster: Res<'w, FleetRoster>,
    ships: Query<'w, 's, ShipParts, OnlyShips>,
    admirals: Query<'w, 's, AdmiralParts>,
    task_forces: Query<'w, 's, TaskForceParts>,
    ship_ids: Query<'w, 's, &'static ShipId>,
}

impl<'s> NavyMut<'_, 's> {
    pub fn as_readonly(&self) -> Navy<'_, 's> {
        Navy {
            roster: Res::clone(&self.roster),
            ships: self.ships.as_readonly(),
            admirals: self.admirals.as_readonly(),
            task_forces: self.task_forces.as_readonly(),
            ship_ids: self.ship_ids,
        }
    }

    pub(crate) fn find_ship_mut(&mut self, id: ShipId) -> Option<ShipPartsItem<'_, 's>> {
        self.ships.get_mut(*self.roster.ships.get(&id)?).ok()
    }

    pub(crate) fn ship_mut(&mut self, id: ShipId) -> ShipPartsItem<'_, 's> {
        self.find_ship_mut(id).expect("the ship exists")
    }

    pub(crate) fn find_task_force_mut(
        &mut self,
        id: TaskForceId,
    ) -> Option<TaskForcePartsItem<'_, 's>> {
        self.task_forces
            .get_mut(*self.roster.task_forces.get(&id)?)
            .ok()
    }

    pub(crate) fn task_force_mut(&mut self, id: TaskForceId) -> TaskForcePartsItem<'_, 's> {
        self.find_task_force_mut(id).expect("the task force exists")
    }

    /// Choose which ships of a force join its next order.
    pub(crate) fn select_ships(
        &mut self,
        id: TaskForceId,
        mut select: impl FnMut(Ship<'_>) -> bool,
    ) {
        for ship in self.members(id) {
            let selected = select(self.as_readonly().ship(ship));
            self.ship_mut(ship).joins_order.0 = selected;
        }
    }

    /// Change whether one ship joins the next order. Selecting a reserved ship
    /// frees it. Returns `None` if the ship left the force.
    pub(crate) fn update_ship_selection(
        &mut self,
        id: TaskForceId,
        ship: ShipId,
        update: impl FnOnce(bool) -> bool,
    ) -> Option<bool> {
        let selected = update(
            self.as_readonly()
                .find_task_force(id)?
                .ship_selected(ship)?,
        );
        let mut ship = self.ship_mut(ship);
        ship.joins_order.0 = selected;
        if selected {
            *ship.selection = ShipSelection::Available;
        }
        Some(selected)
    }

    /// Mark every force ready to fight again.
    pub(crate) fn clear_defeats(&mut self) {
        for mut force in &mut self.task_forces {
            force.defeated.0 = false;
        }
    }

    pub(crate) fn elect_flagship(&mut self, id: TaskForceId) {
        let navy = self.as_readonly();
        let Some(force) = navy.find_task_force(id) else {
            return;
        };
        let flagship = force
            .ship_ids()
            .max_by_key(|&ship| navy.flagship_rank(ship))
            .map(|ship| self.roster.ships[&ship]);
        self.task_force_mut(id).flagship.0 = flagship;
    }

    /// The flagship's admiral takes the full award. The ships share theirs.
    pub(crate) fn award_experience(&mut self, id: TaskForceId, points: i32) {
        let members = self.members(id);
        if members.is_empty() {
            return;
        }
        let navy = self.as_readonly();
        let leader = navy
            .task_force(id)
            .flagship
            .and_then(|flagship| navy.admiral_assigned_to(flagship))
            .map(|admiral| self.roster.admirals[&admiral.id]);
        if let Some(leader) = leader
            && let Ok(mut admiral) = self.admirals.get_mut(leader)
        {
            admiral.experience.0 = admiral.experience.0.wrapping_add(points as i16).min(499);
        }
        let gain = (points * 3 / members.len() as i32) as i16;
        for ship in members {
            let mut ship = self.ship_mut(ship);
            ship.experience.0 = ship.experience.0.wrapping_add(gain).min(499);
        }
    }

    fn members(&self, id: TaskForceId) -> Vec<ShipId> {
        self.as_readonly().task_force(id).ship_ids().collect()
    }
}

/// Tells a view whether the fleet changed since the view last looked.
#[derive(SystemParam)]
pub struct NavyChanges<'w, 's> {
    roster: Option<Res<'w, FleetRoster>>,
    ships: Query<'w, 's, (), (With<ShipId>, ShipChanged)>,
    admirals: Query<'w, 's, (), (With<AdmiralId>, AdmiralChanged)>,
    task_forces: Query<'w, 's, (), (With<TaskForceId>, TaskForceChanged)>,
}

type ShipChanged = Or<(
    Changed<UnitName>,
    Changed<SeaZone>,
    Changed<MemberOf>,
    Changed<JoinsOrder>,
    Changed<NavalAggression>,
    Changed<Strength>,
    Changed<Experience>,
    Changed<ShipSelection>,
)>;

type AdmiralChanged = Or<(Changed<Leads>, Changed<Experience>)>;

type TaskForceChanged = Or<(
    Changed<SeaZone>,
    Changed<FleetMembers>,
    Changed<Flagship>,
    Changed<NavalAggression>,
    Changed<TaskForceOrder>,
    Changed<TaskForceTarget>,
    Changed<Defeated>,
    Changed<OrderMarker>,
)>;

impl NavyChanges<'_, '_> {
    pub fn is_changed(&self) -> bool {
        // Whatever comes or goes changes the roster.
        self.roster
            .as_ref()
            .is_some_and(|roster| roster.is_changed())
            || !self.ships.is_empty()
            || !self.admirals.is_empty()
            || !self.task_forces.is_empty()
    }
}

pub(crate) fn insert_ship(id: ShipId, ship: ShipRecord, world: &mut World) {
    let entity = world
        .spawn((
            id,
            ship.ship_type,
            Owner(ship.nation),
            UnitName(ship.name),
            SeaZone(ship.location),
            JoinsOrder(true),
            ship.aggression,
            Strength(ship.strength),
            Experience(ship.experience),
            ship.selection,
        ))
        .id();
    world.resource_mut::<FleetRoster>().ships.insert(id, entity);
}

/// Take a ship out of its force and leave its admiral ashore.
pub(crate) fn remove_ship(ship: ShipId, world: &mut World) {
    detach_ship(ship, world);
    if let Some(entity) = world
        .resource_mut::<FleetRoster>()
        .ships
        .shift_remove(&ship)
    {
        world.despawn(entity);
    }
}

pub(crate) fn insert_admiral(id: AdmiralId, admiral: AdmiralRecord, world: &mut World) {
    let ship = admiral
        .ship
        .map(|ship| world.resource::<FleetRoster>().ships[&ship]);
    let mut entity = world.spawn((
        id,
        Owner(admiral.nation),
        UnitName(admiral.name),
        Experience(admiral.experience),
    ));
    if let Some(ship) = ship {
        entity.insert(Leads(ship));
    }
    let entity = entity.id();
    world
        .resource_mut::<FleetRoster>()
        .admirals
        .insert(id, entity);
}

/// Move an admiral to the nation's finest ship without one. The admiral retires
/// when there is no such ship.
pub(crate) fn reassign_admiral(id: AdmiralId, world: &mut World) {
    let (admiral, replacement) = world.access(|navy: Navy| {
        let admiral = navy.roster.admirals[&id];
        let nation = navy
            .admirals
            .get(admiral)
            .expect("the admiral exists")
            .owner
            .0;
        let replacement = navy
            .ships()
            .rev()
            .filter_map(|(id, ship)| {
                (ship.nation == nation && navy.admiral_assigned_to(id).is_none()).then_some(id)
            })
            .max_by_key(|&ship| navy.flagship_rank(ship))
            .map(|ship| (navy.roster.ships[&ship], navy.task_force_of_ship(ship)));
        (admiral, replacement)
    });
    let Some((ship, force)) = replacement else {
        world
            .resource_mut::<FleetRoster>()
            .admirals
            .shift_remove(&id);
        world.despawn(admiral);
        return;
    };
    world.entity_mut(admiral).insert(Leads(ship));
    if let Some(force) = force {
        world.access(|mut navy: NavyMut| navy.elect_flagship(force));
    }
}

/// Start a force with one ship, which leaves its previous force.
pub(crate) fn create_task_force(
    id: TaskForceId,
    location: OceanZoneId,
    nation: NationId,
    ship: ShipId,
    world: &mut World,
) {
    detach_ship(ship, world);
    insert_task_force(
        id,
        TaskForceRecord {
            // `TTaskForce(TZone*, short)` seeds aggression at 1, then
            // `DemocraticallyDetermineAggressionLevel` may overwrite it.
            aggression: NavalAggression::Balanced,
            order: TaskForceOrder::None,
            target: TaskForceTarget::None,
            location,
            nation,
            defeated: false,
            order_marker: None,
            flagship: Some(ship),
            ships: [(ship, true)].into_iter().collect(),
        },
        world,
    );
}

/// Add a force of loose ships that has already elected its flagship.
fn insert_task_force(id: TaskForceId, force: TaskForceRecord, world: &mut World) {
    let roster = world.resource::<FleetRoster>();
    assert!(
        !roster.task_forces.contains_key(&id),
        "{id:?} is a new force"
    );
    let flagship = force.flagship.map(|ship| roster.ships[&ship]);
    let members = force
        .ships
        .iter()
        .map(|(ship, &selected)| (roster.ships[ship], JoinsOrder(selected)))
        .collect::<Vec<_>>();
    let entity = world
        .spawn((
            id,
            Owner(force.nation),
            SeaZone(force.location),
            Flagship(flagship),
            force.aggression,
            force.order,
            force.target,
            Defeated(force.defeated),
            OrderMarker(force.order_marker),
        ))
        .id();
    for (ship, joins_order) in members {
        world
            .entity_mut(ship)
            .insert((MemberOf(entity), joins_order));
    }
    world
        .resource_mut::<FleetRoster>()
        .task_forces
        .insert(id, entity);
}

/// End a task force. Its ships become loose. The caller settles the force's
/// marker and mission.
pub(crate) fn release_task_force(id: TaskForceId, world: &mut World) {
    if let Some(entity) = world
        .resource_mut::<FleetRoster>()
        .task_forces
        .shift_remove(&id)
    {
        world.despawn(entity);
    }
}

/// Release the ships but keep the force, ready to assemble in another zone.
pub(crate) fn empty_task_force_into(id: TaskForceId, zone: OceanZoneId, world: &mut World) {
    let force = world.resource::<FleetRoster>().task_forces[&id];
    world
        .entity_mut(force)
        .detach_all_related::<MemberOf>()
        .insert((SeaZone(zone), Flagship(None)));
}

/// `TTaskForce::Add` inserts before the first ship of equal or higher toolbar
/// class. The roster, order execution and save writer all walk this same
/// sequence. The ship stays where it is if the force is gone.
pub(crate) fn assign_ship(ship: ShipId, id: TaskForceId, world: &mut World) {
    let joins = world.access(|navy: Navy| {
        navy.task_force_of_ship(ship) != Some(id) && navy.find_task_force(id).is_some()
    });
    if !joins {
        return;
    }
    detach_ship(ship, world);
    let (force, entity, index, flagship) = world.access(|navy: Navy| {
        let force = navy.task_force(id);
        let incoming = navy.toolbar_class(ship);
        let index = force
            .ship_ids()
            .position(|id| navy.toolbar_class(id) >= incoming)
            .unwrap_or(force.members.len());
        let flagship = force
            .flagship
            .into_iter()
            .chain([ship])
            .max_by_key(|&id| navy.flagship_rank(id))
            .map(|ship| navy.roster.ships[&ship]);
        (force.entity, navy.roster.ships[&ship], index, flagship)
    });
    world.entity_mut(entity).insert(JoinsOrder(true));
    world
        .entity_mut(force)
        .insert_related::<MemberOf>(index, &[entity])
        .insert(Flagship(flagship));
}

/// Take a ship out of its force, which elects another flagship if it has to.
fn detach_ship(ship: ShipId, world: &mut World) {
    let Some((entity, force, led)) = world.access(|navy: Navy| {
        let force = navy.task_force(navy.task_force_of_ship(ship)?);
        Some((
            navy.roster.ships[&ship],
            force.id,
            force.flagship == Some(ship),
        ))
    }) else {
        return;
    };
    world.entity_mut(entity).remove::<MemberOf>();
    if led {
        world.access(|mut navy: NavyMut| navy.elect_flagship(force));
    }
}

/// `TTaskForce::FreeAvailables`.
pub(crate) fn detach_unselected_ships(id: TaskForceId, world: &mut World) {
    let Some(leaving) = world.access(|navy: Navy| {
        let force = navy.find_task_force(id)?;
        let unselected = force.ships().filter(|&(_, selected)| !selected);
        Some(
            unselected
                .map(|(ship, _)| navy.roster.ships[&ship])
                .collect::<Vec<_>>(),
        )
    }) else {
        return;
    };
    for ship in leaving {
        world.entity_mut(ship).remove::<MemberOf>();
    }
    world.access(|mut navy: NavyMut| navy.elect_flagship(id));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::game::GamePart;
    use std::collections::HashSet;

    const NATION: NationId = NationId::new(0);
    const ZONE: OceanZoneId = OceanZoneId::new(0);
    const LINER: ShipId = ShipId::new(0);
    const FRIGATE: ShipId = ShipId::new(1);
    const SPARE: ShipId = ShipId::new(2);
    const FIRST: TaskForceId = TaskForceId::new(0);
    const SECOND: TaskForceId = TaskForceId::new(1);

    fn ship(ship_type: ShipType) -> ShipRecord {
        ShipRecord {
            ship_type,
            location: ZONE,
            aggression: NavalAggression::Balanced,
            nation: NATION,
            name: String::new(),
            strength: 100,
            experience: 0,
            selection: ShipSelection::Available,
        }
    }

    fn ships() -> [(ShipId, ShipRecord); 3] {
        [
            (LINER, ship(ShipType::ShipOfTheLine)),
            (FRIGATE, ship(ShipType::Frigate)),
            (SPARE, ship(ShipType::Frigate)),
        ]
    }

    fn force(ships: impl IntoIterator<Item = ShipId>) -> TaskForceRecord {
        TaskForceRecord::from_parts(
            NavalAggression::Balanced,
            TaskForceOrder::None,
            TaskForceTarget::None,
            ZONE,
            NATION,
            false,
            None,
            ships.into_iter().map(|ship| (ship, true)).collect(),
        )
    }

    fn admiral(ship: ShipId) -> (AdmiralId, AdmiralRecord) {
        (
            crate::ObjectIdAllocator::default().admiral(),
            AdmiralRecord {
                nation: NATION,
                name: String::new(),
                experience: 100,
                ship: Some(ship),
            },
        )
    }

    fn assert_consistent(world: &World) {
        let navy = NavyRecord::capture(world);
        let mut members = HashSet::new();
        for (id, force) in navy.task_forces() {
            for (ship, _) in force.ships() {
                assert!(
                    navy.ships().any(|(id, _)| id == ship),
                    "{id:?} lists {ship:?}"
                );
                assert!(members.insert(ship), "{ship:?} is in two forces");
            }
            assert_eq!(force.flagship.is_none(), force.ships().len() == 0);
            assert!(
                force
                    .flagship
                    .is_none_or(|ship| force.ship_selected(ship).is_some())
            );
        }
        // Rebuilding the fleet from its record checks the remaining links.
        let mut copy = World::new();
        navy.clone().install(&mut copy);
        assert_eq!(NavyRecord::capture(&copy), navy);
    }

    fn force_of(ship: ShipId, world: &mut World) -> Option<TaskForceId> {
        world.access(|navy: Navy| navy.task_force_of_ship(ship))
    }

    fn flagship(force: TaskForceId, world: &mut World) -> Option<ShipId> {
        world.access(|navy: Navy| navy.task_force(force).flagship)
    }

    #[test]
    fn every_operation_keeps_membership_flagships_and_admirals_consistent() {
        let admiral = admiral(LINER);
        let commander = admiral.0;
        let mut world = World::new();
        NavyRecord::from_parts(ships(), [admiral], [(FIRST, force([FRIGATE]))])
            .unwrap()
            .install(&mut world);
        let mut run = |operation: &dyn Fn(&mut World)| {
            operation(&mut world);
            assert_consistent(&world);
        };

        run(&|world| {
            assign_ship(LINER, FIRST, world);
            assert_eq!(flagship(FIRST, world), Some(LINER));
        });
        run(&|world| {
            // A ship sent to a force that is gone stays where it was.
            assign_ship(LINER, SECOND, world);
            assert_eq!(force_of(LINER, world), Some(FIRST));
        });
        run(&|world| {
            // A transfer leaves the old force with a flagship of its own.
            create_task_force(SECOND, ZONE, NATION, LINER, world);
            assert_eq!(force_of(LINER, world), Some(SECOND));
            assert_eq!(flagship(FIRST, world), Some(FRIGATE));
        });
        run(&|world| {
            remove_ship(LINER, world);
            assert_eq!(flagship(SECOND, world), None);
        });
        run(&|world| {
            // The force follows its new admiral.
            assign_ship(SPARE, FIRST, world);
            reassign_admiral(commander, world);
            let flagship = flagship(FIRST, world).unwrap();
            world.access(|navy: Navy| assert!(navy.admiral_assigned_to(flagship).is_some()));
        });
        run(&|world| {
            let flagship = flagship(FIRST, world).unwrap();
            world.access(|mut navy: NavyMut| {
                navy.update_ship_selection(FIRST, flagship, |_| false);
            });
            detach_unselected_ships(FIRST, world);
            world.access(|navy: Navy| assert_eq!(navy.task_force(FIRST).ships().len(), 1));
            assert_eq!(force_of(flagship, world), None);
        });
        run(&|world| {
            empty_task_force_into(FIRST, ZONE, world);
            assert_eq!(force_of(FRIGATE, world), None);
        });
        run(&|world| {
            assign_ship(FRIGATE, FIRST, world);
            release_task_force(FIRST, world);
            assert_eq!(force_of(FRIGATE, world), None);
        });
        run(&|world| {
            remove_ship(FRIGATE, world);
            remove_ship(SPARE, world);
            reassign_admiral(commander, world);
            world.access(|navy: Navy| assert_eq!(navy.admirals().count(), 0));
        });
        NavyRecord::remove(&mut world);
        assert_eq!(world.query::<&Owner>().iter(&world).count(), 0);
    }
}
