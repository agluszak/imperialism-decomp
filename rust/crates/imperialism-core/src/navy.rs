//! The fleet: ships, their admirals and the task forces they sail in.
//!
//! Every ship, admiral and task force is an entity. A ship sails in at most one
//! force, which lists its ships in retail's toolbar order, and an admiral
//! commands at most one ship. Rules query the components they use. The functions
//! here change who belongs where, and keep every flagship a member of its force.

mod commands;
mod record;

pub(crate) use commands::observe as observe_commands;
pub use commands::{RenameShip, SelectToolbarClass, SetAggression, ToggleShip};
pub use record::{AdmiralRecord, InvalidNavy, NavyRecord, ShipRecord, TaskForceRecord};

use crate::components::{Experience, Owner, Strength, UnitName};
use crate::navy_orders::NAVY_DESCRIPTORS;
use crate::{
    AdmiralId, NationId, NavalAggression, OceanZoneId, ShipId, ShipSelection, ShipType,
    TaskForceId, TaskForceOrder, TaskForceTarget, TileId, WorldAccess,
};
use bevy_ecs::prelude::*;
use bevy_ecs::system::SystemParam;
use indexmap::IndexMap;

/// The sea zone of a ship or task force.
#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct SeaZone(pub OceanZoneId);

/// The task force a ship sails in.
#[derive(Component)]
#[relationship(relationship_target = FleetMembers)]
pub struct MemberOf(Entity);

impl MemberOf {
    pub fn get(&self) -> Entity {
        self.0
    }
}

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
pub struct Flagship(pub(crate) Option<Entity>);

/// Whether a task force lost a battle this turn.
#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct Defeated(pub bool);

/// The map tile that shows a task force's order.
#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct OrderMarker(pub Option<TileId>);

/// What a ship counts for in a fight, and where.
pub(crate) type FightingShip<'a> = (
    &'a Owner,
    &'a SeaZone,
    &'a ShipType,
    &'a Strength,
    &'a Experience,
);

/// Rules that add up whole fleets use this query. A sum does not depend on order.
pub type FightingShips<'w, 's> = Query<'w, 's, FightingShip<'static>>;

/// Ships that sail in no force.
pub type LooseShips<'w, 's> = Query<
    'w,
    's,
    (
        Entity,
        &'static Owner,
        &'static SeaZone,
        &'static ShipSelection,
    ),
    (With<ShipId>, Without<MemberOf>),
>;

/// The fleets that keep a sea open for their own side and closed for others.
#[derive(SystemParam)]
pub struct SeaPatrols<'w, 's> {
    ships: Query<'w, 's, (&'static Owner, &'static SeaZone, &'static MemberOf)>,
    forces: Query<'w, 's, (&'static TaskForceOrder, &'static Defeated)>,
}

impl SeaPatrols<'_, '_> {
    /// Bit mask of the nations with an undefeated patrol in the zone.
    pub(crate) fn nations_in(&self, zone: OceanZoneId) -> u32 {
        self.ships
            .iter()
            .filter(|(_, location, member)| {
                location.0 == zone
                    && self
                        .forces
                        .get(member.get())
                        .is_ok_and(|(order, defeated)| {
                            !defeated.0
                                && matches!(order, TaskForceOrder::Patrol | TaskForceOrder::Transit)
                        })
            })
            .fold(0, |nations, (owner, ..)| nations | 1 << owner.0.get())
    }
}

/// Every ship, admiral and task force in the order it was created.
#[derive(Default, Resource)]
pub struct FleetRoster {
    ships: IndexMap<ShipId, Entity>,
    admirals: IndexMap<AdmiralId, Entity>,
    task_forces: IndexMap<TaskForceId, Entity>,
}

impl FleetRoster {
    /// Missions still name ships and forces by identifier.
    /// The ship that saves and captures call by this number.
    pub fn ship(&self, id: ShipId) -> Option<Entity> {
        self.ships.get(&id).copied()
    }

    pub fn task_force(&self, id: TaskForceId) -> Option<Entity> {
        self.task_forces.get(&id).copied()
    }

    pub(crate) fn task_force_ids(&self) -> impl Iterator<Item = TaskForceId> + '_ {
        self.task_forces.keys().copied()
    }

    pub(crate) fn ships_by_id(&self) -> impl Iterator<Item = (ShipId, Entity)> + '_ {
        self.ships.iter().map(|(&id, &ship)| (id, ship))
    }

    /// Ships in creation order. Retail visits the newest first.
    pub fn ships(&self) -> impl DoubleEndedIterator<Item = Entity> + '_ {
        self.ships.values().copied()
    }

    pub fn admirals(&self) -> impl DoubleEndedIterator<Item = Entity> + '_ {
        self.admirals.values().copied()
    }

    pub fn task_forces(&self) -> impl DoubleEndedIterator<Item = Entity> + '_ {
        self.task_forces.values().copied()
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

/// Ranks ships for command of a force and for an admiral's next posting.
#[derive(SystemParam)]
pub struct Finest<'w, 's> {
    ships: Query<
        'w,
        's,
        (
            &'static ShipId,
            &'static ShipType,
            &'static Experience,
            &'static Strength,
            Option<&'static LedBy>,
        ),
    >,
    admirals: Query<'w, 's, &'static Experience, With<AdmiralId>>,
}

impl Finest<'_, '_> {
    pub(crate) fn rank(&self, ship: Entity) -> impl Ord + use<> {
        let (_, &ship_type, experience, strength, led_by) =
            self.ships.get(ship).expect("the link leads to a ship");
        let admiral = led_by
            .and_then(|admirals| admirals.iter().next())
            .and_then(|admiral| self.admirals.get(admiral).ok());
        finest(
            admiral.map(|experience| experience.0),
            ship_type,
            experience.0,
            strength.0,
        )
    }

    /// Keep the creation-order tie break independent of toolbar ordering.
    fn flagship_rank(&self, ship: Entity) -> impl Ord + use<> {
        let id = *self.ships.get(ship).expect("the link leads to a ship").0;
        (self.rank(ship), id)
    }
}

pub(crate) fn elect_flagship(
    In(force): In<Entity>,
    finest: Finest,
    mut forces: Query<(Option<&FleetMembers>, &mut Flagship)>,
) {
    let Ok((members, mut flagship)) = forces.get_mut(force) else {
        return;
    };
    let elected = members
        .into_iter()
        .flat_map(FleetMembers::iter)
        .max_by_key(|&ship| finest.flagship_rank(ship));
    flagship.set_if_neq(Flagship(elected));
}

/// The flagship's admiral takes the full award. The ships share theirs.
pub(crate) fn award_experience(
    In((force, points)): In<(Entity, i32)>,
    forces: Query<(&FleetMembers, &Flagship)>,
    leaders: Query<&LedBy>,
    mut experience: Query<&mut Experience>,
) {
    let Ok((members, flagship)) = forces.get(force) else {
        return;
    };
    let mut award = |entity: Entity, points: i16| {
        if let Ok(mut experience) = experience.get_mut(entity) {
            experience.0 = experience.0.wrapping_add(points).min(499);
        }
    };
    let leader = flagship
        .0
        .and_then(|ship| leaders.get(ship).ok())
        .and_then(|admirals| admirals.iter().next());
    if let Some(leader) = leader {
        award(leader, points as i16);
    }
    let gain = (points * 3 / members.len() as i32) as i16;
    for ship in members.iter() {
        award(ship, gain);
    }
}

/// Run one of the systems above now.
fn apply<I: Send + 'static, M: 'static>(
    system: impl IntoSystem<In<I>, (), M> + 'static,
    input: I,
    world: &mut World,
) {
    world
        .run_system_cached_with(system, input)
        .expect("the world runs a game");
}

pub(crate) fn insert_ship(id: ShipId, ship: ShipRecord, world: &mut World) -> Entity {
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
    entity
}

/// Take a ship out of its force and leave its admiral ashore.
pub(crate) fn remove_ship(ship: Entity, world: &mut World) {
    detach_ship(ship, world);
    let id = *world.get::<ShipId>(ship).expect("the ship exists");
    world.resource_mut::<FleetRoster>().ships.shift_remove(&id);
    world.despawn(ship);
}

fn insert_admiral(id: AdmiralId, admiral: AdmiralRecord, world: &mut World) {
    let roster = world.resource::<FleetRoster>();
    let ship = admiral.ship.map(|ship| roster.ships[&ship]);
    let entity = hire_admiral(id, admiral.nation, admiral.name, ship, world);
    world
        .entity_mut(entity)
        .insert(Experience(admiral.experience));
}

pub(crate) fn hire_admiral(
    id: AdmiralId,
    nation: NationId,
    name: String,
    ship: Option<Entity>,
    world: &mut World,
) -> Entity {
    let mut admiral = world.spawn((id, Owner(nation), UnitName(name), Experience(0)));
    if let Some(ship) = ship {
        admiral.insert(Leads(ship));
    }
    let admiral = admiral.id();
    world
        .resource_mut::<FleetRoster>()
        .admirals
        .insert(id, admiral);
    admiral
}

/// Move an admiral to the nation's finest ship without one. The admiral retires
/// when there is no such ship.
pub(crate) fn reassign_admiral(admiral: Entity, world: &mut World) {
    let nation = *world.get::<Owner>(admiral).expect("the admiral exists");
    let replacement = world.access(
        |roster: Res<FleetRoster>,
         free: Query<&Owner, (With<ShipId>, Without<LedBy>)>,
         forces: Query<&MemberOf>,
         finest: Finest| {
            roster
                .ships()
                .rev()
                .filter(|&ship| free.get(ship) == Ok(&nation))
                .max_by_key(|&ship| finest.flagship_rank(ship))
                .map(|ship| (ship, forces.get(ship).ok().map(MemberOf::get)))
        },
    );
    let Some((ship, force)) = replacement else {
        let id = *world.get::<AdmiralId>(admiral).expect("the admiral exists");
        world
            .resource_mut::<FleetRoster>()
            .admirals
            .shift_remove(&id);
        world.despawn(admiral);
        return;
    };
    world.entity_mut(admiral).insert(Leads(ship));
    if let Some(force) = force {
        apply(elect_flagship, force, world);
    }
}

/// Start a force with one ship, which leaves its previous force.
pub(crate) fn create_task_force(
    id: TaskForceId,
    location: OceanZoneId,
    nation: NationId,
    ship: Entity,
    world: &mut World,
) -> Entity {
    detach_ship(ship, world);
    let force = world
        .spawn((
            id,
            Owner(nation),
            SeaZone(location),
            Flagship(Some(ship)),
            // `TTaskForce(TZone*, short)` seeds aggression at 1, then
            // `DemocraticallyDetermineAggressionLevel` may overwrite it.
            NavalAggression::Balanced,
            TaskForceOrder::None,
            TaskForceTarget::None,
            Defeated(false),
            OrderMarker(None),
        ))
        .id();
    world
        .entity_mut(ship)
        .insert((MemberOf(force), JoinsOrder(true)));
    world
        .resource_mut::<FleetRoster>()
        .task_forces
        .insert(id, force);
    force
}

/// Load a force of loose ships that has already elected its flagship.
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
pub(crate) fn release_task_force(force: Entity, world: &mut World) {
    let id = *world.get::<TaskForceId>(force).expect("the force exists");
    world
        .resource_mut::<FleetRoster>()
        .task_forces
        .shift_remove(&id);
    world.despawn(force);
}

/// Release the ships but keep the force, ready to assemble in another zone.
pub(crate) fn empty_task_force_into(force: Entity, zone: OceanZoneId, world: &mut World) {
    world
        .entity_mut(force)
        .detach_all_related::<MemberOf>()
        .insert((SeaZone(zone), Flagship(None)));
}

/// `TTaskForce::Add` inserts before the first ship of equal or higher toolbar
/// class. The roster, order execution and save writer all walk this same
/// sequence. The ship stays where it is if the force is gone.
pub(crate) fn assign_ship(ship: Entity, force: Entity, world: &mut World) {
    let joined = world.get::<MemberOf>(ship).map(|member| member.0);
    if joined == Some(force) || world.get::<TaskForceId>(force).is_none() {
        return;
    }
    detach_ship(ship, world);
    let (index, flagship) = world.access(
        |forces: Query<(Option<&FleetMembers>, &Flagship)>,
         types: Query<&ShipType>,
         finest: Finest| {
            let class = |ship| {
                let ship_type = *types.get(ship).expect("the link leads to a ship");
                NAVY_DESCRIPTORS[ship_type].toolbar_class
            };
            let (members, flagship) = forces.get(force).expect("the force exists");
            let members = members.map_or(&[][..], |members| &members.0);
            let index = members
                .iter()
                .position(|&member| class(member) >= class(ship))
                .unwrap_or(members.len());
            let flagship = flagship
                .0
                .into_iter()
                .chain([ship])
                .max_by_key(|&ship| finest.flagship_rank(ship));
            (index, flagship)
        },
    );
    world.entity_mut(ship).insert(JoinsOrder(true));
    world
        .entity_mut(force)
        .insert_related::<MemberOf>(index, &[ship])
        .insert(Flagship(flagship));
}

/// Take a ship out of its force, which elects another flagship if it has to.
pub(crate) fn detach_ship(ship: Entity, world: &mut World) {
    let Some(MemberOf(force)) = world.entity_mut(ship).take::<MemberOf>() else {
        return;
    };
    if world.get::<Flagship>(force) == Some(&Flagship(Some(ship))) {
        apply(elect_flagship, force, world);
    }
}

/// `TTaskForce::FreeAvailables`.
pub(crate) fn detach_unselected_ships(force: Entity, world: &mut World) {
    let leaving = world.access(|forces: Query<&FleetMembers>, ships: Query<&JoinsOrder>| {
        forces
            .get(force)
            .into_iter()
            .flat_map(FleetMembers::iter)
            .filter(|&ship| ships.get(ship) == Ok(&JoinsOrder(false)))
            .collect::<Vec<_>>()
    });
    for ship in leaving {
        world.entity_mut(ship).remove::<MemberOf>();
    }
    apply(elect_flagship, force, world);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::game::GamePart;
    use crate::test_support::{force as force_entity, ship as ship_entity};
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

    fn force_of(ship: ShipId, world: &World) -> Option<TaskForceId> {
        NavyRecord::capture(world).task_force_of_ship(ship)
    }

    fn flagship(force: TaskForceId, world: &World) -> Option<ShipId> {
        NavyRecord::capture(world)[force].flagship
    }

    #[test]
    fn every_operation_keeps_membership_flagships_and_admirals_consistent() {
        let admiral = admiral(LINER);
        let commander_entity = |world: &World| {
            let mut admirals = world.resource::<FleetRoster>().admirals();
            admirals.next().expect("one admiral")
        };
        let mut world = World::new();
        NavyRecord::from_parts(ships(), [admiral], [(FIRST, force([FRIGATE]))])
            .unwrap()
            .install(&mut world);
        let mut run = |operation: &dyn Fn(&mut World)| {
            operation(&mut world);
            assert_consistent(&world);
        };

        run(&|world| {
            assign_ship(ship_entity(LINER, world), force_entity(FIRST, world), world);
            assert_eq!(flagship(FIRST, world), Some(LINER));
        });
        run(&|world| {
            // A ship sent to a force that is gone stays where it was.
            let gone = world.spawn_empty().id();
            assign_ship(ship_entity(LINER, world), gone, world);
            world.despawn(gone);
            assert_eq!(force_of(LINER, world), Some(FIRST));
        });
        run(&|world| {
            // A transfer leaves the old force with a flagship of its own.
            create_task_force(SECOND, ZONE, NATION, ship_entity(LINER, world), world);
            assert_eq!(force_of(LINER, world), Some(SECOND));
            assert_eq!(flagship(FIRST, world), Some(FRIGATE));
        });
        run(&|world| {
            remove_ship(ship_entity(LINER, world), world);
            assert_eq!(flagship(SECOND, world), None);
        });
        run(&|world| {
            // The force follows its new admiral.
            assign_ship(ship_entity(SPARE, world), force_entity(FIRST, world), world);
            reassign_admiral(commander_entity(world), world);
            let flagship = flagship(FIRST, world).unwrap();
            assert!(world.get::<LedBy>(ship_entity(flagship, world)).is_some());
        });
        run(&|world| {
            let flagship = flagship(FIRST, world).unwrap();
            world
                .entity_mut(ship_entity(flagship, world))
                .insert(JoinsOrder(false));
            detach_unselected_ships(force_entity(FIRST, world), world);
            assert_eq!(NavyRecord::capture(world)[FIRST].ships().len(), 1);
            assert_eq!(force_of(flagship, world), None);
        });
        run(&|world| {
            empty_task_force_into(force_entity(FIRST, world), ZONE, world);
            assert_eq!(force_of(FRIGATE, world), None);
        });
        run(&|world| {
            assign_ship(
                ship_entity(FRIGATE, world),
                force_entity(FIRST, world),
                world,
            );
            release_task_force(force_entity(FIRST, world), world);
            assert_eq!(force_of(FRIGATE, world), None);
        });
        run(&|world| {
            remove_ship(ship_entity(FRIGATE, world), world);
            remove_ship(ship_entity(SPARE, world), world);
            reassign_admiral(commander_entity(world), world);
            assert_eq!(NavyRecord::capture(world).admirals().len(), 0);
        });
        NavyRecord::remove(&mut world);
        assert_eq!(world.query::<&Owner>().iter(&world).count(), 0);
    }
}
