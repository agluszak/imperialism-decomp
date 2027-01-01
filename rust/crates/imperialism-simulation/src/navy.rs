//! The fleet: ships, their admirals and the task forces they sail in.
//!
//! Every ship, admiral and task force is an entity. A ship sails in at most one
//! force, which lists its ships in retail's toolbar order, and an admiral
//! commands at most one ship. Rules query the components they use. The functions
//! here change who belongs where, and keep every flagship a member of its force.

mod commands;
use bevy_ecs::prelude::*;
use bevy_ecs::relationship::RelationshipTarget;
use bevy_ecs::system::SystemParam;
pub use commands::{RenameShip, SelectToolbarClass, SetAggression, ToggleShip};
use imperialism_model::{
    AdmiralId, Defeated, Experience, Flagship, FleetMembers, FleetRoster, JoinsOrder, Leads, LedBy,
    MemberOf, NAVY_DESCRIPTORS, NationId, NavalAggression, NavyAssignment, ObjectIdAllocator,
    OceanZoneId, OrderMarker, Owner, SeaZone, ShipId, ShipSelection, ShipType, Strength,
    TaskForceId, TaskForceOrder, TaskForceTarget, finest,
};

pub(crate) fn register(app: &mut bevy_app::App) {
    use crate::navy_orders::{map_action, player, roster};
    commands::register(app);
    app.add_observer(assign_ships)
        .add_observer(elect_flagship)
        .add_observer(forget_ship)
        .add_observer(retire_ship)
        .add_observer(reassign_admiral)
        .add_observer(roster::retire_task_force)
        .add_observer(roster::select_roster_ship)
        .add_observer(map_action::navy_map_order)
        .add_observer(player::order_fleet)
        .add_observer(player::finish_fleet)
        .add_observer(player::recall_fleet)
        .add_observer(player::free_player_ships)
        .add_observer(player::remove_task_force_marker)
        .add_observer(player::show_zone_focus);
}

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

#[derive(EntityEvent)]
pub(crate) struct ElectFlagship {
    pub entity: Entity,
}

fn elect_flagship(
    order: On<ElectFlagship>,
    finest: Finest,
    mut forces: Query<(Option<&FleetMembers>, &mut Flagship)>,
) {
    let Ok((members, mut flagship)) = forces.get_mut(order.entity) else {
        return;
    };
    let elected = members
        .into_iter()
        .flat_map(FleetMembers::iter)
        .max_by_key(|&ship| finest.flagship_rank(ship));
    flagship.set_if_neq(Flagship(elected));
}

/// Both battle losses and obsolete hulls leave the roster and their mission.
/// Relationships detach the admiral and remove the ship from its task force.
fn forget_ship(
    removed: On<Despawn<ShipId>>,
    roster: Option<ResMut<FleetRoster>>,
    ships: Query<(&ShipId, Option<&MemberOf>)>,
    flagships: Query<&Flagship>,
    mut missions: Query<&mut NavyAssignment>,
    mut commands: Commands,
) {
    // When unloading a game the whole fleet has already left the roster.
    let Some(mut roster) = roster else { return };
    let ship = removed.entity;
    let (id, member) = ships.get(ship).unwrap();
    roster.ships.shift_remove(id);
    if let Some(MemberOf(force)) = member
        && flagships.get(*force) == Ok(&Flagship(Some(ship)))
    {
        commands.trigger(ElectFlagship { entity: *force });
    }
    for mut navy in &mut missions {
        if navy.ships.contains_key(&ship) || navy.selected_ship == Some(ship) {
            navy.ships.shift_remove(&ship);
            navy.selected_ship = navy.selected_ship.filter(|&selected| selected != ship);
        }
    }
}

#[cfg(test)]
pub(crate) fn remove_ship(ship: Entity, world: &mut World) {
    world.despawn(ship);
    world.flush();
}

/// Only the admiral of a ship retired by an advance gets a new posting.
#[derive(EntityEvent)]
pub(crate) struct RetireShip {
    pub entity: Entity,
}

fn retire_ship(retired: On<RetireShip>, leaders: Query<&LedBy>, mut commands: Commands) {
    commands.entity(retired.entity).despawn();
    if let Ok(led_by) = leaders.get(retired.entity)
        && let Some(entity) = led_by.iter().next()
    {
        commands.trigger(ReassignAdmiral { entity });
    }
}

#[derive(EntityEvent)]
struct ReassignAdmiral {
    entity: Entity,
}

/// Move an admiral to the nation's finest ship without one. The admiral retires
/// when there is no such ship.
fn reassign_admiral(
    order: On<ReassignAdmiral>,
    admirals: Query<(&AdmiralId, &Owner)>,
    mut roster: ResMut<FleetRoster>,
    free: Query<&Owner, (With<ShipId>, Without<LedBy>)>,
    forces: Query<&MemberOf>,
    finest: Finest,
    mut commands: Commands,
) {
    let (id, nation) = admirals.get(order.entity).unwrap();
    let replacement = roster
        .ships()
        .rev()
        .filter(|&ship| free.get(ship) == Ok(nation))
        .max_by_key(|&ship| finest.flagship_rank(ship));
    if let Some(ship) = replacement {
        commands.entity(order.entity).insert(Leads(ship));
        if let Ok(force) = forces.get(ship) {
            commands.trigger(ElectFlagship {
                entity: force.get(),
            });
        }
    } else {
        roster.admirals.shift_remove(id);
        commands.entity(order.entity).despawn();
    }
}

/// `TTaskForce(TZone*, short)` starts with balanced aggression and no orders.
pub(crate) fn task_force(id: TaskForceId, location: OceanZoneId, nation: NationId) -> impl Bundle {
    (
        id,
        Owner(nation),
        SeaZone(location),
        Flagship(None),
        NavalAggression::Balanced,
        TaskForceOrder::None,
        TaskForceTarget::None,
        Defeated(false),
        OrderMarker(None),
    )
}

/// Allocate the retail ID at the same time as the force's Bevy identity.
/// Orders can refer to it immediately, before the queued membership changes.
#[derive(SystemParam)]
pub(crate) struct NewTaskForces<'w, 's> {
    pub(crate) commands: Commands<'w, 's>,
    pub(crate) roster: ResMut<'w, FleetRoster>,
    ids: ResMut<'w, ObjectIdAllocator>,
}

impl NewTaskForces<'_, '_> {
    pub(crate) fn spawn(&mut self, zone: OceanZoneId, nation: NationId) -> Entity {
        let id = self.ids.task_force();
        let entity = self.commands.spawn(task_force(id, zone, nation)).id();
        self.roster.task_forces.insert(id, entity);
        entity
    }
}

#[derive(EntityEvent)]
pub(crate) struct AssignShips {
    pub entity: Entity,
    pub ships: Vec<Entity>,
}

/// `TTaskForce::Add` inserts before the first ship of equal or higher toolbar
/// class. Reverse arrivals ahead of existing members, then sort stably by class.
fn assign_ships(
    order: On<AssignShips>,
    forces: Query<(Option<&FleetMembers>, &Flagship), With<TaskForceId>>,
    mut ships: Query<(Option<&MemberOf>, &mut JoinsOrder)>,
    finest: Finest,
    mut commands: Commands,
) {
    let Ok((members, flagship)) = forces.get(order.entity) else {
        return;
    };
    let mut arrivals = Vec::with_capacity(order.ships.len());
    let mut elections = Vec::new();
    for &ship in &order.ships {
        let (from, mut joins) = ships.get_mut(ship).expect("a transfer names a ship");
        if let Some(from) = from {
            if from.0 == order.entity {
                continue;
            }
            if forces.get(from.0).unwrap().1.0 == Some(ship) {
                elections.push(from.0);
            }
        }
        joins.set_if_neq(JoinsOrder(true));
        arrivals.push(ship);
    }
    if arrivals.is_empty() {
        return;
    }

    // Damage alone never costs the incumbent command. Only arrivals challenge it.
    let leader = flagship
        .0
        .into_iter()
        .chain(arrivals.iter().copied())
        .max_by_key(|&ship| finest.flagship_rank(ship));
    arrivals.reverse();
    arrivals.extend(members.into_iter().flat_map(FleetMembers::iter));
    arrivals
        .sort_by_key(|&ship| NAVY_DESCRIPTORS[*finest.ships.get(ship).unwrap().1].toolbar_class);
    commands
        .entity(order.entity)
        .insert_related::<MemberOf>(0, &arrivals)
        .insert(Flagship(leader));
    for entity in elections {
        commands.trigger(ElectFlagship { entity });
    }
}

#[cfg(test)]
pub(crate) fn assign_ship(ship: Entity, entity: Entity, world: &mut World) {
    world.trigger(AssignShips {
        entity,
        ships: vec![ship],
    });
    world.flush();
}

/// Take a ship out of its force, which elects another flagship if it has to.
#[cfg(test)]
pub(crate) fn detach_ship(ship: Entity, world: &mut World) {
    let Some(MemberOf(force)) = world.entity_mut(ship).take::<MemberOf>() else {
        return;
    };
    if world.get::<Flagship>(force) == Some(&Flagship(Some(ship))) {
        world.trigger(ElectFlagship { entity: force });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StartGame;
    use crate::test_support::{force as force_entity, game_state, ship as ship_entity};
    use imperialism_model::*;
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
            imperialism_model::ObjectIdAllocator::default().admiral(),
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
    fn transferring_a_group_preserves_toolbar_ties_and_challenges_only_the_incumbent() {
        let ids = [0, 1, 2, 3, 4].map(ShipId::new);
        let [stay, escort, leader, resident, incumbent] = ids;
        let mut state = game_state();
        state.navy = NavyRecord::from_parts(
            ids.map(|id| (id, ship(ShipType::Frigate))),
            [],
            [
                (FIRST, force([stay, escort, leader])),
                (SECOND, force([resident, incumbent])),
            ],
        )
        .unwrap();
        let mut world = state.start();

        // Damage leaves the incumbent in command despite the stronger resident.
        let damaged = ship_entity(incumbent, &world);
        world
            .entity_mut(damaged)
            .insert((Strength(50), JoinsOrder(false)));
        world.trigger(AssignShips {
            entity: force_entity(SECOND, &world),
            ships: vec![
                ship_entity(leader, &world),
                damaged,
                ship_entity(escort, &world),
            ],
        });
        world.flush();

        let navy = NavyRecord::capture(&world);
        assert_eq!(navy[FIRST].flagship, Some(stay));
        assert_eq!(navy[SECOND].flagship, Some(leader));
        assert_eq!(
            navy[SECOND].ships().collect::<Vec<_>>(),
            [
                (escort, true),
                (leader, true),
                (resident, true),
                (incumbent, false)
            ]
        );
    }

    #[test]
    fn obsolete_ships_release_their_admiral_before_survivors_share_experience() {
        let mut game = game_state();
        let mut old = ship(ShipType::ShipOfTheLine);
        old.experience = 275;
        let mut newest = ship(ShipType::ShipOfTheLine);
        newest.experience = 350;
        game.navy = NavyRecord::from_parts(
            [
                (FRIGATE, ship(ShipType::Frigate)),
                (LINER, old),
                (SPARE, newest),
            ],
            [admiral(SPARE)],
            [(FIRST, force([FRIGATE, LINER, SPARE]))],
        )
        .unwrap();
        let mut world = game.start();
        // The admiral can move from SPARE to LINER, then to the last ship.
        world.trigger(crate::technology::FinishResearch::One(
            MajorNationId::new(0),
            Technology::SteelArmorPlate,
        ));
        world.flush();
        let navy = NavyRecord::capture(&world);
        assert_eq!(navy.ships().len(), 1);
        assert_eq!(navy.admirals().next().unwrap().1.ship, Some(FRIGATE));
        assert_eq!(navy[FIRST].flagship, Some(FRIGATE));
        assert_eq!(navy[FRIGATE].experience, 5);
    }

    #[test]
    fn every_operation_keeps_membership_flagships_and_admirals_consistent() {
        let admiral = admiral(LINER);
        let commander_entity = |world: &World| {
            let mut admirals = world.resource::<FleetRoster>().admirals();
            admirals.next().expect("one admiral")
        };
        let mut state = game_state();
        state.navy = NavyRecord::from_parts(
            ships(),
            [admiral],
            [(FIRST, force([FRIGATE])), (SECOND, force([]))],
        )
        .unwrap();
        let mut world = state.start();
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
            assign_ship(
                ship_entity(LINER, world),
                force_entity(SECOND, world),
                world,
            );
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
            world.trigger(ReassignAdmiral {
                entity: commander_entity(world),
            });
            world.flush();
            let flagship = flagship(FIRST, world).unwrap();
            assert!(world.get::<LedBy>(ship_entity(flagship, world)).is_some());
        });
        run(&|world| {
            let flagship = flagship(FIRST, world).unwrap();
            world
                .entity_mut(ship_entity(flagship, world))
                .insert(JoinsOrder(false));
            world.trigger(crate::OrderFleet::new(
                force_entity(FIRST, world),
                crate::NavyOrder::Evade,
            ));
            world.flush();
            assert_eq!(NavyRecord::capture(world)[FIRST].ships().len(), 1);
            assert_eq!(force_of(flagship, world), None);
        });
        run(&|world| {
            let force = force_entity(FIRST, world);
            world.trigger(crate::RecallFleet {
                from: crate::StrategicSelection::None,
                force,
            });
            world.flush();
            assert!(world.get_entity(force).is_err());
            assert_eq!(force_of(FRIGATE, world), None);
            assert_eq!(force_of(SPARE, world), None);
        });
        run(&|world| {
            let force = force_entity(SECOND, world);
            assign_ship(ship_entity(FRIGATE, world), force, world);
            assert_eq!(flagship(SECOND, world), Some(FRIGATE));
            world.despawn(force);
            assert_eq!(force_of(FRIGATE, world), None);
        });
        run(&|world| {
            remove_ship(ship_entity(FRIGATE, world), world);
            remove_ship(ship_entity(SPARE, world), world);
            world.trigger(ReassignAdmiral {
                entity: commander_entity(world),
            });
            world.flush();
            assert_eq!(NavyRecord::capture(world).admirals().len(), 0);
        });
        NavyRecord::remove(&mut world);
        assert_eq!(world.query::<&Owner>().iter(&world).count(), 0);
    }
}
