//! A force fights with its surviving ships in toolbar order. Borrow the
//! components for the pass so each encounter sees damage from earlier ones.
use super::*;
use bevy_ecs::{entity::EntityHashMap, query::QueryData, system::SystemParam};
use imperialism_model::finest;

#[derive(QueryData)]
#[query_data(mutable)]
struct Squadron {
    entity: Entity,
    owner: &'static Owner,
    zone: &'static SeaZone,
    order: &'static TaskForceOrder,
    target: &'static TaskForceTarget,
    aggression: &'static NavalAggression,
    members: &'static FleetMembers,
    defeated: &'static mut Defeated,
    flagship: &'static mut Flagship,
}

#[derive(QueryData)]
#[query_data(mutable)]
struct Hull {
    entity: Entity,
    id: &'static ShipId,
    kind: &'static ShipType,
    name: &'static UnitName,
    leaders: Option<&'static LedBy>,
    strength: &'static mut Strength,
    experience: &'static mut Experience,
    joins: &'static mut JoinsOrder,
}

/// Join the two relationships once. A ship belongs to at most one force
/// and an admiral to at most one ship.
#[derive(SystemParam)]
pub(super) struct BattleFleets<'w, 's> {
    squadrons: Query<'w, 's, Squadron>,
    ships: Query<'w, 's, Hull, (With<MemberOf>, Without<AdmiralId>)>,
    admirals: Query<'w, 's, (Entity, &'static mut Experience), With<AdmiralId>>,
}

pub(super) struct Fleet<'w, 's> {
    pub slot: usize,
    pub nation: NationId,
    pub zone: OceanZoneId,
    pub order: TaskForceOrder,
    pub target: TaskForceTarget,
    pub defeated: Mut<'w, Defeated>,
    aggression: NavalAggression,
    flagship: Mut<'w, Flagship>,
    ships: Vec<Ship<'w, 's>>,
}

struct Ship<'w, 's> {
    hull: HullItem<'w, 's>,
    admiral: Option<Mut<'w, Experience>>,
}

impl<'s> BattleFleets<'_, 's> {
    pub fn ordered(&mut self, order: impl Iterator<Item = (usize, Entity)>) -> Vec<Fleet<'_, 's>> {
        let mut squadrons: EntityHashMap<_> =
            self.squadrons.iter_mut().map(|s| (s.entity, s)).collect();
        if squadrons.is_empty() {
            return Vec::new();
        }
        let mut admirals: EntityHashMap<_> = self.admirals.iter_mut().collect();
        let mut hulls: EntityHashMap<_> = self
            .ships
            .iter_mut()
            .map(|ship| (ship.entity, ship))
            .collect();
        order
            .filter_map(|(slot, entity)| {
                let force = squadrons.remove(&entity)?;
                let ships = force
                    .members
                    .iter()
                    .map(|entity| {
                        let hull = hulls.remove(&entity).expect("a fleet member is a ship");
                        let admiral = hull
                            .leaders
                            .and_then(|leaders| leaders.iter().next())
                            .and_then(|leader| admirals.remove(&leader));
                        Ship { hull, admiral }
                    })
                    .collect();
                Some(Fleet {
                    slot,
                    nation: force.owner.0,
                    zone: force.zone.0,
                    order: *force.order,
                    target: *force.target,
                    aggression: *force.aggression,
                    defeated: force.defeated,
                    flagship: force.flagship,
                    ships,
                })
            })
            .collect()
    }
}

impl Fleet<'_, '_> {
    pub fn count(&self) -> i32 {
        self.ships.len() as i32
    }

    pub fn assign_escorts(&mut self, chance: i16, rng: &mut SimulationRng) {
        for ship in &mut self.ships {
            let hull = &mut ship.hull;
            let sails = hull.strength.0 >= ship_stock_cap(*hull.kind)
                && rng.next_crt_rand() % 100 < i32::from(chance);
            hull.joins.set_if_neq(JoinsOrder(sails));
        }
    }

    pub fn active(&self) -> i32 {
        self.ships.iter().filter(|s| s.hull.joins.0).count() as i32
    }

    fn speeds(&self) -> impl Iterator<Item = i32> + '_ {
        self.ships
            .iter()
            .filter(|s| s.hull.joins.0)
            .map(|s| descriptor_weight(*s.hull.kind))
    }

    pub fn deci_speed(&self) -> i32 {
        let (sum, n) = self
            .speeds()
            .fold((0, 0), |(sum, n), speed| (sum + speed, n + 1));
        if n == 0 { 0 } else { sum * 10 / n }
    }

    pub fn strength(&self) -> i32 {
        self.ships
            .iter()
            .map(|ship| {
                let hull = &ship.hull;
                let d = NAVY_DESCRIPTORS[*hull.kind];
                let quality = i32::from(hull.experience.0 / 100);
                let priority = (quality + d.navy_priority_weight * 10 + 5) / 10;
                let resolve = (quality + d.resolve_weight * 10 + 5) / 10;
                ((priority + d.calculate_weight) * 100 + resolve + i32::from(hull.strength.0))
                    / d.task_force_weight
            })
            .sum()
    }

    pub fn avoids(&self, other: &Self) -> bool {
        let weight = NavalAggressionTable::from_array([200, 100, 50])[self.aggression];
        i32::from(self.strength() as i16) * 100 < weight * i32::from(other.strength() as i16)
    }

    /// The two forces have already matched orders, location and war status.
    pub fn engage(&mut self, other: &mut Self, rng: &mut SimulationRng) -> bool {
        if self.ships.is_empty() || other.ships.is_empty() {
            return false;
        }
        if self.order != TaskForceOrder::Blockade
            && !matches!(
                other.order,
                TaskForceOrder::Blockade | TaskForceOrder::Marines
            )
        {
            let chance = self.deci_speed() - other.deci_speed()
                + 50
                + (self.count() + other.count() - 10).max(0);
            if rng.next_crt_rand() % 100 >= chance {
                return false;
            }
        }
        let (fleeing, pursuit) = if self.avoids(other) {
            if other.avoids(self) || other.defeated.0 {
                return false;
            }
            (self, other.deci_speed())
        } else if other.avoids(self) {
            (other, self.deci_speed())
        } else {
            return true;
        };
        let slowest = fleeing.speeds().min().unwrap_or(0);
        if rng.next_crt_rand() % 100 < (slowest + 5) * 10 - pursuit {
            fleeing.defeated.0 = true;
            return false;
        }
        true
    }

    pub fn report(&self) -> BattleReportSide {
        BattleReportSide {
            nation: self.nation,
            children: self
                .ships
                .iter()
                .map(|s| BattleReportUnit {
                    kind: BattleReportUnitKind::Ship(*s.hull.kind),
                    stock_or_required: s.hull.strength.0.max(0),
                    name: s.hull.name.0.clone(),
                    strength_bucket: s.hull.experience.0 / 100,
                    detail_identity: BATTLE_REPORT_NAVY_IDENTITY,
                })
                .collect(),
            task_force_order: Some(self.order),
            caption: None,
        }
    }

    pub fn award(&mut self, points: i32) {
        let gain = (points * 3 / self.count()) as i16;
        for ship in &mut self.ships {
            if self.flagship.0 == Some(ship.hull.entity)
                && let Some(admiral) = &mut ship.admiral
            {
                admiral.0 = admiral.0.wrapping_add(points as i16).min(499);
            }
            let experience = &mut ship.hull.experience;
            experience.0 = experience.0.wrapping_add(gain).min(499);
        }
    }

    fn command(&self) -> i32 {
        self.ships
            .iter()
            .find(|ship| Some(ship.hull.entity) == self.flagship.0)
            .and_then(|ship| ship.admiral.as_ref())
            .map_or(0, |experience| i32::from(experience.0 / 100))
    }

    fn volley(&self, tier: i32, command: i32) -> (f32, usize) {
        let mut power = 0;
        let mut count = 0;
        for ship in &self.ships {
            let d = NAVY_DESCRIPTORS[*ship.hull.kind];
            if d.priority_tier >= tier {
                power += (i32::from(ship.hull.experience.0 / 100) + d.resolve_weight * 10 + 5) / 10;
                count += 1;
            }
        }
        (power as f32 * (1.0 + command as f32 * 0.1), count)
    }

    fn take_fire(&mut self, (power, guns): (f32, usize), rng: &mut SimulationRng) {
        let count = self.ships.len();
        let target = guns.min(count);
        if target == 0 {
            return;
        }
        let power_per_ship = power / target as f32;
        let mut selected = 0;
        while selected < target {
            for ship in &mut self.ships {
                if selected == target {
                    break;
                }
                if count == target || rng.next_crt_rand() % (count as i32) < target as i32 {
                    selected += 1;
                    let roll = rng.next_crt_rand() % 100 + rng.next_crt_rand() % 100 + 100;
                    let armor = NAVY_DESCRIPTORS[*ship.hull.kind].task_force_weight;
                    let damage = (0.5
                        + f64::from(armor)
                            * (f64::from(roll) * 0.005)
                            * f64::from(power_per_ship)
                            * 0.01) as i16;
                    ship.hull.strength.0 -= damage;
                }
            }
        }
    }

    /// Remove casualties from this pass immediately. Despawning at the pass
    /// boundary also updates the roster, admiral postings and mission links.
    fn regroup(&mut self, commands: &mut Commands) -> bool {
        self.ships.retain(|ship| {
            if ship.hull.strength.0 > 0 {
                return true;
            }
            commands.entity(ship.hull.entity).despawn();
            false
        });
        let flagship = self
            .ships
            .iter()
            .max_by_key(|ship| {
                let hull = &ship.hull;
                (
                    finest(
                        ship.admiral.as_ref().map(|a| a.0),
                        *hull.kind,
                        hull.experience.0,
                        hull.strength.0,
                    ),
                    *hull.id,
                )
            })
            .map(|s| s.hull.entity);
        self.flagship.set_if_neq(Flagship(flagship));
        if flagship.is_none() {
            self.defeated.0 = true;
        }
        flagship.is_none()
    }
}

/// Strategic battles and convoy escorts use the same withdrawal and casualty rules.
pub(super) fn fight(
    sides: [&mut Fleet; 2],
    rng: &mut SimulationRng,
    commands: &mut Commands,
) -> BattleReport {
    let orders = sides.each_ref().map(|side| side.report());
    let manifests = sides
        .each_ref()
        .map(|side| side.ships.iter().map(|s| s.hull.entity).collect::<Vec<_>>());
    let thresholds = NavalAggressionTable::from_array([1.1_f32, 0.95, 0.8]);
    let max_tier = sides
        .iter()
        .flat_map(|side| &side.ships)
        .map(|s| NAVY_DESCRIPTORS[*s.hull.kind].priority_tier)
        .max()
        .unwrap_or(1)
        .max(1);
    let mut tier = max_tier;
    let lost = loop {
        let command = sides.each_ref().map(|side| side.command());
        let mut best = [(0, 0.0_f32); 2];
        for range in 1..=max_tier {
            let fire = [0, 1].map(|i| sides[i].volley(range, command[i]).0);
            for i in [0, 1] {
                let ratio = fire[i] / fire[1 - i];
                if ratio > best[i].1 {
                    best[i] = (range, ratio);
                }
            }
        }
        let withdraws = [0, 1].map(|i| best[i].1 < thresholds[sides[i].aggression]);
        let weights = [0, 1].map(|i| (command[i] + 10) * sides[i].deci_speed());
        let previous = tier;
        for i in [0, 1] {
            if rng.next_crt_rand() % (weights[0] + weights[1]) < weights[i] {
                tier += tier_adjust(best[i].0, previous, withdraws[i]);
            }
        }
        tier = tier.max(1);
        if tier > max_tier {
            break withdraws;
        }
        // Both sides fire with their pre-damage guns before either side sinks.
        let volleys = [0, 1].map(|i| sides[i].volley(tier, command[i]));
        sides[0].take_fire(volleys[1], rng);
        sides[1].take_fire(volleys[0], rng);
        let empty = [0, 1].map(|i| sides[i].regroup(commands));
        if empty[0] || empty[1] {
            break empty;
        }
    };
    let participant = match lost {
        [true, false] => Some(BattleReportSideSlot::Right),
        [false, true] => Some(BattleReportSideSlot::Left),
        _ => None,
    };
    if let Some(winner) = participant {
        let loser = usize::from(winner == BattleReportSideSlot::Left);
        let remaining = sides[loser].count();
        let sunk = manifests[loser].len() as i32 - remaining;
        sides[1 - loser].award(i32::from((sunk * 5 + remaining) as i16));
        sides[loser].defeated.0 = true;
    }
    let mut report = BattleReport {
        participant,
        displayed_side: BattleReportSideSlot::Left,
        kind: BattleReportKind::SeaBattle(sides[0].zone),
        sides: BattleReportSideTable::from_array(orders),
    };
    for ((side, manifest), fleet) in report.sides.values_mut().zip(manifests).zip(sides) {
        let mut survivors = fleet.ships.iter().peekable();
        for (row, entity) in side.children.iter_mut().zip(manifest) {
            if let Some(ship) = survivors.next_if(|s| s.hull.entity == entity) {
                row.stock_or_required = ship.hull.strength.0;
                row.strength_bucket = ship.hull.experience.0 / 100;
            } else {
                row.stock_or_required = 0;
            }
        }
    }
    report
}
