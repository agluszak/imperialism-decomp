//! Relative strength for diplomacy. Army ownership can change as a minor joins
//! an empire. Alliances, wars and standings change after each letter.
use super::has_alliance_guard;
use crate::military::{
    MilitaryCapacity, NAVY_ARMS_BY_SHIP_TYPE, PROVINCE_UNIT_ORDER_WEIGHT, Troop,
    accumulate_unit_priority, capital_approach, support_score, supporting_units,
};
use crate::military_phase::eligible_great_power;
use crate::navy_orders::assessment::control_score;
use crate::navy_orders::{NavyPriorityTable, accumulate_ship_categories, navy_category_baselines};
use crate::{FightingShips, FightingUnits, Landings};
use bevy_ecs::prelude::*;
use imperialism_model::*;

const WAR_FOREIGN: [f32; 8] = [0.7, 1.1, 1.2, 1.5, 1.0, 0.9, 0.7, 0.0];

const WAR_DEFENSE: [f32; 6] = [1.0, 1.0, 1.3, 1.3, 1.3, 0.0];

const SEEK_ALLIANCE_FOREIGN: [f32; 8] = [0.6, 0.7, 0.7, 0.7, 0.8, 0.6, 0.6, 0.0];

const SEEK_ALLIANCE_DEFENSE: [f32; 6] = [0.7, 1.1, 1.3, 0.9, 1.0, 0.0];

const ACCEPT_ALLIANCE_FOREIGN: [f32; 8] = [0.5, 0.6, 0.6, 0.6, 0.7, 0.5, 0.5, 0.0];

const ACCEPT_ALLIANCE_DEFENSE: [f32; 6] = [1.0, 1.0, 1.2, 0.8, 0.9, 0.0];

const SEEK_PEACE_FOREIGN: [f32; 8] = [0.4, 0.5, 0.5, 0.5, 0.6, 0.4, 0.4, 0.0];

const SEEK_PEACE_DEFENSE: [f32; 6] = [1.1, 1.0, 1.3, 0.7, 1.1, 0.0];

const ACCEPT_PEACE_FOREIGN: [f32; 8] = [0.4, 0.5, 0.5, 0.5, 0.6, 0.4, 0.4, 0.0];

const ACCEPT_PEACE_DEFENSE: [f32; 6] = [0.9, 0.8, 1.1, 0.5, 0.9, 0.0];

const ALLY_WEIGHT: f32 = -0.25;

const PEER_WEIGHT: f32 = -0.5;

const YEAR_BIAS: f32 = -90.0;

const STRENGTH_OFFSET: f32 = -100.0;

#[derive(Default)]
struct Thresholds {
    war: f32,
    seek_alliance: f32,
    accept_alliance: f32,
    seek_peace: f32,
    accept_peace: f32,
}

impl From<&Ministers> for Thresholds {
    fn from(ministers: &Ministers) -> Self {
        let threshold = |foreign: &[f32], defense: &[f32]| {
            let coefficient =
                |table: &[f32], index: i16| table.get(index as usize).copied().unwrap_or_default();
            coefficient(foreign, ministers.foreign_minister_skill_index)
                + coefficient(defense, ministers.defense_minister_skill_index)
        };
        Self {
            war: threshold(&WAR_FOREIGN, &WAR_DEFENSE),
            seek_alliance: threshold(&SEEK_ALLIANCE_FOREIGN, &SEEK_ALLIANCE_DEFENSE),
            accept_alliance: threshold(&ACCEPT_ALLIANCE_FOREIGN, &ACCEPT_ALLIANCE_DEFENSE),
            seek_peace: threshold(&SEEK_PEACE_FOREIGN, &SEEK_PEACE_DEFENSE),
            accept_peace: threshold(&ACCEPT_PEACE_FOREIGN, &ACCEPT_PEACE_DEFENSE),
        }
    }
}

#[derive(Default)]
struct Forces {
    arms: NationTable<i32>,
    strength: MajorNationTable<f32>,
}

impl Forces {
    fn allied(&self, nation: MajorNationId, diplomacy: &DiplomacyState) -> f32 {
        MajorNationId::all()
            .filter(|&peer| {
                diplomacy.relationships[nation.nation()][peer.nation()]
                    == DiplomaticRelationship::Alliance
            })
            .map(|peer| self.strength[peer])
            .sum()
    }
}

#[derive(Resource, Default)]
pub(crate) struct MilitaryBalance {
    borders: NationTable<NationTable<bool>>,
    eligible: MajorNationTable<bool>,
    thresholds: MajorNationTable<Thresholds>,
    capacity: MajorNationTable<MilitaryCapacity>,
    army: Forces,
    navy: Forces,
    capitals: MajorNationTable<CapitalDefenses>,
}

pub(crate) fn assess_forces(
    In(borders): In<NationTable<NationTable<bool>>>,
    technology: Res<TechnologyState>,
    units: FightingUnits,
    ships: FightingShips,
    powers: Query<(
        &NationId,
        &CountryStatus,
        &Ministers,
        &Production,
        &Stockpile,
        &Workforce,
    )>,
    mut balance: ResMut<MilitaryBalance>,
) {
    *balance = MilitaryBalance {
        borders,
        ..Default::default()
    };
    for (_, owner, kind, ..) in &units {
        balance.army.arms[owner.0] += kind.arms_required();
    }
    for (owner, _, &kind, ..) in &ships {
        balance.navy.arms[owner.0] += NAVY_ARMS_BY_SHIP_TYPE[kind];
    }
    for (&nation, status, ministers, production, stock, workforce) in &powers {
        let power = MajorNationId::from_nation(nation).unwrap();
        balance.eligible[power] = eligible_great_power(status);
        balance.thresholds[power] = ministers.into();
        balance.capacity[power] = MilitaryCapacity::new(production, stock, workforce, &technology);
        balance.update_strength(power);
    }
}

impl MilitaryBalance {
    fn update_strength(&mut self, power: MajorNationId) {
        let army = self.army.arms[power.nation()];
        let navy = self.navy.arms[power.nation()];
        self.army.strength[power] = self.capacity[power].army_strength(army);
        self.navy.strength[power] = self.capacity[power].naval_strength(army, navy);
    }

    pub(super) fn annex(&mut self, subject: NationId, master: NationId) {
        if let Some(power) = MajorNationId::from_nation(subject) {
            self.eligible[power] = true;
            return;
        }
        let arms = std::mem::take(&mut self.army.arms[subject]);
        self.army.arms[master] += arms;
        if let Some(power) = MajorNationId::from_nation(master) {
            self.update_strength(power);
        }
    }

    fn forces_between(&self, nation: NationId, target: NationId) -> &Forces {
        if self.borders[nation][target] {
            &self.army
        } else {
            &self.navy
        }
    }

    pub(super) fn seeks_alliance(&self, nation: MajorNationId, diplomacy: &DiplomacyState) -> bool {
        let available = |forces: &Forces| {
            at_least_one(forces.strength[nation]) + forces.allied(nation, diplomacy) * 0.25
        };
        let army = available(&self.army);
        let navy = available(&self.navy);
        MajorNationId::all().any(|target| {
            if target == nation || !self.eligible[target] {
                return false;
            }
            let ratio = if self.borders[nation.nation()][target.nation()] {
                self.army.strength[target] / army
            } else {
                self.navy.strength[target] / navy
            };
            self.thresholds[nation].seek_alliance < ratio
        })
    }

    pub(super) fn passes_alliance_strength(
        &self,
        nation: MajorNationId,
        target: NationId,
        turn: &TurnState,
        diplomacy: &DiplomacyState,
    ) -> bool {
        if has_alliance_guard(target, nation.nation(), diplomacy) {
            return false;
        }
        let strength = |power| self.army.strength[power].max(self.navy.strength[power]);
        let strongest = MajorNationId::all()
            .filter(|&peer| self.eligible[peer])
            .map(strength)
            .fold(0.0, f32::max);
        let own = strength(nation);
        let allies = self
            .army
            .allied(nation, diplomacy)
            .max(self.navy.allied(nation, diplomacy)) as i32;
        let combined = own + (allies / 4) as f32;
        let standing = f32::from(diplomacy.standings[nation.nation()][target]);
        let tick = turn.year_quarters().min(0x3c) as f32;
        let score =
            (strongest / combined + (standing + own) / (tick + combined - STRENGTH_OFFSET)) * 0.5;
        self.thresholds[nation].accept_alliance <= score
    }

    pub(super) fn seeks_peace(
        &self,
        nation: MajorNationId,
        target: MajorNationId,
        diplomacy: &DiplomacyState,
    ) -> bool {
        self.thresholds[nation].seek_peace < self.peace_threat(nation, target, diplomacy)
    }

    pub(super) fn accepts_peace(
        &self,
        nation: MajorNationId,
        target: MajorNationId,
        diplomacy: &DiplomacyState,
    ) -> bool {
        !self.capitals[target].threatened(target.nation(), diplomacy)
            && self.thresholds[nation].accept_peace < self.peace_threat(nation, target, diplomacy)
    }

    pub(super) fn peace_threat(
        &self,
        nation: MajorNationId,
        target: MajorNationId,
        diplomacy: &DiplomacyState,
    ) -> f32 {
        let strength = &self
            .forces_between(nation.nation(), target.nation())
            .strength;
        let other_enemies = |source: MajorNationId, excluded| {
            MajorNationId::all()
                .filter(|&peer| {
                    peer != excluded
                        && self.eligible[peer]
                        && at_war(source.nation(), peer.nation(), diplomacy)
                })
                .map(|peer| strength[peer])
                .sum::<f32>()
        };
        (strength[target] - other_enemies(nation, target) * PEER_WEIGHT)
            / (at_least_one(strength[nation]) - other_enemies(target, nation) * PEER_WEIGHT)
    }

    pub(super) fn deserves_to_be_enemy(
        &self,
        nation: MajorNationId,
        target: MajorNationId,
        turn: &TurnState,
        diplomacy: &DiplomacyState,
    ) -> bool {
        let land = self.borders[nation.nation()][target.nation()];
        let (forces, minimum) = if land {
            (&self.army, enemy_army_threshold(turn.difficulty))
        } else {
            (&self.navy, enemy_navy_threshold(turn.difficulty))
        };
        if forces.arms[nation.nation()] <= minimum {
            return false;
        }
        let own = forces.strength[nation];
        let other = forces.strength[target];
        let ally = forces.allied(target, diplomacy);
        let ratio = relative(own, other - ally * ALLY_WEIGHT);
        let tick = turn.year_quarters().min(0x3c) as f32;
        let standing = f32::from(diplomacy.standings[nation.nation()][target.nation()]);
        let standing_ratio = relative(
            tick + own - YEAR_BIAS,
            standing - ally * ALLY_WEIGHT + other,
        );
        let mut average = truncated_average(ratio, standing_ratio);
        if land {
            let year = i32::from(turn.diplomacy_year_term_raw);
            let progress =
                (turn.year_quarters() + year) / (year_divisor(turn.difficulty, year) + year);
            average *= progress as f32;
        }
        self.thresholds[nation].war <= average
    }

    // The minor contributes its army even at sea. The attacker picks its
    // service from its own border with that minor, independently of ours.
    fn intervention(
        &self,
        nation: MajorNationId,
        attacker: NationId,
        minor: NationId,
        forces: &Forces,
        diplomacy: &DiplomacyState,
    ) -> (f32, f32) {
        let own = forces.strength[nation];
        let combined = own + self.army.arms[minor] as f32;
        let Some(opponent) = MajorNationId::from_nation(attacker) else {
            return (combined, own);
        };
        let other = self.forces_between(attacker, minor).strength[opponent];
        let ally = forces.allied(opponent, diplomacy);
        let standing = &diplomacy.standings[nation.nation()];
        (
            relative(combined, other - ally * ALLY_WEIGHT),
            relative(
                f32::from(standing[minor]) + own,
                f32::from(standing[attacker]) - ally * ALLY_WEIGHT + other,
            ),
        )
    }

    pub(super) fn defends_minor(
        &self,
        nation: MajorNationId,
        attacker: NationId,
        minor: NationId,
        diplomacy: &DiplomacyState,
    ) -> bool {
        let forces = self.forces_between(minor, nation.nation());
        let (ratio, standing) = self.intervention(nation, attacker, minor, forces, diplomacy);
        self.thresholds[nation].war <= ratio + standing
    }

    pub(super) fn joins_ally(
        &self,
        nation: MajorNationId,
        source: MajorNationId,
        target: MajorNationId,
        swap: bool,
        diplomacy: &DiplomacyState,
    ) -> bool {
        // The aggressor determines the border test even when the roles swap.
        let forces = self.forces_between(source.nation(), nation.nation());
        let (opponent, partner, weight) = if swap {
            (target, source, ALLY_WEIGHT)
        } else {
            (source, target, PEER_WEIGHT)
        };
        let own = forces.strength[nation];
        let other = forces.strength[opponent];
        let partner_score = forces.strength[partner];
        let ally = forces.allied(opponent, diplomacy);
        let standing = &diplomacy.standings[nation.nation()];
        let ratio = relative(own - partner_score * weight, other - ally * ALLY_WEIGHT);
        let standing_ratio = relative(
            f32::from(standing[partner.nation()]) - partner_score * weight + own,
            f32::from(standing[opponent.nation()]) - ally * ALLY_WEIGHT + other,
        );
        self.thresholds[nation].war <= ratio + standing_ratio
    }

    #[cfg(any(test, feature = "oracle"))]
    pub(crate) fn ally_scores(
        &self,
        nation: MajorNationId,
        target: MajorNationId,
        secondary: NationId,
        diplomacy: &DiplomacyState,
    ) -> (f32, f32, f32) {
        let ratio = |forces| {
            self.intervention(nation, target.nation(), secondary, forces, diplomacy)
                .0
        };
        (
            ratio(&self.army),
            ratio(&self.navy),
            self.peace_threat(nation, target, diplomacy),
        )
    }
}

/// Peace decisions compare the offering capital's defenders with all units
/// that could reach it. Positions are fixed through replies, enemies are not.
#[derive(Default)]
struct CapitalDefenses {
    land_owner: Option<NationId>,
    fort: FortLevel,
    garrison: f32,
    attackers: Vec<(NationId, Troop)>,
    fleets: Vec<(NationId, NavyPriorityTable<f32>)>,
}

impl CapitalDefenses {
    fn threatened(&self, nation: NationId, diplomacy: &DiplomacyState) -> bool {
        if let Some(owner) = self.land_owner {
            let mut attack = ActionClassScores::default();
            for &(other, unit) in &self.attackers {
                if at_war(other, owner, diplomacy) {
                    accumulate_unit_priority(unit, &mut attack, 1.0, PROVINCE_UNIT_ORDER_WEIGHT);
                }
            }
            if self.garrison < support_score(attack, self.fort) {
                return true;
            }
        }
        let mut local = NavyPriorityTable::<f32>::default();
        let mut hostile = NavyPriorityTable::<f32>::default();
        for &(other, fleet) in &self.fleets {
            for (category, &score) in &fleet {
                if other == nation {
                    local[category] += score;
                }
                if at_war(nation, other, diplomacy) {
                    hostile[category] += score;
                }
            }
        }
        control_score(local) < control_score(hostile)
    }
}

/// Index garrisons and fleets only when a peace offer needs them. Preserve
/// province and seniority order for the floating-point support calculation.
pub(crate) fn assess_capitals(
    pending: Res<PendingWorkState>,
    map: Res<MapMgr>,
    ocean: Res<Ocean>,
    technology: Res<TechnologyState>,
    homes: Query<(&NationId, &HomeTile), With<Ministers>>,
    provinces: Query<(&ProvinceId, &ProvinceOwner, &Fortification)>,
    units: FightingUnits,
    ships: FightingShips,
    landings: Landings,
    mut balance: ResMut<MilitaryBalance>,
) {
    let mut offered = NationTable::<bool>::default();
    for letter in pending.nations.iter().flat_map(|inbox| &inbox.proposals) {
        if letter.policy == DiplomacyPolicy::PeaceTreaty {
            offered[letter.source] = true;
        }
    }
    if !offered.as_array().contains(&true) {
        return;
    }
    let mut stationed = ProvinceTable::<Vec<Troop>>::default();
    for (_, _, &kind, &strength, &experience, station) in units.iter().sort::<&Seniority>() {
        if let Some(station) = station {
            let (&province, ..) = provinces.get(station.0).unwrap();
            stationed[province].push((kind, strength, experience));
        }
    }
    let mut owners = ProvinceTable::default();
    let mut forts = ProvinceTable::default();
    for (&province, owner, fort) in &provinces {
        owners[province] = owner.0;
        forts[province] = fort.0;
    }
    let mut approaches = std::collections::HashMap::<_, Vec<_>>::new();
    for (&nation, home) in &homes {
        if !offered[nation] {
            continue;
        }
        let power = MajorNationId::from_nation(nation).unwrap();
        if let Some(zone) = capital_approach(nation, &map, &ocean) {
            approaches.entry(zone).or_default().push(power);
        }
        let Some(province) = home.0.and_then(|tile| map[tile].province) else {
            continue;
        };
        let Some(owner) = owners[province] else {
            continue;
        };
        let defenses = &mut balance.capitals[power];
        defenses.land_owner = Some(owner);
        defenses.fort = forts[province];
        let mut local = ActionClassScores::default();
        for &unit in &stationed[province] {
            accumulate_unit_priority(unit, &mut local, 1.0, PROVINCE_UNIT_ORDER_WEIGHT);
        }
        defenses.garrison = local.similarity(TACTICAL_COMPOSITION.baseline);
        let candidates = ProvinceId::all().filter_map(|id| {
            let other = owners[id]?;
            (other != owner && !stationed[id].is_empty()).then_some((id, other))
        });
        supporting_units(
            province,
            &map,
            landings.capacities(province),
            candidates,
            |candidate| stationed[candidate].iter().copied(),
            |other, unit| defenses.attackers.push((other, unit)),
        );
    }
    let baselines = navy_category_baselines(&technology.industry_enabled_by_slot);
    for ship in &ships {
        let Some(powers) = approaches.get(&ship.1.0) else {
            continue;
        };
        let mut contribution = NavyPriorityTable::default();
        accumulate_ship_categories(ship, &mut contribution, &baselines, 1.0);
        for &power in powers {
            balance.capitals[power]
                .fleets
                .push((ship.0.0, contribution));
        }
    }
}

fn relative(value: f32, opposition: f32) -> f32 {
    if opposition == 0.0 {
        value
    } else {
        value / opposition
    }
}

fn at_least_one(score: f32) -> f32 {
    score.trunc().max(1.0)
}

fn truncated_average(a: f32, b: f32) -> f32 {
    ((a as i32 + b as i32) / 2) as f32
}

fn enemy_army_threshold(difficulty: Difficulty) -> i32 {
    match difficulty {
        Difficulty::Introductory => 0x15,
        Difficulty::Easy => 0x12,
        Difficulty::Normal => 0xf,
        Difficulty::Hard => 0xd,
        Difficulty::NighOnImpossible => 0xb,
    }
}

fn enemy_navy_threshold(difficulty: Difficulty) -> i32 {
    match difficulty {
        Difficulty::Introductory => 0x1b,
        Difficulty::Easy => 0x17,
        Difficulty::Normal => 0x13,
        Difficulty::Hard => 0x10,
        Difficulty::NighOnImpossible => 0xe,
    }
}

fn year_divisor(difficulty: Difficulty, year: i32) -> i32 {
    match difficulty {
        Difficulty::Introductory => year,
        Difficulty::Easy => year / 2,
        Difficulty::Normal => year / 3,
        Difficulty::Hard => year / 5,
        Difficulty::NighOnImpossible => 0,
    }
}
