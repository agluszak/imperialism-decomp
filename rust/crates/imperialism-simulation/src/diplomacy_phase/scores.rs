use super::*;
use crate::military::{army_unit_power, military_power, naval_force, navy_arms};
use crate::territory::are_nations_border_linked;
use imperialism_model::{
    CountryStatus, DiplomacyState, DiplomaticRelationship, Holdings, MajorNationId, MapMgr,
    Ministers, NationEntities, NationId, Production, ProvinceEntities, Stockpile, TechnologyState,
    TurnState, Workforce, at_war,
};

pub(super) fn passes_alliance_strength(
    nation: MajorNationId,
    target: NationId,
    turn: &TurnState,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    ministers: &Query<&Ministers>,
    production: &Query<&Production>,
    stockpiles: &Query<&Stockpile>,
    workforces: &Query<&Workforce>,
    units: &FightingUnits,
    navy_state: &FightingShips,
) -> bool {
    if has_alliance_guard(target, nation.nation(), diplomacy) {
        return false;
    }
    let (ally_army, ally_navy) = allied_forces(
        nation, technology, diplomacy, nations, production, stockpiles, workforces, units,
        navy_state,
    );
    let army = military_power(nation, nations, production, stockpiles, workforces, units);
    let navy = naval_force(nation, technology, nations, production, units, navy_state);
    let own = army.max(navy);
    let ally = (ally_army.trunc().max(ally_navy.trunc()) as i32) / 4;
    let mut strongest: f32 = 0.0;
    for peer in majors() {
        if !event_eligible(peer.nation(), nations, statuses) {
            continue;
        }
        strongest = strongest
            .max(military_power(
                peer, nations, production, stockpiles, workforces, units,
            ))
            .max(naval_force(
                peer, technology, nations, production, units, navy_state,
            ));
    }
    let tick = clamped_quarter(turn) as f32;
    let standing = f32::from(diplomacy.standings[nation.nation()][target]);
    let combined = own + ally as f32;
    let score =
        (strongest / combined + (standing + own) / (tick + combined - STRENGTH_OFFSET)) * 0.5;
    accept_alliance_number(nation, nations, ministers) <= score
}

pub(crate) fn peace_threat(
    nation: MajorNationId,
    target: MajorNationId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    holdings: &Query<&Holdings>,
    production: &Query<&Production>,
    stockpiles: &Query<&Stockpile>,
    workforces: &Query<&Workforce>,
    units: &FightingUnits,
    navy: &FightingShips,
) -> f32 {
    let land = are_nations_border_linked(
        nation.nation(),
        target.nation(),
        map,
        provinces,
        owners,
        nations,
        holdings,
    );
    let force = |major| {
        if land {
            military_power(major, nations, production, stockpiles, workforces, units)
        } else {
            naval_force(major, technology, nations, production, units, navy)
        }
    };
    let other_enemies = |source: MajorNationId, excluded| {
        majors()
            .filter(|&peer| {
                peer != excluded
                    && event_eligible(peer.nation(), nations, statuses)
                    && at_war(source.nation(), peer.nation(), diplomacy)
            })
            .map(force)
            .sum::<f32>()
    };
    (force(target) - other_enemies(nation, target) * PEER_WEIGHT)
        / (at_least_one(force(nation)) - other_enemies(target, nation) * PEER_WEIGHT)
}

pub(super) fn deserves_to_be_enemy(
    nation: MajorNationId,
    target: MajorNationId,
    turn: &TurnState,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    holdings: &Query<&Holdings>,
    ministers: &Query<&Ministers>,
    production: &Query<&Production>,
    stockpiles: &Query<&Stockpile>,
    workforces: &Query<&Workforce>,
    units: &FightingUnits,
    navy: &FightingShips,
) -> bool {
    if !are_nations_border_linked(
        nation.nation(),
        target.nation(),
        map,
        provinces,
        owners,
        nations,
        holdings,
    ) {
        if enemy_navy_threshold(turn.difficulty) >= navy_arms(nation.nation(), navy) {
            return false;
        }
        let average = truncated_average(
            navy_ratio(
                nation, target, technology, diplomacy, nations, production, stockpiles, workforces,
                units, navy,
            ),
            navy_standing_ratio(
                nation, target, turn, technology, diplomacy, nations, production, stockpiles,
                workforces, units, navy,
            ),
        );
        return war_number(nation, nations, ministers) <= average;
    }
    if enemy_army_threshold(turn.difficulty) >= army_unit_power(nation.nation(), units) {
        return false;
    }
    let year = i32::from(turn.diplomacy_year_term_raw);
    let progress = (turn.year_quarters() + year) / (year_divisor(turn.difficulty, year) + year);
    let average = truncated_average(
        army_ratio(
            nation, target, technology, diplomacy, nations, production, stockpiles, workforces,
            units, navy,
        ),
        army_standing_ratio(
            nation, target, turn, technology, diplomacy, nations, production, stockpiles,
            workforces, units, navy,
        ),
    );
    war_number(nation, nations, ministers) <= progress as f32 * average
}

pub(super) fn allied_forces(
    nation: MajorNationId,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    production: &Query<&Production>,
    stockpiles: &Query<&Stockpile>,
    workforces: &Query<&Workforce>,
    units: &FightingUnits,
    navy_state: &FightingShips,
) -> (f32, f32) {
    let mut army = 0.0;
    let mut navy = 0.0;
    for ally in majors() {
        if diplomacy.relationships[nation.nation()][ally.nation()]
            == DiplomaticRelationship::Alliance
        {
            army += military_power(ally, nations, production, stockpiles, workforces, units);
            navy += naval_force(ally, technology, nations, production, units, navy_state);
        }
    }
    (army, navy)
}

pub(super) fn allied_army(
    nation: MajorNationId,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    production: &Query<&Production>,
    stockpiles: &Query<&Stockpile>,
    workforces: &Query<&Workforce>,
    units: &FightingUnits,
    navy: &FightingShips,
) -> f32 {
    allied_forces(
        nation, technology, diplomacy, nations, production, stockpiles, workforces, units, navy,
    )
    .0
}

pub(super) fn allied_navy(
    nation: MajorNationId,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    production: &Query<&Production>,
    stockpiles: &Query<&Stockpile>,
    workforces: &Query<&Workforce>,
    units: &FightingUnits,
    navy: &FightingShips,
) -> f32 {
    allied_forces(
        nation, technology, diplomacy, nations, production, stockpiles, workforces, units, navy,
    )
    .1
}

pub(super) fn ratio(self_score: f32, target: f32, ally: f32) -> f32 {
    let denom = target - ally * ALLY_WEIGHT;
    #[allow(clippy::float_cmp)]
    if denom == 0.0 {
        self_score
    } else {
        self_score / denom
    }
}

pub(super) fn army_ratio(
    nation: MajorNationId,
    target: MajorNationId,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    production: &Query<&Production>,
    stockpiles: &Query<&Stockpile>,
    workforces: &Query<&Workforce>,
    units: &FightingUnits,
    navy: &FightingShips,
) -> f32 {
    ratio(
        military_power(nation, nations, production, stockpiles, workforces, units),
        military_power(target, nations, production, stockpiles, workforces, units),
        allied_army(
            target, technology, diplomacy, nations, production, stockpiles, workforces, units, navy,
        ),
    )
}

pub(super) fn navy_ratio(
    nation: MajorNationId,
    target: MajorNationId,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    production: &Query<&Production>,
    stockpiles: &Query<&Stockpile>,
    workforces: &Query<&Workforce>,
    units: &FightingUnits,
    navy: &FightingShips,
) -> f32 {
    ratio(
        naval_force(nation, technology, nations, production, units, navy),
        naval_force(target, technology, nations, production, units, navy),
        allied_navy(
            target, technology, diplomacy, nations, production, stockpiles, workforces, units, navy,
        ),
    )
}

pub(super) fn standing_ratio(
    nation: MajorNationId,
    target: MajorNationId,
    self_score: f32,
    target_score: f32,
    ally: f32,
    turn: &TurnState,
    diplomacy: &DiplomacyState,
) -> f32 {
    let year = clamped_quarter(turn) as f32;
    let standing = f32::from(diplomacy.standings[nation.nation()][target.nation()]);
    let denom = standing - ally * ALLY_WEIGHT + target_score;
    let numer = year + self_score - YEAR_BIAS;
    #[allow(clippy::float_cmp)]
    if denom == 0.0 { numer } else { numer / denom }
}

pub(super) fn army_standing_ratio(
    nation: MajorNationId,
    target: MajorNationId,
    turn: &TurnState,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    production: &Query<&Production>,
    stockpiles: &Query<&Stockpile>,
    workforces: &Query<&Workforce>,
    units: &FightingUnits,
    navy: &FightingShips,
) -> f32 {
    standing_ratio(
        nation,
        target,
        military_power(nation, nations, production, stockpiles, workforces, units),
        military_power(target, nations, production, stockpiles, workforces, units),
        allied_army(
            target, technology, diplomacy, nations, production, stockpiles, workforces, units, navy,
        ),
        turn,
        diplomacy,
    )
}

pub(super) fn navy_standing_ratio(
    nation: MajorNationId,
    target: MajorNationId,
    turn: &TurnState,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    production: &Query<&Production>,
    stockpiles: &Query<&Stockpile>,
    workforces: &Query<&Workforce>,
    units: &FightingUnits,
    navy: &FightingShips,
) -> f32 {
    standing_ratio(
        nation,
        target,
        naval_force(nation, technology, nations, production, units, navy),
        naval_force(target, technology, nations, production, units, navy),
        allied_navy(
            target, technology, diplomacy, nations, production, stockpiles, workforces, units, navy,
        ),
        turn,
        diplomacy,
    )
}

pub(super) fn target_force(
    target: MajorNationId,
    linked: NationId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    technology: &TechnologyState,
    nations: &NationEntities,
    holdings: &Query<&Holdings>,
    production: &Query<&Production>,
    stockpiles: &Query<&Stockpile>,
    workforces: &Query<&Workforce>,
    units: &FightingUnits,
    navy: &FightingShips,
) -> f32 {
    if are_nations_border_linked(
        target.nation(),
        linked,
        map,
        provinces,
        owners,
        nations,
        holdings,
    ) {
        military_power(target, nations, production, stockpiles, workforces, units)
    } else {
        naval_force(target, technology, nations, production, units, navy)
    }
}

pub(crate) fn army_ratio_with_secondary(
    nation: MajorNationId,
    target: NationId,
    secondary: NationId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    holdings: &Query<&Holdings>,
    production: &Query<&Production>,
    stockpiles: &Query<&Stockpile>,
    workforces: &Query<&Workforce>,
    units: &FightingUnits,
    navy: &FightingShips,
) -> f32 {
    let force = military_power(nation, nations, production, stockpiles, workforces, units)
        + army_unit_power(secondary, units) as f32;
    let Some(target) = MajorNationId::from_nation(target) else {
        return force;
    };
    ratio(
        force,
        target_force(
            target, secondary, map, provinces, owners, technology, nations, holdings, production,
            stockpiles, workforces, units, navy,
        ),
        allied_army(
            target, technology, diplomacy, nations, production, stockpiles, workforces, units, navy,
        ),
    )
}

pub(crate) fn navy_ratio_with_secondary(
    nation: MajorNationId,
    target: NationId,
    secondary: NationId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    holdings: &Query<&Holdings>,
    production: &Query<&Production>,
    stockpiles: &Query<&Stockpile>,
    workforces: &Query<&Workforce>,
    units: &FightingUnits,
    navy: &FightingShips,
) -> f32 {
    let force = naval_force(nation, technology, nations, production, units, navy)
        + army_unit_power(secondary, units) as f32;
    let Some(target) = MajorNationId::from_nation(target) else {
        return force;
    };
    ratio(
        force,
        target_force(
            target, secondary, map, provinces, owners, technology, nations, holdings, production,
            stockpiles, workforces, units, navy,
        ),
        allied_navy(
            target, technology, diplomacy, nations, production, stockpiles, workforces, units, navy,
        ),
    )
}

pub(super) fn standing_pair(
    nation: MajorNationId,
    target: NationId,
    partner: NationId,
    self_score: f32,
    ally: f32,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    holdings: &Query<&Holdings>,
    production: &Query<&Production>,
    stockpiles: &Query<&Stockpile>,
    workforces: &Query<&Workforce>,
    units: &FightingUnits,
    navy: &FightingShips,
) -> f32 {
    let Some(target_major) = MajorNationId::from_nation(target) else {
        return self_score;
    };
    let standing_target = f32::from(diplomacy.standings[nation.nation()][target]);
    let standing_partner = f32::from(diplomacy.standings[nation.nation()][partner]);
    let denom = standing_target - ally * ALLY_WEIGHT
        + target_force(
            target_major,
            partner,
            map,
            provinces,
            owners,
            technology,
            nations,
            holdings,
            production,
            stockpiles,
            workforces,
            units,
            navy,
        );
    #[allow(clippy::float_cmp)]
    if denom == 0.0 {
        standing_partner + self_score
    } else {
        (standing_partner + self_score) / denom
    }
}

pub(super) fn army_standing_pair(
    nation: MajorNationId,
    target: NationId,
    partner: NationId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    holdings: &Query<&Holdings>,
    production: &Query<&Production>,
    stockpiles: &Query<&Stockpile>,
    workforces: &Query<&Workforce>,
    units: &FightingUnits,
    navy: &FightingShips,
) -> f32 {
    standing_pair(
        nation,
        target,
        partner,
        military_power(nation, nations, production, stockpiles, workforces, units),
        allied_army_of(
            target, technology, diplomacy, nations, production, stockpiles, workforces, units, navy,
        ),
        map,
        provinces,
        owners,
        technology,
        diplomacy,
        nations,
        holdings,
        production,
        stockpiles,
        workforces,
        units,
        navy,
    )
}

pub(super) fn navy_standing_pair(
    nation: MajorNationId,
    target: NationId,
    partner: NationId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    holdings: &Query<&Holdings>,
    production: &Query<&Production>,
    stockpiles: &Query<&Stockpile>,
    workforces: &Query<&Workforce>,
    units: &FightingUnits,
    navy: &FightingShips,
) -> f32 {
    standing_pair(
        nation,
        target,
        partner,
        naval_force(nation, technology, nations, production, units, navy),
        allied_navy_of(
            target, technology, diplomacy, nations, production, stockpiles, workforces, units, navy,
        ),
        map,
        provinces,
        owners,
        technology,
        diplomacy,
        nations,
        holdings,
        production,
        stockpiles,
        workforces,
        units,
        navy,
    )
}

pub(super) fn allied_army_of(
    nation: NationId,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    production: &Query<&Production>,
    stockpiles: &Query<&Stockpile>,
    workforces: &Query<&Workforce>,
    units: &FightingUnits,
    navy: &FightingShips,
) -> f32 {
    MajorNationId::from_nation(nation).map_or(0.0, |major| {
        allied_army(
            major, technology, diplomacy, nations, production, stockpiles, workforces, units, navy,
        )
    })
}

pub(super) fn allied_navy_of(
    nation: NationId,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    production: &Query<&Production>,
    stockpiles: &Query<&Stockpile>,
    workforces: &Query<&Workforce>,
    units: &FightingUnits,
    navy: &FightingShips,
) -> f32 {
    MajorNationId::from_nation(nation).map_or(0.0, |major| {
        allied_navy(
            major, technology, diplomacy, nations, production, stockpiles, workforces, units, navy,
        )
    })
}

pub(super) fn pair_ratio(
    self_score: f32,
    opponent: f32,
    partner: f32,
    ally: f32,
    swap: bool,
) -> f32 {
    let denom = opponent - ally * ALLY_WEIGHT;
    let mut numer = if swap {
        self_score - partner * ALLY_WEIGHT
    } else {
        self_score - partner * PEER_WEIGHT
    };
    #[allow(clippy::float_cmp)]
    if denom != 0.0 {
        numer /= denom;
    }
    numer
}

pub(super) fn pair_nations(
    a: MajorNationId,
    b: MajorNationId,
    swap: bool,
) -> (MajorNationId, MajorNationId) {
    if swap { (b, a) } else { (a, b) }
}

pub(super) fn army_pair_ratio(
    nation: MajorNationId,
    a: MajorNationId,
    b: MajorNationId,
    swap: bool,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    production: &Query<&Production>,
    stockpiles: &Query<&Stockpile>,
    workforces: &Query<&Workforce>,
    units: &FightingUnits,
    navy: &FightingShips,
) -> f32 {
    let (opponent, partner) = pair_nations(a, b, swap);
    pair_ratio(
        military_power(nation, nations, production, stockpiles, workforces, units),
        military_power(opponent, nations, production, stockpiles, workforces, units),
        military_power(partner, nations, production, stockpiles, workforces, units),
        allied_army(
            opponent, technology, diplomacy, nations, production, stockpiles, workforces, units,
            navy,
        ),
        swap,
    )
}

pub(super) fn navy_pair_ratio(
    nation: MajorNationId,
    a: MajorNationId,
    b: MajorNationId,
    swap: bool,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    production: &Query<&Production>,
    stockpiles: &Query<&Stockpile>,
    workforces: &Query<&Workforce>,
    units: &FightingUnits,
    navy: &FightingShips,
) -> f32 {
    let (opponent, partner) = pair_nations(a, b, swap);
    pair_ratio(
        naval_force(nation, technology, nations, production, units, navy),
        naval_force(opponent, technology, nations, production, units, navy),
        naval_force(partner, technology, nations, production, units, navy),
        allied_navy(
            opponent, technology, diplomacy, nations, production, stockpiles, workforces, units,
            navy,
        ),
        swap,
    )
}

pub(super) fn army_pair_standing(
    nation: MajorNationId,
    a: MajorNationId,
    b: MajorNationId,
    swap: bool,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    production: &Query<&Production>,
    stockpiles: &Query<&Stockpile>,
    workforces: &Query<&Workforce>,
    units: &FightingUnits,
    navy: &FightingShips,
) -> f32 {
    pair_standing(
        nation, a, b, swap, false, technology, diplomacy, nations, production, stockpiles,
        workforces, units, navy,
    )
}

pub(super) fn navy_pair_standing(
    nation: MajorNationId,
    a: MajorNationId,
    b: MajorNationId,
    swap: bool,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    production: &Query<&Production>,
    stockpiles: &Query<&Stockpile>,
    workforces: &Query<&Workforce>,
    units: &FightingUnits,
    navy: &FightingShips,
) -> f32 {
    pair_standing(
        nation, a, b, swap, true, technology, diplomacy, nations, production, stockpiles,
        workforces, units, navy,
    )
}

pub(super) fn pair_standing(
    nation: MajorNationId,
    a: MajorNationId,
    b: MajorNationId,
    swap: bool,
    navy: bool,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    production: &Query<&Production>,
    stockpiles: &Query<&Stockpile>,
    workforces: &Query<&Workforce>,
    units: &FightingUnits,
    navy_state: &FightingShips,
) -> f32 {
    let (opponent, partner) = pair_nations(a, b, swap);
    let self_score = if navy {
        naval_force(nation, technology, nations, production, units, navy_state)
    } else {
        military_power(nation, nations, production, stockpiles, workforces, units)
    };
    let opponent_score = if navy {
        naval_force(opponent, technology, nations, production, units, navy_state)
    } else {
        military_power(opponent, nations, production, stockpiles, workforces, units)
    };
    let partner_score = if navy {
        naval_force(partner, technology, nations, production, units, navy_state)
    } else {
        military_power(partner, nations, production, stockpiles, workforces, units)
    };
    let ally = if navy {
        allied_navy(
            opponent, technology, diplomacy, nations, production, stockpiles, workforces, units,
            navy_state,
        )
    } else {
        allied_army(
            opponent, technology, diplomacy, nations, production, stockpiles, workforces, units,
            navy_state,
        )
    };
    let standing_opp = f32::from(diplomacy.standings[nation.nation()][opponent.nation()]);
    let standing_partner = f32::from(diplomacy.standings[nation.nation()][partner.nation()]);
    let denom = standing_opp - ally * ALLY_WEIGHT + opponent_score;
    let mut numer = if swap {
        standing_partner - partner_score * ALLY_WEIGHT + self_score
    } else {
        standing_partner - partner_score * PEER_WEIGHT + self_score
    };
    #[allow(clippy::float_cmp)]
    if denom != 0.0 {
        numer /= denom;
    }
    numer
}

pub(super) fn war_number(
    nation: MajorNationId,
    nations: &NationEntities,
    ministers: &Query<&Ministers>,
) -> f32 {
    coeff(
        &WAR_FOREIGN,
        nations.read(nation, ministers).foreign_minister_skill_index,
    ) + coeff(
        &WAR_DEFENSE,
        nations.read(nation, ministers).defense_minister_skill_index,
    )
}

pub(super) fn seek_alliance_number(
    nation: MajorNationId,
    nations: &NationEntities,
    ministers: &Query<&Ministers>,
) -> f32 {
    coeff(
        &SEEK_ALLIANCE_DEFENSE,
        nations.read(nation, ministers).defense_minister_skill_index,
    ) + coeff(
        &SEEK_ALLIANCE_FOREIGN,
        nations.read(nation, ministers).foreign_minister_skill_index,
    )
}

pub(super) fn accept_alliance_number(
    nation: MajorNationId,
    nations: &NationEntities,
    ministers: &Query<&Ministers>,
) -> f32 {
    coeff(
        &ACCEPT_ALLIANCE_DEFENSE,
        nations.read(nation, ministers).defense_minister_skill_index,
    ) + coeff(
        &ACCEPT_ALLIANCE_FOREIGN,
        nations.read(nation, ministers).foreign_minister_skill_index,
    )
}

pub(super) fn seek_peace_number(
    nation: MajorNationId,
    nations: &NationEntities,
    ministers: &Query<&Ministers>,
) -> f32 {
    coeff(
        &SEEK_PEACE_FOREIGN,
        nations.read(nation, ministers).foreign_minister_skill_index,
    ) + coeff(
        &SEEK_PEACE_DEFENSE,
        nations.read(nation, ministers).defense_minister_skill_index,
    )
}

pub(super) fn accept_peace_number(
    nation: MajorNationId,
    nations: &NationEntities,
    ministers: &Query<&Ministers>,
) -> f32 {
    coeff(
        &ACCEPT_PEACE_FOREIGN,
        nations.read(nation, ministers).foreign_minister_skill_index,
    ) + coeff(
        &ACCEPT_PEACE_DEFENSE,
        nations.read(nation, ministers).defense_minister_skill_index,
    )
}

pub(super) fn clamped_quarter(turn: &TurnState) -> i32 {
    turn.year_quarters().min(0x3c)
}
