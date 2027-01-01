use crate::military::ARMY_POWER_WEIGHT;
use crate::military_phase::eligible_great_power;
use bevy_ecs::prelude::*;
use imperialism_model::*;
pub(crate) mod status;
pub use status::StatusMetric;

const NAVY_POWER_WEIGHT: ShipTypeTable<i32> =
    ShipTypeTable::from_array([0, 0, 0, 150, 300, 0, 0, 200, 400, 650, 0, 450, 1500, 1200]);

pub type CouncilRatings = MajorNationTable<CouncilPower>;

#[derive(Clone, Copy, Default)]
pub struct CouncilPower {
    pub military: i32,
    pub commodity: i32,
    relations: i32,
    territory: i32,
    population: i32,
}

impl CouncilPower {
    fn total(self) -> i32 {
        self.military + self.commodity + self.relations + self.territory + self.population
    }
}

/// The election, newspaper and status report use the same normalized scores.
/// Only the election draws to break ties.
pub fn council_ratings(
    diplomacy: Res<DiplomacyState>,
    countries: Query<&NationId, With<CountryStatus>>,
    powers: Query<(
        &NationId,
        &CountryStatus,
        &Holdings,
        &CityOrders,
        &Workforce,
    )>,
    units: Query<(&Owner, &MilitaryUnitKind, &Experience)>,
    ships: Query<(&Owner, &ShipType, &Experience)>,
) -> CouncilRatings {
    let mut military = NationTable::<i32>::default();
    for (owner, &kind, experience) in &units {
        if !kind.is_militia_category() {
            military[owner.0] +=
                ARMY_POWER_WEIGHT[kind] * (i32::from(experience.0) / 100 + 10) / 10;
        }
    }
    for (owner, &kind, experience) in &ships {
        military[owner.0] += NAVY_POWER_WEIGHT[kind] * (i32::from(experience.0) / 100 + 10) / 10;
    }

    let mut rows = CouncilRatings::default();
    let mut maxima = CouncilPower::default();
    for (&id, status, holdings, orders, workforce) in &powers {
        if !eligible_great_power(status) {
            continue;
        }
        let mut relations = 0;
        let mut partners = 0;
        for &other in &countries {
            if id != other {
                relations += i32::from(diplomacy.standings[id][other]);
                partners += 1;
            }
        }
        let row = &mut rows[MajorNationId::new(id.get())];
        row.military = military[id] + 500;
        row.relations = relations / partners.max(1);
        row.commodity = ManufacturedItem::ALL[4..]
            .iter()
            .map(|&item| orders.items[item].accumulated_value)
            .sum();
        row.territory = holdings.0.len() as i32;
        row.population = i32::from(workforce.count);
        maxima.military = maxima.military.max(row.military);
        maxima.commodity = maxima.commodity.max(row.commodity);
        maxima.relations = maxima.relations.max(row.relations);
        maxima.territory = maxima.territory.max(row.territory);
        maxima.population = maxima.population.max(row.population);
    }
    // Territory and population each round down before they enter the total.
    for id in MajorNationId::all() {
        let row = &mut rows[id];
        row.military = row.military * 100 / maxima.military.max(1);
        row.commodity = row.commodity * 100 / maxima.commodity.max(1);
        row.relations = row.relations * 100 / maxima.relations.max(1);
        row.territory = row.territory * 50 / maxima.territory.max(1);
        row.population = row.population * 50 / maxima.population.max(1);
    }
    rows
}

/// Votes for the chairman and counterpart in `TCouncilView::DisplayStats`:
/// candidates' provinces, their colonies, other powers, then other minors.
pub fn council_vote_counts(
    diplomacy: Res<DiplomacyState>,
    provinces: Query<(&ProvinceId, &ProvinceOwner)>,
    minors: Query<(&NationId, &CountryStatus), With<MinorTradeState>>,
) -> [[i16; 4]; 2] {
    let mut counts = [[0; 4]; 2];
    let congress = diplomacy.congress;
    let (Some(chairman), Some(counterpart)) = (congress.chairman, congress.counterpart) else {
        return counts;
    };
    let candidates = [chairman.nation(), counterpart.nation()];
    let mut colonies = NationTable::<bool>::default();
    for (&minor, status) in &minors {
        if let CountryStatus::ColonyOf(master) = status {
            colonies[minor] = candidates.contains(master);
        }
    }
    for (&province, owner) in &provinces {
        let Some(vote) = diplomacy.influence_sides[province] else {
            continue;
        };
        let category = match owner.0 {
            Some(owner) if candidates.contains(&owner) => 0,
            Some(owner) if colonies[owner] => 1,
            Some(owner) if owner.get() >= MinorNationId::FIRST => 3,
            _ => 2,
        };
        counts[usize::from(vote == counterpart)][category] += 1;
    }
    counts
}

/// Retail's decade-boundary Council of Governors ballot rebuild.
pub(crate) fn rebuild_council_ballot(
    In(power): In<CouncilRatings>,
    turn: Res<TurnState>,
    map: Res<MapMgr>,
    provinces: Query<(&ProvinceId, &ProvinceOwner)>,
    mut rng: ResMut<SimulationRng>,
    mut diplomacy: ResMut<DiplomacyState>,
    countries: Query<(Entity, &NationId, &CountryStatus, &HomeTile)>,
    mut pending_actions: Query<&mut PendingActions>,
) {
    let force_full_clear = turn.council_this_turn() == Some(CouncilKind::Final);
    if diplomacy.influence_thresholds.as_array()[0] == 0 {
        for province in ProvinceId::all() {
            let Some(former) = map.provinces[province].former_owner else {
                continue;
            };
            let mut threshold = if MajorNationId::from_nation(former).is_some() {
                14
            } else {
                8
            };
            let die = if threshold == 14 { 6 } else { 4 };
            for _ in 0..3 {
                threshold += (rng.next_crt_rand() % die) as i16;
            }
            diplomacy.influence_thresholds[province] = threshold;
        }
    }
    if force_full_clear {
        diplomacy.influence_thresholds = ProvinceTable::default();
    }

    let mut ranking: Vec<_> = MajorNationId::all()
        .map(|nation| (nation, power[nation].total()))
        .collect();
    for left in 0..ranking.len() - 1 {
        for right in left + 1..ranking.len() {
            if ranking[right].1 > ranking[left].1
                || (ranking[right].1 == ranking[left].1 && rng.next_crt_rand() & 1 != 0)
            {
                ranking.swap(left, right);
            }
        }
    }
    let chairman = ranking[0].0;
    let counterpart = ranking[1].0;
    diplomacy.congress.chairman = Some(chairman);
    diplomacy.congress.counterpart = Some(counterpart);

    let mut slots = NationTable::default();
    for (entity, &id, &status, home) in &countries {
        slots[id] = Some((entity, status, home.0));
    }
    let mut chairman_side = NationTable::default();
    let mut counterpart_side = NationTable::default();
    for nation in NationId::all() {
        // Missing and subordinate countries still take their turn drawing
        // support for the chairman, then the counterpart.
        let mut support = |candidate: MajorNationId| match slots[nation] {
            Some((_, CountryStatus::ProtectorateOf(_), home))
                if home
                    .and_then(|tile| map[tile].owner_nation)
                    .and_then(TileOwnerTag::nation)
                    == Some(candidate.nation()) =>
            {
                1
            }
            None | Some((_, CountryStatus::ProtectorateOf(_), _)) => rng.next_crt_rand() % 50 + 50,
            Some(_) => {
                (i32::from(diplomacy.standings[candidate.nation()][nation]) * 100 / 255
                    + power[candidate].relations)
                    / 2
            }
        };
        chairman_side[nation] = support(chairman);
        counterpart_side[nation] = support(counterpart);
    }
    chairman_side[chairman.nation()] = 100;
    counterpart_side[counterpart.nation()] = 100;
    let mut chairman_support = 0;
    let mut counterpart_support = 0;
    let mut owned = 0;
    let mut vote_residual: ProvinceTable<Option<i16>> = ProvinceTable::default();
    let mut max_residual = 0;
    for (&province, province_owner) in &provinces {
        let Some(owner) = province_owner.0 else {
            continue;
        };
        owned += 1;
        let status = slots[owner]
            .map(|(_, status, _)| status)
            .unwrap_or_default();
        let chairman_wins = owner == chairman.nation() || status.is_colony_of(chairman.nation());
        let counterpart_wins =
            owner == counterpart.nation() || status.is_colony_of(counterpart.nation());
        let side = if chairman_wins {
            vote_residual[province] = Some(0);
            Some(chairman)
        } else if counterpart_wins {
            vote_residual[province] = Some(0);
            Some(counterpart)
        } else {
            // Only provinces originally held by minors use diplomatic
            // influence and the linked-tile bonuses. A missing former
            // owner compares below the first minor in the signed field.
            let former_minor = map.provinces[province]
                .former_owner
                .is_some_and(|former| former.get() >= MinorNationId::FIRST);
            let (mut chairman_score, mut counterpart_score) = if !former_minor {
                (
                    (power[chairman].military + power[chairman].commodity) / 2,
                    (power[counterpart].military + power[counterpart].commodity) / 2,
                )
            } else {
                (chairman_side[owner], counterpart_side[owner])
            };
            if former_minor && owner.get() >= MinorNationId::FIRST {
                for &tile in &map.provinces[province].linked_tiles {
                    if map[tile].secondary_owner_nation == Some(chairman) {
                        chairman_score += 2;
                    } else if map[tile].secondary_owner_nation == Some(counterpart) {
                        counterpart_score += 2;
                    }
                }
            }
            let threshold = i32::from(diplomacy.influence_thresholds[province]);
            if chairman_score - counterpart_score >= threshold {
                let residual = (chairman_score - counterpart_score - threshold) as i16;
                vote_residual[province] = Some(residual);
                max_residual = max_residual.max(residual);
                Some(chairman)
            } else if counterpart_score - chairman_score >= threshold {
                let residual = (counterpart_score - chairman_score - threshold) as i16;
                vote_residual[province] = Some(residual);
                max_residual = max_residual.max(residual);
                Some(counterpart)
            } else {
                None
            }
        };
        diplomacy.influence_sides[province] = side;
        chairman_support += i16::from(side == Some(chairman));
        counterpart_support += i16::from(side == Some(counterpart));
    }
    // TDiplomacyMgr rolls in province order, after all residuals are known.
    // The view must never reroll these when it replays the final results.
    for province in ProvinceId::all() {
        diplomacy.council_vote_tiers[province] = vote_residual[province].map(|residual| {
            if residual == 0 {
                (rng.next_crt_rand() % 15 + 1) as i16
            } else {
                max_residual - residual + 15
            }
        });
    }
    diplomacy.congress.chairman_support = chairman_support;
    diplomacy.congress.counterpart_support = counterpart_support;
    diplomacy.congress.neutral_support = owned - chairman_support - counterpart_support;
    diplomacy.last_processed_nation = None;

    let leader = if chairman_support > counterpart_support {
        Some((chairman, chairman_support))
    } else if counterpart_support > chairman_support {
        Some((counterpart, counterpart_support))
    } else {
        None
    };
    if let Some((leader, support)) = leader {
        if force_full_clear || support >= owned * 2 / 3 {
            diplomacy.last_processed_nation = Some(leader);
        } else if let Some((entity, status, _)) = slots[leader.nation()]
            && eligible_great_power(&status)
        {
            let mut actions = pending_actions
                .get_mut(entity)
                .expect("a council leader is a great power");
            let monument = &mut actions.0[PendingActionKind::CouncilLeadMonument];
            if monument.status() < PendingActionStatus::HANDLED {
                monument.queue();
            }
        }
    } else if force_full_clear {
        diplomacy.last_processed_nation = Some(chairman);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StartGame;
    use bevy_ecs::system::RunSystemOnce;

    #[test]
    fn direct_votes_consume_one_roll_each_in_province_order() {
        let mut state = crate::test_support::game_state();
        state.turn.economic_turn = 40;
        state.diplomacy.influence_thresholds = ProvinceTable::from_array([200; PROVINCE_COUNT]);
        let empty = &mut state.clone().start();
        empty
            .run_system_once(council_ratings.pipe(rebuild_council_ballot))
            .unwrap();
        // A high threshold leaves only the nominees' own provinces voting.
        for (index, nation) in MajorNationId::all().enumerate() {
            state.provinces[ProvinceId::new(index as u16)].owner = Some(nation.nation());
        }
        let state = &mut state.start();
        state
            .run_system_once(council_ratings.pipe(rebuild_council_ballot))
            .unwrap();
        let congress = state.resource::<DiplomacyState>().congress;
        assert_eq!(congress.chairman_support, 1);
        assert_eq!(congress.counterpart_support, 1);
        assert_eq!(congress.neutral_support, 5);
        let mut expected = *empty.resource::<SimulationRng>();
        for province in ProvinceId::all() {
            let vote = state.resource::<DiplomacyState>().influence_sides[province];
            let tier = vote.map(|_| (expected.next_crt_rand() % 15 + 1) as i16);
            assert_eq!(
                state.resource::<DiplomacyState>().council_vote_tiers[province],
                tier
            );
        }
        assert_eq!(*state.resource::<SimulationRng>(), expected);
    }

    #[test]
    fn forced_rebuild_clears_thresholds_and_resolves_a_tie_for_the_chairman() {
        let mut state = crate::test_support::game_state();
        state.diplomacy.influence_thresholds = ProvinceTable::from_array([12; PROVINCE_COUNT]);

        state.turn.economic_turn = 400;
        let world = &mut state.start();
        world.run_schedule(crate::RetailStep::MilitaryCleanup);

        assert!(
            world
                .resource::<DiplomacyState>()
                .influence_thresholds
                .as_array()
                .iter()
                .all(|&threshold| threshold == 0)
        );
        assert_eq!(
            world.resource::<DiplomacyState>().last_processed_nation,
            world.resource::<DiplomacyState>().congress.chairman
        );
    }
}
