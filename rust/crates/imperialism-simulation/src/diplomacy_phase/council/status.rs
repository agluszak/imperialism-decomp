use super::CouncilRatings;
use crate::military_phase::eligible_great_power;
use bevy_ecs::prelude::*;
use enum_map::{Enum, EnumMap, enum_map};
use imperialism_model::*;

/// The ten national comparisons in the Status window, in tab order.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
pub enum StatusMetric {
    CouncilProjection,
    InteriorStrength,
    DiplomaticStrength,
    MilitaryStrength,
    MerchantMarine,
    WorldExports,
    Industry,
    Labor,
    OverseasProfits,
    InternalTransport,
}

impl StatusMetric {
    pub const ALL: [Self; 10] = [
        Self::CouncilProjection,
        Self::InteriorStrength,
        Self::DiplomaticStrength,
        Self::MilitaryStrength,
        Self::MerchantMarine,
        Self::WorldExports,
        Self::Industry,
        Self::Labor,
        Self::OverseasProfits,
        Self::InternalTransport,
    ];
}

/// The status window cannot advance a turn. Each comparison therefore draws
/// from the same measurements for the lifetime of the report.
pub struct StatusReport {
    values: MajorNationTable<Option<EnumMap<StatusMetric, i32>>>,
}

pub fn status_report(
    In(ratings): In<CouncilRatings>,
    powers: Query<(
        &NationId,
        &CountryStatus,
        &NationCapacities,
        &TradeLedger,
        &Production,
        &Workforce,
        &AidAllocation,
    )>,
) -> StatusReport {
    use StatusMetric::*;
    let mut values = MajorNationTable::default();
    for (&nation, status, capacities, ledger, production, workers, aid) in &powers {
        if !eligible_great_power(status) {
            continue;
        }
        let id = MajorNationId::new(nation.get());
        let power = ratings[id];
        values[id] = Some(enum_map! {
            CouncilProjection => i32::from(power.total() as i16),
            InteriorStrength => power.commodity * 3,
            DiplomaticStrength => power.relations * 3,
            MilitaryStrength => power.military * 3,
            MerchantMarine => i32::from(capacities.trade_offer) * 4,
            WorldExports => ledger.special_resource_trade_balance.wrapping_mul(4),
            Industry => production.rolling_item_production_score,
            Labor => i32::from(workers.available_labor()) * 4,
            OverseasProfits => aid.aid_allocation_total / 10,
            InternalTransport => i32::from(capacities.transport) * 2,
        });
    }
    StatusReport { values }
}

impl StatusReport {
    /// TStatusPicture ranks the raw scores in country slot order before scaling.
    pub fn chart(&self, metric: StatusMetric) -> Vec<(MajorNationId, i32)> {
        let mut rows: Vec<_> = MajorNationId::all()
            .filter_map(|id| self.values[id].as_ref().map(|scores| (id, scores[metric])))
            .collect();

        // SortByBarLength exchanges immediately, so a later winner can reverse
        // the order of earlier equal scores. A stable sort would change ties.
        for left in 0..rows.len() {
            for right in left + 1..rows.len() {
                if rows[right].1 > rows[left].1 {
                    rows.swap(left, right);
                }
            }
        }
        if metric != StatusMetric::CouncilProjection
            && let Some(&(_, max)) = rows.first()
            && max > 400
        {
            rows[0].1 = 400;
            for (_, value) in &mut rows[1..] {
                *value = value.wrapping_mul(400) / max;
            }
        }
        rows
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nations::remove_major;
    use crate::test_support::game_state;
    use crate::{StartGame, council_ratings};
    use bevy_ecs::system::RunSystemOnce;

    #[test]
    fn status_uses_shared_council_ratings_and_the_six_economic_metrics() {
        let mut game = game_state();
        let player = MajorNationId::new(0);
        for id in MajorNationId::all() {
            let score = if id == player { 50 } else { 100 };
            for other in MajorNationId::all() {
                game.diplomacy.standings[id.nation()][other.nation()] = score;
            }
        }
        game.nations
            .common_mut(player.nation())
            .unwrap()
            .owned_regions
            .0
            .push(ProvinceId::new(0));
        game.nations
            .major_mut(MajorNationId::new(1))
            .city
            .orders
            .items[ManufacturedItem::Arms]
            .accumulated_value = 40;
        let nation = game.nations.major_mut(player);
        nation.city.orders.items[ManufacturedItem::Hardware].accumulated_value = 10;
        nation.economy.capacities.trade_offer = 15;
        nation.economy.capacities.available_merchant = 3;
        nation.economy.ledger.special_resource_trade_balance = -5;
        nation.city.production.rolling_item_production_score = 238;
        nation.city.population.production_labor = LaborPool::new(1, 2, 3);
        nation.city.population.extra = 2;
        nation.economy.aid.aid_allocation_total = 139;
        nation.economy.capacities.transport = 27;

        let rng = game.rng;
        let world = &mut game.start();
        let report = world
            .run_system_once(council_ratings.pipe(status_report))
            .unwrap();
        let values = StatusMetric::ALL.map(|metric| {
            report
                .chart(metric)
                .into_iter()
                .find(|&(id, _)| id == player)
                .unwrap()
                .1
        });
        assert_eq!(values, [275, 75, 150, 300, 60, -20, 238, 76, 13, 54]);
        assert_eq!(*world.resource::<SimulationRng>(), rng);
    }

    #[test]
    fn status_sorts_before_scaling_and_preserves_retail_tie_exchanges() {
        let mut game = game_state();
        let [a, b, c, d, e, f, g] = [0, 1, 2, 3, 4, 5, 6].map(MajorNationId::new);
        game.nations.majors.shift_remove(&b);
        game.nations.common_mut(e.nation()).unwrap().status =
            CountryStatus::ProtectorateOf(NationId::new(0));
        for (id, value) in [(a, 300), (c, 300), (d, 900), (e, 1000), (f, 1), (g, 2)] {
            game.nations
                .major_mut(id)
                .city
                .production
                .rolling_item_production_score = value;
        }
        let world = &mut game.start();
        assert_eq!(
            world
                .run_system_once(council_ratings.pipe(status_report))
                .unwrap()
                .chart(StatusMetric::Industry),
            [(d, 400), (c, 133), (a, 133), (g, 0), (f, 0)]
        );
    }

    #[test]
    fn last_power_has_no_diplomatic_partners() {
        let mut game = game_state();
        let survivor = MajorNationId::new(4);
        for id in MajorNationId::all().filter(|&id| id != survivor) {
            game.nations.majors.shift_remove(&id);
        }
        let world = &mut game.start();
        assert_eq!(
            world
                .run_system_once(council_ratings.pipe(status_report))
                .unwrap()
                .chart(StatusMetric::DiplomaticStrength),
            [(survivor, 0)]
        );
        remove_major(survivor, world);
        assert!(
            world
                .run_system_once(council_ratings.pipe(status_report))
                .unwrap()
                .chart(StatusMetric::CouncilProjection)
                .is_empty()
        );
    }
}
