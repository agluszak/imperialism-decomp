use crate::diplomacy_phase::council::council_comparative_power;
use crate::diplomacy_phase::event_eligible;
use crate::{FightingShips, FightingUnits};
use bevy_ecs::prelude::Query;
use imperialism_model::{
    AidAllocation, CityOrders, CountryStatus, DiplomacyState, Holdings, MajorNationId,
    NationCapacities, NationEntities, Production, TradeLedger, Workforce,
};

/// The ten national comparisons in the Status window, in tab order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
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

/// TStatusPicture ranks eligible powers by their unscaled scores. Consulting
/// the council projection never convenes an election or rolls a tiebreaker.
pub fn status_chart(
    metric: StatusMetric,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    holdings: &Query<&Holdings>,
    capacities: &Query<&NationCapacities>,
    ledgers: &Query<&TradeLedger>,
    aid: &Query<&AidAllocation>,
    city_orders: &Query<&CityOrders>,
    production: &Query<&Production>,
    workforces: &Query<&Workforce>,
    units: &FightingUnits,
    navy: &FightingShips,
) -> Vec<(MajorNationId, i32)> {
    use StatusMetric::*;

    let mut ratings = None;
    let mut power = |id: MajorNationId| {
        ratings.get_or_insert_with(|| {
            council_comparative_power(
                diplomacy,
                nations,
                statuses,
                holdings,
                city_orders,
                workforces,
                units,
                navy,
            )
        })[id]
    };
    let mut rows = Vec::new();
    for id in MajorNationId::all() {
        if !event_eligible(id.nation(), nations, statuses) {
            continue;
        }

        let value = match metric {
            CouncilProjection => i32::from(power(id).total() as i16),
            InteriorStrength => power(id).commodity * 3,
            DiplomaticStrength => power(id).relations * 3,
            MilitaryStrength => power(id).military * 3,
            MerchantMarine => i32::from(nations.read(id, capacities).trade_offer) * 4,
            WorldExports => nations
                .read(id, ledgers)
                .special_resource_trade_balance
                .wrapping_mul(4),
            Industry => nations.city(id, production).rolling_item_production_score,
            Labor => i32::from(nations.city(id, workforces).available_labor()) * 4,
            OverseasProfits => nations.read(id, aid).aid_allocation_total / 10,
            InternalTransport => i32::from(nations.read(id, capacities).transport) * 2,
        };
        rows.push((id, value));
    }

    // SortByBarLength exchanges immediately, so a later winner can reverse
    // the order of earlier equal scores. A stable sort would change ties.
    for left in 0..rows.len() {
        for right in left + 1..rows.len() {
            if rows[right].1 > rows[left].1 {
                rows.swap(left, right);
            }
        }
    }
    if metric != CouncilProjection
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StartGame;
    use crate::WorldAccess;
    use crate::nations::remove_major;
    use crate::test_support::game_state;
    use bevy_ecs::prelude::Res;
    use imperialism_model::{
        CountryStatus, LaborPool, ManufacturedItem, NationId, ProvinceId, SimulationRng,
    };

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
        let values = StatusMetric::ALL.map(|metric| {
            world
                .access(
                    |diplomacy: Res<DiplomacyState>,
                     nations: Res<NationEntities>,
                     statuses: Query<&CountryStatus>,
                     holdings: Query<&Holdings>,
                     capacities: Query<&NationCapacities>,
                     ledgers: Query<&TradeLedger>,
                     aid: Query<&AidAllocation>,
                     city_orders: Query<&CityOrders>,
                     production: Query<&Production>,
                     workforces: Query<&Workforce>,
                     units: FightingUnits,
                     navy: FightingShips| {
                        status_chart(
                            metric,
                            &diplomacy,
                            &nations,
                            &statuses,
                            &holdings,
                            &capacities,
                            &ledgers,
                            &aid,
                            &city_orders,
                            &production,
                            &workforces,
                            &units,
                            &navy,
                        )
                    },
                )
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
            world.access(
                |diplomacy: Res<DiplomacyState>,
                 nations: Res<NationEntities>,
                 statuses: Query<&CountryStatus>,
                 holdings: Query<&Holdings>,
                 capacities: Query<&NationCapacities>,
                 ledgers: Query<&TradeLedger>,
                 aid: Query<&AidAllocation>,
                 city_orders: Query<&CityOrders>,
                 production: Query<&Production>,
                 workforces: Query<&Workforce>,
                 units: FightingUnits,
                 navy: FightingShips| status_chart(
                    StatusMetric::Industry,
                    &diplomacy,
                    &nations,
                    &statuses,
                    &holdings,
                    &capacities,
                    &ledgers,
                    &aid,
                    &city_orders,
                    &production,
                    &workforces,
                    &units,
                    &navy
                )
            ),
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
            world.access(
                |diplomacy: Res<DiplomacyState>,
                 nations: Res<NationEntities>,
                 statuses: Query<&CountryStatus>,
                 holdings: Query<&Holdings>,
                 capacities: Query<&NationCapacities>,
                 ledgers: Query<&TradeLedger>,
                 aid: Query<&AidAllocation>,
                 city_orders: Query<&CityOrders>,
                 production: Query<&Production>,
                 workforces: Query<&Workforce>,
                 units: FightingUnits,
                 navy: FightingShips| status_chart(
                    StatusMetric::DiplomaticStrength,
                    &diplomacy,
                    &nations,
                    &statuses,
                    &holdings,
                    &capacities,
                    &ledgers,
                    &aid,
                    &city_orders,
                    &production,
                    &workforces,
                    &units,
                    &navy
                )
            ),
            [(survivor, 0)]
        );
        remove_major(survivor, world);
        assert!(
            world
                .access(
                    |diplomacy: Res<DiplomacyState>,
                     nations: Res<NationEntities>,
                     statuses: Query<&CountryStatus>,
                     holdings: Query<&Holdings>,
                     capacities: Query<&NationCapacities>,
                     ledgers: Query<&TradeLedger>,
                     aid: Query<&AidAllocation>,
                     city_orders: Query<&CityOrders>,
                     production: Query<&Production>,
                     workforces: Query<&Workforce>,
                     units: FightingUnits,
                     navy: FightingShips| status_chart(
                        StatusMetric::CouncilProjection,
                        &diplomacy,
                        &nations,
                        &statuses,
                        &holdings,
                        &capacities,
                        &ledgers,
                        &aid,
                        &city_orders,
                        &production,
                        &workforces,
                        &units,
                        &navy
                    )
                )
                .is_empty()
        );
    }
}
