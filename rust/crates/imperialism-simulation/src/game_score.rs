//! `TGreatPower::GenerateGameScore` (0x004e32a0).

use crate::military::{army_unit_power, navy_arms};
use crate::*;
use bevy_ecs::prelude::Query;
use imperialism_model::*;

const DIFFICULTY_PERCENT: DifficultyTable<i32> = DifficultyTable::from_array([10, 15, 20, 25, 30]);

/// `TGreatPower::GenerateGameScore`. Row 11 is `subtotal * difficulty percent / 10`.
pub fn generate_game_score(
    nation: MajorNationId,
    turn: &TurnState,
    diplomacy_state: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    holdings: &Query<&Holdings>,
    capacities: &Query<&NationCapacities>,
    production: &Query<&Production>,
    workforces: &Query<&Workforce>,
    units: &FightingUnits,
    navy_state: &FightingShips,
) -> GameScore {
    let labor = i32::from(nations.read(nation, workforces).baseline_labor.strength());
    let capacities = nations.read(nation, capacities);
    let transport = i32::from(capacities.transport);
    let orders = &nations.read(nation, production).production_orders;
    let industry = [
        CityFacilitySlot::TextileMill,
        CityFacilitySlot::ClothingFactory,
        CityFacilitySlot::SteelMill,
        CityFacilitySlot::Metalworks,
        CityFacilitySlot::LumberMill,
        CityFacilitySlot::FurnitureFactory,
    ]
    .iter()
    .map(|&slot| i32::from(orders[slot]))
    .sum();
    let mut provinces = nations.read(nation, holdings).0.len() as i32;
    for minor in MinorNationId::all() {
        if !nations.contains(minor) {
            continue;
        }
        if (*nations.read(minor, statuses)).is_colony_of(nation.nation()) {
            provinces += nations.read(minor, holdings).0.len() as i32;
        }
    }
    provinces *= 10;
    let military = army_unit_power(nation.nation(), units);
    let navy = navy_arms(nation.nation(), navy_state);
    let mut relation_sum = 0;
    let mut relation_count = 0;
    for other in NationId::all() {
        if other == nation.nation() || !nations.contains(other) {
            continue;
        }
        relation_sum += i32::from(diplomacy_state.standings[nation.nation()][other]);
        relation_count += 1;
    }
    let diplomacy = if relation_count == 0 {
        0
    } else {
        relation_sum / relation_count
    };
    let merchant_marine = i32::from(capacities.trade_offer);
    let year = (100 - turn.economic_turn / 4) * 10;
    let subtotal = labor
        + transport
        + industry
        + provinces
        + military
        + navy
        + diplomacy
        + merchant_marine
        + year;
    let difficulty_percent = DIFFICULTY_PERCENT[turn.difficulty];
    GameScore {
        labor,
        transport,
        industry,
        provinces,
        military,
        navy,
        diplomacy,
        merchant_marine,
        year,
        subtotal,
        difficulty_percent,
        total: subtotal * difficulty_percent / 10,
    }
}

#[cfg(test)]
mod tests {
    use crate::game_score::generate_game_score;
    use crate::test_support::game_state;
    use crate::{FightingShips, FightingUnits, StartGame, WorldAccess};
    use bevy_ecs::prelude::{Query, Res};
    use imperialism_model::{
        CountryStatus, DiplomacyState, Holdings, MajorNationId, NationCapacities, NationEntities,
        Production, TurnState, Workforce,
    };

    #[test]
    fn score_uses_recorded_merchant_capacity_even_before_the_next_fleet_recount() {
        let mut game = game_state();
        let player = MajorNationId::new(0);
        let nation = game.nations.major_mut(player);
        nation.economy.capacities.trade_offer = 15;
        nation.economy.capacities.available_merchant = 3;
        assert_ne!(nation.city.output_counts.merchant_capacity(), 15);
        let world = &mut game.start();
        assert_eq!(
            world
                .access(
                    |turn: Res<TurnState>,
                     diplomacy: Res<DiplomacyState>,
                     nations: Res<NationEntities>,
                     statuses: Query<&CountryStatus>,
                     holdings: Query<&Holdings>,
                     capacities: Query<&NationCapacities>,
                     production: Query<&Production>,
                     workforces: Query<&Workforce>,
                     units: FightingUnits,
                     navy: FightingShips| generate_game_score(
                        player,
                        &turn,
                        &diplomacy,
                        &nations,
                        &statuses,
                        &holdings,
                        &capacities,
                        &production,
                        &workforces,
                        &units,
                        &navy
                    )
                )
                .merchant_marine,
            15
        );
    }
}
