//! `TGreatPower::GenerateGameScore` (0x004e32a0).

use crate::military::{army_unit_power, navy_arms};
use crate::*;
use bevy_ecs::prelude::Query;

const DIFFICULTY_PERCENT: DifficultyTable<i32> = DifficultyTable::from_array([10, 15, 20, 25, 30]);

/// Twelve rows written to `gameScoreRows930` and shown by `TGameScorePicture`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GameScore {
    pub labor: i32,
    pub transport: i32,
    pub industry: i32,
    pub provinces: i32,
    pub military: i32,
    pub navy: i32,
    pub diplomacy: i32,
    pub merchant_marine: i32,
    pub year: i32,
    pub subtotal: i32,
    pub difficulty_percent: i32,
    pub total: i32,
}

impl GameScore {
    pub fn rows(self) -> [i32; 12] {
        [
            self.labor,
            self.transport,
            self.industry,
            self.provinces,
            self.military,
            self.navy,
            self.diplomacy,
            self.merchant_marine,
            self.year,
            self.subtotal,
            self.difficulty_percent,
            self.total,
        ]
    }
}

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
    let labor = i32::from(nations.city(nation, workforces).baseline_labor.strength());
    let transport = i32::from(nations.read(nation, capacities).transport);
    let industry = [
        CityFacilitySlot::TextileMill,
        CityFacilitySlot::ClothingFactory,
        CityFacilitySlot::SteelMill,
        CityFacilitySlot::Metalworks,
        CityFacilitySlot::LumberMill,
        CityFacilitySlot::FurnitureFactory,
    ]
    .iter()
    .map(|&slot| i32::from(nations.city(nation, production).production_orders[slot]))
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
    let merchant_marine = i32::from(nations.read(nation, capacities).trade_offer);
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
    use crate::{
        CountryStatus, DiplomacyState, FightingShips, FightingUnits, Holdings, MajorNationId,
        NationCapacities, NationEntities, Production, TurnState, Workforce, WorldAccess,
        test_support::game_state,
    };
    use bevy_ecs::prelude::{Query, Res};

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
