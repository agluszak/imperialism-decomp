//! `TGreatPower::GenerateGameScore` (0x004e32a0).

use crate::military::NAVY_ARMS_BY_SHIP_TYPE;
use crate::*;
use bevy_ecs::prelude::*;
use imperialism_model::*;

const DIFFICULTY_PERCENT: DifficultyTable<i32> = DifficultyTable::from_array([10, 15, 20, 25, 30]);

/// `TGreatPower::GenerateGameScore`. Row 11 is `subtotal * difficulty percent / 10`.
pub fn generate_game_score(
    turn: Res<TurnState>,
    diplomacy_state: Res<DiplomacyState>,
    powers: Query<(
        Entity,
        &NationId,
        &Workforce,
        &NationCapacities,
        &Production,
    )>,
    countries: Query<(&NationId, &CountryStatus, &Holdings)>,
    units: Query<(&Owner, &MilitaryUnitKind)>,
    ships: Query<(&Owner, &ShipType)>,
) -> Option<(Entity, GameScore)> {
    let nation = turn.active_nation;
    let (player, _, workforce, capacities, production) =
        powers.iter().find(|(_, id, ..)| **id == nation)?;
    let labor = i32::from(workforce.baseline_labor.strength());
    let transport = i32::from(capacities.transport);
    let orders = &production.production_orders;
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
    let mut provinces = 0;
    let mut relation_sum = 0;
    let mut relation_count = 0;
    for (&other, status, holdings) in &countries {
        if other == nation || (other.get() >= MinorNationId::FIRST && status.is_colony_of(nation)) {
            provinces += 10 * holdings.0.len() as i32;
        }
        if other != nation {
            relation_sum += i32::from(diplomacy_state.standings[nation][other]);
            relation_count += 1;
        }
    }
    let diplomacy = relation_sum.checked_div(relation_count).unwrap_or_default();
    let military = units
        .iter()
        .filter(|(owner, _)| owner.0 == nation)
        .map(|(_, kind)| kind.arms_required())
        .sum();
    let navy = ships
        .iter()
        .filter(|(owner, _)| owner.0 == nation)
        .map(|(_, kind)| NAVY_ARMS_BY_SHIP_TYPE[*kind])
        .sum();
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
    Some((
        player,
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
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::game_state;
    use bevy_ecs::system::RunSystemOnce;

    #[test]
    fn score_uses_recorded_merchant_capacity_even_before_the_next_fleet_recount() {
        let mut game = game_state();
        let player = MajorNationId::new(0);
        let nation = game.nations.major_mut(player);
        nation.economy.capacities.trade_offer = 15;
        nation.economy.capacities.available_merchant = 3;
        assert_ne!(nation.city.output_counts.merchant_capacity(), 15);
        let (_, score) = game
            .start()
            .run_system_once(generate_game_score)
            .unwrap()
            .unwrap();
        assert_eq!(score.merchant_marine, 15);
    }
}
