//! Management visits and the minister messages selected by THelpMgr.
//! The game owns the rules and event order. Views own localized strings and dismissal.

use crate::diplomacy::favorite_trade_partner;
use crate::diplomacy_phase::ranked_independents;
use crate::military::NAVY_ARMS_BY_SHIP_TYPE;
use crate::military_phase::eligible_great_power;
use crate::*;
use bevy_ecs::prelude::{In, Query, RelationshipTarget, Res, ResMut, With};
use imperialism_model::*;

/// Optional back issues skip THelpMgr's post-dispatch prompts.
pub fn newspaper_messages_due(turn: &TurnState, continuation: &TurnContinuation) -> bool {
    matches!(*continuation, TurnContinuation::Newspaper { .. })
        && turn.turn_cooldown_defer_counter < 1
}

pub fn visit_management_screen(
    screen: ManagementScreen,
    turn: &mut TurnState,
    diplomacy: &mut DiplomacyState,
) {
    turn.turn_flow_status_flags |= screen.flag();
    // TSimMgr only calls SetLastDiploEffort for the optional diplomacy map.
    if screen == ManagementScreen::Diplomacy && turn.phase == PhaseCode::STRATEGIC_MAP {
        diplomacy.last_diplomatic_effort_turn = turn.economic_turn as i16;
    }
}

/// CheckDireTurnStartWarnings rotates through one comparison per economic turn.
pub fn city_advice(
    turn: Res<TurnState>,
    technology: Res<TechnologyState>,
    cities: Query<(
        &NationId,
        &CountryStatus,
        &NationCapacities,
        &Production,
        &Workforce,
    )>,
    units: Query<(&Owner, &MilitaryUnitKind)>,
    ships: Query<(&Owner, &ShipType)>,
) -> Option<TurnAdvice> {
    use CityGap::*;
    if turn.turn_cooldown_defer_counter > 0 {
        return None;
    }
    let player = MajorNationId::from_nation(turn.active_nation)?;
    let mut gap = match turn.economic_turn % 10 {
        0 => Transport,
        1 => Army,
        2 => Textiles,
        3 => MerchantFleet,
        4 => Navy,
        5 => Steel,
        6 => Labor,
        7 => Lumber,
        8 if technology.advanced_production_unlocked() => Refining,
        _ => return None,
    };
    let mut arms = NationTable::<i32>::default();
    match gap {
        Army => {
            for (owner, kind) in &units {
                arms[owner.0] += kind.arms_required();
            }
        }
        Navy => {
            for (owner, &kind) in &ships {
                arms[owner.0] += NAVY_ARMS_BY_SHIP_TYPE[kind];
            }
        }
        _ => {}
    }
    let mut scores = MajorNationTable::default();
    for (&nation, status, capacities, production, workforce) in &cities {
        let id = MajorNationId::from_nation(nation).expect("a city belongs to a great power");
        if id != player && !eligible_great_power(status) {
            continue;
        }
        let orders = &production.production_orders;
        scores[id] = Some(match gap {
            Army | Navy => arms[id.nation()],
            Transport => i32::from(capacities.transport),
            MerchantFleet => i32::from(capacities.trade_offer),
            Labor => i32::from(workforce.available_labor()),
            Textiles => i32::from(orders[CityFacilitySlot::TextileMill]),
            Steel => i32::from(orders[CityFacilitySlot::SteelMill]),
            Lumber => i32::from(orders[CityFacilitySlot::LumberMill]),
            Refining | MissingRefinery | OilDrilling => {
                i32::from(orders[CityFacilitySlot::OilRefinery])
            }
        });
    }
    let mine = scores[player]?;
    // The loop keeps a signed short for the leader even when the army
    // and navy getters return full-width scores (0x5025d9, 0x5026da).
    let mut best = mine as i16;
    let mut leader = player;
    // A tie retains the first power. No diplomatic tiebreaker or random draw.
    for id in MajorNationId::all().filter(|&id| id != player) {
        if let Some(value) = scores[id]
            && value > i32::from(best)
        {
            (leader, best) = (id, value as i16);
        }
    }
    if gap == Refining && mine == 0 {
        if best <= 4 {
            return None;
        }
        gap = if technology.research_status_by_nation[player][Technology::OilDrilling]
            == TechnologyResearchStatus::NotStarted
        {
            OilDrilling
        } else {
            MissingRefinery
        };
    } else if i32::from(best) <= mine * 2 {
        return None;
    }
    Some(TurnAdvice::City { gap, leader })
}

/// Draw for a diplomatic tie even if the favorite turns out to be the
/// player. Back issues and disabled alerts never draw.
pub(crate) fn diplomatic_advice(
    options: Res<TurnOptions>,
    turn: Res<TurnState>,
    mut rng: ResMut<SimulationRng>,
    pending: Res<PendingWorkState>,
    diplomacy: Res<DiplomacyState>,
    trade_policies: Query<(&NationId, &CountryStatus, &TradePolicies)>,
) -> Option<(MajorNationId, Vec<TurnAdvice>)> {
    if !options.alerts || turn.turn_cooldown_defer_counter > 0 {
        return None;
    }
    let player = MajorNationId::from_nation(turn.active_nation)?;
    let mut statuses = NationTable::default();
    for (&id, &status, _) in &trade_policies {
        statuses[id] = Some(status);
    }
    let mut advice = Vec::new();
    for notice in &pending.nations[player].turn_events {
        let source = notice.source;
        if notice.code == DiplomacyPolicy::DeclareWar.retail() {
            advice.push(TurnAdvice::WarDeclared(source));
            continue;
        }
        if MajorNationId::from_nation(source).is_some() {
            continue;
        }
        let minor = MinorNationId::new(source.get());
        match notice.code {
            0x13a => {
                if let Some(favorite) =
                    ranked_independents(source, true, &mut rng, &diplomacy, |id| {
                        statuses[id] == Some(CountryStatus::Independent)
                    })
                    .pop()
                    .and_then(MajorNationId::from_nation)
                    && favorite != player
                {
                    advice.push(TurnAdvice::LostInfluence { minor, favorite });
                }
            }
            0x13b => {
                if let Some(favorite) = favorite_trade_partner(
                    minor,
                    &turn,
                    &diplomacy,
                    statuses[source],
                    trade_policies.iter(),
                ) && favorite != player
                {
                    advice.push(TurnAdvice::LostTrade { minor, favorite });
                }
            }
            _ => {}
        }
    }

    Some((player, advice))
}

/// Domestic warnings follow the foreign minister. The newspaper opens
/// even if the player turned advice off.
pub(crate) fn present_newspaper(
    In(messages): In<Option<(MajorNationId, Vec<TurnAdvice>)>>,
    turn: Res<TurnState>,
    mut continuation: ResMut<TurnContinuation>,
    technology: Res<TechnologyState>,
    diplomacy: Res<DiplomacyState>,
    nations: Res<NationEntities>,
    cities: Query<(&NationId, &CountryStatus, &CityCondition, Option<&Towns>)>,
    towns: Query<(&TownTile, &TownState)>,
    map: Res<MapMgr>,
    provinces: Res<ProvinceEntities>,
    owners: Query<&ProvinceOwner>,
    ocean: Res<Ocean>,
    navy: Query<(&Owner, &SeaZone), With<ShipId>>,
) {
    let Some((player, mut advice)) = messages else {
        *continuation = TurnContinuation::Newspaper { advice: Vec::new() };
        return;
    };
    // The two military reports don't count against the technology reminder.
    let mut count = advice.len();
    let nation = player.nation();
    let (_, _, condition, holdings) = cities.get(nations[player]).unwrap();
    if cities
        .iter()
        .any(|(&id, status, ..)| at_war(id, nation, &diplomacy) && eligible_great_power(status))
    {
        let enemies = MajorNationId::all()
            .filter(|&id| id != player && at_war(nation, id.nation(), &diplomacy))
            .fold(0u16, |mask, id| mask | (1 << id.get()));
        let mut fleets = vec![0_u16; ocean.zones.len()];
        for (owner, zone) in &navy {
            if let Some(mask) = fleets.get_mut(usize::from(zone.0.get())) {
                *mask |= 1 << owner.0.get();
            }
        }
        // The context list walks prevZone from its head.
        let mut zones = Vec::new();
        for (index, ships) in fleets.into_iter().enumerate().rev() {
            if ships & enemies != 0
                && ships & (1 << player.get()) == 0
                && ocean.zones[index]
                    .zone()
                    .secondary_neighbors
                    .iter()
                    .any(|&province| owners.get(provinces[province]).unwrap().0 == Some(nation))
            {
                zones.push(OceanZoneId::new(index as u16));
            }
        }
        if !zones.is_empty() {
            advice.push(TurnAdvice::UndefendedCoast(zones));
        }
        let disconnected: Vec<_> = holdings
            .into_iter()
            .flat_map(|list| list.iter())
            .filter_map(|entity| {
                let (tile, town) = towns.get(entity).expect("a town has a tile and state");
                (town.enabled != 0 && !town.transport_linked)
                    .then(|| map[tile.0].province)
                    .flatten()
            })
            .collect();
        if !disconnected.is_empty() {
            advice.push(TurnAdvice::DisconnectedTowns(disconnected));
        }
    }

    if condition.food_substitution_count != 0 && condition.starvation_population_loss == 0 {
        advice.push(TurnAdvice::FoodSubstitution);
        count += 1;
    }
    if count < 2
        && matches!(turn.economic_turn % 10, 0 | 5)
        && technology.research_status_by_nation[player][technology.latest_global_unlock]
            == TechnologyResearchStatus::NotStarted
    {
        advice.push(TurnAdvice::TechnologyReminder);
    }
    *continuation = TurnContinuation::Newspaper { advice };
}

/// The messages chosen when the newspaper appeared.
pub fn newspaper_advice(continuation: &TurnContinuation) -> &[TurnAdvice] {
    match continuation {
        TurnContinuation::Newspaper { advice } => advice,
        _ => &[],
    }
}

/// TLandSaleEvent::Execute runs on return to the map, before the event
/// lists are cleared. Only the player who lost the purchase sees the notice.
pub fn pending_land_sales(
    turn: &TurnState,
    status: Option<&CountryStatus>,
    pending: &PendingWorkState,
) -> impl Iterator<Item = LandSale> {
    MajorNationId::from_nation(turn.active_nation)
        .filter(|_| status.is_some_and(eligible_great_power))
        .into_iter()
        .flat_map(|id| &pending.nations[id].turn_start_events)
        .filter_map(|event| match event {
            TurnStartEvent::LandSale { sale, .. } => Some(*sale),
            TurnStartEvent::Tagged { .. } => None,
        })
}

#[cfg(test)]
mod tests;
