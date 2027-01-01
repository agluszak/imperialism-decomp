//! Management visits and the minister messages selected by THelpMgr.
//! The game owns the rules and event order. Views own localized strings and dismissal.

use crate::advisory_missions::{zone_has_secondary_neighbor_owner, zone_nation_key_mask};
use crate::diplomacy::favorite_trade_partner;
use crate::diplomacy_phase::{at_war, event_eligible, ranked_independents};
use crate::military::{army_unit_power, navy_arms};
use crate::*;
use bevy_ecs::prelude::Query;
use serde::{Deserialize, Serialize};

/// TSimMgr::SetFlags persists these visits until the next season.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManagementScreen {
    Diplomacy,
    City,
    Technology,
    Trade,
    Transport,
}

impl ManagementScreen {
    const fn flag(self) -> u32 {
        match self {
            Self::Diplomacy => 1,
            Self::City => 0x10,
            Self::Technology => 0x40,
            Self::Trade => 0x100,
            Self::Transport => 0x1000,
        }
    }
}

impl TurnState {
    pub fn visited(&self, screen: ManagementScreen) -> bool {
        self.turn_flow_status_flags & screen.flag() != 0
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum CityGap {
    Transport,
    Army,
    Textiles,
    MerchantFleet,
    Navy,
    Steel,
    Labor,
    Lumber,
    OilDrilling,
    MissingRefinery,
    Refining,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum TurnAdvice {
    City {
        gap: CityGap,
        leader: MajorNationId,
    },
    LostInfluence {
        minor: MinorNationId,
        favorite: MajorNationId,
    },
    LostTrade {
        minor: MinorNationId,
        favorite: MajorNationId,
    },
    WarDeclared(NationId),
    UndefendedCoast(Vec<OceanZoneId>),
    DisconnectedTowns(Vec<ProvinceId>),
    FoodSubstitution,
    TechnologyReminder,
}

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
    turn: &TurnState,
    technology: &TechnologyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    capacities: &Query<&NationCapacities>,
    production: &Query<&Production>,
    workforces: &Query<&Workforce>,
    units: &FightingUnits,
    navy: &FightingShips,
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
    let score = |id: MajorNationId| {
        let orders = &nations.city(id, production).production_orders;
        i32::from(match gap {
            Transport => nations.read(id, capacities).transport,
            Army => return army_unit_power(id.nation(), units),
            Textiles => orders[CityFacilitySlot::TextileMill],
            MerchantFleet => nations.read(id, capacities).trade_offer,
            Navy => return navy_arms(id.nation(), navy),
            Steel => orders[CityFacilitySlot::SteelMill],
            Labor => nations.city(id, workforces).available_labor(),
            Lumber => orders[CityFacilitySlot::LumberMill],
            Refining | MissingRefinery | OilDrilling => orders[CityFacilitySlot::OilRefinery],
        })
    };
    let mine = score(player);
    // The loop keeps a signed short for the leader even when the army
    // and navy getters return full-width scores (0x5025d9, 0x5026da).
    let mut best = mine as i16;
    let mut leader = player;
    // A tie retains the first power. No diplomatic tiebreaker or random draw.
    for id in MajorNationId::all() {
        if id != player && event_eligible(id.nation(), nations, statuses) {
            let value = score(id);
            if value > i32::from(best) {
                (leader, best) = (id, value as i16);
            }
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

/// Choose the minister messages of a fresh edition, as
/// THelpMgr::HandlePostDispatchTurnStateEventUpdates does when it reaches the
/// news phase. Looking up diplomatic favorites can consume random draws, even
/// if no message results.
pub(crate) fn choose_newspaper_advice(
    alerts: bool,
    turn: &TurnState,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    ocean: &Ocean,
    rng: &mut RngState,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    trade_policies: &Query<&TradePolicies>,
    towns: &Query<&Towns>,
    town_tiles: &Query<&TownTile>,
    town_states: &Query<&TownState>,
    conditions: &Query<&CityCondition>,
    navy: &FightingShips,
    pending: &PendingWorkState,
) -> Vec<TurnAdvice> {
    if alerts && turn.turn_cooldown_defer_counter < 1 {
        check_other_turn_start_warnings(
            turn,
            map,
            provinces,
            owners,
            ocean,
            rng,
            technology,
            diplomacy,
            nations,
            statuses,
            trade_policies,
            towns,
            town_tiles,
            town_states,
            conditions,
            navy,
            pending,
        )
    } else {
        Vec::new()
    }
}

/// The messages chosen when the newspaper appeared.
pub fn newspaper_advice(continuation: &TurnContinuation) -> &[TurnAdvice] {
    match continuation {
        TurnContinuation::Newspaper { advice } => advice,
        _ => &[],
    }
}

fn check_other_turn_start_warnings(
    turn: &TurnState,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    ocean: &Ocean,
    rng: &mut RngState,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    trade_policies: &Query<&TradePolicies>,
    towns: &Query<&Towns>,
    town_tiles: &Query<&TownTile>,
    town_states: &Query<&TownState>,
    conditions: &Query<&CityCondition>,
    navy: &FightingShips,
    pending: &PendingWorkState,
) -> Vec<TurnAdvice> {
    let mut messages = Vec::new();
    let Some(player) = MajorNationId::from_nation(turn.active_nation) else {
        return messages;
    };
    for &notice in &pending.nations[player].turn_events {
        if let Some(message) = diplomatic_advice(
            player,
            notice,
            turn,
            rng,
            diplomacy,
            nations,
            statuses,
            trade_policies,
        ) {
            messages.push(message);
        }
    }
    // The two military reports don't count against the technology reminder.
    let mut count = messages.len();
    wartime_advice(
        player,
        &mut messages,
        map,
        provinces,
        owners,
        ocean,
        diplomacy,
        nations,
        statuses,
        towns,
        town_tiles,
        town_states,
        navy,
    );

    if nations.city(player, conditions).food_substitution_count != 0
        && nations.city(player, conditions).starvation_population_loss == 0
    {
        messages.push(TurnAdvice::FoodSubstitution);
        count += 1;
    }
    if count < 2
        && matches!(turn.economic_turn % 10, 0 | 5)
        && technology.research_status_by_nation[player][technology.latest_global_unlock]
            == TechnologyResearchStatus::NotStarted
    {
        messages.push(TurnAdvice::TechnologyReminder);
    }
    messages
}

fn diplomatic_advice(
    player: MajorNationId,
    notice: DiplomacyNotice,
    turn: &TurnState,
    rng: &mut RngState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    trade_policies: &Query<&TradePolicies>,
) -> Option<TurnAdvice> {
    if notice.code == DiplomacyPolicy::DeclareWar.retail() {
        return Some(TurnAdvice::WarDeclared(notice.source));
    }
    if MajorNationId::from_nation(notice.source).is_some() {
        return None;
    }
    let minor = MinorNationId::new(notice.source.get());
    match notice.code {
        0x13a => {
            let favorite = MajorNationId::from_nation(
                ranked_independents(notice.source, true, rng, diplomacy, nations, statuses)
                    .pop()?,
            )?;
            (favorite != player).then_some(TurnAdvice::LostInfluence { minor, favorite })
        }
        0x13b => {
            let favorite =
                favorite_trade_partner(minor, turn, diplomacy, nations, statuses, trade_policies)?;
            (favorite != player).then_some(TurnAdvice::LostTrade { minor, favorite })
        }
        _ => None,
    }
}

fn wartime_advice(
    player: MajorNationId,
    messages: &mut Vec<TurnAdvice>,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    ocean: &Ocean,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    towns: &Query<&Towns>,
    town_tiles: &Query<&TownTile>,
    town_states: &Query<&TownState>,
    navy: &FightingShips,
) {
    let nation = player.nation();
    if !MajorNationId::all().any(|id| {
        at_war(id.nation(), nation, diplomacy) && event_eligible(id.nation(), nations, statuses)
    }) {
        return;
    }
    let enemies = MajorNationId::all()
        .filter(|&id| id != player && at_war(nation, id.nation(), diplomacy))
        .fold(0u16, |mask, id| mask | (1 << id.get()));
    // The retail context list walks prevZone from its head.
    let mut zones = Vec::new();
    for ordinal in (0..ocean.zones.len()).rev() {
        let zone = OceanZoneId::new(ordinal as u16);
        if zone_has_secondary_neighbor_owner(zone, nation, provinces, owners, ocean) {
            let ships = zone_nation_key_mask(zone, navy);
            if ships & enemies != 0 && ships & (1 << player.get()) == 0 {
                zones.push(zone);
            }
        }
    }
    if !zones.is_empty() {
        messages.push(TurnAdvice::UndefendedCoast(zones));
    }
    let disconnected: Vec<_> = towns_of(player, nations, towns, town_tiles)
        .into_iter()
        .filter(|&(_, town)| {
            let town = town_states.get(town).expect("a town has its state");
            town.enabled != 0 && !town.transport_linked
        })
        .filter_map(|(tile, _)| map[tile].province)
        .collect();
    if !disconnected.is_empty() {
        messages.push(TurnAdvice::DisconnectedTowns(disconnected));
    }
}

/// TLandSaleEvent::Execute runs on return to the map, before the event
/// lists are cleared. Only the player who lost the purchase sees the notice.
pub fn pending_land_sales(
    turn: &TurnState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    pending: &PendingWorkState,
) -> impl Iterator<Item = LandSale> {
    MajorNationId::from_nation(turn.active_nation)
        .filter(|id| event_eligible(id.nation(), nations, statuses))
        .into_iter()
        .flat_map(|id| &pending.nations[id].turn_start_events)
        .filter_map(|event| match event {
            TurnStartEvent::LandSale { sale, .. } => Some(*sale),
            TurnStartEvent::Tagged { .. } => None,
        })
}

#[cfg(test)]
mod tests;
