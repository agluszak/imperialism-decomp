//! Management visits and the minister messages selected by THelpMgr.
//! The game owns the rules and event order. Views own localized strings and dismissal.

use crate::*;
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

impl GameState {
    /// Optional back issues skip THelpMgr's post-dispatch prompts.
    pub fn newspaper_messages_due(&self) -> bool {
        matches!(self.continuation, TurnContinuation::Newspaper { .. })
            && self.turn.turn_cooldown_defer_counter < 1
    }

    pub fn visit_management_screen(&mut self, screen: ManagementScreen) {
        self.turn.turn_flow_status_flags |= screen.flag();
        // TSimMgr only calls SetLastDiploEffort for the optional diplomacy map.
        if screen == ManagementScreen::Diplomacy && self.turn.phase == PhaseCode::STRATEGIC_MAP {
            self.diplomacy.last_diplomatic_effort_turn = self.turn.economic_turn as i16;
        }
    }

    /// CheckDireTurnStartWarnings rotates through one comparison per economic turn.
    pub fn city_advice(&self) -> Option<TurnAdvice> {
        use CityGap::*;
        if self.turn.turn_cooldown_defer_counter > 0 {
            return None;
        }
        let player = MajorNationId::from_nation(self.turn.active_nation)?;
        let mut gap = match self.turn.economic_turn % 10 {
            0 => Transport,
            1 => Army,
            2 => Textiles,
            3 => MerchantFleet,
            4 => Navy,
            5 => Steel,
            6 => Labor,
            7 => Lumber,
            8 if self.technology.advanced_production_unlocked() => Refining,
            _ => return None,
        };
        let score = |id: MajorNationId| {
            let major = self.nations.major(id);
            let orders = &major.city.production_orders;
            i32::from(match gap {
                Transport => major.economy.capacities.transport,
                Army => return self.army_unit_power(id.nation()),
                Textiles => orders[CityFacilitySlot::TextileMill],
                MerchantFleet => major.economy.capacities.trade_offer,
                Navy => return self.navy_arms(id.nation()),
                Steel => orders[CityFacilitySlot::SteelMill],
                Labor => major.city.population.available_labor(),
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
            if id != player && self.event_eligible(id.nation()) {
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
            gap = if self.technology.research_status_by_nation[player][Technology::OilDrilling]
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
    /// if no message results, so an edition is only delivered once.
    pub fn deliver_newspaper(&mut self, turn_alerts_enabled: bool) {
        if self.continuation != (TurnContinuation::Newspaper { advice: None }) {
            return;
        }
        let advice = if turn_alerts_enabled && self.newspaper_messages_due() {
            self.check_other_turn_start_warnings()
        } else {
            Vec::new()
        };
        self.continuation = TurnContinuation::Newspaper {
            advice: Some(advice),
        };
    }

    /// The messages chosen when the newspaper was delivered.
    pub fn newspaper_advice(&self) -> &[TurnAdvice] {
        match &self.continuation {
            TurnContinuation::Newspaper {
                advice: Some(advice),
            } => advice,
            _ => &[],
        }
    }

    fn check_other_turn_start_warnings(&mut self) -> Vec<TurnAdvice> {
        let mut messages = Vec::new();
        let Some(player) = MajorNationId::from_nation(self.turn.active_nation) else {
            return messages;
        };
        for index in 0..self.pending.nations[player].turn_events.len() {
            let notice = self.pending.nations[player].turn_events[index];
            if let Some(message) = self.diplomatic_advice(player, notice) {
                messages.push(message);
            }
        }
        // The two military reports don't count against the technology reminder.
        let mut count = messages.len();
        self.wartime_advice(player, &mut messages);
        let city = self.nations.city(player);
        if city.food_substitution_count != 0 && city.starvation_population_loss == 0 {
            messages.push(TurnAdvice::FoodSubstitution);
            count += 1;
        }
        if count < 2
            && matches!(self.turn.economic_turn % 10, 0 | 5)
            && self.technology.research_status_by_nation[player]
                [self.technology.latest_global_unlock]
                == TechnologyResearchStatus::NotStarted
        {
            messages.push(TurnAdvice::TechnologyReminder);
        }
        messages
    }

    fn diplomatic_advice(
        &mut self,
        player: MajorNationId,
        notice: DiplomacyNotice,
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
                    self.ranked_independents(notice.source, true).pop()?,
                )?;
                (favorite != player).then_some(TurnAdvice::LostInfluence { minor, favorite })
            }
            0x13b => {
                let favorite = self.favorite_trade_partner(minor)?;
                (favorite != player).then_some(TurnAdvice::LostTrade { minor, favorite })
            }
            _ => None,
        }
    }

    fn wartime_advice(&self, player: MajorNationId, messages: &mut Vec<TurnAdvice>) {
        let nation = player.nation();
        if !MajorNationId::all()
            .any(|id| self.at_war(id.nation(), nation) && self.event_eligible(id.nation()))
        {
            return;
        }
        let enemies = MajorNationId::all()
            .filter(|&id| id != player && self.at_war(nation, id.nation()))
            .fold(0u16, |mask, id| mask | (1 << id.get()));
        // The retail context list walks prevZone from its head.
        let mut zones = Vec::new();
        for ordinal in (0..self.ocean.zones.len()).rev() {
            let zone = OceanZoneId::new(ordinal as u16);
            if self.zone_has_secondary_neighbor_owner(zone, nation) {
                let ships = self.zone_nation_key_mask(zone);
                if ships & enemies != 0 && ships & (1 << player.get()) == 0 {
                    zones.push(zone);
                }
            }
        }
        if !zones.is_empty() {
            messages.push(TurnAdvice::UndefendedCoast(zones));
        }
        let towns: Vec<_> = self
            .nations
            .major(player)
            .towns
            .iter()
            .filter(|(_, town)| town.enabled != 0 && !town.transport_linked)
            .filter_map(|(tile, _)| self.map[*tile].province)
            .collect();
        if !towns.is_empty() {
            messages.push(TurnAdvice::DisconnectedTowns(towns));
        }
    }

    /// TLandSaleEvent::Execute runs on return to the map, before the event
    /// lists are cleared. Only the player who lost the purchase sees the notice.
    pub fn pending_land_sales(&self) -> impl Iterator<Item = LandSale> + '_ {
        MajorNationId::from_nation(self.turn.active_nation)
            .filter(|id| self.event_eligible(id.nation()))
            .into_iter()
            .flat_map(|id| &self.pending.nations[id].turn_start_events)
            .filter_map(|event| match event {
                TurnStartEvent::LandSale { sale, .. } => Some(*sale),
                TurnStartEvent::Tagged { .. } => None,
            })
    }
}

#[cfg(test)]
mod tests;
