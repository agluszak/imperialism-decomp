use super::*;
use indexmap::IndexSet;

impl GameState {
    pub(super) fn change_master(&mut self, subject: NationId, master: NationId) {
        self.set_nation_pair_relationship(
            subject,
            master,
            DiplomaticRelationship::JoinedEmpire,
            true,
        );
        self.nations
            .set_country_status(subject, CountryStatus::ColonyOf(master));
        self.set_one_trade(subject, master, TradePolicyScore::NEUTRAL);
        for other in NationId::all() {
            if !self.event_eligible(other) || other == subject || other == master {
                continue;
            }
            let policy = self
                .nations
                .common(other)
                .map(|common| common.trade_policy_by_nation[master])
                .unwrap_or(TradePolicyScore::NEUTRAL);
            self.set_one_trade(other, subject, policy);
        }
        self.reset_mission_row(subject);
        if matches!(self.status_of(subject), CountryStatus::ColonyOf(_)) {
            self.set_mission_level(subject, master, DiplomaticMissionLevel::Embassy);
        }

        if MajorNationId::from_nation(subject).is_none() {
            self.reset_master_diplomacy_for_colony(master, subject);
            for unit in self.military_units.values_mut() {
                if unit.nation == subject {
                    unit.nation = master;
                    unit.owner_nation = master;
                }
            }
            self.set_boycott_policies_to_match(subject, master);
            self.set_relationships_to_match(subject, master);
            let tiles = self.colony_tiles(subject);
            self.kill_enemy_civilians(subject, &tiles);
            self.remove_boycotted_companies(subject, &tiles);
            self.deport_boycotted_civilians(subject, &tiles);
            if let Some(major) = MajorNationId::from_nation(master) {
                let pending = &mut self.nations.majors[&major].economy.pending_actions
                    [PendingActionKind::ColonyMonumentMerchantCapacity];
                if !pending.status().has_reached(PendingActionStatus::HANDLED) {
                    pending.queue_with_payload(i16::from(subject.get()));
                }
            }
            self.add_treaty_event(InterNationNewsKind::NationJoinedEmpire, master, subject);
        }

        if let (Some(_), Some(master_major)) = (
            MajorNationId::from_nation(subject),
            MajorNationId::from_nation(master),
        ) {
            let pending = &mut self.nations.majors[&master_major].economy.pending_actions
                [PendingActionKind::AnnexedGreatPowerCapitalExpansion];
            if !pending.status().has_reached(PendingActionStatus::HANDLED) {
                pending.queue_with_payload(i16::from(subject.get()));
            }
        }
    }

    pub(super) fn reset_master_diplomacy_for_colony(&mut self, master: NationId, colony: NationId) {
        self.set_one_trade(master, colony, TradePolicyScore::NEUTRAL);
        if let Some(major) = MajorNationId::from_nation(master) {
            let _ = self.set_diplomacy_grant(major, colony, None);
        }
        let enemies: Vec<_> = NationId::all()
            .filter(|&other| self.at_war(master, other))
            .collect();
        for enemy in enemies {
            self.declare_war_for_colonies(master, enemy);
        }
    }

    pub(super) fn declare_war_for_colonies(&mut self, master: NationId, enemy: NationId) {
        for minor in MinorNationId::all().map(MinorNationId::nation) {
            if !self
                .nations
                .common(minor)
                .is_some_and(|common| common.status() == CountryStatus::ColonyOf(master))
                || self.at_war(minor, enemy)
            {
                continue;
            }
            self.set_nation_pair_relationship(minor, enemy, DiplomaticRelationship::War, false);
            if let Some(target) = MajorNationId::from_nation(enemy)
                && self.event_eligible(enemy)
                && self.is_auto(target)
            {
                self.add_diplomacy_notice(target, minor, DiplomacyPolicy::DeclareWar.retail());
            }
            self.kill_enemy_civilians(minor, &self.colony_tiles(minor));
        }
    }

    pub(super) fn set_boycott_policies_to_match(&mut self, colony: NationId, master: NationId) {
        for other in NationId::all() {
            let war = self.at_war(master, other);
            let flagged = MajorNationId::from_nation(master).is_some_and(|major| {
                self.nations.majors[&major].economy.colony_boycott_flags[other] != 0
            });
            let policy = if !war && (other == colony || !flagged) {
                TradePolicyScore::NEUTRAL
            } else {
                TradePolicyScore::BOYCOTT
            };
            self.set_one_trade(colony, other, policy);
        }
    }

    fn colony_tiles(&self, colony: NationId) -> IndexSet<TileId> {
        self.nations
            .common(colony)
            .into_iter()
            .flat_map(|common| common.owned_regions())
            .flat_map(|&province| self.map.provinces[province].linked_tiles.iter().copied())
            .collect()
    }

    fn kill_enemy_civilians(&mut self, colony: NationId, tiles: &IndexSet<TileId>) {
        let owner = self.owner_slot(colony);
        let enemies = MajorNationTable::from_fn(|major| {
            let other = major.nation();
            other != owner && self.nation_is_present(other) && self.at_war(owner, other)
        });
        self.remove_civilians_where(|unit, _| {
            MajorNationId::from_nation(unit.owner_nation).is_some_and(|major| enemies[major])
                && unit
                    .location
                    .tile()
                    .is_some_and(|tile| tiles.contains(&tile))
        });
    }

    fn deport_boycotted_civilians(&mut self, colony: NationId, tiles: &IndexSet<TileId>) {
        let owner = self.owner_slot(colony);
        let targets = MajorNationTable::from_fn(|major| {
            let other = major.nation();
            other != owner
                && self.nation_is_present(other)
                && self.either_side_boycotts(colony, other)
        });
        // Keep roster order. Each return can change the next civilian's spawn tile.
        let deportees: Vec<_> = self
            .civilian_units
            .iter()
            .filter_map(|(&id, unit)| {
                let major = MajorNationId::from_nation(unit.owner_nation)?;
                (targets[major] && tiles.contains(&unit.location.tile()?)).then_some((id, major))
            })
            .collect();
        for (id, major) in deportees {
            let destination = self.nations.majors[&major]
                .common
                .home_tile
                .and_then(|home| self.find_reachable_recruit_spawn_tile(home, false));
            if let Some(destination) = destination {
                self.move_civilian_to(id, destination);
            } else {
                self.remove_civilian_unit(id);
            }
        }
    }

    fn remove_boycotted_companies(&mut self, colony: NationId, tiles: &IndexSet<TileId>) {
        let Some(common) = self.nations.common(colony) else {
            return;
        };
        let mut notify = MajorNationTable::<bool>::default();
        for &tile in tiles {
            let Some(owner) = self.map[tile].secondary_owner_nation else {
                continue;
            };
            if common.trade_policy_by_nation[owner.nation()] == TradePolicyScore::BOYCOTT {
                notify[owner] = true;
                self.map[tile].secondary_owner_nation = None;
            }
        }
        for major in MajorNationId::all().filter(|&major| notify[major]) {
            self.add_diplomacy_notice(major, colony, 0x137);
            self.add_treaty_event(
                InterNationNewsKind::MinorTerritoryRelationshipAffected,
                major.nation(),
                colony,
            );
        }
    }

    fn either_side_boycotts(&self, source: NationId, target: NationId) -> bool {
        self.nations.common(source).is_some_and(|common| {
            common.trade_policy_by_nation[target] == TradePolicyScore::BOYCOTT
        }) || self.nations.common(target).is_some_and(|common| {
            common.trade_policy_by_nation[source] == TradePolicyScore::BOYCOTT
        })
    }
}
