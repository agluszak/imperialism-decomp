//! Annexation changes treaty terms before the next proposal. Physical
//! transfers and civilian returns run in that same order at the phase barrier.
use super::*;
use crate::recruitment::find_reachable_recruit_spawn_tile;
use indexmap::IndexSet;

#[derive(Event)]
pub(super) struct JoinedEmpire {
    subject: NationId,
    master: NationId,
}

#[derive(Event)]
pub(super) struct Expulsion {
    colony: NationId,
    enemies: MajorNationTable<bool>,
    deport: MajorNationTable<bool>,
}

impl Treaties<'_, '_> {
    pub(super) fn join_empire(
        &mut self,
        subject: NationId,
        master: NationId,
        forces: &mut MilitaryBalance,
        commands: &mut Commands,
    ) {
        self.sign(subject, master, DiplomaticRelationship::JoinedEmpire, false);
        *self[subject].status = CountryStatus::ColonyOf(master);
        self[subject].trade.0[master] = TradePolicyScore::NEUTRAL;
        for other in NationId::all() {
            if other != subject && other != master && self.eligible(other) {
                let trade = self[other].trade.0[master];
                self[other].trade.0[subject] = trade;
            }
            set_mission_level(subject, other, DiplomaticMissionLevel::None, self.state);
        }
        set_mission_level(subject, master, DiplomaticMissionLevel::Embassy, self.state);
        forces.annex(subject, master);
        commands.trigger(JoinedEmpire { subject, master });
    }

    pub(super) fn annex(
        &mut self,
        subject: NationId,
        office: &mut ForeignOfficeItem,
        map: &mut MapMgr,
        rng: &mut SimulationRng,
        forces: &mut MilitaryBalance,
        commands: &mut Commands,
    ) {
        let master = *office.id;
        self.join_empire(subject, master, forces, commands);
        if MajorNationId::from_nation(subject).is_some() {
            return;
        }

        self[master].trade.0[subject] = TradePolicyScore::NEUTRAL;
        office.account.set_grant(subject, None);
        let enemies = NationTable::from_fn(|id| at_war(master, id, self.state));
        for enemy in NationId::all().filter(|&id| enemies[id]) {
            for colony in MinorNationId::all().map(MinorNationId::nation) {
                if !self.is_colony(colony, master) || at_war(colony, enemy, self.state) {
                    continue;
                }
                self.sign(colony, enemy, DiplomaticRelationship::War, false);
                if let Some(major) = MajorNationId::from_nation(enemy)
                    && self.eligible(enemy)
                    && self[enemy].auto.is_some()
                {
                    self.notice(major, colony, DiplomacyPolicy::DeclareWar.retail(), rng);
                }
                if colony != subject {
                    commands.trigger(self.expulsion(colony, master, false));
                }
            }
        }

        for other in NationId::all().filter(|&id| id != subject) {
            let embargo = at_war(master, other, self.state) || office.boycotts.0[other] != 0;
            self[subject].trade.0[other] = if embargo {
                TradePolicyScore::BOYCOTT
            } else {
                TradePolicyScore::NEUTRAL
            };
        }
        relationships::copy_standings(subject, master, self.state);

        // A company gets one notice regardless of how many sites it loses.
        let mut notify = MajorNationTable::<bool>::default();
        for &province in &self[subject].holdings.0 {
            for &tile in &map.provinces[province].linked_tiles {
                let site = &mut map.tiles[usize::from(tile.get())];
                if let Some(owner) = site.secondary_owner_nation
                    && self[subject].trade.0[owner.nation()] == TradePolicyScore::BOYCOTT
                {
                    notify[owner] = true;
                    site.secondary_owner_nation = None;
                }
            }
        }
        for owner in MajorNationId::all().filter(|&id| notify[id]) {
            self.notice(owner, subject, 0x137, rng);
            add_treaty_event(
                InterNationNewsKind::MinorTerritoryRelationshipAffected,
                owner.nation(),
                subject,
                self.pending,
            );
        }
        commands.trigger(self.expulsion(subject, master, true));
        add_treaty_event(
            InterNationNewsKind::NationJoinedEmpire,
            master,
            subject,
            self.pending,
        );
    }

    fn expulsion(&self, colony: NationId, master: NationId, boycott: bool) -> Expulsion {
        let mut enemies = MajorNationTable::default();
        let mut deport = MajorNationTable::default();
        for power in MajorNationId::all() {
            let other = power.nation();
            if other == master || !self.present(other) {
                continue;
            }
            enemies[power] = at_war(master, other, self.state);
            deport[power] = boycott
                && (self[colony].trade.0[other] == TradePolicyScore::BOYCOTT
                    || self[other].trade.0[colony] == TradePolicyScore::BOYCOTT);
        }
        Expulsion {
            colony,
            enemies,
            deport,
        }
    }
}

pub(super) fn transfer_colony(
    event: On<JoinedEmpire>,
    mut units: Query<&mut Owner, With<MilitaryUnitKind>>,
    mut powers: Query<(&NationId, &mut PendingActions)>,
) {
    let &JoinedEmpire { subject, master } = event.event();
    let action = if MajorNationId::from_nation(subject).is_some() {
        PendingActionKind::AnnexedGreatPowerCapitalExpansion
    } else {
        for mut owner in &mut units {
            if owner.0 == subject {
                owner.0 = master;
            }
        }
        PendingActionKind::ColonyMonumentMerchantCapacity
    };
    if let Some((_, mut actions)) = powers.iter_mut().find(|(id, _)| **id == master) {
        let pending = &mut actions.0[action];
        if !pending.status().has_reached(PendingActionStatus::HANDLED) {
            pending.queue_with_payload(i16::from(subject.get()));
        }
    }
}

pub(super) fn expel_civilians(
    event: On<Expulsion>,
    map: Res<MapMgr>,
    countries: Query<(&NationId, &Holdings, &HomeTile)>,
    mut civilians: CivilianPlaces,
    mut commands: Commands,
) {
    let mut homes = NationTable::default();
    let mut tiles = IndexSet::new();
    for (&id, holdings, home) in &countries {
        homes[id] = home.0;
        if id == event.colony {
            for &province in &holdings.0 {
                tiles.extend(map.provinces[province].linked_tiles.iter().copied());
            }
        }
    }
    let mut removals = Vec::new();
    for (entity, &order, owner, location, _) in &civilians {
        if let Some(id) = MajorNationId::from_nation(owner.0)
            && (event.enemies[id] || event.deport[id])
            && location.tile().is_some_and(|tile| tiles.contains(&tile))
        {
            removals.push((!event.enemies[id], order, entity, owner.0));
        }
    }
    // Remove enemies before looking for unoccupied home tiles. Each return
    // sees the destination of every earlier return in civilian cycle order.
    removals.sort_unstable();
    for (return_home, _, entity, id) in removals {
        let destination = if return_home {
            homes[id].and_then(|home| {
                find_reachable_recruit_spawn_tile(
                    home,
                    false,
                    &map,
                    civilians
                        .iter()
                        .map(|(_, _, owner, location, _)| (owner.0, location.tile())),
                )
            })
        } else {
            None
        };
        let (_, _, _, &from, &depth) = civilians.get(entity).unwrap();
        let location = destination.map_or(CivilianLocation::OffMap, CivilianLocation::OnMap);
        crate::civilians::restack(entity, from, depth, location, civilians.iter_mut());
        if destination.is_none() {
            commands.entity(entity).despawn();
        }
    }
}
