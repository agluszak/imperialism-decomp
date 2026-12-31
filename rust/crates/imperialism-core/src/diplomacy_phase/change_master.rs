use super::*;
use crate::civilian_work::{move_civilian_to, remove_civilian_unit, remove_civilians_where};
use crate::diplomacy_phase::relationships::{reset_mission_row, set_relationships_to_match};
use crate::recruitment::find_reachable_recruit_spawn_tile;
use crate::trade::set_diplomacy_grant;
use indexmap::IndexSet;

pub(super) fn change_master(
    subject: NationId,
    master: NationId,
    turn: &TurnState,
    map: &mut MapMgr,
    provinces: &Provinces,
    ocean: &Ocean,
    rng: &mut RngState,
    diplomacy: &mut DiplomacyState,
    nations: &mut Nations,
    military_units: &mut MilitaryUnitsMut,
    civilian_units: &mut CivilianUnits,
    pending_state: &mut PendingWorkState,
) {
    set_nation_pair_relationship(
        subject,
        master,
        DiplomaticRelationship::JoinedEmpire,
        true,
        turn,
        diplomacy,
        nations,
        pending_state,
    );
    nations.set_country_status(subject, CountryStatus::ColonyOf(master));
    set_one_trade(subject, master, TradePolicyScore::NEUTRAL, nations);
    for other in NationId::all() {
        if !event_eligible(other, nations) || other == subject || other == master {
            continue;
        }
        let policy = nations
            .common(other)
            .map(|common| common.trade_policy_by_nation[master])
            .unwrap_or(TradePolicyScore::NEUTRAL);
        set_one_trade(other, subject, policy, nations);
    }
    reset_mission_row(subject, diplomacy);
    if matches!(status_of(subject, nations), CountryStatus::ColonyOf(_)) {
        set_mission_level(subject, master, DiplomaticMissionLevel::Embassy, diplomacy);
    }

    if MajorNationId::from_nation(subject).is_none() {
        reset_master_diplomacy_for_colony(
            master,
            subject,
            turn,
            map,
            provinces,
            ocean,
            rng,
            diplomacy,
            nations,
            military_units,
            civilian_units,
            pending_state,
        );
        for mut unit in military_units.iter_mut() {
            if unit.nation.0 == subject {
                unit.nation.0 = master;
                unit.owner_nation.0 = master;
            }
        }
        set_boycott_policies_to_match(subject, master, diplomacy, nations);
        set_relationships_to_match(subject, master, diplomacy);
        let tiles = colony_tiles(subject, provinces, nations);
        kill_enemy_civilians(subject, &tiles, map, diplomacy, nations, civilian_units);
        remove_boycotted_companies(
            subject,
            &tiles,
            turn,
            map,
            provinces,
            ocean,
            rng,
            diplomacy,
            nations,
            military_units,
            civilian_units,
            pending_state,
        );
        deport_boycotted_civilians(subject, &tiles, map, nations, civilian_units);
        if let Some(major) = MajorNationId::from_nation(master) {
            let pending = &mut nations.majors[&major].economy.pending_actions
                [PendingActionKind::ColonyMonumentMerchantCapacity];
            if !pending.status().has_reached(PendingActionStatus::HANDLED) {
                pending.queue_with_payload(i16::from(subject.get()));
            }
        }
        add_treaty_event(
            InterNationNewsKind::NationJoinedEmpire,
            master,
            subject,
            pending_state,
        );
    }

    if let (Some(_), Some(master_major)) = (
        MajorNationId::from_nation(subject),
        MajorNationId::from_nation(master),
    ) {
        let pending = &mut nations.majors[&master_major].economy.pending_actions
            [PendingActionKind::AnnexedGreatPowerCapitalExpansion];
        if !pending.status().has_reached(PendingActionStatus::HANDLED) {
            pending.queue_with_payload(i16::from(subject.get()));
        }
    }
}

pub(super) fn reset_master_diplomacy_for_colony(
    master: NationId,
    colony: NationId,
    turn: &TurnState,
    map: &mut MapMgr,
    provinces: &Provinces,
    ocean: &Ocean,
    rng: &mut RngState,
    diplomacy: &mut DiplomacyState,
    nations: &mut Nations,
    military_units: &mut MilitaryUnitsMut,
    civilian_units: &mut CivilianUnits,
    pending: &mut PendingWorkState,
) {
    set_one_trade(master, colony, TradePolicyScore::NEUTRAL, nations);
    if let Some(major) = MajorNationId::from_nation(master) {
        let _ = set_diplomacy_grant(major, colony, None, nations);
    }
    let enemies: Vec<_> = NationId::all()
        .filter(|&other| at_war(master, other, diplomacy))
        .collect();
    for enemy in enemies {
        declare_war_for_colonies(
            master,
            enemy,
            turn,
            map,
            provinces,
            ocean,
            rng,
            diplomacy,
            nations,
            military_units,
            civilian_units,
            pending,
        );
    }
}

pub(super) fn declare_war_for_colonies(
    master: NationId,
    enemy: NationId,
    turn: &TurnState,
    map: &mut MapMgr,
    provinces: &Provinces,
    ocean: &Ocean,
    rng: &mut RngState,
    diplomacy: &mut DiplomacyState,
    nations: &mut Nations,
    military_units: &mut MilitaryUnitsMut,
    civilian_units: &mut CivilianUnits,
    pending: &mut PendingWorkState,
) {
    for minor in MinorNationId::all().map(MinorNationId::nation) {
        if !nations
            .common(minor)
            .is_some_and(|common| common.status() == CountryStatus::ColonyOf(master))
            || at_war(minor, enemy, diplomacy)
        {
            continue;
        }
        set_nation_pair_relationship(
            minor,
            enemy,
            DiplomaticRelationship::War,
            false,
            turn,
            diplomacy,
            nations,
            pending,
        );
        if let Some(target) = MajorNationId::from_nation(enemy)
            && event_eligible(enemy, nations)
            && is_auto(target, nations)
        {
            add_diplomacy_notice(
                target,
                minor,
                DiplomacyPolicy::DeclareWar.retail(),
                turn,
                map,
                provinces,
                ocean,
                rng,
                diplomacy,
                nations,
                military_units,
                civilian_units,
                pending,
            );
        }
        kill_enemy_civilians(
            minor,
            &colony_tiles(minor, provinces, nations),
            map,
            diplomacy,
            nations,
            civilian_units,
        );
    }
}

pub(super) fn set_boycott_policies_to_match(
    colony: NationId,
    master: NationId,
    diplomacy: &DiplomacyState,
    nations: &mut Nations,
) {
    for other in NationId::all() {
        let war = at_war(master, other, diplomacy);
        let flagged = MajorNationId::from_nation(master)
            .is_some_and(|major| nations.majors[&major].economy.colony_boycott_flags[other] != 0);
        let policy = if !war && (other == colony || !flagged) {
            TradePolicyScore::NEUTRAL
        } else {
            TradePolicyScore::BOYCOTT
        };
        set_one_trade(colony, other, policy, nations);
    }
}

fn colony_tiles(colony: NationId, provinces: &Provinces, nations: &Nations) -> IndexSet<TileId> {
    nations
        .common(colony)
        .into_iter()
        .flat_map(|common| common.owned_regions())
        .flat_map(|&province| provinces.province(province).linked_tiles.iter().copied())
        .collect()
}

fn kill_enemy_civilians(
    colony: NationId,
    tiles: &IndexSet<TileId>,
    map: &MapMgr,
    diplomacy: &DiplomacyState,
    nations: &Nations,
    civilian_units: &mut CivilianUnits,
) {
    let owner = owner_slot(colony, nations);
    let enemies = MajorNationTable::from_fn(|major| {
        let other = major.nation();
        other != owner && nation_is_present(other, nations) && at_war(owner, other, diplomacy)
    });
    remove_civilians_where(
        |unit, _| {
            MajorNationId::from_nation(unit.owner_nation).is_some_and(|major| enemies[major])
                && unit
                    .location
                    .tile()
                    .is_some_and(|tile| tiles.contains(&tile))
        },
        map,
        civilian_units,
    );
}

fn deport_boycotted_civilians(
    colony: NationId,
    tiles: &IndexSet<TileId>,
    map: &MapMgr,
    nations: &Nations,
    civilian_units: &mut CivilianUnits,
) {
    let owner = owner_slot(colony, nations);
    let targets = MajorNationTable::from_fn(|major| {
        let other = major.nation();
        other != owner
            && nation_is_present(other, nations)
            && either_side_boycotts(colony, other, nations)
    });
    // Keep roster order. Each return can change the next civilian's spawn tile.
    let deportees: Vec<_> = civilian_units
        .iter()
        .filter_map(|(&id, unit)| {
            let major = MajorNationId::from_nation(unit.owner_nation)?;
            (targets[major] && tiles.contains(&unit.location.tile()?)).then_some((id, major))
        })
        .collect();
    for (id, major) in deportees {
        let destination = nations.majors[&major]
            .common
            .home_tile
            .and_then(|home| find_reachable_recruit_spawn_tile(home, false, map, civilian_units));
        if let Some(destination) = destination {
            move_civilian_to(id, destination, civilian_units);
        } else {
            remove_civilian_unit(id, civilian_units);
        }
    }
}

fn remove_boycotted_companies(
    colony: NationId,
    tiles: &IndexSet<TileId>,
    turn: &TurnState,
    map: &mut MapMgr,
    provinces: &Provinces,
    ocean: &Ocean,
    rng: &mut RngState,
    diplomacy: &mut DiplomacyState,
    nations: &mut Nations,
    military_units: &mut MilitaryUnitsMut,
    civilian_units: &mut CivilianUnits,
    pending: &mut PendingWorkState,
) {
    let Some(common) = nations.common(colony) else {
        return;
    };
    let mut notify = MajorNationTable::<bool>::default();
    for &tile in tiles {
        let Some(owner) = map[tile].secondary_owner_nation else {
            continue;
        };
        if common.trade_policy_by_nation[owner.nation()] == TradePolicyScore::BOYCOTT {
            notify[owner] = true;
            map[tile].secondary_owner_nation = None;
        }
    }
    for major in MajorNationId::all().filter(|&major| notify[major]) {
        add_diplomacy_notice(
            major,
            colony,
            0x137,
            turn,
            map,
            provinces,
            ocean,
            rng,
            diplomacy,
            nations,
            military_units,
            civilian_units,
            pending,
        );
        add_treaty_event(
            InterNationNewsKind::MinorTerritoryRelationshipAffected,
            major.nation(),
            colony,
            pending,
        );
    }
}

fn either_side_boycotts(source: NationId, target: NationId, nations: &Nations) -> bool {
    nations
        .common(source)
        .is_some_and(|common| common.trade_policy_by_nation[target] == TradePolicyScore::BOYCOTT)
        || nations.common(target).is_some_and(|common| {
            common.trade_policy_by_nation[source] == TradePolicyScore::BOYCOTT
        })
}
