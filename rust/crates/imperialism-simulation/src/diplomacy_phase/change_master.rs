use super::*;
use crate::civilians::{civilian_roster, dismiss_civilian, move_civilian_to};
use crate::diplomacy_phase::relationships::{reset_mission_row, set_relationships_to_match};
use crate::recruitment::find_reachable_recruit_spawn_tile;
use crate::trade::set_diplomacy_grant;
use imperialism_model::{
    AutoGreatPowerState, ColonyBoycotts, Consortium, CountryStatus, Credit, DiplomacyPolicy,
    DiplomacyState, DiplomaticMissionLevel, DiplomaticRelationship, ForeignPolicies, Holdings,
    HomeTile, InterNationNewsKind, MajorNationId, MajorNationTable, MapMgr, MinorNationId,
    NationEntities, NationId, PendingActionKind, PendingActionStatus, PendingActions,
    PendingWorkState, Rivals, StandingCivilians, TileId, TradePolicies, TradePolicyScore, Treasury,
    TurnState, at_war,
};
use indexmap::IndexSet;

pub(super) fn change_master(subject: NationId, master: NationId, world: &mut World) {
    world.access(
        |turn: Res<TurnState>,
         mut diplomacy: ResMut<DiplomacyState>,
         mut pending_state: ResMut<PendingWorkState>,
         nations: Res<NationEntities>,
         mut statuses: Query<&mut CountryStatus>,
         mut trade_policies: Query<&mut TradePolicies>,
         mut rivals: Query<&mut Rivals>,
         consortiums: Query<&Consortium>| {
            set_nation_pair_relationship(
                subject,
                master,
                DiplomaticRelationship::JoinedEmpire,
                true,
                &turn,
                &mut diplomacy,
                &nations,
                &statuses.as_readonly(),
                &mut trade_policies,
                &mut rivals,
                &consortiums,
                &mut pending_state,
            );
            *nations.write(subject, &mut statuses) = CountryStatus::ColonyOf(master);
            set_one_trade(
                subject,
                master,
                TradePolicyScore::NEUTRAL,
                &nations,
                &mut trade_policies,
            );
            for other in NationId::all() {
                if !event_eligible(other, &nations, &statuses.as_readonly())
                    || other == subject
                    || other == master
                {
                    continue;
                }
                let policy = nations
                    .get(other, &trade_policies)
                    .map(|common| common.0[master])
                    .unwrap_or(TradePolicyScore::NEUTRAL);
                set_one_trade(other, subject, policy, &nations, &mut trade_policies);
            }
            reset_mission_row(subject, &mut diplomacy);
            if matches!(
                status_of(subject, &nations, &statuses.as_readonly()),
                CountryStatus::ColonyOf(_)
            ) {
                set_mission_level(
                    subject,
                    master,
                    DiplomaticMissionLevel::Embassy,
                    &mut diplomacy,
                );
            }
        },
    );

    if MajorNationId::from_nation(subject).is_none() {
        reset_master_diplomacy_for_colony(master, subject, world);
        world.access(
            |mut diplomacy: ResMut<DiplomacyState>,
             mut units: Armies,
             nations: Res<NationEntities>,
             mut trade_policies: Query<&mut TradePolicies>,
             boycotts: Query<&ColonyBoycotts>| {
                for (_, mut owner, ..) in &mut units {
                    if owner.0 == subject {
                        owner.0 = master;
                    }
                }
                set_boycott_policies_to_match(
                    subject,
                    master,
                    &diplomacy,
                    &nations,
                    &mut trade_policies,
                    &boycotts,
                );
                set_relationships_to_match(subject, master, &mut diplomacy);
            },
        );
        let tiles = world.access(
            |map: Res<MapMgr>, nations: Res<NationEntities>, holdings: Query<&Holdings>| {
                colony_tiles(subject, &map, &nations, &holdings)
            },
        );
        world.access(
            |diplomacy: Res<DiplomacyState>,
             mut civilians: CivilianPlaces,
             mut commands: Commands,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>| {
                kill_enemy_civilians(
                    subject,
                    &tiles,
                    &diplomacy,
                    &nations,
                    &statuses,
                    &mut civilians,
                    &mut commands,
                );
            },
        );
        remove_boycotted_companies(subject, &tiles, world);
        world.access(
            |map: Res<MapMgr>,
             mut civilians: CivilianPlaces,
             mut commands: Commands,
             mut pending_state: ResMut<PendingWorkState>,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>,
             homes: Query<&HomeTile>,
             trade_policies: Query<&TradePolicies>,
             mut pending_actions: Query<&mut PendingActions>| {
                deport_boycotted_civilians(
                    subject,
                    &tiles,
                    &map,
                    &nations,
                    &statuses,
                    &homes,
                    &trade_policies,
                    &mut civilians,
                    &mut commands,
                );
                if let Some(major) = MajorNationId::from_nation(master) {
                    let pending = &mut nations.write(major, &mut pending_actions).into_inner().0
                        [PendingActionKind::ColonyMonumentMerchantCapacity];
                    if !pending.status().has_reached(PendingActionStatus::HANDLED) {
                        pending.queue_with_payload(i16::from(subject.get()));
                    }
                }
                add_treaty_event(
                    InterNationNewsKind::NationJoinedEmpire,
                    master,
                    subject,
                    &mut pending_state,
                );
            },
        );
    }

    world.access(
        |nations: Res<NationEntities>, mut pending_actions: Query<&mut PendingActions>| {
            if let (Some(_), Some(master_major)) = (
                MajorNationId::from_nation(subject),
                MajorNationId::from_nation(master),
            ) {
                let pending = &mut nations
                    .write(master_major, &mut pending_actions)
                    .into_inner()
                    .0[PendingActionKind::AnnexedGreatPowerCapitalExpansion];
                if !pending.status().has_reached(PendingActionStatus::HANDLED) {
                    pending.queue_with_payload(i16::from(subject.get()));
                }
            }
        },
    );
}

pub(super) fn reset_master_diplomacy_for_colony(
    master: NationId,
    colony: NationId,
    world: &mut World,
) {
    world.access(
        |nations: Res<NationEntities>,
         mut treasuries: Query<&mut Treasury>,
         mut trade_policies: Query<&mut TradePolicies>,
         mut foreign_policies: Query<&mut ForeignPolicies>,
         credits: Query<&Credit>| {
            set_one_trade(
                master,
                colony,
                TradePolicyScore::NEUTRAL,
                &nations,
                &mut trade_policies,
            );
            if let Some(major) = MajorNationId::from_nation(master) {
                let _ = set_diplomacy_grant(
                    major,
                    colony,
                    None,
                    &nations,
                    &mut treasuries,
                    &mut foreign_policies,
                    &credits,
                );
            }
        },
    );
    let enemies: Vec<_> = NationId::all()
        .filter(|&other| at_war(master, other, world.resource()))
        .collect();
    for enemy in enemies {
        declare_war_for_colonies(master, enemy, world);
    }
}

pub(super) fn declare_war_for_colonies(master: NationId, enemy: NationId, world: &mut World) {
    for minor in MinorNationId::all().map(MinorNationId::nation) {
        if world.access(
            |diplomacy: Res<DiplomacyState>,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>| {
                !nations
                    .get(minor, &statuses)
                    .is_some_and(|common| *common == CountryStatus::ColonyOf(master))
                    || at_war(minor, enemy, &diplomacy)
            },
        ) {
            continue;
        }
        world.access(
            |turn: Res<TurnState>,
             mut diplomacy: ResMut<DiplomacyState>,
             mut pending: ResMut<PendingWorkState>,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>,
             mut trade_policies: Query<&mut TradePolicies>,
             mut rivals: Query<&mut Rivals>,
             consortiums: Query<&Consortium>| {
                set_nation_pair_relationship(
                    minor,
                    enemy,
                    DiplomaticRelationship::War,
                    false,
                    &turn,
                    &mut diplomacy,
                    &nations,
                    &statuses,
                    &mut trade_policies,
                    &mut rivals,
                    &consortiums,
                    &mut pending,
                );
            },
        );
        if let Some(target) = MajorNationId::from_nation(enemy)
            && world.access(
                |nations: Res<NationEntities>, statuses: Query<&CountryStatus>| {
                    event_eligible(enemy, &nations, &statuses)
                },
            )
            && world.access(
                |nations: Res<NationEntities>, autos: Query<&AutoGreatPowerState>| {
                    is_auto(target, &nations, &autos)
                },
            )
        {
            add_diplomacy_notice(target, minor, DiplomacyPolicy::DeclareWar.retail(), world);
        }
        world.access(
            |map: Res<MapMgr>,
             diplomacy: Res<DiplomacyState>,
             mut civilians: CivilianPlaces,
             mut commands: Commands,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>,
             holdings: Query<&Holdings>| {
                kill_enemy_civilians(
                    minor,
                    &colony_tiles(minor, &map, &nations, &holdings),
                    &diplomacy,
                    &nations,
                    &statuses,
                    &mut civilians,
                    &mut commands,
                );
            },
        );
    }
}

pub(super) fn set_boycott_policies_to_match(
    colony: NationId,
    master: NationId,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    trade_policies: &mut Query<&mut TradePolicies>,
    boycotts: &Query<&ColonyBoycotts>,
) {
    for other in NationId::all() {
        let war = at_war(master, other, diplomacy);
        let flagged = MajorNationId::from_nation(master)
            .is_some_and(|major| nations.read(major, boycotts).0[other] != 0);
        let policy = if !war && (other == colony || !flagged) {
            TradePolicyScore::NEUTRAL
        } else {
            TradePolicyScore::BOYCOTT
        };
        set_one_trade(colony, other, policy, nations, trade_policies);
    }
}

fn colony_tiles(
    colony: NationId,
    map: &MapMgr,
    nations: &NationEntities,
    holdings: &Query<&Holdings>,
) -> IndexSet<TileId> {
    nations
        .get(colony, holdings)
        .into_iter()
        .flat_map(|holdings| &holdings.0)
        .flat_map(|&province| map.provinces[province].linked_tiles.iter().copied())
        .collect()
}

/// The civilians of great powers on some tiles, in cycle order.
fn civilians_in(
    tiles: &IndexSet<TileId>,
    civilians: &StandingCivilians,
) -> Vec<(Entity, MajorNationId)> {
    civilian_roster(civilians)
        .into_iter()
        .filter_map(|civilian| {
            let (_, _, owner, location, _) = civilians.get(civilian).ok()?;
            let owner = MajorNationId::from_nation(owner.0)?;
            tiles
                .contains(&location.tile()?)
                .then_some((civilian, owner))
        })
        .collect()
}

fn kill_enemy_civilians(
    colony: NationId,
    tiles: &IndexSet<TileId>,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    civilians: &mut CivilianPlaces,
    commands: &mut Commands,
) {
    let owner = owner_slot(colony, nations, statuses);
    let enemies = MajorNationTable::from_fn(|major| {
        let other = major.nation();
        other != owner && nation_is_present(other, nations) && at_war(owner, other, diplomacy)
    });
    for (civilian, owner) in civilians_in(tiles, &civilians.as_readonly()) {
        if enemies[owner] {
            dismiss_civilian(civilian, civilians, commands);
        }
    }
}

fn deport_boycotted_civilians(
    colony: NationId,
    tiles: &IndexSet<TileId>,
    map: &MapMgr,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    homes: &Query<&HomeTile>,
    trade_policies: &Query<&TradePolicies>,
    civilians: &mut CivilianPlaces,
    commands: &mut Commands,
) {
    let owner = owner_slot(colony, nations, statuses);
    let targets = MajorNationTable::from_fn(|major| {
        let other = major.nation();
        other != owner
            && nation_is_present(other, nations)
            && either_side_boycotts(colony, other, nations, trade_policies)
    });
    // Each return can change the next civilian's spawn tile.
    for (civilian, major) in civilians_in(tiles, &civilians.as_readonly()) {
        if !targets[major] {
            continue;
        }
        let destination = nations.read(major, homes).0.and_then(|home| {
            find_reachable_recruit_spawn_tile(home, false, map, &civilians.as_readonly())
        });
        if let Some(destination) = destination {
            move_civilian_to(civilian, destination, civilians);
        } else {
            dismiss_civilian(civilian, civilians, commands);
        }
    }
}

fn remove_boycotted_companies(colony: NationId, tiles: &IndexSet<TileId>, world: &mut World) {
    let notify = world.access(
        |mut map: ResMut<MapMgr>,
         nations: Res<NationEntities>,
         trade_policies: Query<&TradePolicies>| {
            let mut notify = MajorNationTable::<bool>::default();
            let Some(policies) = nations.get(colony, &trade_policies) else {
                return notify;
            };
            for &tile in tiles {
                let Some(owner) = map[tile].secondary_owner_nation else {
                    continue;
                };
                if policies.0[owner.nation()] == TradePolicyScore::BOYCOTT {
                    notify[owner] = true;
                    map[tile].secondary_owner_nation = None;
                }
            }
            notify
        },
    );
    for major in MajorNationId::all().filter(|&major| notify[major]) {
        add_diplomacy_notice(major, colony, 0x137, world);
        add_treaty_event(
            InterNationNewsKind::MinorTerritoryRelationshipAffected,
            major.nation(),
            colony,
            &mut world.resource_mut::<PendingWorkState>(),
        );
    }
}

fn either_side_boycotts(
    source: NationId,
    target: NationId,
    nations: &NationEntities,
    trade_policies: &Query<&TradePolicies>,
) -> bool {
    nations
        .get(source, trade_policies)
        .is_some_and(|common| common.0[target] == TradePolicyScore::BOYCOTT)
        || nations
            .get(target, trade_policies)
            .is_some_and(|common| common.0[source] == TradePolicyScore::BOYCOTT)
}
