use crate::CivilianCycle;
use crate::advisory_missions::defend_acquired_province;
use crate::army::ArmyLosses;
use crate::recruitment::find_reachable_recruit_spawn_tile;
use bevy_app::App;
use bevy_ecs::prelude::*;
use imperialism_model::*;

/// Units between provinces.
type DetachedUnit = (With<MilitaryUnitId>, Without<StationedIn>);

pub(crate) fn register(app: &mut App) {
    app.add_observer(transfer_province)
        .add_observer(great_power_loses_province)
        .add_observer(minor_loses_province)
        .add_observer(add_province.pipe(defend_acquired_province));
}

#[derive(Event)]
pub struct ChangeProvinceOwner {
    pub province: ProvinceId,
    pub new_owner: NationId,
}

#[derive(Event)]
struct GreatPowerLostProvince {
    nation: MajorNationId,
    province: ProvinceId,
}

#[derive(Event)]
struct MinorLostProvince {
    nation: NationId,
    province: ProvinceId,
    new_owner: NationId,
}

#[derive(Event)]
struct AddProvince {
    nation: NationId,
    province: ProvinceId,
}

/// TMapMgr::ChangeProvinceOwner dispatches LoseProvince before AddProvince,
/// even when a scenario assigns the province back to its current owner.
fn transfer_province(
    change: On<ChangeProvinceOwner>,
    mut map: ResMut<MapMgr>,
    provinces: Res<ProvinceEntities>,
    owners: Query<&ProvinceOwner>,
    nations: Res<NationEntities>,
    towns: Query<&Towns>,
    mut markers: Query<(&TownTile, &mut TownState)>,
    mut commands: Commands,
) {
    let ChangeProvinceOwner {
        province,
        new_owner,
    } = *change;
    let country = nations[new_owner];
    let old_owner = owners
        .get(provinces[province])
        .unwrap()
        .0
        .expect("a province has an owner");

    // SetOwner moves town markers to the tail in linked tile order. A tile
    // can belong to a different power than the province as a whole.
    for index in 0..map.provinces[province].linked_tiles.len() {
        let tile = map.provinces[province].linked_tiles[index];
        let Some(old) = map
            .set_owner(tile, new_owner)
            .and_then(MajorNationId::from_nation)
        else {
            continue;
        };
        let Some(towns) = nations
            .nation(old)
            .and_then(|entity| towns.get(entity).ok())
        else {
            continue;
        };
        for town in towns.iter() {
            let (place, mut state) = markers.get_mut(town).expect("towns stand on a tile");
            if place.0 == tile {
                assert!(
                    MajorNationId::from_nation(new_owner).is_some(),
                    "towns require a great power"
                );
                state.owner_nation = new_owner;
                commands.entity(town).insert(TownOf(country));
                break;
            }
        }
    }
    commands
        .entity(provinces[province])
        .insert(ProvinceOwner(Some(new_owner)));
    if let Some(nation) = MajorNationId::from_nation(old_owner) {
        commands.trigger(GreatPowerLostProvince { nation, province });
    } else {
        commands.trigger(MinorLostProvince {
            nation: old_owner,
            province,
            new_owner,
        });
    }
    commands.trigger(AddProvince {
        nation: new_owner,
        province,
    });
}

fn great_power_loses_province(
    loss: On<GreatPowerLostProvince>,
    nations: Res<NationEntities>,
    mut powers: Query<(&mut Holdings, Option<&mut AutoGreatPowerState>)>,
    roster: Res<MissionRoster>,
    objectives: Query<&MissionObjective>,
    map: Res<MapMgr>,
    mut civilians: CivilianCycle,
    units: Query<(Entity, &Owner), DetachedUnit>,
    mut commands: Commands,
) {
    let GreatPowerLostProvince { nation, province } = *loss;
    let (mut holdings, auto) = powers.get_mut(nations[nation]).unwrap();
    if let Some(mut auto) = auto {
        if let Some(&defense) = roster.queues[nation.nation()].iter().find(|&&mission| {
            objectives.get(mission).ok() == Some(&MissionObjective::DefendProvince(province))
        }) {
            commands.entity(defense).despawn();
        }
        auto.province_targets[province] = AiTargetState::Unmarked;
    }
    holdings.lose(province);
    for civilian in civilians.roster(|owner, tile| {
        owner == nation.nation() && tile.is_some_and(|tile| map[tile].province == Some(province))
    }) {
        civilians.dismiss(civilian, &mut commands);
    }
    // KillUnitsIn frees detached units. Troops still stationed in the lost
    // province survive until eliminated in combat.
    let detached: Vec<_> = units
        .iter()
        .filter(|(_, owner)| owner.0 == nation.nation())
        .map(|(unit, _)| unit)
        .collect();
    commands.trigger(ArmyLosses::disband(detached));
}

/// TGreatPower::AddProvince checks the reward after appending the holding.
fn add_province(
    addition: On<AddProvince>,
    nations: Res<NationEntities>,
    mut countries: Query<(&mut Holdings, Option<&mut PendingActions>)>,
) -> (NationId, ProvinceId) {
    use PendingActionKind::{ConqueredCapitalArmoryUpgrade, ConquestMonumentArmory};
    let AddProvince { nation, province } = *addition;
    let (mut owned, pending) = countries.get_mut(nations[nation]).unwrap();
    owned.add(province);
    if owned.0.len() >= 9
        && let Some(mut pending) = pending
        && pending.0[ConqueredCapitalArmoryUpgrade]
            .status()
            .has_reached(PendingActionStatus::HANDLED)
        && !pending.0[ConquestMonumentArmory]
            .status()
            .has_reached(PendingActionStatus::HANDLED)
    {
        pending.0[ConquestMonumentArmory].queue();
    }
    (nation, province)
}

fn minor_loses_province(
    loss: On<MinorLostProvince>,
    mut map: ResMut<MapMgr>,
    diplomacy: Res<DiplomacyState>,
    nations: Res<NationEntities>,
    mut holdings: Query<&mut Holdings>,
    homes: Query<&HomeTile>,
    mut civilians: CivilianCycle,
    mut commands: Commands,
) {
    let MinorLostProvince {
        nation,
        province,
        new_owner,
    } = *loss;
    holdings.get_mut(nations[nation]).unwrap().lose(province);
    let linked_tiles = map.provinces[province].linked_tiles.clone();
    for &tile in &linked_tiles {
        map[tile].secondary_owner_nation = None;
    }

    let roster = civilians
        .roster(|owner, _| owner != new_owner && MajorNationId::from_nation(owner).is_some());
    // KillEnemyCiviliansIn sends developers home and frees other enemy
    // civilians. DeportCiviliansIn then displaces the remaining foreign majors.
    for &tile in &linked_tiles {
        for &civilian in &roster {
            let worker = civilians.units.get(civilian).expect("listed just now");
            let nation = worker.owner.0;
            if worker.location.tile() != Some(tile)
                || diplomacy.relationships[new_owner][nation] != DiplomaticRelationship::War
            {
                continue;
            }
            if *worker.kind == CivilianUnitKind::Developer {
                let home = homes
                    .get(nations[nation])
                    .unwrap()
                    .0
                    .expect("foreign developer requires its owner's home town");
                civilians.move_to(civilian, home);
            } else {
                civilians.dismiss(civilian, &mut commands);
            }
        }
    }

    for &tile in &linked_tiles {
        for &civilian in &roster {
            let worker = civilians.units.get(civilian).expect("listed just now");
            let nation = worker.owner.0;
            if worker.location.tile() != Some(tile) {
                continue;
            }
            let home = homes
                .get(nations[nation])
                .unwrap()
                .0
                .expect("deported civilian requires its owner's home town");
            if let Some(destination) = find_reachable_recruit_spawn_tile(
                home,
                false,
                &map,
                civilians
                    .units
                    .iter()
                    .map(|worker| (worker.owner.0, worker.location.tile())),
            ) {
                civilians.assign(civilian, destination, CivilianWorkOrder::Idle);
            } else {
                civilians.dismiss(civilian, &mut commands);
            }
        }
    }
}

/// Retail `TMapMgr::AreNationsBorderLinked`.
///
/// The check is deliberately directional and compares the adjacent province's
/// direct owner without folding colonies or protectorates into their masters.
pub fn national_borders(
    map: Res<MapMgr>,
    provinces: Query<(&ProvinceId, &ProvinceOwner)>,
    nations: Query<(&NationId, &Holdings)>,
) -> NationTable<NationTable<bool>> {
    let mut owners = ProvinceTable::default();
    for (&province, owner) in &provinces {
        owners[province] = owner.0;
    }
    let mut borders = NationTable::<NationTable<bool>>::default();
    for (&nation, holdings) in &nations {
        for &province in &holdings.0 {
            for &adjacent in &map.provinces[province].adjacency {
                if let Some(other) = owners[adjacent] {
                    borders[nation][other] = true;
                }
            }
        }
    }
    borders
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::army::raise_unit;
    use crate::civilians::hire_civilian;
    use crate::test_support::{
        civilian_records, game_state, mission_records, nation_records, province_records,
        seed_province, unit_records,
    };
    use crate::{NationAccess, StartGame};
    use bevy_ecs::system::RunSystemOnce;

    fn set_owned(state: &mut GameSnapshot, nation: NationId, provinces: &[u16]) {
        state.nations.common_mut(nation).unwrap().owned_regions.0 =
            provinces.iter().copied().map(ProvinceId::new).collect();
    }

    fn add_minor(state: &mut GameSnapshot, slot: u8, status: CountryStatus, owned: &[u16]) {
        let minor = MinorNationId::new(slot);
        state.nations.minors.insert(
            minor,
            MinorNation {
                common: {
                    let template = &state.nations.majors[&MajorNationId::new(0)].common;
                    NationCommonState::from_parts(
                        template.display_name.0.clone(),
                        status,
                        owned.iter().copied().map(ProvinceId::new).collect(),
                        template.treasury.0,
                        template.home_tile.0,
                        template.trade_policy_by_nation.0.clone(),
                    )
                },
                consortium_members: Consortium([minor; 4]),
                trade: Default::default(),
            },
        );
    }

    #[test]
    fn province_owner_change_updates_map_country_and_town_state_in_retail_order() {
        let mut state = game_state();
        set_owned(&mut state, NationId::new(0), &[5, 2]);
        seed_province(&mut state, 5, 0, &[]);
        seed_province(&mut state, 2, 0, &[]);
        state.map.provinces[ProvinceId::new(2)].former_owner = Some(NationId::new(6));
        set_owned(&mut state, NationId::new(1), &[9]);
        seed_province(&mut state, 9, 1, &[]);
        for tile in [20, 21] {
            state.map[TileId::new(tile)].province = Some(ProvinceId::new(2));
            state.map[TileId::new(tile)].owner_nation =
                Some(TileOwnerTag::from_nation(NationId::new(0)));
            state.map[TileId::new(tile)].flags = TileFlags::from_bits_retain(0x14);
            state.nations.major_mut(MajorNationId::new(0)).towns.insert(
                TileId::new(tile),
                TownState::for_frog_city(NationId::new(0)),
            );
        }
        state.map.provinces[ProvinceId::new(2)].linked_tiles =
            vec![TileId::new(21), TileId::new(20)];
        state.map[TileId::new(22)].province = Some(ProvinceId::new(5));
        state.map[TileId::new(22)].owner_nation = Some(TileOwnerTag::from_nation(NationId::new(0)));

        let old_owner = MajorNationId::new(0);
        let new_owner = MajorNationId::new(1);
        state.nations.major_mut(old_owner).city.phase.phase_counter = 13;
        state.nations.major_mut(new_owner).city.phase.phase_counter = 19;
        let world = &mut state.start();
        world.trigger(ChangeProvinceOwner {
            province: ProvinceId::new(2),
            new_owner: NationId::new(1),
        });
        world.flush();

        assert_eq!(
            world.nation::<Holdings>(MajorNationId::new(0)).0,
            [ProvinceId::new(5)]
        );
        assert_eq!(
            world.nation::<Holdings>(MajorNationId::new(1)).0,
            [ProvinceId::new(9), ProvinceId::new(2)]
        );
        assert_eq!(
            province_records(world)[ProvinceId::new(2)].owner,
            Some(NationId::new(1))
        );
        assert_eq!(
            world.resource::<MapMgr>().provinces[ProvinceId::new(2)].former_owner,
            Some(NationId::new(6))
        );
        for tile in [20, 21] {
            assert_eq!(
                world.resource::<MapMgr>()[TileId::new(tile)].owner_nation,
                Some(TileOwnerTag::from_nation(NationId::new(1)))
            );
        }
        assert_eq!(
            world.resource::<MapMgr>()[TileId::new(22)].owner_nation,
            Some(TileOwnerTag::from_nation(NationId::new(0)))
        );
        assert_eq!(
            world.resource::<MapMgr>()[TileId::new(20)].owner_border_mask,
            0x3d
        );
        let nations = nation_records(world);
        assert_eq!(nations.major(old_owner).city.phase.phase_counter, 13);
        assert_eq!(nations.major(new_owner).city.phase.phase_counter, 19);
        let towns = &nations.major(new_owner).towns;
        let order: Vec<_> = towns.keys().copied().collect();
        assert!(order.ends_with(&[TileId::new(21), TileId::new(20)]));
        for tile in [TileId::new(20), TileId::new(21)] {
            assert!(!nations.major(old_owner).towns.contains_key(&tile));
            assert_eq!(towns[&tile].owner_nation, new_owner.nation());
        }
        world.trigger(ChangeProvinceOwner {
            province: ProvinceId::new(9),
            new_owner: NationId::new(1),
        });
        world.flush();
        assert_eq!(
            world.nation::<Holdings>(MajorNationId::new(1)).0,
            [ProvinceId::new(2), ProvinceId::new(9)]
        );
    }

    #[test]
    fn automatic_great_power_add_queues_the_retail_defense_mission_and_reward() {
        let mut state = game_state();
        set_owned(&mut state, NationId::new(0), &[2]);
        seed_province(&mut state, 2, 0, &[10]);
        state.map.provinces[ProvinceId::new(2)].linked_tiles = vec![TileId::new(20)];
        state.map[TileId::new(20)].province = Some(ProvinceId::new(2));
        state.map[TileId::new(20)].owner_nation = Some(TileOwnerTag::from_nation(NationId::new(0)));

        let destination_regions: Vec<u16> = (10..18).collect();
        set_owned(&mut state, NationId::new(1), &destination_regions);
        for province in destination_regions {
            seed_province(&mut state, province, 1, &[]);
        }
        let destination = &mut state.nations.majors[&MajorNationId::new(1)];
        destination.auto = Some(AutoGreatPowerState::default());
        destination.economy.pending_actions.0[PendingActionKind::ConqueredCapitalArmoryUpgrade] =
            PendingActionState::new(PendingActionStatus::HANDLED, None);
        let world = &mut state.start();
        hire_civilian(
            CivilianUnitId::new(1),
            CivilianUnitRecord::idle(
                NationId::new(0),
                CivilianUnitKind::Miner,
                CivilianLocation::OnMap(TileId::new(20)),
            ),
            world,
        );

        world.trigger(ChangeProvinceOwner {
            province: ProvinceId::new(2),
            new_owner: NationId::new(1),
        });
        world.flush();

        assert!(civilian_records(world).is_empty());
        assert_eq!(
            world.nation::<Holdings>(MajorNationId::new(1)).0,
            [10, 11, 12, 13, 14, 15, 16, 17, 2].map(ProvinceId::new)
        );
        let reward = world.nation::<PendingActions>(MajorNationId::new(1)).0
            [PendingActionKind::ConquestMonumentArmory];
        assert_eq!(reward.status(), PendingActionStatus::QUEUED);
        assert_eq!(reward.payload(), None);
        assert_eq!(
            nation_records(world).majors[&MajorNationId::new(1)]
                .auto
                .as_ref()
                .unwrap()
                .province_targets[ProvinceId::new(2)],
            AiTargetState::MissionQueued
        );
        assert!(matches!(
            mission_records(world).values().collect::<Vec<_>>().as_slice(),
            [MissionRecord {
                nation,
                data: MissionData::DefendProvince { province, .. },
                ..
            }] if *nation == NationId::new(1) && *province == ProvinceId::new(2)
        ));
    }

    #[test]
    fn minor_loss_clears_overlay_and_deports_foreign_civilians() {
        let mut state = game_state();
        add_minor(&mut state, 7, CountryStatus::Independent, &[2]);
        seed_province(&mut state, 2, 7, &[]);
        state.map.provinces[ProvinceId::new(2)].linked_tiles = vec![TileId::new(20)];
        state.map[TileId::new(20)].province = Some(ProvinceId::new(2));
        state.map[TileId::new(20)].owner_nation = Some(TileOwnerTag::from_nation(NationId::new(7)));
        state.map[TileId::new(20)].secondary_owner_nation = Some(MajorNationId::new(2));
        set_owned(&mut state, NationId::new(1), &[]);
        state.map[TileId::new(1)].owner_nation = Some(TileOwnerTag::from_nation(NationId::new(2)));
        let world = &mut state.start();
        hire_civilian(
            CivilianUnitId::new(1),
            CivilianUnitRecord {
                order: CivilianWorkOrder::Sleep,
                ..CivilianUnitRecord::idle(
                    NationId::new(2),
                    CivilianUnitKind::Miner,
                    CivilianLocation::OnMap(TileId::new(20)),
                )
            },
            world,
        );

        world.trigger(ChangeProvinceOwner {
            province: ProvinceId::new(2),
            new_owner: NationId::new(1),
        });
        world.flush();

        assert!(world.nation::<Holdings>(MinorNationId::new(7)).0.is_empty());
        assert_eq!(
            world.resource::<MapMgr>()[TileId::new(20)].secondary_owner_nation,
            None
        );
        assert_eq!(
            civilian_records(world)[&CivilianUnitId::new(1)].location,
            CivilianLocation::OnMap(TileId::new(1))
        );
        assert_eq!(
            civilian_records(world)[&CivilianUnitId::new(1)].order,
            CivilianWorkOrder::Idle
        );
    }

    #[test]
    fn territory_class_comparison_includes_colonies_in_retail_order_only() {
        let mut state = game_state();
        set_owned(&mut state, NationId::new(0), &[9, 2]);
        state.map.provinces[ProvinceId::new(9)].region_class = Some(5);
        state.map.provinces[ProvinceId::new(2)].region_class = Some(3);
        add_minor(
            &mut state,
            7,
            CountryStatus::ColonyOf(NationId::new(0)),
            &[8],
        );
        state.map.provinces[ProvinceId::new(8)].region_class = Some(7);
        add_minor(
            &mut state,
            8,
            CountryStatus::ProtectorateOf(NationId::new(0)),
            &[7],
        );
        state.map.provinces[ProvinceId::new(7)].region_class = Some(11);

        set_owned(&mut state, NationId::new(1), &[1]);
        state.map.provinces[ProvinceId::new(1)].region_class = Some(7);
        set_owned(&mut state, NationId::new(2), &[3]);
        state.map.provinces[ProvinceId::new(3)].region_class = Some(11);
        set_owned(&mut state, NationId::new(3), &[4]);
        state.map.provinces[ProvinceId::new(4)].region_class = Some(3);
        set_owned(&mut state, NationId::new(4), &[5]);
        state.map.provinces[ProvinceId::new(5)].region_class = Some(13);
        add_minor(
            &mut state,
            9,
            CountryStatus::ColonyOf(NationId::new(4)),
            &[6],
        );
        state.map.provinces[ProvinceId::new(6)].region_class = Some(5);

        let world = &mut state.start();
        world.run_system_once(crate::map_frontiers).unwrap();
        let fronts = world.resource::<crate::Frontiers>();
        let shared = [1, 2, 3, 4]
            .map(|other| fronts.share_region_class(NationId::new(0), NationId::new(other)));
        assert_eq!(shared, [true, false, true, true]);
    }

    #[test]
    fn border_link_uses_owned_and_adjacency_order_with_direct_owners() {
        let mut state = game_state();
        set_owned(&mut state, NationId::new(0), &[10, 4]);
        seed_province(&mut state, 10, 0, &[12, 3]);
        seed_province(&mut state, 12, 2, &[]);
        seed_province(&mut state, 3, 1, &[]);
        seed_province(&mut state, 4, 0, &[5, 6]);
        seed_province(&mut state, 5, 3, &[]);
        seed_province(&mut state, 6, 7, &[]);
        add_minor(
            &mut state,
            7,
            CountryStatus::ColonyOf(NationId::new(4)),
            &[],
        );

        let borders = state.start().run_system_once(national_borders).unwrap();
        let neighbors = &borders[NationId::new(0)];
        assert!(neighbors[NationId::new(1)]);
        assert!(neighbors[NationId::new(3)]);
        assert!(!neighbors[NationId::new(4)]);
        assert!(neighbors[NationId::new(7)]);
        assert!(!borders[NationId::new(1)][NationId::new(0)]);
    }

    #[test]
    fn isolated_province_can_only_be_defended_with_an_ocean_context() {
        for coastal in [false, true] {
            let mut state = game_state();
            let nation = MajorNationId::new(1);
            let site = ProvinceId::new(2);
            set_owned(&mut state, NationId::new(0), &[2]);
            seed_province(&mut state, 2, 0, &[]);
            set_owned(&mut state, nation.nation(), &[10]);
            seed_province(&mut state, 10, 1, &[]);
            state.nations.major_mut(nation).auto = Some(AutoGreatPowerState::default());
            if coastal {
                state.ocean.zones.push(ZoneKind::Zone(Zone {
                    display_name: String::new(),
                    status_code: None,
                    target_tile: None,
                    seed_owner: None,
                    active_tile: None,
                    primary_neighbors: Vec::new(),
                    secondary_neighbors: vec![ProvinceId::new(2)],
                }));
            }
            let world = &mut state.start();
            world.trigger(ChangeProvinceOwner {
                province: site,
                new_owner: nation.nation(),
            });
            world.flush();
            let target = world.nation::<AutoGreatPowerState>(nation).province_targets[site];
            if coastal {
                assert_eq!(target, AiTargetState::MissionQueued);
                let missions = mission_records(world);
                assert_eq!(missions.len(), 1);
                let defense = missions.first().unwrap().1;
                assert_eq!(defense.nation, nation.nation());
                assert!(
                    matches!(defense.data, MissionData::DefendProvince { province, .. } if province == site)
                );
            } else {
                assert_eq!(target, AiTargetState::Unmarked);
                assert!(mission_records(world).is_empty());
            }
        }
    }

    #[test]
    fn queued_transfers_retire_the_first_owners_defense_before_the_second_acquisition() {
        let mut state = game_state();
        let site = ProvinceId::new(2);
        let power = MajorNationId::new(1);
        set_owned(&mut state, NationId::new(0), &[2]);
        seed_province(&mut state, 2, 0, &[10]);
        set_owned(&mut state, power.nation(), &[10]);
        seed_province(&mut state, 10, 1, &[]);
        state.nations.major_mut(power).auto = Some(AutoGreatPowerState::default());
        add_minor(&mut state, 7, CountryStatus::Independent, &[]);
        let world = &mut state.start();
        for new_owner in [power.nation(), NationId::new(7)] {
            world.commands().trigger(ChangeProvinceOwner {
                province: site,
                new_owner,
            });
        }
        world.flush();
        assert_eq!(world.nation::<Holdings>(power).0, [ProvinceId::new(10)]);
        assert_eq!(world.nation::<Holdings>(MinorNationId::new(7)).0, [site]);
        assert_eq!(
            world.nation::<AutoGreatPowerState>(power).province_targets[site],
            AiTargetState::Unmarked
        );
        assert!(mission_records(world).is_empty());
    }

    #[test]
    fn lose_province_kills_civilians_and_off_map_units_but_keeps_stationed_military() {
        let mut state = game_state();
        set_owned(&mut state, NationId::new(0), &[5, 2]);
        seed_province(&mut state, 5, 0, &[]);
        seed_province(&mut state, 2, 0, &[]);
        set_owned(&mut state, NationId::new(1), &[9]);
        seed_province(&mut state, 9, 1, &[]);
        state.map.provinces[ProvinceId::new(2)].linked_tiles = vec![TileId::new(20)];
        state.map[TileId::new(20)].province = Some(ProvinceId::new(2));
        state.map[TileId::new(20)].owner_nation = Some(TileOwnerTag::from_nation(NationId::new(0)));
        let world = &mut state.start();
        hire_civilian(
            CivilianUnitId::new(1),
            CivilianUnitRecord::idle(
                NationId::new(0),
                CivilianUnitKind::Miner,
                CivilianLocation::OnMap(TileId::new(20)),
            ),
            world,
        );
        let stationed = MilitaryUnitId::new(1);
        for (id, location) in [
            (stationed, Some(ProvinceId::new(2))),
            (MilitaryUnitId::new(2), None),
        ] {
            raise_unit(
                id,
                MilitaryUnitRecord::spawn(
                    NationId::new(0),
                    MilitaryUnitKind::Minutemen,
                    location,
                    MilitaryOrderCode::Idle,
                ),
                world,
            );
        }

        world.trigger(ChangeProvinceOwner {
            province: ProvinceId::new(2),
            new_owner: NationId::new(1),
        });
        world.flush();

        assert!(civilian_records(world).is_empty());
        assert_eq!(unit_records(world).len(), 1);
        assert!(unit_records(world).contains_key(&stationed));
        assert_eq!(
            unit_records(world)[&stationed].stationed_province,
            Some(ProvinceId::new(2))
        );
    }
}
