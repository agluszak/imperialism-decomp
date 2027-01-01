use crate::advisory_missions::queue_province_defense;
use crate::army::disband;
use crate::civilian_work::order_of;
use crate::civilians::{
    civilian_roster, civilians_of, dismiss_civilian, move_civilian_to, tile_of,
};
use crate::components::Owner;
use crate::missions::remove_mission;
use crate::nations::town_at;
use crate::recruitment::find_reachable_recruit_spawn_tile;
use crate::{
    AiTargetState, ArmyAssignment, AutoGreatPowerState, CivilianPlaces, CivilianWork,
    DiplomacyState, DiplomaticRelationship, Holdings, HomeTile, MajorNationId, MapMgr,
    MilitaryUnitId, MinorNationId, MissionObjective, MissionRoster, NationAccess, NationEntities,
    NationId, ProvinceEntities, ProvinceId, ProvinceOwner, ProvinceOwners, StationedIn, TileId,
    TownOf, TownState, TownTile, Towns, WorldAccess,
};
use bevy_ecs::prelude::{Commands, Entity, Query, Res, ResMut, With, Without, World};
use enum_map::{Enum, EnumMap};
use serde::{Deserialize, Serialize};

const REGION_CLASS_COUNT: usize = 24;

#[derive(
    Clone, Copy, Debug, Default, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ProvinceDevelopmentStage {
    #[default]
    None,
    Village,
    Town,
}

impl ProvinceDevelopmentStage {
    pub const fn from_retail(value: i8) -> Option<Self> {
        match value {
            0 => Some(Self::None),
            1 => Some(Self::Village),
            2 => Some(Self::Town),
            _ => None,
        }
    }

    pub const fn retail(self) -> i8 {
        match self {
            Self::None => 0,
            Self::Village => 1,
            Self::Town => 2,
        }
    }
}

/// Retail province fort levels.
#[derive(
    Clone, Copy, Debug, Default, Deserialize, Enum, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum FortLevel {
    #[default]
    None,
    One,
    Two,
    Three,
}

pub type FortLevelTable<T> = EnumMap<FortLevel, T>;

impl FortLevel {
    pub const fn from_retail(value: i8) -> Option<Self> {
        match value {
            0 => Some(Self::None),
            1 => Some(Self::One),
            2 => Some(Self::Two),
            3 => Some(Self::Three),
            _ => None,
        }
    }

    pub const fn retail(self) -> i8 {
        match self {
            Self::None => 0,
            Self::One => 1,
            Self::Two => 2,
            Self::Three => 3,
        }
    }

    pub const fn next(self) -> Option<Self> {
        match self {
            Self::None => Some(Self::One),
            Self::One => Some(Self::Two),
            Self::Two => Some(Self::Three),
            Self::Three => None,
        }
    }
}

/// A country's current relationship to an imperial master.
#[derive(
    bevy_ecs::component::Component,
    Clone,
    Copy,
    Debug,
    Default,
    Deserialize,
    Eq,
    PartialEq,
    Serialize,
)]
#[serde(tag = "kind", content = "nation", rename_all = "snake_case")]
pub enum CountryStatus {
    #[default]
    Independent,
    ProtectorateOf(NationId),
    ColonyOf(NationId),
}

impl CountryStatus {
    pub(crate) fn is_colony_of(self, nation: NationId) -> bool {
        matches!(self, Self::ColonyOf(master) if master == nation)
    }
}

impl MapMgr {
    /// Index a newly built map in retail tile and direction order. Each edge
    /// keeps the first tile reached in the neighboring province as its anchor.
    /// Saved games already carry their own ordered lists.
    pub fn index_province_neighbors(&mut self, max_neighbors: usize) {
        let geometry = self.geometry();
        for province in ProvinceId::all() {
            let record = &mut self.provinces[province];
            record.adjacency.clear();
            record.adjacency_anchor_tiles.clear();
            for &tile in &record.linked_tiles {
                for neighbor in geometry.neighbors(tile).into_iter().flatten() {
                    let Some(other) = self.tiles[usize::from(neighbor.get())].province else {
                        continue;
                    };
                    if other != province
                        && record.adjacency.len() < max_neighbors
                        && !record.adjacency.contains(&other)
                    {
                        record.adjacency.push(other);
                        record.adjacency_anchor_tiles.push(neighbor);
                    }
                }
            }
        }
    }
}

/// Units between provinces.
type DetachedUnit = (With<MilitaryUnitId>, Without<StationedIn>);

/// Retail `TMapMgr::ChangeProvinceOwner` and its ordered virtual country dispatch.
pub fn change_province_owner(province: ProvinceId, new_owner: NationId, world: &mut World) {
    assert!(
        world.resource::<NationEntities>().contains(new_owner),
        "province owner change requires the new owner to be present"
    );

    let entity = world.resource::<ProvinceEntities>()[province];
    let old_owner = world
        .get::<ProvinceOwner>(entity)
        .and_then(|owner| owner.0)
        .expect("province owner change requires a current owner");
    let linked_tiles = world.resource::<MapMgr>().provinces[province]
        .linked_tiles
        .clone();

    for &tile in &linked_tiles {
        let old_owner = world.resource_mut::<MapMgr>().set_owner(tile, new_owner);
        if let Some(old_owner) = old_owner.and_then(MajorNationId::from_nation) {
            transfer_town(tile, old_owner, new_owner, world);
        }
    }
    world
        .entity_mut(entity)
        .insert(ProvinceOwner(Some(new_owner)));

    if let Some(old_owner) = MajorNationId::from_nation(old_owner) {
        let country = world.resource::<NationEntities>().nation(old_owner);
        let country = country.expect("province owner change requires the old owner to be present");
        if let Some(mut auto) = world.get_mut::<AutoGreatPowerState>(country) {
            auto.province_targets[province] = AiTargetState::Unmarked;
            let defense = world.access(
                |roster: Res<MissionRoster>,
                 missions: Query<(Entity, &Owner, &MissionObjective)>| {
                    missions
                        .iter_many(roster.iter())
                        .flatten()
                        .find(|(_, owner, objective)| {
                            owner.0 == old_owner.nation()
                                && **objective == MissionObjective::DefendProvince(province)
                        })
                        .map(|(mission, ..)| mission)
                },
            );
            if let Some(defense) = defense {
                remove_mission(defense, world);
            }
        }
        // KillUnitsIn first removes the old owner's civilians in this province.
        world.access(
            |map: Res<MapMgr>,
             nations: Res<NationEntities>,
             mut holdings: Query<&mut Holdings>,
             units: Query<(Entity, &Owner), DetachedUnit>,
             mut civilians: CivilianPlaces,
             mut missions: Query<&mut ArmyAssignment>,
             mut commands: Commands| {
                for civilian in civilians_of(old_owner.nation(), &civilians.as_readonly()) {
                    let tile = tile_of(civilian, &civilians.as_readonly());
                    if tile.is_some_and(|tile| map[tile].province == Some(province)) {
                        dismiss_civilian(civilian, &mut civilians, &mut commands);
                    }
                }
                nations.write(old_owner, &mut holdings).lose(province);
                // TGreatPower::LoseProvince frees detached units. Troops still
                // stationed in the lost province survive until eliminated in combat.
                let detached: Vec<_> = units
                    .iter()
                    .filter(|(_, owner)| owner.0 == old_owner.nation())
                    .map(|(unit, _)| unit)
                    .collect();
                disband(&detached, &mut missions, &mut commands);
            },
        );
    } else {
        world.access(
            |mut map_state: ResMut<MapMgr>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<NationEntities>,
             mut holdings: Query<&mut Holdings>,
             homes: Query<&HomeTile>,
             mut civilians: CivilianPlaces,
             mut work: CivilianWork,
             mut commands: Commands| {
                nations.write(old_owner, &mut holdings).lose(province);
                handle_minor_province_loss(
                    &linked_tiles,
                    new_owner,
                    &mut map_state,
                    &diplomacy,
                    &nations,
                    &homes,
                    &mut civilians,
                    &mut work,
                    &mut commands,
                );
            },
        );
    }

    if let Some(new_owner) = MajorNationId::from_nation(new_owner) {
        add_province(new_owner, province, world);
        queue_province_defense(new_owner, province, world);
    } else {
        world.nation_mut::<Holdings>(new_owner).add(province);
    }
}

/// Retail `TGreatPower::AddProvince`.
fn add_province(nation: MajorNationId, province: ProvinceId, world: &mut World) {
    use crate::{PendingActionKind, PendingActionStatus, PendingActions};
    let mut holdings = world.nation_mut::<Holdings>(nation);
    holdings.add(province);
    let count = holdings.0.len();
    let mut pending = world.nation_mut::<PendingActions>(nation);
    let handled = |kind| {
        let status = pending.0[kind].status();
        status.has_reached(PendingActionStatus::HANDLED)
    };
    if count >= 9
        && handled(PendingActionKind::ConqueredCapitalArmoryUpgrade)
        && !handled(PendingActionKind::ConquestMonumentArmory)
    {
        pending.0[PendingActionKind::ConquestMonumentArmory].queue();
    }
}

/// Moves a town marker to the end of the new owner's ordered town list.
fn transfer_town(tile: TileId, old_owner: MajorNationId, new_owner: NationId, world: &mut World) {
    let Some(town) = world.access(
        |nations: Res<NationEntities>, towns: Query<&Towns>, town_tiles: Query<&TownTile>| {
            town_at(tile, old_owner, &nations, &towns, &town_tiles)
        },
    ) else {
        return;
    };
    let new_owner = MajorNationId::from_nation(new_owner)
        .expect("town-bearing tile transfer requires a great-power destination");
    let country = world.resource::<NationEntities>().nation(new_owner);
    let country = country.expect("province owner change requires the new owner to be present");
    let mut town = world.entity_mut(town);
    town.get_mut::<TownState>()
        .expect("a town has its state")
        .owner_nation = new_owner.nation();
    town.insert(TownOf(country));
}

fn handle_minor_province_loss(
    linked_tiles: &[TileId],
    new_owner: NationId,
    map: &mut MapMgr,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    homes: &Query<&HomeTile>,
    civilians: &mut CivilianPlaces,
    work: &mut CivilianWork,
    commands: &mut Commands,
) {
    for &tile in linked_tiles {
        map[tile].secondary_owner_nation = None;
    }

    let roster = civilian_roster(&civilians.as_readonly());
    // `KillEnemyCiviliansIn`: developers at war are sent home; other enemy
    // civilian orders are freed. The remaining foreign majors are then deported.
    for &tile in linked_tiles {
        for &civilian in &roster {
            let (_, _, &Owner(nation), location, _) =
                civilians.get(civilian).expect("listed just now");
            let Some(owner) = MajorNationId::from_nation(nation) else {
                continue;
            };
            if location.tile() != Some(tile)
                || nation == new_owner
                || diplomacy.relationships[new_owner][nation] != DiplomaticRelationship::War
            {
                continue;
            }
            let (kind, _) = work.get_mut(civilian).expect("civilian work");
            if *kind == crate::CivilianUnitKind::Developer {
                let home = nations
                    .read(owner, homes)
                    .0
                    .expect("foreign developer requires its owner's home town");
                move_civilian_to(civilian, home, civilians);
            } else {
                dismiss_civilian(civilian, civilians, commands);
            }
        }
    }

    for &tile in linked_tiles {
        for &civilian in &roster {
            let (_, _, &Owner(nation), location, _) =
                civilians.get(civilian).expect("listed just now");
            let Some(owner) = MajorNationId::from_nation(nation) else {
                continue;
            };
            if location.tile() != Some(tile) || nation == new_owner {
                continue;
            }
            let home = nations
                .read(owner, homes)
                .0
                .expect("deported civilian requires its owner's home town");
            if let Some(destination) =
                find_reachable_recruit_spawn_tile(home, false, map, &civilians.as_readonly())
            {
                *order_of(civilian, work) = crate::CivilianWorkOrder::Idle;
                move_civilian_to(civilian, destination, civilians);
            } else {
                dismiss_civilian(civilian, civilians, commands);
            }
        }
    }
}

/// Changes only retail's encoded country-status field.
///
/// The surrounding diplomacy, army, and province effects belong to the
/// concrete protectorate, colony, or independence operation that invokes it.
pub fn set_country_status(
    nation: NationId,
    status: CountryStatus,
    nations: &NationEntities,
    statuses: &mut Query<&mut CountryStatus>,
) {
    *nations.write(nation, statuses) = status;
}

/// Retail `TMapMgr::DoNationTerritoriesShareRegionClass`.
///
/// Direct holdings are visited in their retained order. Colony holdings are
/// appended by minor-nation slot order; protectorates do not participate.
pub fn do_nation_territories_share_region_class(
    nation_a: NationId,
    nation_b: NationId,
    map: &MapMgr,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    holdings: &Query<&Holdings>,
) -> bool {
    let mut region_class_seen = [false; REGION_CLASS_COUNT];

    mark_owned_region_classes(
        &nations.read(nation_a, holdings).0,
        &mut region_class_seen,
        map,
    );
    for minor in MinorNationId::all() {
        if nations.contains(minor.nation())
            && (*nations.read(minor.nation(), statuses)).is_colony_of(nation_a)
        {
            mark_owned_region_classes(
                &nations.read(minor.nation(), holdings).0,
                &mut region_class_seen,
                map,
            );
        }
    }

    if any_owned_region_class_seen(&nations.read(nation_b, holdings).0, &region_class_seen, map) {
        return true;
    }
    for minor in MinorNationId::all() {
        if nations.contains(minor.nation())
            && (*nations.read(minor.nation(), statuses)).is_colony_of(nation_b)
            && any_owned_region_class_seen(
                &nations.read(minor.nation(), holdings).0,
                &region_class_seen,
                map,
            )
        {
            return true;
        }
    }
    false
}

/// Retail `TMapMgr::AreNationsBorderLinked`.
///
/// The check is deliberately directional and compares the adjacent province's
/// direct owner without folding colonies or protectorates into their masters.
pub fn are_nations_border_linked(
    nation_a: NationId,
    nation_b: NationId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    nations: &NationEntities,
    holdings: &Query<&Holdings>,
) -> bool {
    nations.read(nation_a, holdings).0.iter().any(|&province| {
        map.provinces[province]
            .adjacency
            .iter()
            .any(|&adjacent| provinces.read(adjacent, owners).0 == Some(nation_b))
    })
}

fn mark_owned_region_classes(
    owned_regions: &[ProvinceId],
    region_class_seen: &mut [bool; REGION_CLASS_COUNT],
    map: &MapMgr,
) {
    for &province in owned_regions {
        let region_class = map.provinces[province]
            .region_class
            .expect("owned province has no region class");
        region_class_seen[usize::from(region_class)] = true;
    }
}

fn any_owned_region_class_seen(
    owned_regions: &[ProvinceId],
    region_class_seen: &[bool; REGION_CLASS_COUNT],
    map: &MapMgr,
) -> bool {
    owned_regions.iter().any(|&province| {
        let region_class = map.provinces[province]
            .region_class
            .expect("owned province has no region class");
        region_class_seen[usize::from(region_class)]
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::army::raise_unit;
    use crate::civilians::hire_civilian;
    use crate::test_support::{
        civilian_records, mission_records, nation_records, province_records, unit_records,
    };
    use crate::{
        AutoGreatPowerState, Consortium, GameSnapshot, MinorNation, MissionData, MissionRecord,
        PendingActions, ProvinceLand, ProvinceRecord, ProvinceTable, TileOwnerTag,
    };

    fn do_nation_territories_share_region_class(
        nation_a: NationId,
        nation_b: NationId,
        world: &mut World,
    ) -> bool {
        world.access(
            |map: Res<MapMgr>,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>,
             holdings: Query<&Holdings>| {
                super::do_nation_territories_share_region_class(
                    nation_a, nation_b, &map, &nations, &statuses, &holdings,
                )
            },
        )
    }

    fn set_owned(state: &mut GameSnapshot, nation: NationId, provinces: &[u16]) {
        state.nations.common_mut(nation).unwrap().owned_regions.0 =
            provinces.iter().copied().map(ProvinceId::new).collect();
    }

    fn set_province(
        state: &mut GameSnapshot,
        province: u16,
        owner: Option<u8>,
        adjacency: &[u16],
        region_class: Option<u8>,
    ) {
        state.map.provinces[ProvinceId::new(province)] = ProvinceLand {
            former_owner: owner.map(NationId::new),
            adjacency: adjacency.iter().copied().map(ProvinceId::new).collect(),
            adjacency_anchor_tiles: vec![TileId::new(0); adjacency.len()],
            region_class,
            ..ProvinceLand::default()
        };
        state.provinces[ProvinceId::new(province)] = ProvinceRecord {
            owner: owner.map(NationId::new),
            last_turn_tick: 0,
            ..ProvinceRecord::default()
        };
    }

    fn add_minor(state: &mut GameSnapshot, slot: u8, status: CountryStatus, owned: &[u16]) {
        let minor = MinorNationId::new(slot);
        state.nations.minors.insert(
            minor,
            MinorNation {
                common: {
                    let template = &state.nations.majors[&crate::MajorNationId::new(0)].common;
                    crate::NationCommonState::from_parts(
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
        let mut state = crate::test_support::game_state();
        state.map.provinces = ProvinceTable::default();
        set_owned(&mut state, NationId::new(0), &[5, 2]);
        set_province(&mut state, 5, Some(0), &[], Some(0));
        set_province(&mut state, 2, Some(0), &[], Some(0));
        state.map.provinces[ProvinceId::new(2)].former_owner = Some(NationId::new(6));
        set_owned(&mut state, NationId::new(1), &[9]);
        set_province(&mut state, 9, Some(1), &[], Some(0));
        for tile in [20, 21] {
            state.map[TileId::new(tile)].province = Some(ProvinceId::new(2));
            state.map[TileId::new(tile)].owner_nation =
                Some(TileOwnerTag::from_nation(NationId::new(0)));
        }
        state.map[TileId::new(20)].flags = crate::TileFlags::from_bits_retain(0x14);
        state.nations.majors[&MajorNationId::new(0)].towns.insert(
            TileId::new(20),
            crate::TownState::for_frog_city(NationId::new(0)),
        );
        state.map.provinces[ProvinceId::new(2)].linked_tiles =
            vec![TileId::new(20), TileId::new(21)];
        state.map[TileId::new(22)].province = Some(ProvinceId::new(5));
        state.map[TileId::new(22)].owner_nation = Some(TileOwnerTag::from_nation(NationId::new(0)));

        let world = &mut state.start();
        change_province_owner(ProvinceId::new(2), NationId::new(1), world);

        assert_eq!(
            world.nation::<Holdings>(crate::MajorNationId::new(0)).0,
            [ProvinceId::new(5)]
        );
        assert_eq!(
            world.nation::<Holdings>(crate::MajorNationId::new(1)).0,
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
        assert!(
            !nation_records(world).majors[&MajorNationId::new(0)]
                .towns
                .contains_key(&TileId::new(20))
        );
        let nations = nation_records(world);
        let moved_town = &nations.majors[&MajorNationId::new(1)]
            .towns
            .get(&TileId::new(20))
            .unwrap();
        assert_eq!(moved_town.owner_nation, NationId::new(1));
        change_province_owner(ProvinceId::new(9), NationId::new(1), world);
        assert_eq!(
            world.nation::<Holdings>(crate::MajorNationId::new(1)).0,
            [ProvinceId::new(2), ProvinceId::new(9)]
        );
    }

    #[test]
    fn automatic_great_power_add_queues_the_retail_defense_mission_and_reward() {
        let mut state = crate::test_support::game_state();
        state.map.provinces = ProvinceTable::default();
        set_owned(&mut state, NationId::new(0), &[2]);
        set_province(&mut state, 2, Some(0), &[10], Some(0));
        state.map.provinces[ProvinceId::new(2)].linked_tiles = vec![TileId::new(20)];
        state.map[TileId::new(20)].province = Some(ProvinceId::new(2));
        state.map[TileId::new(20)].owner_nation = Some(TileOwnerTag::from_nation(NationId::new(0)));

        let destination_regions: Vec<u16> = (10..18).collect();
        set_owned(&mut state, NationId::new(1), &destination_regions);
        for province in destination_regions {
            set_province(&mut state, province, Some(1), &[], Some(0));
        }
        let destination = &mut state.nations.majors[&MajorNationId::new(1)];
        destination.auto = Some(AutoGreatPowerState::default());
        destination.economy.pending_actions.0
            [crate::PendingActionKind::ConqueredCapitalArmoryUpgrade] =
            crate::PendingActionState::new(crate::PendingActionStatus::HANDLED, None);
        let world = &mut state.start();
        hire_civilian(
            crate::CivilianUnitId::new(1),
            crate::CivilianUnitRecord::idle(
                NationId::new(0),
                crate::CivilianUnitKind::Miner,
                crate::CivilianLocation::OnMap(TileId::new(20)),
            ),
            world,
        );

        change_province_owner(ProvinceId::new(2), NationId::new(1), world);

        assert!(civilian_records(world).is_empty());
        assert_eq!(
            world.nation::<Holdings>(MajorNationId::new(1)).0,
            [
                ProvinceId::new(10),
                ProvinceId::new(11),
                ProvinceId::new(12),
                ProvinceId::new(13),
                ProvinceId::new(14),
                ProvinceId::new(15),
                ProvinceId::new(16),
                ProvinceId::new(17),
                ProvinceId::new(2),
            ]
        );
        let reward = world.nation::<PendingActions>(MajorNationId::new(1)).0
            [crate::PendingActionKind::ConquestMonumentArmory];
        assert_eq!(reward.status(), crate::PendingActionStatus::QUEUED);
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
        let mut state = crate::test_support::game_state();
        state.map.provinces = ProvinceTable::default();
        add_minor(&mut state, 7, CountryStatus::Independent, &[2]);
        set_province(&mut state, 2, Some(7), &[], Some(0));
        state.map.provinces[ProvinceId::new(2)].linked_tiles = vec![TileId::new(20)];
        state.map[TileId::new(20)].province = Some(ProvinceId::new(2));
        state.map[TileId::new(20)].owner_nation = Some(TileOwnerTag::from_nation(NationId::new(7)));
        state.map[TileId::new(20)].secondary_owner_nation = Some(MajorNationId::new(2));
        set_owned(&mut state, NationId::new(1), &[]);
        state.map[TileId::new(1)].owner_nation = Some(TileOwnerTag::from_nation(NationId::new(2)));
        let world = &mut state.start();
        hire_civilian(
            crate::CivilianUnitId::new(1),
            crate::CivilianUnitRecord {
                order: crate::CivilianWorkOrder::Sleep,
                ..crate::CivilianUnitRecord::idle(
                    NationId::new(2),
                    crate::CivilianUnitKind::Miner,
                    crate::CivilianLocation::OnMap(TileId::new(20)),
                )
            },
            world,
        );

        change_province_owner(ProvinceId::new(2), NationId::new(1), world);

        assert!(world.nation::<Holdings>(MinorNationId::new(7)).0.is_empty());
        assert_eq!(
            world.resource::<MapMgr>()[TileId::new(20)].secondary_owner_nation,
            None
        );
        assert_eq!(
            civilian_records(world)[&crate::CivilianUnitId::new(1)].location,
            crate::CivilianLocation::OnMap(TileId::new(1))
        );
        assert_eq!(
            civilian_records(world)[&crate::CivilianUnitId::new(1)].order,
            crate::CivilianWorkOrder::Idle
        );
    }

    #[test]
    fn territory_class_comparison_includes_colonies_in_retail_order_only() {
        let mut state = crate::test_support::game_state();
        state.map.provinces = ProvinceTable::default();
        set_owned(&mut state, NationId::new(0), &[9, 2]);
        set_province(&mut state, 9, Some(0), &[], Some(5));
        set_province(&mut state, 2, Some(0), &[], Some(3));
        add_minor(
            &mut state,
            7,
            CountryStatus::ColonyOf(NationId::new(0)),
            &[8],
        );
        set_province(&mut state, 8, Some(7), &[], Some(7));
        add_minor(
            &mut state,
            8,
            CountryStatus::ProtectorateOf(NationId::new(0)),
            &[7],
        );
        set_province(&mut state, 7, Some(8), &[], Some(11));

        set_owned(&mut state, NationId::new(1), &[1]);
        set_province(&mut state, 1, Some(1), &[], Some(7));
        set_owned(&mut state, NationId::new(2), &[3]);
        set_province(&mut state, 3, Some(2), &[], Some(11));
        set_owned(&mut state, NationId::new(3), &[4]);
        set_province(&mut state, 4, Some(3), &[], Some(3));
        set_owned(&mut state, NationId::new(4), &[5]);
        set_province(&mut state, 5, Some(4), &[], Some(13));
        add_minor(
            &mut state,
            9,
            CountryStatus::ColonyOf(NationId::new(4)),
            &[6],
        );
        set_province(&mut state, 6, Some(9), &[], Some(5));

        let world = &mut state.start();
        assert!(do_nation_territories_share_region_class(
            NationId::new(0),
            NationId::new(1),
            world
        ));
        assert!(!do_nation_territories_share_region_class(
            NationId::new(0),
            NationId::new(2),
            world
        ));
        assert!(do_nation_territories_share_region_class(
            NationId::new(0),
            NationId::new(3),
            world
        ));
        assert!(do_nation_territories_share_region_class(
            NationId::new(0),
            NationId::new(4),
            world
        ));
    }

    #[test]
    fn border_link_uses_owned_and_adjacency_order_with_direct_owners() {
        let mut state = crate::test_support::game_state();
        state.map.provinces = ProvinceTable::default();
        set_owned(&mut state, NationId::new(0), &[10, 4]);
        set_province(&mut state, 10, Some(0), &[12, 3], Some(0));
        set_province(&mut state, 12, Some(2), &[], Some(0));
        set_province(&mut state, 3, Some(1), &[], Some(0));
        set_province(&mut state, 4, Some(0), &[5, 6], Some(0));
        set_province(&mut state, 5, Some(3), &[], Some(0));
        set_province(&mut state, 6, Some(7), &[], Some(0));
        add_minor(
            &mut state,
            7,
            CountryStatus::ColonyOf(NationId::new(4)),
            &[],
        );

        let world = &mut state.start();
        assert!(world.access(
            |provinces: Res<ProvinceEntities>,
             owners: ProvinceOwners,
             map: Res<MapMgr>,
             nations: Res<NationEntities>,
             holdings: Query<&Holdings>| are_nations_border_linked(
                NationId::new(0),
                NationId::new(1),
                &map,
                &provinces,
                &owners,
                &nations,
                &holdings
            )
        ));
        assert!(world.access(
            |provinces: Res<ProvinceEntities>,
             owners: ProvinceOwners,
             map: Res<MapMgr>,
             nations: Res<NationEntities>,
             holdings: Query<&Holdings>| are_nations_border_linked(
                NationId::new(0),
                NationId::new(3),
                &map,
                &provinces,
                &owners,
                &nations,
                &holdings
            )
        ));
        assert!(!world.access(
            |provinces: Res<ProvinceEntities>,
             owners: ProvinceOwners,
             map: Res<MapMgr>,
             nations: Res<NationEntities>,
             holdings: Query<&Holdings>| are_nations_border_linked(
                NationId::new(0),
                NationId::new(4),
                &map,
                &provinces,
                &owners,
                &nations,
                &holdings
            )
        ));
    }

    #[test]
    fn isolated_province_is_unavailable_without_an_ocean_context() {
        let mut state = crate::test_support::game_state();
        state.map.provinces = ProvinceTable::default();
        set_owned(&mut state, NationId::new(0), &[2]);
        set_province(&mut state, 2, Some(0), &[], Some(0));
        state.map.provinces[ProvinceId::new(2)].linked_tiles = vec![TileId::new(20)];
        state.map[TileId::new(20)].province = Some(ProvinceId::new(2));
        state.map[TileId::new(20)].owner_nation = Some(TileOwnerTag::from_nation(NationId::new(0)));
        set_owned(&mut state, NationId::new(1), &[10]);
        set_province(&mut state, 10, Some(1), &[], Some(0));
        let destination = &mut state.nations.majors[&MajorNationId::new(1)];
        destination.auto = Some(AutoGreatPowerState::default());

        let world = &mut state.start();
        change_province_owner(ProvinceId::new(2), NationId::new(1), world);
        assert_eq!(
            nation_records(world).majors[&MajorNationId::new(1)]
                .auto
                .as_ref()
                .unwrap()
                .province_targets[ProvinceId::new(2)],
            AiTargetState::Unmarked
        );
        assert!(mission_records(world).is_empty());
    }

    #[test]
    fn isolated_province_is_available_when_an_ocean_context_contains_it() {
        let mut state = crate::test_support::game_state();
        state.map.provinces = ProvinceTable::default();
        set_owned(&mut state, NationId::new(0), &[2]);
        set_province(&mut state, 2, Some(0), &[], Some(0));
        state.map.provinces[ProvinceId::new(2)].linked_tiles = vec![TileId::new(20)];
        state.map[TileId::new(20)].province = Some(ProvinceId::new(2));
        state.map[TileId::new(20)].owner_nation = Some(TileOwnerTag::from_nation(NationId::new(0)));
        set_owned(&mut state, NationId::new(1), &[10]);
        set_province(&mut state, 10, Some(1), &[], Some(0));
        let destination = &mut state.nations.majors[&MajorNationId::new(1)];
        destination.auto = Some(AutoGreatPowerState::default());
        state.ocean.zones.push(crate::ZoneKind::Zone(crate::Zone {
            display_name: String::new(),
            status_code: None,
            target_tile: None,
            seed_owner: None,
            active_tile: None,
            primary_neighbors: Vec::new(),
            secondary_neighbors: vec![ProvinceId::new(2)],
        }));

        let world = &mut state.start();
        change_province_owner(ProvinceId::new(2), NationId::new(1), world);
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
    fn lose_province_kills_civilians_and_off_map_units_but_keeps_stationed_military() {
        let mut state = crate::test_support::game_state();
        state.map.provinces = ProvinceTable::default();
        set_owned(&mut state, NationId::new(0), &[5, 2]);
        set_province(&mut state, 5, Some(0), &[], Some(0));
        set_province(&mut state, 2, Some(0), &[], Some(0));
        set_owned(&mut state, NationId::new(1), &[9]);
        set_province(&mut state, 9, Some(1), &[], Some(0));
        state.map.provinces[ProvinceId::new(2)].linked_tiles = vec![TileId::new(20)];
        state.map[TileId::new(20)].province = Some(ProvinceId::new(2));
        state.map[TileId::new(20)].owner_nation = Some(TileOwnerTag::from_nation(NationId::new(0)));
        let world = &mut state.start();
        hire_civilian(
            crate::CivilianUnitId::new(1),
            crate::CivilianUnitRecord::idle(
                NationId::new(0),
                crate::CivilianUnitKind::Miner,
                crate::CivilianLocation::OnMap(TileId::new(20)),
            ),
            world,
        );
        let stationed = crate::MilitaryUnitId::new(1);
        let detached = crate::MilitaryUnitId::new(2);
        raise_unit(
            stationed,
            crate::MilitaryUnitRecord {
                nation: NationId::new(0),
                unit_type: crate::MilitaryUnitKind::Minutemen,
                stationed_province: Some(ProvinceId::new(2)),
                order: crate::MilitaryOrderRecord::default(),
                roster_id: 0,
                registered: true,
                name: String::new(),
                strength: 500,
                era: crate::MilitaryEra::First,
                experience: 0,
                battle_flags: 0,
            },
            world,
        );
        raise_unit(
            detached,
            crate::MilitaryUnitRecord {
                nation: NationId::new(0),
                unit_type: crate::MilitaryUnitKind::Minutemen,
                stationed_province: None,
                order: crate::MilitaryOrderRecord::default(),
                roster_id: 0,
                registered: true,
                name: String::new(),
                strength: 500,
                era: crate::MilitaryEra::First,
                experience: 0,
                battle_flags: 0,
            },
            world,
        );

        change_province_owner(ProvinceId::new(2), NationId::new(1), world);

        assert!(civilian_records(world).is_empty());
        assert_eq!(unit_records(world).len(), 1);
        assert!(unit_records(world).contains_key(&stationed));
        assert_eq!(
            unit_records(world)[&stationed].stationed_province,
            Some(ProvinceId::new(2))
        );
    }
}
