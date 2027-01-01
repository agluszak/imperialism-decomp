use crate::ai_civilian::plan_civilian_orders;
use crate::civilian_phase::{
    apply_town_transport_links, can_build_port_at_tile, collect_land_resources,
    resource_connection_map,
};
use crate::civilians::{civilians_on_tile, dismiss_civilian, move_civilian_to, tile_of};
use crate::military_phase::eligible_great_power;
use crate::ocean::ensure_port_zone_for_tile;
use crate::*;
use bevy_ecs::prelude::*;
use bevy_ecs::schedule::ScheduleConfigs;
use bevy_ecs::system::ScheduleSystem;
use imperialism_model::*;

/// What decides which of the developers on a tile may buy it.
type Developer<'a> = (
    Entity,
    &'a Owner,
    &'a CivilianUnitKind,
    &'a CivilianLocation,
    &'a StackDepth,
    &'a mut CivilianWorkOrder,
);

/// Why a player rail-construction order was not issued.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RailOrderRejection {
    /// The unit is missing, not an engineer, off-map, or already working.
    IneligibleUnit,
    /// The destination fails adjacency, ownership, terrain, existing-rail, or
    /// bounded wrap-edge checks recovered from `DimByEngineering` / tile dispatch.
    InvalidTarget,
    /// The owner cannot cover the destination terrain's rail cost.
    InsufficientFunds,
}

/// Retail `CivilianTileActionCode` (0x004d2960).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CivilianTileAction {
    None,
    Blocked,
    SelectUnit(Entity),
    MoveUnit,
    EngineerSameTile,
    EngineerDirection14,
    EngineerDirection03,
    EngineerDirection25,
    Prospect,
    DevelopResource(CivilianUnitKind),
    ShowOrderReport(Entity),
    PurchaseLand,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CivilianOrderRejection {
    Blocked,
    InsufficientFunds,
    ConstructionRequiresChoice,
    PurchaseLandRequiresConfirmation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EngineerConstructionChoice {
    Fort,
    Depot,
    Port,
}

/// Idle civilian modes assigned by `TCivToolbar::DoEvent`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i32)]
pub enum CivilianIdleOrderMode {
    Sleep = 2,
    Later = 3,
    Done = 4,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EngineerConstructionOption {
    pub choice: EngineerConstructionChoice,
    pub cost: i32,
}

const fn rail_cost(terrain: TerrainKind) -> i32 {
    match terrain {
        TerrainKind::Plains => 100,
        TerrainKind::Forest => 150,
        TerrainKind::Hills => 200,
        TerrainKind::Mountain => 400,
        TerrainKind::Swamp => 300,
        TerrainKind::Water => 0,
        TerrainKind::Desert => 150,
        TerrainKind::Farmland => 100,
    }
}

pub(crate) const fn fort_cost(level: FortLevel) -> i32 {
    match level {
        FortLevel::None => 5_000,
        FortLevel::One => 7_500,
        FortLevel::Two => 10_000,
        FortLevel::Three => 0,
    }
}

/// `TCivMgr::SetActiveCivilianSelection`: move the selected entry to the
/// front of its tile stack without changing the order used to cycle units.
pub fn activate_civilian_selection(civilian: Entity, civilians: &mut CivilianPlaces) {
    if let Some(tile) = tile_of(civilian, &civilians.as_readonly()) {
        move_civilian_to(civilian, tile, civilians);
    }
}

/// Consume feedback only on an automatic cycle. Manual activation leaves
/// the marker intact, as does a cycle while the unit is still working.
pub(crate) fn take_civilian_completion(
    civilian: Entity,
    turn: &TurnState,
    civilians: &mut Query<(&Owner, &CivilianWorkOrder, &mut FinishedWork)>,
) -> Option<CivilianCompletion> {
    let (owner, order, mut finished) = civilians.get_mut(civilian).ok()?;
    if owner.0 != turn.active_nation || *order != CivilianWorkOrder::Idle {
        return None;
    }
    finished.0?;
    finished.0.take()
}

/// Without a selected civilian, TCivMgr uses CanBeOrdered. With a selection
/// a different unit on the clicked tile must actually be idle.
pub fn unselected_civilian_action(
    tile: TileId,
    turn: &TurnState,
    map: &MapMgr,
    civilians: &StandingCivilians,
    work: &CurrentWork,
) -> CivilianTileAction {
    let Some(civilian) = front_civilian_of(turn.active_nation, tile, civilians) else {
        return CivilianTileAction::None;
    };
    if !is_selectable(civilian, work) {
        CivilianTileAction::ShowOrderReport(civilian)
    } else if map[tile].flags.contains(TileFlags::CITY_MARKER) {
        CivilianTileAction::None
    } else {
        CivilianTileAction::SelectUnit(civilian)
    }
}

/// Whether a civilian waits for the player's orders.
pub(crate) fn is_selectable(civilian: Entity, work: &CurrentWork) -> bool {
    work.get(civilian)
        .is_ok_and(|(_, order)| order.is_selectable())
}

/// `TCivMgr::ResolveCivilianTileOrderActionCode` for a selected civilian.
pub fn civilian_tile_action(
    unit: Entity,
    tile: TileId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    forts: &Query<&Fortification>,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    towns: &Query<&Towns>,
    town_tiles: &Query<&TownTile>,
    town_states: &Query<&TownState>,
    civilians: &StandingCivilians,
    work: &CurrentWork,
) -> CivilianTileAction {
    let (Ok((_, _, owner, &location, _)), Ok((&kind, _))) = (civilians.get(unit), work.get(unit))
    else {
        return CivilianTileAction::Blocked;
    };
    let Some(origin) = location.tile() else {
        return CivilianTileAction::Blocked;
    };
    if bounded_seam_tile(map, tile) {
        return CivilianTileAction::Blocked;
    }
    let occupant = front_civilian_of(owner.0, tile, civilians);
    if let Some(clicked) = occupant
        && clicked != unit
    {
        return if matches!(work.get(clicked), Ok((_, CivilianWorkOrder::Idle))) {
            CivilianTileAction::SelectUnit(clicked)
        } else {
            CivilianTileAction::ShowOrderReport(clicked)
        };
    }
    if !is_civilian_target_eligible(
        owner.0,
        kind,
        location,
        tile,
        map,
        provinces,
        forts,
        technology,
        diplomacy,
        nations,
        towns,
        town_tiles,
        town_states,
    ) {
        if let Some(clicked) = occupant {
            return if is_selectable(clicked, work) {
                CivilianTileAction::SelectUnit(clicked)
            } else {
                CivilianTileAction::ShowOrderReport(clicked)
            };
        }
        return if can_assign_civilian_to_tile(
            owner.0, kind, location, tile, map, diplomacy, nations, statuses,
        ) {
            CivilianTileAction::MoveUnit
        } else {
            CivilianTileAction::Blocked
        };
    }
    match kind {
        CivilianUnitKind::Engineer if tile == origin => CivilianTileAction::EngineerSameTile,
        CivilianUnitKind::Engineer => {
            match MapGeometry::new(MapTopology::Bounded).direction_to(origin, tile) {
                Some(HexDirection::East | HexDirection::West) => {
                    CivilianTileAction::EngineerDirection14
                }
                Some(HexDirection::NorthEast | HexDirection::SouthWest) => {
                    CivilianTileAction::EngineerDirection03
                }
                Some(HexDirection::SouthEast | HexDirection::NorthWest) => {
                    CivilianTileAction::EngineerDirection25
                }
                None => CivilianTileAction::Blocked,
            }
        }
        CivilianUnitKind::Prospector => CivilianTileAction::Prospect,
        CivilianUnitKind::Developer => CivilianTileAction::PurchaseLand,
        CivilianUnitKind::Miner
        | CivilianUnitKind::Farmer
        | CivilianUnitKind::Forester
        | CivilianUnitKind::Rancher
        | CivilianUnitKind::Fisherman
        | CivilianUnitKind::Driller => CivilianTileAction::DevelopResource(kind),
    }
}

/// What a civilian in service was told to do.
pub(crate) fn order_of<'a>(
    civilian: Entity,
    work: &'a mut CivilianWork,
) -> Mut<'a, CivilianWorkOrder> {
    let (_, order) = work.get_mut(civilian).expect("civilians have orders");
    order
}

/// Apply a previously classified order before the unit moves off the source tile.
pub(crate) fn apply_civilian_order(
    unit: Entity,
    tile: TileId,
    action: CivilianTileAction,
    map: &mut MapMgr,
    technology: &TechnologyState,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    credits: &Query<&Credit>,
    civilians: &mut CivilianPlaces,
    work: &mut CivilianWork,
    finished: &mut Query<&mut FinishedWork>,
) -> Result<(), CivilianOrderRejection> {
    let refused = CivilianOrderRejection::Blocked;
    let (_, _, &owner, location, _) = civilians.get(unit).map_err(|_| refused)?;
    let source = location.tile().ok_or(refused)?;
    match action {
        CivilianTileAction::Blocked
        | CivilianTileAction::None
        | CivilianTileAction::SelectUnit(_)
        | CivilianTileAction::ShowOrderReport(_) => Err(CivilianOrderRejection::Blocked),
        CivilianTileAction::MoveUnit => {
            *order_of(unit, work) = CivilianWorkOrder::Redeploy { source, turns: 0 };
            move_civilian_to(unit, tile, civilians);
            Ok(())
        }
        CivilianTileAction::EngineerSameTile => {
            Err(CivilianOrderRejection::ConstructionRequiresChoice)
        }
        CivilianTileAction::EngineerDirection14
        | CivilianTileAction::EngineerDirection03
        | CivilianTileAction::EngineerDirection25 => order_rail_construction(
            unit, tile, map, technology, nations, treasuries, credits, civilians, work,
        )
        .map_err(|error| match error {
            RailOrderRejection::InsufficientFunds => CivilianOrderRejection::InsufficientFunds,
            RailOrderRejection::IneligibleUnit | RailOrderRejection::InvalidTarget => {
                CivilianOrderRejection::Blocked
            }
        }),
        CivilianTileAction::Prospect => {
            move_civilian_to(unit, tile, civilians);
            *order_of(unit, work) = CivilianWorkOrder::Prospect { source, turns: 1 };
            Ok(())
        }
        CivilianTileAction::DevelopResource(kind) => {
            let nation = MajorNationId::from_nation(owner.0)
                .expect("civilian orders belong to major nations");
            let extractive = matches!(kind, CivilianUnitKind::Miner | CivilianUnitKind::Driller);
            let class = if extractive {
                map[tile].development.extractive.get()
            } else {
                map[tile].development.surface.get()
            };
            let cost = match class {
                0 => 100,
                1 => 1_000,
                _ => 5_000,
            };

            let available = (nations.read(nation, treasuries).0
                + nations.read(nation, credits).diplomacy_budget_base / 10)
                .max(0);
            if available < cost {
                return Err(CivilianOrderRejection::InsufficientFunds);
            }
            nations.write(nation, treasuries).0 -= cost;
            move_civilian_to(unit, tile, civilians);
            *order_of(unit, work) = CivilianWorkOrder::DevelopResource { source, turns: 3 };
            // Development sets the marker on issue, unlike construction.
            if let Ok(mut finished) = finished.get_mut(unit) {
                finished.0 = Some(CivilianCompletion::Development(kind));
            }
            Ok(())
        }
        CivilianTileAction::PurchaseLand => {
            Err(CivilianOrderRejection::PurchaseLandRequiresConfirmation)
        }
    }
}

/// Retail `TEngineerDialog::BuildCityViewProductionControls` choices for a
/// same-tile engineer click.
pub fn engineer_construction_options(
    unit: Entity,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    forts: &Query<&Fortification>,
    technology: &TechnologyState,
    civilians: &StandingCivilians,
    work: &CurrentWork,
) -> Vec<EngineerConstructionOption> {
    let Some((tile, nation)) = construction_engineer(unit, civilians, work) else {
        return Vec::new();
    };
    let mut options = Vec::new();
    if let Some(province) = map[tile].province
        && map.provinces[province].city_tile == Some(tile)
        && provinces.read(province, forts).0 < technology.fort_level_cap(nation)
    {
        options.push(EngineerConstructionOption {
            choice: EngineerConstructionChoice::Fort,
            cost: fort_cost(provinces.read(province, forts).0),
        });
    }

    let flags = map[tile].flags;
    let depot_allowed = !flags.contains(TileFlags::DEPOT);
    let port_allowed = !flags.contains(TileFlags::PORT);
    let production_allowed = if depot_allowed && port_allowed {
        map.geometry()
            .neighbors(tile)
            .into_iter()
            .flatten()
            .all(|neighbor| {
                !map[neighbor]
                    .flags
                    .intersects(TileFlags::PORT | TileFlags::DEPOT)
            })
    } else {
        true
    };
    if depot_allowed && production_allowed {
        options.push(EngineerConstructionOption {
            choice: EngineerConstructionChoice::Depot,
            cost: 2_000,
        });
    }
    if port_allowed && production_allowed && can_build_port_at_tile(tile, map) {
        options.push(EngineerConstructionOption {
            choice: EngineerConstructionChoice::Port,
            cost: 3_000,
        });
    }
    options
}

/// TEngineerDialog::StuffValues lists the additional output each project
/// would collect outside existing linked towns, in commodity order.
pub fn engineer_construction_previews(
    unit: Entity,
    turn: &TurnState,
    map_state: &MapMgr,
    provinces: &ProvinceEntities,
    forts: &Query<&Fortification>,
    development: &Query<&Development>,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    homes: &Query<&HomeTile>,
    towns: &Query<&Towns>,
    town_tiles: &Query<&TownTile>,
    town_states: &Query<&TownState>,
    civilians: &StandingCivilians,
    work: &CurrentWork,
    patrols: &SeaPatrols,
) -> Vec<(EngineerConstructionOption, ResourceTable<i16>)> {
    let Some((origin, nation)) = construction_engineer(unit, civilians, work) else {
        return Vec::new();
    };
    let owner = Some(TileOwnerTag::from_nation(nation.nation()));
    let connected = resource_connection_map(
        nation,
        turn,
        map_state,
        diplomacy,
        nations,
        towns,
        town_tiles,
        town_states,
        homes,
        patrols,
    );
    let mut depot = ResourceTable::<i16>::default();
    let mut port = ResourceTable::<i16>::default();
    for id in map_state
        .geometry()
        .neighbors(origin)
        .into_iter()
        .flatten()
        .chain([origin])
    {
        if connected
            .as_ref()
            .is_some_and(|map| map[usize::from(id.get())] != 0)
        {
            continue;
        }
        let tile = &map_state[id];
        if tile.gate != 0 && tile.owner_nation == owner {
            // At 0x4d0b3b the two pushed arguments shift ESP by eight
            // bytes. Resource amounts index the table directly.
            collect_land_resources(id, &mut depot, map_state, provinces, development);
        }
        if tile.gate == 0 || (tile.owner_nation == owner && tile.river().is_some()) {
            port[ResourceKind::Fish] += 1;
        }
    }
    engineer_construction_options(
        unit, map_state, provinces, forts, technology, civilians, work,
    )
    .into_iter()
    .map(|option| {
        let yields = match option.choice {
            EngineerConstructionChoice::Fort => ResourceTable::default(),
            EngineerConstructionChoice::Depot => depot,
            EngineerConstructionChoice::Port => port,
        };
        (option, yields)
    })
    .collect()
}

/// Executes one choice returned by [`engineer_construction_options`].
pub fn queue_engineer_construction(
    unit: Entity,
    choice: EngineerConstructionChoice,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    forts: &Query<&Fortification>,
    technology: &TechnologyState,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    credits: &Query<&Credit>,
    civilians: &StandingCivilians,
    work: &mut CivilianWork,
) -> Result<(), CivilianOrderRejection> {
    let (source, nation) = construction_engineer(unit, civilians, &work.as_readonly())
        .ok_or(CivilianOrderRejection::Blocked)?;
    let option = engineer_construction_options(
        unit,
        map,
        provinces,
        forts,
        technology,
        civilians,
        &work.as_readonly(),
    )
    .into_iter()
    .find(|option| option.choice == choice)
    .ok_or(CivilianOrderRejection::Blocked)?;
    if civilian_construction_available_cash(nation, nations, &treasuries.as_readonly(), credits)
        < option.cost
    {
        return Err(CivilianOrderRejection::InsufficientFunds);
    }
    nations.write(nation, treasuries).0 -= option.cost;
    // TCivMgr::EngineerClick in the executable sends order 6 for the
    // 'rail' (depot) button at 0x4d3c14 and order 12 for 'fort' at 0x4d3f33.
    *order_of(unit, work) = match choice {
        EngineerConstructionChoice::Fort => CivilianWorkOrder::BuildFort { source, turns: 4 },
        EngineerConstructionChoice::Depot => CivilianWorkOrder::BuildDepot { source, turns: 3 },
        EngineerConstructionChoice::Port => CivilianWorkOrder::BuildPort { source, turns: 3 },
    };
    Ok(())
}

pub fn developer_tile_purchase_cost(tile: TileId, map: &MapMgr, market: &TradeMarket) -> i32 {
    map[tile]
        .edge_resources
        .into_iter()
        .flatten()
        .map(|resource| {
            if let Some(commodity) = TradeCommodity::from_resource(resource) {
                market.rows[commodity].price * 20
            } else if resource == ResourceKind::Gems {
                10_000
            } else if resource == ResourceKind::Gold {
                4_000
            } else {
                0
            }
        })
        .sum()
}

pub fn can_afford_developer_tile_purchase(
    tile: TileId,
    map: &MapMgr,
    market: &TradeMarket,
    nations: &NationEntities,
    treasuries: &Query<&Treasury>,
    credits: &Query<&Credit>,
    buyer: NationId,
) -> bool {
    let Some(nation) = MajorNationId::from_nation(buyer) else {
        return false;
    };
    civilian_construction_available_cash(nation, nations, treasuries, credits)
        >= developer_tile_purchase_cost(tile, map, market)
}

pub(crate) fn confirm_developer_tile_purchase(
    unit: Entity,
    tile: TileId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    forts: &Query<&Fortification>,
    market: &TradeMarket,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    treasuries: &mut Query<&mut Treasury>,
    credits: &Query<&Credit>,
    towns: &Query<&Towns>,
    town_tiles: &Query<&TownTile>,
    town_states: &Query<&TownState>,
    civilians: &mut CivilianPlaces,
    work: &mut CivilianWork,
) -> Result<(), CivilianOrderRejection> {
    if civilian_tile_action(
        unit,
        tile,
        map,
        provinces,
        forts,
        technology,
        diplomacy,
        nations,
        statuses,
        towns,
        town_tiles,
        town_states,
        &civilians.as_readonly(),
        &work.as_readonly(),
    ) != CivilianTileAction::PurchaseLand
    {
        return Err(CivilianOrderRejection::Blocked);
    }
    let (_, _, owner, location, _) = civilians.get(unit).expect("the developer is in service");
    let source = location
        .tile()
        .expect("selected developer is on the strategic map");
    let nation = MajorNationId::from_nation(owner.0).expect("developers belong to major nations");
    let cost = developer_tile_purchase_cost(tile, map, market);
    if civilian_construction_available_cash(nation, nations, &treasuries.as_readonly(), credits)
        < cost
    {
        return Err(CivilianOrderRejection::InsufficientFunds);
    }
    nations.write(nation, treasuries).0 -= cost;
    move_civilian_to(unit, tile, civilians);
    *order_of(unit, work) = CivilianWorkOrder::PurchaseLand { source, turns: 1 };
    Ok(())
}

/// Retail `TCivMgr::HandleCivilianReportDecision` cancel branch.
pub(crate) fn cancel_civilian_work_order(
    unit: Entity,
    map: &mut MapMgr,
    provinces: &ProvinceEntities,
    forts: &Query<&Fortification>,
    market: &TradeMarket,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    civilians: &mut CivilianPlaces,
    work: &mut CivilianWork,
) -> Result<(), CivilianOrderRejection> {
    let refused = CivilianOrderRejection::Blocked;
    let (_, _, owner, location, _) = civilians.get(unit).map_err(|_| refused)?;
    let nation =
        MajorNationId::from_nation(owner.0).expect("civilian work orders belong to major nations");
    let tile = location.tile().ok_or(refused)?;
    let (&kind, mut order) = work.get_mut(unit).map_err(|_| refused)?;
    let (source, refund) = match *order {
        CivilianWorkOrder::Idle
        | CivilianWorkOrder::Sleep
        | CivilianWorkOrder::Later
        | CivilianWorkOrder::Done => {
            return Err(CivilianOrderRejection::Blocked);
        }
        CivilianWorkOrder::Redeploy { source, .. } => (source, 0),
        CivilianWorkOrder::LayRail { segment, .. } => {
            map[segment.origin()]
                .pending_rail_links
                .remove(TileTransportLinks::for_direction(segment.direction()));
            map[segment.destination()].pending_rail_links.remove(
                TileTransportLinks::for_direction(segment.direction().opposite()),
            );
            (segment.origin(), rail_cost(map[tile].terrain))
        }
        CivilianWorkOrder::BuildDepot { source, .. } => (source, 2_000),
        CivilianWorkOrder::BuildPort { source, .. } => (source, 3_000),
        CivilianWorkOrder::Prospect { source, .. } => (source, 0),
        CivilianWorkOrder::DevelopResource { source, .. } => {
            let extractive = matches!(kind, CivilianUnitKind::Miner | CivilianUnitKind::Driller);
            let class = if extractive {
                map[tile].development.extractive.get()
            } else {
                map[tile].development.surface.get()
            };
            let refund = match class {
                0 => 100,
                1 => 1_000,
                _ => 5_000,
            };
            (source, refund)
        }
        CivilianWorkOrder::BuildFort { source, .. } => {
            let refund = map[tile]
                .province
                .map(|province| fort_cost(provinces.read(province, forts).0))
                .unwrap_or(0);
            (source, refund)
        }
        CivilianWorkOrder::PurchaseLand { source, .. } => {
            (source, developer_tile_purchase_cost(tile, map, market))
        }
    };
    nations.write(nation, treasuries).0 += refund;
    *order = CivilianWorkOrder::Idle;
    move_civilian_to(unit, source, civilians);
    Ok(())
}

fn civilian_construction_available_cash(
    nation: MajorNationId,
    nations: &NationEntities,
    treasuries: &Query<&Treasury>,
    credits: &Query<&Credit>,
) -> i32 {
    (nations.read(nation, treasuries).0 + nations.read(nation, credits).diplomacy_budget_base / 100)
        .max(0)
}

/// Whether a civilian on `location` could do its kind of work on `tile`.
pub fn is_civilian_target_eligible(
    owner: NationId,
    kind: CivilianUnitKind,
    location: CivilianLocation,
    tile: TileId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    forts: &Query<&Fortification>,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    towns: &Query<&Towns>,
    town_tiles: &Query<&TownTile>,
    town_states: &Query<&TownState>,
) -> bool {
    let Some(nation) = MajorNationId::from_nation(owner) else {
        return false;
    };
    let state = &map[tile];
    match kind {
        CivilianUnitKind::Engineer => location.tile().is_some_and(|origin| {
            if tile == origin {
                let access = technology.primary_civilian_distance_terrain(nation);
                return access.allows(state.terrain)
                    && (state.region.is_none()
                        || state.province.is_some_and(|province| {
                            provinces.read(province, forts).0 < FortLevel::Three
                        }));
            }
            rail_construction_target(origin, nation, tile, map, technology).is_ok()
        }),
        CivilianUnitKind::Prospector => {
            state.terrain != TerrainKind::Water
                && civilian_order_compatible(nation, tile, map, diplomacy)
                && (matches!(state.gate, 8 | 9)
                    || (technology.researched(nation, Technology::OilDrilling)
                        && matches!(state.gate, 10..=12)))
                && !state.development.resource_visible_to_majors[nation]
        }
        CivilianUnitKind::Developer => {
            state.terrain != TerrainKind::Water
                && state
                    .owner_nation
                    .is_some_and(|owner| owner.get() >= MajorNationId::COUNT)
                && civilian_order_compatible(nation, tile, map, diplomacy)
                && state.secondary_owner_nation.is_none()
                && civilian_gate_qualifies(state.gate)
                && state.edge_resources.into_iter().flatten().any(|resource| {
                    matches!(
                        resource,
                        ResourceKind::Cotton | ResourceKind::Wool | ResourceKind::Timber
                    ) || (state.development.resource_visible_to_majors[nation]
                        && matches!(
                            resource,
                            ResourceKind::Coal
                                | ResourceKind::Iron
                                | ResourceKind::Gems
                                | ResourceKind::Gold
                        ))
                        || (resource == ResourceKind::Oil
                            && technology.researched(nation, Technology::OilDrilling)
                            && state.development.resource_visible_to_majors[nation])
                })
        }
        CivilianUnitKind::Miner | CivilianUnitKind::Driller => {
            civilian_owned_by(nation, tile, map)
                && state
                    .development
                    .resource_visible_to_majors
                    .iter()
                    .any(|&visible| visible)
                && max_resource_capability_for_order(tile, kind, nation, map, technology)
                    > i16::from(state.development.extractive.get())
        }
        CivilianUnitKind::Fisherman => fishing_target_eligible(
            nation,
            tile,
            map,
            technology,
            nations,
            towns,
            town_tiles,
            town_states,
        ),
        CivilianUnitKind::Farmer | CivilianUnitKind::Forester | CivilianUnitKind::Rancher => {
            civilian_owned_by(nation, tile, map)
                && civilian_gate_qualifies(state.gate)
                && state.edge_resources.into_iter().flatten().any(|resource| {
                    surface_specialist(resource) == Some(kind)
                        && (civilian_resource_always_qualifies(resource)
                            || map[tile].owner_nation
                                == Some(TileOwnerTag::from_nation(nation.nation())))
                })
                && max_resource_capability_for_order(tile, kind, nation, map, technology)
                    > i16::from(state.development.surface.get())
        }
    }
}

/// Issues one player rail-construction order.
///
/// Retail `HandleEngineerConstructionAction` for an adjacent click: charge
/// the destination terrain cost, write both pending-rail endpoints, queue
/// `LayRail` for one turn, and move the engineer onto the destination.
pub fn order_rail_construction(
    unit: Entity,
    destination: TileId,
    map: &mut MapMgr,
    technology: &TechnologyState,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    credits: &Query<&Credit>,
    civilians: &mut CivilianPlaces,
    work: &mut CivilianWork,
) -> Result<(), RailOrderRejection> {
    let (origin, nation) =
        construction_engineer(unit, &civilians.as_readonly(), &work.as_readonly())
            .ok_or(RailOrderRejection::IneligibleUnit)?;
    let segment = rail_construction_target(origin, nation, destination, map, technology)?;
    let cost = rail_cost(map[segment.destination()].terrain);

    if nations
        .read(nation, credits)
        .available_diplomacy_budget(nations.read(nation, treasuries).0)
        < cost
    {
        return Err(RailOrderRejection::InsufficientFunds);
    }
    nations.write(nation, treasuries).0 -= cost;
    map[segment.origin()]
        .pending_rail_links
        .insert_direction(segment.direction());
    map[segment.destination()]
        .pending_rail_links
        .insert_direction(segment.direction().opposite());
    *order_of(unit, work) = CivilianWorkOrder::LayRail { segment, turns: 1 };
    move_civilian_to(unit, segment.destination(), civilians);
    Ok(())
}

/// Neighbor tiles `DimByEngineering` would leave undimmed for a rail click.
pub fn rail_construction_destinations(
    unit: Entity,
    map: &MapMgr,
    technology: &TechnologyState,
    civilians: &StandingCivilians,
    work: &CurrentWork,
) -> [Option<TileId>; 6] {
    let Some((origin, nation)) = construction_engineer(unit, civilians, work) else {
        return [None; 6];
    };
    // DimByEngineering walks BuildHexAreaTileIndexList, which does not wrap.
    MapGeometry::new(MapTopology::Bounded)
        .neighbors(origin)
        .map(|neighbor| {
            neighbor.filter(|&tile| {
                rail_construction_target(origin, nation, tile, map, technology).is_ok()
            })
        })
}

fn construction_engineer(
    unit: Entity,
    civilians: &StandingCivilians,
    work: &CurrentWork,
) -> Option<(TileId, MajorNationId)> {
    let (&kind, order) = work.get(unit).ok()?;
    if kind != CivilianUnitKind::Engineer || !order.is_selectable() {
        return None;
    }
    let (_, _, owner, location, _) = civilians.get(unit).ok()?;
    let nation = MajorNationId::from_nation(owner.0).expect("engineers belong to a major nation");
    Some((location.tile()?, nation))
}

fn rail_construction_target(
    origin: TileId,
    nation: MajorNationId,
    destination: TileId,
    map: &MapMgr,
    technology: &TechnologyState,
) -> Result<RailSegment, RailOrderRejection> {
    let segment = RailSegment::between(MapTopology::Bounded, origin, destination)
        .ok_or(RailOrderRejection::InvalidTarget)?;
    if bounded_seam_tile(map, destination) {
        return Err(RailOrderRejection::InvalidTarget);
    }
    let access = technology.primary_civilian_distance_terrain(nation);
    if !access.allows(map[origin].terrain)
        || !access.allows(map[destination].terrain)
        || map[destination].owner_nation != Some(TileOwnerTag::from_nation(nation.nation()))
        || map[origin]
            .transport_links
            .contains(TileTransportLinks::for_direction(segment.direction()))
    {
        return Err(RailOrderRejection::InvalidTarget);
    }
    Ok(segment)
}

fn civilian_owned_by(nation: MajorNationId, tile: TileId, map: &MapMgr) -> bool {
    let state = &map[tile];
    state.owner_nation == Some(TileOwnerTag::from_nation(nation.nation()))
        || state.secondary_owner_nation == Some(nation)
}

fn can_assign_civilian_to_tile(
    nation: NationId,
    kind: CivilianUnitKind,
    location: CivilianLocation,
    tile: TileId,
    map: &MapMgr,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
) -> bool {
    if location.tile() == Some(tile)
        || map[tile].gate == 0
        || (map[tile].flags.contains(TileFlags::BASE_TRANSPORT)
            && kind != CivilianUnitKind::Engineer)
    {
        return false;
    }
    let Some(owner) = map[tile].owner_nation.and_then(TileOwnerTag::nation) else {
        return false;
    };
    if MajorNationId::from_nation(owner).is_some() {
        return owner == nation;
    }
    kind != CivilianUnitKind::Engineer
        && (diplomacy.mission_levels[nation][owner] == DiplomaticMissionLevel::Embassy
            || nations.get(owner, statuses).copied() == Some(CountryStatus::ColonyOf(nation)))
}

fn civilian_order_compatible(
    nation: MajorNationId,
    tile: TileId,
    map: &MapMgr,
    diplomacy: &DiplomacyState,
) -> bool {
    let Some(owner) = map[tile].owner_nation.and_then(TileOwnerTag::nation) else {
        return false;
    };
    owner == nation.nation()
        || (MajorNationId::from_nation(owner).is_none()
            && diplomacy.mission_levels[nation.nation()][owner] == DiplomaticMissionLevel::Embassy)
}

fn max_resource_capability_for_order(
    tile: TileId,
    kind: CivilianUnitKind,
    nation: MajorNationId,
    map: &MapMgr,
    technology: &TechnologyState,
) -> i16 {
    map[tile]
        .edge_resources
        .into_iter()
        .flatten()
        .filter(|&resource| development_specialist(resource) == Some(kind))
        .map(|resource| {
            i16::from(technology.university_by_nation[nation].requirement_levels[resource].retail())
        })
        .max()
        .unwrap_or(0)
}

fn fishing_target_eligible(
    nation: MajorNationId,
    tile: TileId,
    map: &MapMgr,
    technology: &TechnologyState,
    nations: &NationEntities,
    towns: &Query<&Towns>,
    town_tiles: &Query<&TownTile>,
    town_states: &Query<&TownState>,
) -> bool {
    map[tile].terrain == TerrainKind::Water
        && towns_of(nation, nations, towns, town_tiles)
            .into_iter()
            .any(|(town, state)| {
                town_states.get(state).is_ok_and(|state| state.enabled != 0)
                    && map
                        .geometry()
                        .neighbors(town)
                        .into_iter()
                        .flatten()
                        .any(|neighbor| {
                            neighbor == tile && map[neighbor].region == map[town].region
                        })
            })
        && i16::from(
            technology.university_by_nation[nation].requirement_levels[ResourceKind::Fish].retail(),
        ) > i16::from(map[tile].development.extractive.get()) * 16
            + i16::from(map[tile].development.surface.get())
}

/// The idle-selectable civilian of `nation` standing on `tile`, if any.
pub fn selectable_civilian_on_tile(
    tile: TileId,
    nation: NationId,
    civilians: &StandingCivilians,
    work: &CurrentWork,
) -> Option<Entity> {
    civilians_on_tile(tile, civilians)
        .filter(|&(civilian, owner, _)| owner.0 == nation && is_selectable(civilian, work))
        .min_by_key(|&(_, _, depth)| depth)
        .map(|(civilian, ..)| civilian)
}

/// `TCivMgr::ResetCycle` only brings back units deferred with Later.
pub fn reset_civilian_cycle(
    nation: NationId,
    civilians: &mut Query<(&Owner, &mut CivilianWorkOrder)>,
) {
    for (owner, mut order) in civilians {
        if owner.0 == nation && *order == CivilianWorkOrder::Later {
            *order = CivilianWorkOrder::Idle;
        }
    }
}

/// `TCivMgr::ClearNationCivilianActionModesAndCycleSelection` unit walk.
pub(crate) fn clear_nation_civilian_action_modes(
    nation: NationId,
    civilians: &mut Query<(&Owner, &mut CivilianWorkOrder)>,
) {
    for (owner, mut order) in civilians {
        if owner.0 == nation
            && matches!(
                *order,
                CivilianWorkOrder::Sleep | CivilianWorkOrder::Later | CivilianWorkOrder::Done
            )
        {
            *order = CivilianWorkOrder::Idle;
        }
    }
}

/// `TCivMgr::OrderAndCycle` world-state mutation; selection cycling is app-side.
pub(crate) fn set_civilian_idle_order(
    civilian: Entity,
    mode: CivilianIdleOrderMode,
    orders: &mut Query<&mut CivilianWorkOrder>,
) -> Result<(), OrderRefused> {
    let mut order = orders.get_mut(civilian).map_err(|_| OrderRefused)?;
    if !order.is_selectable() {
        return Err(OrderRefused);
    }
    order.set_if_neq(match mode {
        CivilianIdleOrderMode::Sleep => CivilianWorkOrder::Sleep,
        CivilianIdleOrderMode::Later => CivilianWorkOrder::Later,
        CivilianIdleOrderMode::Done => CivilianWorkOrder::Done,
    });
    Ok(())
}

/// `TCivUnit::ResetCivWorkOrderAndRefreshCounters` used by confirmed disband.
pub(crate) fn remove_disbanded_civilian(
    civilian: Entity,
    turn: &TurnState,
    nations: &NationEntities,
    workforces: &mut Query<&mut Workforce>,
    civilians: &mut CivilianPlaces,
    kinds: &Query<&CivilianUnitKind>,
    commands: &mut Commands,
    pending: &mut PendingWorkState,
) -> Result<(), OrderRefused> {
    let &kind = kinds.get(civilian).map_err(|_| OrderRefused)?;
    let (_, _, &owner, ..) = civilians.get(civilian).map_err(|_| OrderRefused)?;
    dismiss_civilian(civilian, civilians, commands);
    if kind == CivilianUnitKind::Developer {
        let audience = MajorNationId::from_nation(turn.active_nation);
        pending.queue_newspaper_event(PendingNewspaperEvent::Miscellaneous {
            audience,
            story_code: 0,
        });
    } else {
        let nation = MajorNationId::from_nation(owner.0)
            .expect("civilian specialists belong to a major nation");
        nations.write(nation, workforces).add_expert(1);
    }
    Ok(())
}

/// Only roster membership, kind and cycle order stay fixed while the AI moves
/// civilians. Read orders and stack positions live at each decision.
#[derive(Resource, Default)]
pub(crate) struct CivilianRosters(MajorNationTable<Roster>);

#[derive(Default)]
struct Roster {
    units: Vec<(CycleOrder, Worker)>,
    ai: bool,
    reports_discoveries: bool,
}

struct Worker {
    entity: Entity,
    kind: CivilianUnitKind,
    active: bool,
}

impl CivilianRosters {
    pub(crate) fn units(
        &self,
        nation: MajorNationId,
    ) -> impl Iterator<Item = (Entity, CivilianUnitKind)> + '_ {
        self.0[nation]
            .units
            .iter()
            .map(|(_, worker)| (worker.entity, worker.kind))
    }
}

/// An earlier minister sees later powers' live countdowns and land claims.
/// Chain the seven slots at schedule construction, including a flush of any
/// town construction before the same power's minister plans.
pub(crate) fn civilian_phase() -> ScheduleConfigs<ScheduleSystem> {
    let start = (resolve_civilian_disputes, collect_civilian_rosters).chain();
    let work = MajorNationId::all().fold(start, |previous, nation| {
        (
            previous,
            (move || nation).pipe(advance_active_work),
            plan_civilian_orders(nation)
                .run_if(move |rosters: Res<CivilianRosters>| rosters.0[nation].ai),
        )
            .chain()
    });
    (work, update_player_cycles).chain()
}

fn collect_civilian_rosters(
    powers: Query<(
        &NationId,
        &CountryStatus,
        &DiplomacyEligible,
        Has<AutoGreatPowerState>,
    )>,
    civilians: Query<(
        Entity,
        &Owner,
        &CycleOrder,
        &CivilianUnitKind,
        &CivilianWorkOrder,
    )>,
    mut rosters: ResMut<CivilianRosters>,
) {
    let mut participating = MajorNationTable::default();
    for nation in MajorNationId::all() {
        let roster = &mut rosters.0[nation];
        roster.units.clear();
        roster.ai = false;
    }
    for (&id, status, eligible, ai) in &powers {
        if let Some(nation) = MajorNationId::from_nation(id)
            && eligible_great_power(status)
        {
            participating[nation] = true;
            let roster = &mut rosters.0[nation];
            roster.ai = ai;
            roster.reports_discoveries = eligible.0;
        }
    }
    for (entity, owner, &place, &kind, order) in &civilians {
        if let Some(nation) = MajorNationId::from_nation(owner.0)
            && participating[nation]
        {
            let active = !matches!(order, CivilianWorkOrder::Idle | CivilianWorkOrder::Sleep);
            rosters.0[nation].units.push((
                place,
                Worker {
                    entity,
                    kind,
                    active,
                },
            ));
        }
    }
    for nation in MajorNationId::all() {
        let roster = &mut rosters.0[nation];
        roster
            .units
            .sort_unstable_by_key(|(place, worker)| (*place, worker.entity));
    }
}

fn update_player_cycles(mut rosters: ResMut<CivilianRosters>, mut cycles: Query<&mut CycleOrder>) {
    for nation in MajorNationId::all() {
        let roster = &mut rosters.0[nation];
        if roster.ai {
            continue;
        }
        let mut slots = roster.units.as_mut_slice();
        // Retail swaps each better candidate immediately, which can reverse
        // equal priorities. Keep the slots belonging to other nations intact.
        while let Some(((place, worker), rest)) = slots.split_first_mut() {
            for (_, candidate) in &mut *rest {
                if CIVILIAN_SORT_PRIORITY[candidate.kind] < CIVILIAN_SORT_PRIORITY[worker.kind] {
                    std::mem::swap(worker, candidate);
                }
            }
            cycles
                .get_mut(worker.entity)
                .expect("tracked civilian")
                .set_if_neq(*place);
            slots = rest;
        }
    }
}

fn advance_active_work(
    In(nation): In<MajorNationId>,
    rosters: Res<CivilianRosters>,
    mut workers: Query<(
        &CivilianUnitKind,
        &CivilianLocation,
        &mut CivilianWorkOrder,
        &mut FinishedWork,
    )>,
    mut map: ResMut<MapMgr>,
    technology: Res<TechnologyState>,
    provinces: Res<ProvinceEntities>,
    mut forts: Query<&mut Fortification>,
    mut commands: Commands,
) {
    let roster = &rosters.0[nation];
    let active = roster
        .units
        .iter()
        .filter_map(|(_, worker)| worker.active.then_some(worker.entity));
    let mut work = workers.iter_many_mut(active);
    let mut construction = Vec::new();
    while let Some(worker) = work.fetch_next() {
        let (&kind, location, mut order, mut finished) = worker.expect("active civilian");
        if !order.advance() {
            continue;
        }
        let tile = || {
            location
                .tile()
                .expect("work orders have an on-map location")
        };
        match std::mem::replace(&mut *order, CivilianWorkOrder::Idle) {
            CivilianWorkOrder::LayRail { segment, .. } => {
                if construction.is_empty() {
                    complete_rail_construction(segment, &mut map);
                } else {
                    construction.push(Construction::Rail(segment));
                }
                finished.0 = Some(CivilianCompletion::Rail);
            }
            CivilianWorkOrder::BuildDepot { .. } => {
                construction.push(Construction::Town(tile(), TownSite::Depot));
                finished.0 = Some(CivilianCompletion::Depot);
            }
            CivilianWorkOrder::BuildPort { .. } => {
                construction.push(Construction::Town(tile(), TownSite::Port));
                finished.0 = Some(CivilianCompletion::Port);
            }
            CivilianWorkOrder::Prospect { .. } => {
                if complete_prospecting(
                    tile(),
                    nation,
                    &mut map,
                    &technology,
                    roster.reports_discoveries,
                ) {
                    finished.0 = Some(CivilianCompletion::MineralsDiscovered);
                }
            }
            CivilianWorkOrder::DevelopResource { .. } => {
                complete_resource_development(tile(), kind, &mut map)
            }
            CivilianWorkOrder::BuildFort { .. } => {
                complete_fort_construction(tile(), &mut map, &provinces, &mut forts)
            }
            CivilianWorkOrder::PurchaseLand { .. } => {
                map[tile()].secondary_owner_nation = Some(nation)
            }
            CivilianWorkOrder::Idle
            | CivilianWorkOrder::Sleep
            | CivilianWorkOrder::Later
            | CivilianWorkOrder::Done
            | CivilianWorkOrder::Redeploy { .. } => {}
        }
    }

    // Only towns can create entities. Trace each town against the rails
    // finished so far, so later rail sections must travel with the towns.
    if !construction.is_empty() {
        commands.queue(move |world: &mut World| {
            for change in construction {
                match change {
                    Construction::Rail(segment) => {
                        complete_rail_construction(segment, &mut world.resource_mut::<MapMgr>())
                    }
                    Construction::Town(tile, site) => {
                        build_town(tile, nation, site, world);
                        if !world.nation::<DiplomacyEligible>(nation).0 {
                            world.nation_mut::<Treasury>(nation).0 -= match site {
                                TownSite::Depot => 2_000,
                                TownSite::Port => 3_000,
                            };
                        }
                        link_towns(nation, world);
                    }
                }
            }
        });
    }
}

enum Construction {
    Rail(RailSegment),
    Town(TileId, TownSite),
}

/// The native substeps select workers of one power and bypass the rest
/// of the phase, including disputes and new orders.
#[cfg(feature = "oracle")]
pub fn advance_selected_workers(world: &mut World, workers: &[Entity]) {
    let owner = world.get::<Owner>(workers[0]).unwrap().0;
    let nation = MajorNationId::from_nation(owner).unwrap();
    world.run_system_cached(collect_civilian_rosters).unwrap();
    let mut rosters = world.resource_mut::<CivilianRosters>();
    let roster = &mut rosters.0[nation];
    roster
        .units
        .retain(|(_, worker)| workers.contains(&worker.entity));
    assert_eq!(roster.units.len(), workers.len());
    world
        .run_system_cached_with(advance_active_work, nation)
        .unwrap();
}

fn link_towns(nation: MajorNationId, world: &mut World) {
    world.access(
        |turn: Res<TurnState>,
         map: Res<MapMgr>,
         diplomacy: Res<DiplomacyState>,
         nations: Res<NationEntities>,
         homes: Query<&HomeTile>,
         towns: Query<&Towns>,
         town_tiles: Query<&TownTile>,
         mut town_states: Query<&mut TownState>,
         patrols: SeaPatrols| {
            apply_town_transport_links(
                nation,
                &turn,
                &map,
                &diplomacy,
                &nations,
                &towns,
                &town_tiles,
                &mut town_states,
                &homes,
                &patrols,
            );
        },
    );
}

fn resolve_civilian_disputes(
    map: Res<MapMgr>,
    mut rng: ResMut<SimulationRng>,
    market: Res<TradeMarket>,
    diplomacy: Res<DiplomacyState>,
    mut powers: Query<(&NationId, &DiplomacyEligible, &mut Treasury)>,
    mut civilians: Query<Developer>,
    mut pending: ResMut<PendingWorkState>,
    mut purchases: Local<Vec<(TileId, StackDepth, Entity, NationId)>>,
) {
    // A present protectorate still competes even though its work won't tick.
    let mut accounts = NationTable::default();
    for (&id, eligible, treasury) in &mut powers {
        accounts[id] = Some((eligible.0, treasury));
    }
    // Only purchases can compete. Tile order and front-to-back order
    // within a tile both affect the sequence of random tie breaks.
    purchases.clear();
    purchases.extend(
        civilians
            .iter()
            .filter(|(_, owner, kind, _, _, order)| {
                **kind == CivilianUnitKind::Developer
                    && matches!(order, CivilianWorkOrder::PurchaseLand { .. })
                    && accounts[owner.0].is_some()
            })
            .filter_map(|(civilian, owner, _, location, &depth, _)| {
                Some((location.tile()?, depth, civilian, owner.0))
            }),
    );
    purchases.sort_unstable_by_key(|&(tile, depth, ..)| (tile, depth));
    for competing in purchases.chunk_by(|a, b| a.0 == b.0) {
        if competing.len() < 2 {
            continue;
        }
        let (tile, _, mut winner, mut winner_nation) = competing[0];
        let tile_owner = map[tile]
            .owner_nation
            .and_then(TileOwnerTag::nation)
            .unwrap_or_else(|| NationId::new(0));
        let mut winning_standing = diplomacy.standings[winner_nation][tile_owner];
        for &(_, _, candidate, nation) in &competing[1..] {
            let candidate_standing = diplomacy.standings[nation][tile_owner];
            if candidate_standing > winning_standing
                || (candidate_standing == winning_standing && rng.next_crt_rand() & 1 != 0)
            {
                winner = candidate;
                winner_nation = nation;
                winning_standing = candidate_standing;
            }
        }

        let refund = developer_tile_purchase_cost(tile, &map, &market);
        for &(_, _, loser, loser_nation) in competing {
            if loser == winner {
                continue;
            }
            let (.., mut order) = civilians.get_mut(loser).expect("listed just now");
            *order = CivilianWorkOrder::Idle;
            if let Some(major) = MajorNationId::from_nation(loser_nation) {
                let (notify, treasury) = accounts[loser_nation].as_mut().expect("competing nation");
                treasury.0 += refund;
                if *notify {
                    pending.nations[major]
                        .turn_start_events
                        .push(TurnStartEvent::land_sale(LandSale {
                            tile,
                            nation: winner_nation,
                        }));
                }
            }
        }
    }
}

fn complete_resource_development(tile: TileId, kind: CivilianUnitKind, map: &mut MapMgr) {
    let uses_extractive_development =
        matches!(kind, CivilianUnitKind::Miner | CivilianUnitKind::Driller);

    let tile_state = &mut map[tile];
    if uses_extractive_development {
        tile_state.development.extractive.advance();
        tile_state.development.resource_visible_to_majors = MajorNationTable::from_fn(|_| true);
    } else {
        tile_state.development.surface.advance();
    }
}

/// Completes one retail `LayRail` order.
///
/// A completed rail section becomes a pair of permanent directional
/// transport links. The pending rail links are placed when the order is
/// issued and therefore remain unchanged here.
fn complete_rail_construction(segment: RailSegment, map: &mut MapMgr) {
    let source = segment.origin();
    let destination = segment.destination();
    let direction = segment.direction();
    map[source].transport_links.insert_direction(direction);
    map[destination]
        .transport_links
        .insert_direction(direction.opposite());
}

/// Whether the owner is told about minerals.
fn complete_prospecting(
    tile: TileId,
    nation: MajorNationId,
    map: &mut MapMgr,
    technology: &TechnologyState,
    reports_discoveries: bool,
) -> bool {
    map[tile].development.resource_visible_to_majors[nation] = true;
    // TMapMgr::AreMineralsPresent checks raw code zero (cotton) before
    // scanning either slot. An absent resource is encoded as -1.
    let resources = map[tile].edge_resources;
    reports_discoveries
        && resources[0] != Some(ResourceKind::Cotton)
        && resources
            .into_iter()
            .flatten()
            .any(|resource| match resource {
                ResourceKind::Coal
                | ResourceKind::Iron
                | ResourceKind::Gems
                | ResourceKind::Gold => true,
                ResourceKind::Oil => technology.advanced_production_unlocked(),
                _ => false,
            })
}

fn complete_fort_construction(
    tile: TileId,
    map: &mut MapMgr,
    provinces: &ProvinceEntities,
    forts: &mut Query<&mut Fortification>,
) {
    if let Some(province) = map[tile].province
        && let Some(capital) = map.provinces[province].city_tile
    {
        map[capital]
            .flags
            .insert(TileFlags::PROVINCE_CAPITAL_FORTIFICATION);
        provinces.write(province, forts).increment();
    }
}

#[derive(Clone, Copy)]
pub(crate) enum TownSite {
    Depot,
    Port,
}

/// Construction upgrades a complementary site and restarts any other
/// existing town (including a capital) in place. Scenario setup also uses
/// this operation, without charging for work or tracing supply routes.
pub(crate) fn build_town(tile: TileId, nation: MajorNationId, site: TownSite, world: &mut World) {
    let country = world
        .resource::<NationEntities>()
        .nation(nation)
        .expect("builder's nation");
    let existing = world
        .get::<Towns>(country)
        .into_iter()
        .flat_map(|towns| towns.iter())
        .find(|&town| {
            world
                .get::<TownTile>(town)
                .expect("a town stands on a tile")
                .0
                == tile
        });
    let (flag, complement) = match site {
        TownSite::Depot => (TileFlags::DEPOT, TileFlags::PORT),
        TownSite::Port => (TileFlags::PORT, TileFlags::DEPOT),
    };
    if world.resource::<MapMgr>()[tile].flags.contains(complement) {
        if let Some(existing) = existing {
            let mut town = world
                .get_mut::<TownState>(existing)
                .expect("a town has its state");
            match site {
                TownSite::Depot => town.active = true,
                TownSite::Port => town.enabled = 1,
            }
        }
    } else {
        let mut town = TownState::constructed(
            nation.nation(),
            u8::from(matches!(site, TownSite::Port)),
            world.resource::<TurnState>().economic_turn as i16,
        );
        town.needs_naming = world.get::<AutoGreatPowerState>(country).is_none();
        if let Some(existing) = existing {
            world.entity_mut(existing).insert(town);
        } else {
            world.spawn((TownOf(country), TownTile(tile), town));
        }
        world.access(
            |turn: Res<TurnState>,
             mut map: ResMut<MapMgr>,
             provinces: Res<ProvinceEntities>,
             mut development: Query<&mut Development>| {
                flood_fill_region_marker(
                    tile,
                    nation,
                    &turn,
                    &mut map,
                    &provinces,
                    &mut development,
                )
            },
        );
    }
    world.resource_mut::<MapMgr>()[tile].flags.insert(flag);
    if matches!(site, TownSite::Port) {
        world.access(
            |mut map: ResMut<MapMgr>,
             mut ocean: ResMut<Ocean>,
             mut rng: ResMut<SimulationRng>,
             nations: Res<NationEntities>,
             homes: Query<&HomeTile>,
             mut autos: Query<&mut AutoGreatPowerState>,
             provinces: Res<ProvinceEntities>,
             names: Query<&ProvinceName>| {
                let name = map[tile]
                    .province
                    .map_or("", |province| &provinces.read(province, &names).0);
                ensure_port_zone_for_tile(
                    tile, name, &mut map, &mut ocean, &mut rng, &nations, &homes, &mut autos,
                );
            },
        );
    }
}

/// The naming view computes resources and draws a suggestion only when
/// presented. Retail visits powers in slot order and their towns in list order.
pub(crate) fn begin_town_naming(
    map: Res<MapMgr>,
    provinces: Res<ProvinceEntities>,
    development: Query<&Development>,
    mut rng: ResMut<SimulationRng>,
    nations: Res<NationEntities>,
    powers: Query<(&NationId, &Towns)>,
    mut towns: Query<(&TownTile, &mut TownState)>,
    mut continuation: ResMut<TurnContinuation>,
) {
    for (&id, roster) in powers.iter_many(nations.in_slot_order()).matched() {
        let mut towns = towns.iter_many_mut(roster.iter()).matched();
        while let Some((&TownTile(tile), mut town)) = towns.fetch_next() {
            if !town.needs_naming {
                continue;
            }
            let nation = MajorNationId::from_nation(id).expect("only great powers have towns");
            town.resource_yield_by_type =
                new_town_raw_resources(tile, id, &map, &provinces, &development, town.enabled != 0);
            *continuation = TurnContinuation::TownNaming(TownNaming {
                nation,
                tile,
                suggestion: (rng.next_crt_rand() % 8 + 1) as u8,
            });
            return;
        }
    }
}

/// `TNewTownView::StuffValues` includes local resources and city development.
fn new_town_raw_resources(
    town_tile: TileId,
    nation: NationId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    development: &Query<&Development>,
    enabled: bool,
) -> ResourceTable<i16> {
    let town_region = map[town_tile].region;
    let owner = Some(TileOwnerTag::from_nation(nation));
    let mut yields = ResourceTable::default();
    for tile_id in map
        .geometry()
        .neighbors(town_tile)
        .into_iter()
        .flatten()
        .chain([town_tile])
    {
        let tile = &map[tile_id];
        if !((tile.owner_nation == owner && tile.region == town_region)
            || tile.terrain == TerrainKind::Water)
        {
            continue;
        }
        for resource in tile.edge_resources.into_iter().flatten() {
            if resource == ResourceKind::Fish && !enabled {
                continue;
            }
            yields[resource] += tile.development.developed_yield(resource);
        }
        if tile.terrain == TerrainKind::Water && enabled {
            yields[ResourceKind::Fish] += 1;
        }
        if tile.river().is_some() && enabled {
            yields[ResourceKind::Fish] += 1;
        }
        if let Some(province) = tile.province
            && map.provinces[province].city_tile == Some(tile_id)
        {
            for resource in ResourceKind::CITY_PRODUCTION {
                yields[resource] += provinces.read(province, development).by_resource[resource];
            }
        }
    }
    yields
}

#[derive(Event)]
pub(crate) struct NameTown(pub String);

pub(crate) fn name_town(
    mut name: On<NameTown>,
    mut continuation: ResMut<TurnContinuation>,
    mut towns: Query<(&TownTile, &TownOf, &mut TownState)>,
    owners: Query<&NationId>,
) {
    let TurnContinuation::TownNaming(naming) = *continuation else {
        return;
    };
    let (_, _, mut town) = towns
        .iter_mut()
        .find(|(tile, owner, _)| {
            tile.0 == naming.tile && owners.get(owner.0) == Ok(&naming.nation.nation())
        })
        .expect("the town being named remains present");
    town.name = std::mem::take(&mut name.0);
    town.needs_naming = false;
    *continuation = TurnContinuation::None;
}

fn flood_fill_region_marker(
    tile: TileId,
    nation: MajorNationId,
    turn: &TurnState,
    map: &mut MapMgr,
    provinces: &ProvinceEntities,
    development: &mut Query<&mut Development>,
) {
    let marker = map.allocate_region_marker();
    let owner = Some(TileOwnerTag::from_nation(nation.nation()));
    map[tile].region = Some(marker);
    stamp_region_last_turn_tick(tile, turn, map, provinces, development);
    let neighbors: Vec<TileId> = map
        .geometry()
        .neighbors(tile)
        .into_iter()
        .flatten()
        .collect();
    for neighbor in neighbors {
        if map[neighbor].owner_nation != owner || map[neighbor].region.is_some() {
            continue;
        }
        map[neighbor].region = Some(marker);
        stamp_region_last_turn_tick(neighbor, turn, map, provinces, development);
    }
}

fn stamp_region_last_turn_tick(
    tile: TileId,
    turn: &TurnState,
    map: &mut MapMgr,
    provinces: &ProvinceEntities,
    development: &mut Query<&mut Development>,
) {
    if !map[tile].flags.contains(TileFlags::RECRUITMENT_RESERVED) {
        return;
    }
    let Some(province) = map[tile].province else {
        return;
    };
    let mut development = provinces.write(province, development);
    if development.last_turn_tick == 999 {
        development.last_turn_tick = turn.economic_turn as i16;
    }
}

const CIVILIAN_SORT_PRIORITY: CivilianUnitTable<i16> =
    CivilianUnitTable::from_array([2, 0, 4, 3, 1, 5, 0, 0, 0]);

pub(crate) fn civilian_gate_qualifies(gate: i8) -> bool {
    matches!(gate, 2 | 3 | 5..=13 | 16..=23)
}

/// Retail g_anResourceTypeRequiredOrderType (0x696ed8) for the map's surface orders.
fn surface_specialist(resource: ResourceKind) -> Option<CivilianUnitKind> {
    match resource {
        ResourceKind::Cotton | ResourceKind::Grain | ResourceKind::Fruit => {
            Some(CivilianUnitKind::Farmer)
        }
        ResourceKind::Wool | ResourceKind::Livestock => Some(CivilianUnitKind::Rancher),
        ResourceKind::Timber => Some(CivilianUnitKind::Forester),
        ResourceKind::Fish => Some(CivilianUnitKind::Fisherman),
        _ => None,
    }
}

/// The city minister's table (0x6963b8) includes miners and drillers. Fishing
/// has its own player action and the minister never requests a fisherman.
pub(crate) fn development_specialist(resource: ResourceKind) -> Option<CivilianUnitKind> {
    match resource {
        ResourceKind::Coal | ResourceKind::Iron | ResourceKind::Gems | ResourceKind::Gold => {
            Some(CivilianUnitKind::Miner)
        }
        ResourceKind::Oil => Some(CivilianUnitKind::Driller),
        ResourceKind::Fish => None,
        _ => surface_specialist(resource),
    }
}

pub(crate) fn civilian_resource_always_qualifies(resource: ResourceKind) -> bool {
    matches!(
        resource,
        ResourceKind::Cotton
            | ResourceKind::Wool
            | ResourceKind::Timber
            | ResourceKind::Coal
            | ResourceKind::Iron
            | ResourceKind::Oil
            | ResourceKind::Gems
            | ResourceKind::Gold
    )
}

fn bounded_seam_tile(map: &MapMgr, tile: TileId) -> bool {
    if map.topology != MapTopology::Bounded {
        return false;
    }
    let (_, column) = map.geometry().row_column(tile);
    column == 0 || column + 1 == STRATEGIC_MAP_WIDTH
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::civilians::{civilian_roster, hire_civilian, place_civilian};
    use crate::order_cycle::first_idle_civilian;
    use crate::strategic_map::{resolve_strategic_click, strategic_map_action};
    use crate::territory::set_country_status;
    use crate::test_support::{OPTIONS, entity, nation_records, town};
    use crate::turn_advice::pending_land_sales;
    use crate::turn_flow::{advance_turn, answer, current_town_naming};

    #[test]
    fn only_development_includes_extractive_specialists() {
        for (resource, kind) in [
            (ResourceKind::Coal, CivilianUnitKind::Miner),
            (ResourceKind::Oil, CivilianUnitKind::Driller),
        ] {
            assert_eq!(surface_specialist(resource), None);
            assert_eq!(development_specialist(resource), Some(kind));
        }
        assert_eq!(
            surface_specialist(ResourceKind::Cotton),
            Some(CivilianUnitKind::Farmer)
        );
        assert_eq!(
            development_specialist(ResourceKind::Cotton),
            Some(CivilianUnitKind::Farmer)
        );
    }

    fn rail(
        unit: Entity,
        destination: TileId,
        world: &mut World,
    ) -> Result<(), RailOrderRejection> {
        world.access(
            |mut map: ResMut<MapMgr>,
             technology: Res<TechnologyState>,
             nations: Res<NationEntities>,
             mut treasuries: Query<&mut Treasury>,
             credits: Query<&Credit>,
             mut civilians: CivilianPlaces,
             mut work: CivilianWork| {
                order_rail_construction(
                    unit,
                    destination,
                    &mut map,
                    &technology,
                    &nations,
                    &mut treasuries,
                    &credits,
                    &mut civilians,
                    &mut work,
                )
            },
        )
    }

    fn eligible(unit: Entity, tile: TileId, world: &mut World) -> bool {
        world.access(
            |provinces: Res<ProvinceEntities>,
             forts: Query<&Fortification>,
             map: Res<MapMgr>,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<NationEntities>,
             towns: Query<&Towns>,
             town_tiles: Query<&TownTile>,
             town_states: Query<&TownState>,
             civilians: Query<(&Owner, &CivilianUnitKind, &CivilianLocation)>| {
                let (owner, &kind, &location) = civilians.get(unit).unwrap();
                is_civilian_target_eligible(
                    owner.0,
                    kind,
                    location,
                    tile,
                    &map,
                    &provinces,
                    &forts,
                    &technology,
                    &diplomacy,
                    &nations,
                    &towns,
                    &town_tiles,
                    &town_states,
                )
            },
        )
    }

    fn purchase(
        unit: Entity,
        tile: TileId,
        world: &mut World,
    ) -> Result<(), CivilianOrderRejection> {
        world.access(
            |provinces: Res<ProvinceEntities>,
             forts: Query<&Fortification>,
             map: Res<MapMgr>,
             market: Res<TradeMarket>,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>,
             mut treasuries: Query<&mut Treasury>,
             credits: Query<&Credit>,
             towns: Query<&Towns>,
             town_tiles: Query<&TownTile>,
             town_states: Query<&TownState>,
             mut civilians: CivilianPlaces,
             mut work: CivilianWork| {
                confirm_developer_tile_purchase(
                    unit,
                    tile,
                    &map,
                    &provinces,
                    &forts,
                    &market,
                    &technology,
                    &diplomacy,
                    &nations,
                    &statuses,
                    &mut treasuries,
                    &credits,
                    &towns,
                    &town_tiles,
                    &town_states,
                    &mut civilians,
                    &mut work,
                )
            },
        )
    }

    fn depth(unit: Entity, world: &World) -> usize {
        world.get::<StackDepth>(unit).unwrap().0
    }

    fn set_province(province: ProvinceId, record: ProvinceRecord, world: &mut World) {
        let mut game = GameSnapshot::capture(world);
        game.provinces[province] = record;
        game.install(world);
    }

    fn fort_level(province: ProvinceId, world: &World) -> FortLevel {
        let entity = world.resource::<ProvinceEntities>()[province];
        world.get::<Fortification>(entity).unwrap().0
    }

    fn rail_targets(unit: Entity, world: &mut World) -> [Option<TileId>; 6] {
        world.access(
            |map: Res<MapMgr>,
             technology: Res<TechnologyState>,
             civilians: StandingCivilians,
             work: CurrentWork| {
                rail_construction_destinations(unit, &map, &technology, &civilians, &work)
            },
        )
    }

    fn tile_action(unit: Entity, tile: TileId, world: &mut World) -> CivilianTileAction {
        world.access(
            |provinces: Res<ProvinceEntities>,
             forts: Query<&Fortification>,
             map: Res<MapMgr>,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>,
             towns: Query<&Towns>,
             town_tiles: Query<&TownTile>,
             town_states: Query<&TownState>,
             civilians: StandingCivilians,
             work: CurrentWork| {
                civilian_tile_action(
                    unit,
                    tile,
                    &map,
                    &provinces,
                    &forts,
                    &technology,
                    &diplomacy,
                    &nations,
                    &statuses,
                    &towns,
                    &town_tiles,
                    &town_states,
                    &civilians,
                    &work,
                )
            },
        )
    }

    fn options(unit: Entity, world: &mut World) -> Vec<EngineerConstructionOption> {
        world.access(
            |provinces: Res<ProvinceEntities>,
             forts: Query<&Fortification>,
             map: Res<MapMgr>,
             technology: Res<TechnologyState>,
             civilians: StandingCivilians,
             work: CurrentWork| {
                engineer_construction_options(
                    unit,
                    &map,
                    &provinces,
                    &forts,
                    &technology,
                    &civilians,
                    &work,
                )
            },
        )
    }

    fn build(
        unit: Entity,
        choice: EngineerConstructionChoice,
        world: &mut World,
    ) -> Result<(), CivilianOrderRejection> {
        world.access(
            |provinces: Res<ProvinceEntities>,
             forts: Query<&Fortification>,
             map: Res<MapMgr>,
             technology: Res<TechnologyState>,
             nations: Res<NationEntities>,
             mut treasuries: Query<&mut Treasury>,
             credits: Query<&Credit>,
             civilians: StandingCivilians,
             mut work: CivilianWork| {
                queue_engineer_construction(
                    unit,
                    choice,
                    &map,
                    &provinces,
                    &forts,
                    &technology,
                    &nations,
                    &mut treasuries,
                    &credits,
                    &civilians,
                    &mut work,
                )
            },
        )
    }

    fn recall(unit: Entity, world: &mut World) -> Result<(), CivilianOrderRejection> {
        world.access(
            |provinces: Res<ProvinceEntities>,
             forts: Query<&Fortification>,
             mut map: ResMut<MapMgr>,
             market: Res<TradeMarket>,
             nations: Res<NationEntities>,
             mut treasuries: Query<&mut Treasury>,
             mut civilians: CivilianPlaces,
             mut work: CivilianWork| {
                cancel_civilian_work_order(
                    unit,
                    &mut map,
                    &provinces,
                    &forts,
                    &market,
                    &nations,
                    &mut treasuries,
                    &mut civilians,
                    &mut work,
                )
            },
        )
    }

    fn finished_work(unit: Entity, world: &mut World) -> Option<CivilianCompletion> {
        world.access(
            |turn: Res<TurnState>,
             mut civilians: Query<(&Owner, &CivilianWorkOrder, &mut FinishedWork)>| {
                take_civilian_completion(unit, &turn, &mut civilians)
            },
        )
    }

    fn select(unit: Entity, world: &mut World) {
        world.access(|mut civilians: CivilianPlaces| {
            activate_civilian_selection(unit, &mut civilians);
        });
    }

    fn set_aside(
        unit: Entity,
        mode: CivilianIdleOrderMode,
        world: &mut World,
    ) -> Result<(), OrderRefused> {
        world.access(|mut orders: Query<&mut CivilianWorkOrder>| {
            set_civilian_idle_order(unit, mode, &mut orders)
        })
    }

    fn front(tile: TileId, world: &mut World) -> Option<Entity> {
        world.access(|civilians: StandingCivilians| front_civilian(tile, &civilians))
    }

    fn first_idle(nation: NationId, world: &mut World) -> Option<Entity> {
        world.access(|civilians: StandingCivilians, work: CurrentWork| {
            first_idle_civilian(nation, &civilians, &work)
        })
    }

    fn disband(unit: Entity, world: &mut World) -> Result<(), OrderRefused> {
        world.access(
            |turn: Res<TurnState>,
             nations: Res<NationEntities>,
             mut workforces: Query<&mut Workforce>,
             mut civilians: CivilianPlaces,
             kinds: Query<&CivilianUnitKind>,
             mut commands: Commands,
             mut pending: ResMut<PendingWorkState>| {
                remove_disbanded_civilian(
                    unit,
                    &turn,
                    &nations,
                    &mut workforces,
                    &mut civilians,
                    &kinds,
                    &mut commands,
                    &mut pending,
                )
            },
        )
    }

    fn move_to(unit: Entity, tile: TileId, world: &mut World) {
        world.access(|mut civilians: CivilianPlaces| {
            move_civilian_to(unit, tile, &mut civilians);
        });
    }

    fn interior() -> (TileId, TileId) {
        let geometry = MapGeometry::new(MapTopology::Bounded);
        let origin = geometry.tile(2, 10).unwrap();
        let destination = geometry.neighbor(origin, HexDirection::East).unwrap();
        (origin, destination)
    }

    fn engineer_on(world: &mut World, origin: TileId, destination: TileId) -> Entity {
        let nation = NationId::new(0);
        let owner = Some(TileOwnerTag::from_nation(nation));
        let mut map = world.resource_mut::<MapMgr>();
        map[origin].terrain = TerrainKind::Plains;
        map[destination].owner_nation = owner;
        map[destination].terrain = TerrainKind::Plains;
        civilian_on(
            world,
            1,
            CivilianUnitKind::Engineer,
            origin,
            CivilianWorkOrder::Idle,
            nation,
        )
    }

    #[test]
    fn off_map_civilians_are_skipped_in_list_order_and_cannot_receive_stale_clicks() {
        let world = &mut crate::test_support::game_state().start();
        let nation = world.resource_mut::<TurnState>().active_nation;
        let (origin, destination) = interior();
        let missing = engineer_on(world, origin, destination);
        world.resource_mut::<MapMgr>()[destination].gate = 1;
        world.access(|mut civilians: CivilianPlaces| {
            place_civilian(missing, CivilianLocation::OffMap, &mut civilians);
        });
        assert!(first_idle(nation, world).is_none());
        let [first, _] = [2, 3].map(|id| {
            civilian_on(
                world,
                id,
                CivilianUnitKind::Miner,
                origin,
                CivilianWorkOrder::Idle,
                nation,
            )
        });
        assert_eq!(first_idle(nation, world).unwrap(), first);
        let stale = StrategicSelection::Civilian(Some(missing));
        assert_eq!(
            tile_action(missing, destination, world),
            CivilianTileAction::Blocked
        );
        assert_eq!(
            resolve_strategic_click(stale, destination, world),
            StrategicMapClick::CivilianOrderRejected(missing, CivilianOrderRejection::Blocked)
        );
        world.despawn(missing);
        assert_eq!(
            resolve_strategic_click(stale, destination, world),
            StrategicMapClick::SelectCivilian(None)
        );
    }

    fn map_action(
        world: &mut World,
        selection: StrategicSelection,
        tile: TileId,
    ) -> StrategicMapAction {
        world.access(
            |turn: Res<TurnState>,
             map: Res<MapMgr>,
             provinces: Res<ProvinceEntities>,
             owners: ProvinceOwners,
             (forts, explored): (Query<&Fortification>, Query<&ExploredBy>),
             ocean: Res<Ocean>,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<NationEntities>,
             (statuses, towns, town_tiles, town_states): (
                Query<&CountryStatus>,
                Query<&Towns>,
                Query<&TownTile>,
                Query<&TownState>,
            ),
             units: StandingOrders,
             (civilians, work): (StandingCivilians, CurrentWork),
             forces: Query<FocusedFleet, With<TaskForceId>>,
             ships: Query<(&ShipType, &JoinsOrder)>| {
                strategic_map_action(
                    selection,
                    tile,
                    &turn,
                    &map,
                    &provinces,
                    &owners,
                    &forts,
                    &explored,
                    &ocean,
                    &technology,
                    &diplomacy,
                    &nations,
                    &statuses,
                    &towns,
                    &town_tiles,
                    &town_states,
                    &units,
                    &civilians,
                    &work,
                    &forces,
                    &ships,
                )
            },
        )
    }

    #[test]
    fn hover_and_click_resolve_overlapping_army_fleet_and_civilian_targets_together() {
        use StrategicMapAction as Action;
        use StrategicMapClick as Click;
        let world = &mut crate::test_support::game_state().start();
        let (origin, tile) = interior();
        let engineer = engineer_on(world, origin, tile);
        let unit = civilian_on(
            world,
            2,
            CivilianUnitKind::Miner,
            tile,
            CivilianWorkOrder::Idle,
            NationId::new(0),
        );
        let civilian = StrategicSelection::Civilian(Some(engineer));
        let army = StrategicSelection::Army(ProvinceId::new(1));
        world.resource_mut::<MapMgr>()[tile].action = TileAction::try_from_retail(2);
        world.resource_mut::<MapMgr>()[tile].per_tile_visited = 1;
        assert_eq!(
            map_action(world, civilian, tile),
            Action::Army(ArmyMapCursorState::MarchOverlay)
        );
        assert_eq!(
            resolve_strategic_click(civilian, tile, world),
            Click::Marched
        );

        world.resource_mut::<MapMgr>()[tile].per_tile_visited = 0;
        assert_eq!(
            map_action(world, civilian, tile),
            Action::Navy(NavyMapAction::InspectForce)
        );
        assert_eq!(
            resolve_strategic_click(civilian, tile, world),
            Click::StaleMarker
        );
        assert_eq!(
            map_action(world, army, tile),
            Action::Civilian(CivilianTileAction::SelectUnit(unit))
        );
        assert_eq!(
            resolve_strategic_click(army, tile, world),
            Click::SelectCivilian(Some(unit))
        );
        assert_eq!(
            world.get::<CivilianLocation>(engineer).unwrap().tile(),
            Some(origin)
        );
    }

    #[test]
    fn civilian_click_returns_the_occupant_and_respects_the_current_selection() {
        let world = &mut crate::test_support::game_state().start();
        let (origin, tile) = interior();
        let engineer = engineer_on(world, origin, tile);
        let nation = NationId::new(0);
        world.resource_mut::<TurnState>().active_nation = nation;
        let other = civilian_on(
            world,
            2,
            CivilianUnitKind::Miner,
            tile,
            CivilianWorkOrder::Sleep,
            nation,
        );
        assert_eq!(
            world.access(
                |turn: Res<TurnState>,
                 map: Res<MapMgr>,
                 civilians: StandingCivilians,
                 work: CurrentWork| unselected_civilian_action(
                    tile, &turn, &map, &civilians, &work
                )
            ),
            CivilianTileAction::SelectUnit(other)
        );
        assert_eq!(
            resolve_strategic_click(StrategicSelection::Civilian(Some(engineer)), tile, world),
            StrategicMapClick::CivilianReport(other)
        );
        world.entity_mut(other).insert(CivilianWorkOrder::Idle);
        assert_eq!(
            resolve_strategic_click(StrategicSelection::Civilian(Some(engineer)), tile, world),
            StrategicMapClick::SelectCivilian(Some(other))
        );
        assert_eq!(
            *world.get::<CivilianLocation>(engineer).unwrap(),
            CivilianLocation::OnMap(origin)
        );
    }

    #[test]
    fn issuing_rail_writes_both_pending_ends_moves_the_unit_and_completes() {
        let world = &mut crate::test_support::game_state().start();
        let (origin, destination) = interior();
        let unit = engineer_on(world, origin, destination);
        world.nation_mut::<Treasury>(MajorNationId::new(0)).0 = 1_000;
        world.resource_mut::<MapMgr>()[origin]
            .pending_rail_links
            .insert_direction(HexDirection::NorthEast);

        assert_eq!(
            resolve_strategic_click(StrategicSelection::Civilian(Some(unit)), destination, world),
            StrategicMapClick::CivilianOrderIssued(CivilianTileAction::EngineerDirection14)
        );

        let east = TileTransportLinks::for_direction(HexDirection::East);
        let west = TileTransportLinks::for_direction(HexDirection::West);
        assert_eq!(
            *world.get::<CivilianLocation>(unit).unwrap(),
            CivilianLocation::OnMap(destination)
        );
        assert_eq!(
            world.get::<CivilianWorkOrder>(unit).unwrap(),
            &CivilianWorkOrder::LayRail {
                segment: RailSegment::between(
                    world.resource::<MapMgr>().topology,
                    origin,
                    destination
                )
                .unwrap(),
                turns: 1,
            }
        );
        assert!(
            world.resource_mut::<MapMgr>()[origin]
                .pending_rail_links
                .contains(east)
        );
        assert!(
            world.resource_mut::<MapMgr>()[origin]
                .pending_rail_links
                .contains(TileTransportLinks::for_direction(HexDirection::NorthEast))
        );
        assert!(
            world.resource_mut::<MapMgr>()[destination]
                .pending_rail_links
                .contains(west)
        );
        assert!(
            !world.resource_mut::<MapMgr>()[origin]
                .transport_links
                .contains(east)
        );
        assert_eq!(world.nation::<Treasury>(MajorNationId::new(0)).0, 900);

        assert_eq!(finished_work(unit, world), None);
        world.run_schedule(crate::RetailStep::Civilians);
        select(unit, world);
        assert_eq!(finished_work(unit, world), Some(CivilianCompletion::Rail));
        assert_eq!(finished_work(unit, world), None);
        assert!(
            world.resource_mut::<MapMgr>()[origin]
                .transport_links
                .contains(east)
        );
        assert!(
            world.resource_mut::<MapMgr>()[destination]
                .transport_links
                .contains(west)
        );
        assert_eq!(
            world.get::<CivilianWorkOrder>(unit).unwrap(),
            &CivilianWorkOrder::Idle
        );
    }

    #[test]
    fn rejects_unaffordable_and_illegal_rail_targets_without_mutation() {
        let world = &mut crate::test_support::game_state().start();
        let (origin, destination) = interior();
        let unit = engineer_on(world, origin, destination);
        world.nation_mut::<Treasury>(MajorNationId::new(0)).0 = 0;
        assert_eq!(
            rail(unit, destination, world),
            Err(RailOrderRejection::InsufficientFunds)
        );

        world.nation_mut::<Treasury>(MajorNationId::new(0)).0 = 1_000;
        world.resource_mut::<MapMgr>()[destination].terrain = TerrainKind::Water;
        assert_eq!(
            rail(unit, destination, world),
            Err(RailOrderRejection::InvalidTarget)
        );
        world.resource_mut::<MapMgr>()[destination].terrain = TerrainKind::Hills;
        assert_eq!(
            rail(unit, destination, world),
            Err(RailOrderRejection::InvalidTarget)
        );
        world.resource_mut::<MapMgr>()[destination].terrain = TerrainKind::Plains;
        world.resource_mut::<MapMgr>()[destination].owner_nation =
            Some(TileOwnerTag::from_nation(NationId::new(1)));
        assert_eq!(
            rail(unit, destination, world),
            Err(RailOrderRejection::InvalidTarget)
        );
        world.resource_mut::<MapMgr>()[destination].owner_nation =
            Some(TileOwnerTag::from_nation(NationId::new(0)));
        world.resource_mut::<MapMgr>()[origin]
            .transport_links
            .insert_direction(HexDirection::East);
        assert_eq!(
            rail(unit, destination, world),
            Err(RailOrderRejection::InvalidTarget)
        );
        assert!(
            world.resource_mut::<MapMgr>()[origin]
                .pending_rail_links
                .is_empty()
        );
        assert_eq!(
            *world.get::<CivilianLocation>(unit).unwrap(),
            CivilianLocation::OnMap(origin)
        );
    }

    #[test]
    fn bounded_seam_is_not_a_rail_target() {
        let world = &mut crate::test_support::game_state().start();
        let geometry = world.resource_mut::<MapMgr>().geometry();
        let origin = geometry.tile(2, 1).unwrap();
        let seam = geometry.tile(2, 0).unwrap();
        let unit = engineer_on(world, origin, seam);
        assert_eq!(
            rail(unit, seam, world),
            Err(RailOrderRejection::InvalidTarget)
        );
    }

    #[test]
    fn only_a_selectable_engineer_can_preview_or_issue_a_rail_order() {
        let world = &mut crate::test_support::game_state().start();
        let (origin, destination) = interior();
        let unit = engineer_on(world, origin, destination);
        assert!(rail_targets(unit, world).contains(&Some(destination)));
        for (kind, order) in [
            (CivilianUnitKind::Miner, CivilianWorkOrder::Idle),
            (
                CivilianUnitKind::Engineer,
                CivilianWorkOrder::BuildDepot {
                    source: origin,
                    turns: 2,
                },
            ),
        ] {
            world.entity_mut(unit).insert((kind, order));
            let before = GameSnapshot::capture(world);
            assert_eq!(rail_targets(unit, world), [None; 6]);
            assert_eq!(
                rail(unit, destination, world),
                Err(RailOrderRejection::IneligibleUnit)
            );
            assert_eq!(GameSnapshot::capture(world), before);
        }
    }

    #[test]
    fn missing_civilian_is_an_ineligible_rail_unit() {
        let world = &mut crate::test_support::game_state().start();
        let missing = Entity::PLACEHOLDER;
        assert_eq!(
            rail(missing, TileId::new(0), world),
            Err(RailOrderRejection::IneligibleUnit)
        );
        assert_eq!(rail_targets(missing, world), [None; 6]);
    }

    #[test]
    fn wrapping_edge_neighbors_are_not_rail_targets() {
        let world = &mut crate::test_support::game_state().start();
        world.resource_mut::<MapMgr>().topology = MapTopology::Wrapping;
        let geometry = MapGeometry::new(MapTopology::Wrapping);
        let origin = geometry.tile(2, 0).unwrap();
        let wrapped = geometry.neighbor(origin, HexDirection::West).unwrap();
        let unit = engineer_on(world, origin, wrapped);
        assert_eq!(
            rail(unit, wrapped, world),
            Err(RailOrderRejection::InvalidTarget)
        );
    }

    #[test]
    fn hills_become_legal_after_the_recovered_technology_unlock() {
        let world = &mut crate::test_support::game_state().start();
        let (origin, destination) = interior();
        let unit = engineer_on(world, origin, destination);
        world.resource_mut::<MapMgr>()[destination].terrain = TerrainKind::Hills;
        assert!(!eligible(unit, destination, world));
        assert!(!rail_targets(unit, world).contains(&Some(destination)));
        assert_eq!(
            rail(unit, destination, world),
            Err(RailOrderRejection::InvalidTarget)
        );
        world
            .resource_mut::<TechnologyState>()
            .research_status_by_nation[MajorNationId::new(0)][Technology::CompoundSteamEngine] =
            TechnologyResearchStatus::Researched;
        assert!(eligible(unit, destination, world));
        assert!(rail_targets(unit, world).contains(&Some(destination)));
        rail(unit, destination, world).unwrap();
        assert_eq!(rail_targets(unit, world), [None; 6]);
        assert_eq!(world.nation::<Treasury>(MajorNationId::new(0)).0, 800);
    }

    #[test]
    fn civilian_target_dispatch_keeps_retail_kind_specific_branches() {
        let world = &mut crate::test_support::game_state().start();
        let (origin, destination) = interior();
        let engineer = engineer_on(world, origin, destination);
        world.resource_mut::<MapMgr>()[origin].region = None;
        world.resource_mut::<MapMgr>()[origin].province = None;

        select(engineer, world);
        assert_eq!(
            tile_action(engineer, origin, world),
            CivilianTileAction::EngineerSameTile
        );
        assert_eq!(
            resolve_strategic_click(StrategicSelection::Civilian(Some(engineer)), origin, world),
            StrategicMapClick::CivilianOrderRejected(
                engineer,
                CivilianOrderRejection::ConstructionRequiresChoice
            )
        );
        assert_eq!(
            tile_action(engineer, destination, world),
            CivilianTileAction::EngineerDirection14
        );

        let miner_tile = world
            .resource_mut::<MapMgr>()
            .geometry()
            .tile(3, 10)
            .unwrap();
        let worker_origin = world
            .resource_mut::<MapMgr>()
            .geometry()
            .tile(3, 9)
            .unwrap();
        let miner = civilian_on(
            world,
            2,
            CivilianUnitKind::Miner,
            worker_origin,
            CivilianWorkOrder::Idle,
            NationId::new(0),
        );
        world.resource_mut::<MapMgr>()[miner_tile].owner_nation =
            Some(TileOwnerTag::from_nation(NationId::new(0)));
        world.resource_mut::<MapMgr>()[miner_tile].edge_resources = [Some(ResourceKind::Oil), None];
        world.resource_mut::<MapMgr>()[miner_tile]
            .development
            .resource_visible_to_majors[MajorNationId::new(0)] = true;
        select(miner, world);
        assert_eq!(
            tile_action(miner, miner_tile, world),
            CivilianTileAction::Blocked
        );
        world.entity_mut(miner).insert(CivilianUnitKind::Driller);
        world.resource_mut::<TechnologyState>().university_by_nation[MajorNationId::new(0)]
            .requirement_levels[ResourceKind::Oil] = UniversityRequirementLevel::One;
        select(miner, world);
        assert_eq!(
            tile_action(miner, miner_tile, world),
            CivilianTileAction::DevelopResource(CivilianUnitKind::Driller)
        );

        let move_tile = world
            .resource_mut::<MapMgr>()
            .geometry()
            .tile(3, 12)
            .unwrap();
        world.resource_mut::<MapMgr>()[move_tile].owner_nation =
            Some(TileOwnerTag::from_nation(NationId::new(0)));
        world.resource_mut::<MapMgr>()[move_tile].gate = 1;
        assert_eq!(
            tile_action(miner, move_tile, world),
            CivilianTileAction::MoveUnit
        );
        assert_eq!(
            resolve_strategic_click(StrategicSelection::Civilian(Some(miner)), move_tile, world),
            StrategicMapClick::CivilianOrderIssued(CivilianTileAction::MoveUnit)
        );
        assert_eq!(
            *world.get::<CivilianWorkOrder>(miner).unwrap(),
            CivilianWorkOrder::Redeploy {
                source: worker_origin,
                turns: 0,
            }
        );
    }

    #[test]
    fn mining_targets_use_the_retail_nonzero_discovery_bitfield_gate() {
        let world = &mut crate::test_support::game_state().start();
        let origin = world
            .resource_mut::<MapMgr>()
            .geometry()
            .tile(3, 9)
            .unwrap();
        let target = world
            .resource_mut::<MapMgr>()
            .geometry()
            .tile(3, 10)
            .unwrap();
        let nation = NationId::new(0);
        let major = MajorNationId::new(0);
        let miner = civilian_on(
            world,
            2,
            CivilianUnitKind::Miner,
            origin,
            CivilianWorkOrder::Idle,
            nation,
        );
        world.resource_mut::<MapMgr>()[target].owner_nation =
            Some(TileOwnerTag::from_nation(nation));
        world.resource_mut::<MapMgr>()[target].edge_resources = [Some(ResourceKind::Coal), None];
        world.resource_mut::<TechnologyState>().university_by_nation[major].requirement_levels
            [ResourceKind::Coal] = UniversityRequirementLevel::One;
        world.resource_mut::<MapMgr>()[target]
            .development
            .resource_visible_to_majors[MajorNationId::new(1)] = true;

        select(miner, world);
        assert_eq!(
            tile_action(miner, target, world),
            CivilianTileAction::DevelopResource(CivilianUnitKind::Miner)
        );

        world.nation_mut::<Treasury>(major).0 = 100;
        assert_eq!(
            resolve_strategic_click(StrategicSelection::Civilian(Some(miner)), target, world),
            StrategicMapClick::CivilianOrderIssued(CivilianTileAction::DevelopResource(
                CivilianUnitKind::Miner
            ))
        );
        assert_eq!(finished_work(miner, world), None);
        recall(miner, world).unwrap();
        assert_eq!(
            finished_work(miner, world),
            Some(CivilianCompletion::Development(CivilianUnitKind::Miner))
        );

        world.resource_mut::<MapMgr>()[target]
            .development
            .resource_visible_to_majors[MajorNationId::new(1)] = false;
        select(miner, world);
        assert_eq!(
            tile_action(miner, target, world),
            CivilianTileAction::Blocked
        );
    }

    #[test]
    fn a_depot_traces_only_rails_completed_before_it_in_cycle_order() {
        let nation = MajorNationId::new(0);
        let home = TileId::new(100);
        for rail_first in [true, false] {
            let mut state = crate::test_support::game_state();
            let depot = state
                .map
                .geometry()
                .neighbor(home, HexDirection::East)
                .unwrap();
            let segment = RailSegment::between(state.map.topology, home, depot).unwrap();
            let power = state.nations.major_mut(nation);
            power.common.home_tile.0 = Some(home);
            power.towns = [(home, TownState::for_frog_city(nation.nation()))]
                .into_iter()
                .collect();
            state.map[home].owner_nation = Some(TileOwnerTag::from_nation(nation.nation()));
            let world = &mut state.start();
            let rail = civilian_on(
                world,
                2,
                CivilianUnitKind::Engineer,
                depot,
                CivilianWorkOrder::LayRail { segment, turns: 1 },
                nation.nation(),
            );
            let builder = civilian_on(
                world,
                3,
                CivilianUnitKind::Engineer,
                depot,
                CivilianWorkOrder::BuildDepot {
                    source: depot,
                    turns: 1,
                },
                nation.nation(),
            );
            // Reverse the cycle without changing spawn order or the tile stack.
            if !rail_first {
                world.entity_mut(rail).insert(CycleOrder(1));
                world.entity_mut(builder).insert(CycleOrder(0));
            }

            world.run_schedule(crate::RetailStep::Civilians);

            let built = town(nation, depot, world).unwrap();
            assert_eq!(
                world.get::<TownState>(built).unwrap().transport_linked,
                rail_first
            );
            assert!(
                world.resource::<MapMgr>()[home]
                    .transport_links
                    .contains(TileTransportLinks::EAST)
            );
        }
    }

    #[test]
    fn a_depot_on_the_capital_keeps_its_place_in_the_town_list() {
        let world = &mut crate::test_support::game_state().start();
        let nation = MajorNationId::new(0);
        let home = world.nation::<HomeTile>(nation).0.unwrap();
        let before = town(nation, home, world).unwrap();
        world.get_mut::<TownState>(before).unwrap().enabled = 1;

        build_town(home, nation, TownSite::Depot, world);

        assert_eq!(world.nation::<Towns>(nation).len(), 1);
        assert_eq!(town(nation, home, world), Some(before));
        assert_eq!(world.get::<TownState>(before).unwrap().enabled, 0);
    }

    fn available_land_sales(world: &World) -> Vec<LandSale> {
        let turn = world.resource::<TurnState>();
        let status = world
            .resource::<NationEntities>()
            .nation(turn.active_nation)
            .and_then(|entity| world.get(entity));
        pending_land_sales(turn, status, world.resource()).collect()
    }

    #[test]
    fn engineer_previews_exclude_connected_and_foreign_land_and_include_local_industry() {
        let mut state = crate::test_support::game_state();
        let (origin, east) = interior();
        let nation = MajorNationId::new(0);
        let geometry = state.map.geometry();
        let west = geometry.neighbor(origin, HexDirection::West).unwrap();
        let home = geometry.neighbor(east, HexDirection::East).unwrap();

        let major = state.nations.major_mut(nation);
        major.common.home_tile.0 = Some(home);
        major.towns.clear();
        major
            .towns
            .insert(home, TownState::constructed(nation.nation(), 0, 0));
        let world = &mut state.start();
        for id in geometry.neighbors(origin).into_iter().flatten() {
            if id != east && id != west {
                world.resource_mut::<MapMgr>()[id].terrain = TerrainKind::Water;
                world.resource_mut::<MapMgr>()[id].gate = 0;
            }
        }
        // East is already collected from the home marker two hexes away.
        // West is a foreign river and contributes neither land output nor fish.
        world.resource_mut::<MapMgr>()[west].owner_nation =
            Some(TileOwnerTag::from_nation(NationId::new(1)));
        for id in [east, west] {
            world.resource_mut::<MapMgr>()[id].terrain = TerrainKind::Plains;
            world.resource_mut::<MapMgr>()[id].gate = 1;
            world.resource_mut::<MapMgr>()[id].edge_resources = [Some(ResourceKind::Cotton), None];
            world.resource_mut::<MapMgr>()[id].rendering.river_sprite =
                RiverSprite::from_retail(0x0b);
        }
        world.resource_mut::<MapMgr>()[origin].gate = 1;
        world.resource_mut::<MapMgr>()[origin]
            .rendering
            .river_sprite = RiverSprite::from_retail(0x0b);
        world.resource_mut::<MapMgr>()[origin].edge_resources =
            [Some(ResourceKind::Grain), Some(ResourceKind::Timber)];
        world.resource_mut::<MapMgr>()[origin].development.surface = DevelopmentLevel::new(1);
        let province = ProvinceId::new(0);
        world.resource_mut::<MapMgr>()[origin].province = Some(province);
        let mut industry = ResourceTable::default();
        industry[ResourceKind::Fabric] = 3;
        world.resource_mut::<MapMgr>().provinces[province] = ProvinceLand {
            former_owner: Some(nation.nation()),
            region_class: Some(0),
            city_tile: Some(origin),
            ..ProvinceLand::default()
        };
        set_province(
            province,
            ProvinceRecord {
                owner: Some(nation.nation()),
                last_turn_tick: 0,
                resource_development_by_type: industry,
                ..ProvinceRecord::default()
            },
            world,
        );

        let unit = engineer_on(world, origin, east);
        let previews = world.access(
            |turn: Res<TurnState>,
             map: Res<MapMgr>,
             provinces: Res<ProvinceEntities>,
             forts: Query<&Fortification>,
             development: Query<&Development>,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<NationEntities>,
             homes: Query<&HomeTile>,
             towns: Query<&Towns>,
             town_tiles: Query<&TownTile>,
             town_states: Query<&TownState>,
             (civilians, work): (StandingCivilians, CurrentWork),
             patrols: SeaPatrols| {
                engineer_construction_previews(
                    unit,
                    &turn,
                    &map,
                    &provinces,
                    &forts,
                    &development,
                    &technology,
                    &diplomacy,
                    &nations,
                    &homes,
                    &towns,
                    &town_tiles,
                    &town_states,
                    &civilians,
                    &work,
                    &patrols,
                )
            },
        );
        let yields = |choice| {
            previews
                .iter()
                .find(|(option, _)| option.choice == choice)
                .unwrap()
                .1
        };
        let mut depot = ResourceTable::default();
        depot[ResourceKind::Grain] = 2;
        depot[ResourceKind::Timber] = 2;
        depot[ResourceKind::Fabric] = 3;
        assert_eq!(yields(EngineerConstructionChoice::Depot), depot);
        let mut port = ResourceTable::default();
        port[ResourceKind::Fish] = 5;
        assert_eq!(yields(EngineerConstructionChoice::Port), port);
        let home_town = town(nation, home, world).unwrap();
        assert!(!world.get::<TownState>(home_town).unwrap().transport_linked);
    }

    #[test]
    fn civilian_modal_orders_queue_and_rescind_with_retail_payloads_and_refunds() {
        let world = &mut crate::test_support::game_state().start();
        let geometry = MapGeometry::new(MapTopology::Bounded);
        let origin = geometry.tile(4, 10).unwrap();
        let rail_target = geometry
            .neighbor(origin, HexDirection::East)
            .expect("interior tile has an eastern neighbor");
        let nation = NationId::new(0);
        let major = MajorNationId::new(0);
        world.resource_mut::<MapMgr>()[origin].owner_nation =
            Some(TileOwnerTag::from_nation(nation));
        world.resource_mut::<MapMgr>()[origin].terrain = TerrainKind::Plains;
        world.resource_mut::<MapMgr>()[origin].gate = 1;
        world.resource_mut::<MapMgr>()[rail_target].owner_nation =
            Some(TileOwnerTag::from_nation(nation));
        world.resource_mut::<MapMgr>()[rail_target].terrain = TerrainKind::Plains;
        world.resource_mut::<MapMgr>()[rail_target].gate = 1;
        world.resource_mut::<MapMgr>().provinces[ProvinceId::new(0)] = ProvinceLand {
            former_owner: Some(nation),
            region_class: Some(0),
            city_tile: Some(origin),
            ..ProvinceLand::default()
        };
        set_province(
            ProvinceId::new(0),
            ProvinceRecord {
                owner: Some(nation),
                last_turn_tick: 0,
                name: "Capital".to_owned(),
                ..ProvinceRecord::default()
            },
            world,
        );
        world.resource_mut::<MapMgr>()[origin].province = Some(ProvinceId::new(0));
        world.nation_mut::<Treasury>(major).0 = 10_000;
        let engineer = civilian_on(
            world,
            20,
            CivilianUnitKind::Engineer,
            origin,
            CivilianWorkOrder::Idle,
            nation,
        );

        assert!(options(engineer, world).iter().any(|option| option.choice
            == EngineerConstructionChoice::Fort
            && option.cost == 5_000));
        build(engineer, EngineerConstructionChoice::Fort, world).unwrap();
        assert_eq!(world.nation::<Treasury>(major).0, 5_000);
        assert_eq!(
            *world.get::<CivilianWorkOrder>(engineer).unwrap(),
            CivilianWorkOrder::BuildFort {
                source: origin,
                turns: 4,
            }
        );
        let completed = &mut GameSnapshot::capture(world).start();
        for _ in 0..3 {
            completed.run_schedule(crate::RetailStep::Civilians);
        }
        let province = ProvinceId::new(0);
        assert_eq!(fort_level(province, completed), FortLevel::None);
        completed.run_schedule(crate::RetailStep::Civilians);
        assert_eq!(fort_level(province, completed), FortLevel::One);
        assert!(
            !completed.resource::<MapMgr>()[origin]
                .flags
                .contains(TileFlags::DEPOT)
        );
        recall(engineer, world).unwrap();
        assert_eq!(world.nation::<Treasury>(major).0, 10_000);

        build(engineer, EngineerConstructionChoice::Depot, world).unwrap();
        assert_eq!(world.nation::<Treasury>(major).0, 8_000);
        assert_eq!(
            *world.get::<CivilianWorkOrder>(engineer).unwrap(),
            CivilianWorkOrder::BuildDepot {
                source: origin,
                turns: 3,
            }
        );
        let completed = &mut GameSnapshot::capture(world).start();
        for _ in 0..2 {
            completed.run_schedule(crate::RetailStep::Civilians);
        }
        assert!(
            !completed.resource::<MapMgr>()[origin]
                .flags
                .contains(TileFlags::DEPOT)
        );
        completed.run_schedule(crate::RetailStep::Civilians);
        assert!(
            completed.resource::<MapMgr>()[origin]
                .flags
                .contains(TileFlags::DEPOT)
        );
        assert_eq!(fort_level(province, completed), FortLevel::None);
        recall(engineer, world).unwrap();
        assert_eq!(world.nation::<Treasury>(major).0, 10_000);
        assert_eq!(
            *world.get::<CivilianWorkOrder>(engineer).unwrap(),
            CivilianWorkOrder::Idle
        );

        rail(engineer, rail_target, world).unwrap();
        assert!(
            !world.resource_mut::<MapMgr>()[origin]
                .pending_rail_links
                .is_empty()
        );
        recall(engineer, world).unwrap();
        assert_eq!(
            world.get::<CivilianLocation>(engineer).unwrap().tile(),
            Some(origin)
        );
        assert!(
            world.resource_mut::<MapMgr>()[origin]
                .pending_rail_links
                .is_empty()
        );
        assert!(
            world.resource_mut::<MapMgr>()[rail_target]
                .pending_rail_links
                .is_empty()
        );
        assert_eq!(world.nation::<Treasury>(major).0, 10_000);
    }

    #[test]
    fn confirmed_land_purchase_uses_retail_cost_and_rescinds_to_the_source_tile() {
        let world = &mut crate::test_support::game_state().start();
        let geometry = MapGeometry::new(MapTopology::Bounded);
        let source = geometry.tile(5, 10).unwrap();
        let target = geometry.tile(5, 12).unwrap();
        let nation = NationId::new(0);
        let major = MajorNationId::new(0);
        let minor = NationId::new(7);
        world.resource_mut::<MapMgr>()[source].owner_nation =
            Some(TileOwnerTag::from_nation(nation));
        world.resource_mut::<MapMgr>()[target].owner_nation =
            Some(TileOwnerTag::from_nation(minor));
        world.resource_mut::<MapMgr>()[target].terrain = TerrainKind::Plains;
        world.resource_mut::<MapMgr>()[target].gate = 8;
        world.resource_mut::<MapMgr>()[target].edge_resources[0] = Some(ResourceKind::Gems);
        world.resource_mut::<MapMgr>()[target]
            .development
            .resource_visible_to_majors[major] = true;
        world.resource_mut::<DiplomacyState>().mission_levels[nation][minor] =
            DiplomaticMissionLevel::Embassy;
        world.nation_mut::<Treasury>(major).0 = 10_000;
        let developer = civilian_on(
            world,
            21,
            CivilianUnitKind::Developer,
            source,
            CivilianWorkOrder::Idle,
            nation,
        );
        select(developer, world);

        assert_eq!(
            developer_tile_purchase_cost(
                target,
                world.resource::<MapMgr>(),
                world.resource::<TradeMarket>()
            ),
            10_000
        );
        assert!(world.access(
            |map: Res<MapMgr>,
             market: Res<TradeMarket>,
             nations: Res<NationEntities>,
             treasuries: Query<&Treasury>,
             credits: Query<&Credit>| {
                can_afford_developer_tile_purchase(
                    target,
                    &map,
                    &market,
                    &nations,
                    &treasuries,
                    &credits,
                    nation,
                )
            }
        ));
        purchase(developer, target, world).unwrap();
        assert_eq!(world.nation::<Treasury>(major).0, 0);
        assert_eq!(
            world.get::<CivilianLocation>(developer).unwrap().tile(),
            Some(target)
        );
        assert_eq!(
            *world.get::<CivilianWorkOrder>(developer).unwrap(),
            CivilianWorkOrder::PurchaseLand { source, turns: 1 }
        );
        recall(developer, world).unwrap();
        assert_eq!(world.nation::<Treasury>(major).0, 10_000);
        assert_eq!(
            world.get::<CivilianLocation>(developer).unwrap().tile(),
            Some(source)
        );
        assert_eq!(
            *world.get::<CivilianWorkOrder>(developer).unwrap(),
            CivilianWorkOrder::Idle
        );
    }

    fn civilian_on(
        world: &mut World,
        id: i32,
        kind: CivilianUnitKind,
        tile: TileId,
        order: CivilianWorkOrder,
        nation: NationId,
    ) -> Entity {
        world.resource_mut::<MapMgr>()[tile].owner_nation = Some(TileOwnerTag::from_nation(nation));
        let unit = CivilianUnitRecord {
            order,
            ..CivilianUnitRecord::idle(nation, kind, CivilianLocation::OnMap(tile))
        };
        hire_civilian(CivilianUnitId::new(id), unit, world)
    }

    #[test]
    fn prospecting_always_reveals_but_only_eligible_discoveries_notify() {
        use ResourceKind::*;
        let world = &mut crate::test_support::game_state().start();
        let tile = interior().0;
        let nation = MajorNationId::new(0);
        let id = civilian_on(
            world,
            2,
            CivilianUnitKind::Prospector,
            tile,
            CivilianWorkOrder::Idle,
            nation.nation(),
        );
        for (resources, eligible, oil, notify) in [
            ([None, None], true, true, false),
            ([Some(Cotton), Some(Iron)], true, false, false),
            ([None, Some(Iron)], true, false, true),
            ([Some(Coal), None], false, false, false),
            ([Some(Oil), None], true, false, false),
            ([Some(Oil), None], true, true, true),
            ([Some(Grain), Some(Gems)], true, false, true),
            ([Some(Gold), None], true, false, true),
        ] {
            world.nation_mut::<DiplomacyEligible>(nation).0 = eligible;
            world
                .resource_mut::<TechnologyState>()
                .global_unlocks_by_technology[Technology::OilDrilling] = oil;
            world.resource_mut::<MapMgr>()[tile].edge_resources = resources;
            world.resource_mut::<MapMgr>()[tile]
                .development
                .resource_visible_to_majors[nation] = false;
            world.entity_mut(id).insert(CivilianWorkOrder::Prospect {
                source: tile,
                turns: 1,
            });
            world.run_schedule(crate::RetailStep::Civilians);
            assert!(
                world.resource_mut::<MapMgr>()[tile]
                    .development
                    .resource_visible_to_majors[nation]
            );
            assert_eq!(
                finished_work(id, world),
                notify.then_some(CivilianCompletion::MineralsDiscovered)
            );
        }
    }

    #[test]
    fn civilian_phase_completes_remaining_work_orders_and_idles_redeploy() {
        let ai = MajorNationId::new(2);
        let mut state = crate::test_support::game_state();
        state.nations.major_mut(ai).auto = Some(AutoGreatPowerState::default());
        let world = &mut state.start();
        // Completing a port updates the zone targets of the remaining AI powers.
        remove_major(MajorNationId::new(1), world);

        world.access(
            |nations: Res<NationEntities>, mut statuses: Query<&mut CountryStatus>| {
                set_country_status(
                    ai.nation(),
                    CountryStatus::ProtectorateOf(NationId::new(0)),
                    &nations,
                    &mut statuses,
                )
            },
        );
        let geometry = MapGeometry::new(MapTopology::Bounded);
        let prospect_tile = geometry.tile(3, 10).unwrap();
        let purchase_tile = geometry.tile(3, 12).unwrap();
        let fort_tile = geometry.tile(4, 10).unwrap();
        let capital = geometry.tile(4, 12).unwrap();
        let depot_tile = geometry.tile(5, 10).unwrap();
        let port_tile = geometry.tile(5, 12).unwrap();
        let sleep_tile = geometry.tile(6, 10).unwrap();
        let redeploy_tile = geometry.tile(6, 12).unwrap();
        let develop_tile = geometry.tile(7, 10).unwrap();
        let nation = NationId::new(0);
        world.resource_mut::<MapMgr>()[TileId::new(1)].owner_nation =
            Some(TileOwnerTag::from_nation(nation));

        world.resource_mut::<MapMgr>().provinces[ProvinceId::new(0)] = ProvinceLand {
            former_owner: Some(nation),
            region_class: Some(0),
            city_tile: Some(capital),
            ..ProvinceLand::default()
        };
        set_province(
            ProvinceId::new(0),
            ProvinceRecord {
                owner: Some(nation),
                last_turn_tick: 0,
                ..ProvinceRecord::default()
            },
            world,
        );
        world.resource_mut::<MapMgr>()[fort_tile].province = Some(ProvinceId::new(0));

        civilian_on(
            world,
            2,
            CivilianUnitKind::Prospector,
            prospect_tile,
            CivilianWorkOrder::Prospect {
                source: prospect_tile,
                turns: 1,
            },
            nation,
        );
        civilian_on(
            world,
            3,
            CivilianUnitKind::Developer,
            purchase_tile,
            CivilianWorkOrder::PurchaseLand {
                source: purchase_tile,
                turns: 1,
            },
            nation,
        );
        civilian_on(
            world,
            4,
            CivilianUnitKind::Engineer,
            fort_tile,
            CivilianWorkOrder::BuildFort {
                source: fort_tile,
                turns: 1,
            },
            nation,
        );
        civilian_on(
            world,
            5,
            CivilianUnitKind::Engineer,
            depot_tile,
            CivilianWorkOrder::BuildDepot {
                source: depot_tile,
                turns: 1,
            },
            nation,
        );
        civilian_on(
            world,
            6,
            CivilianUnitKind::Engineer,
            port_tile,
            CivilianWorkOrder::BuildPort {
                source: port_tile,
                turns: 1,
            },
            nation,
        );
        world.resource_mut::<MapMgr>()[port_tile]
            .flags
            .insert(TileFlags::BASE_TRANSPORT);
        let sea_tile = geometry
            .neighbor(
                port_tile,
                HexDirection::ALL[usize::from(port_tile.get()) % 6],
            )
            .expect("port tile has a bounded neighbor");
        world.resource_mut::<MapMgr>()[sea_tile].terrain = TerrainKind::Water;
        world.resource_mut::<MapMgr>()[sea_tile].owner_nation = Some(TileOwnerTag::new(0x17));
        civilian_on(
            world,
            7,
            CivilianUnitKind::Farmer,
            sleep_tile,
            CivilianWorkOrder::Sleep,
            nation,
        );
        civilian_on(
            world,
            8,
            CivilianUnitKind::Rancher,
            redeploy_tile,
            CivilianWorkOrder::Redeploy {
                source: redeploy_tile,
                turns: 1,
            },
            nation,
        );
        civilian_on(
            world,
            9,
            CivilianUnitKind::Miner,
            develop_tile,
            CivilianWorkOrder::DevelopResource {
                source: develop_tile,
                turns: 3,
            },
            nation,
        );

        let province = Some(ProvinceId::new(0));
        world.resource_mut::<MapMgr>()[TileId::new(1)].province = province;
        world.resource_mut::<MapMgr>()[capital].province = province;
        world.access(|mut map: ResMut<MapMgr>, civilians: StandingCivilians| {
            for tile in civilians.iter().filter_map(|(_, _, _, at, _)| at.tile()) {
                map[tile].province = province;
            }
        });

        world.resource_mut::<TurnState>().phase = PhaseCode::CIVILIANS;
        assert_eq!(advance_turn(OPTIONS, world), TurnStop::TownNaming);
        assert_eq!(world.resource::<TurnState>().phase(), PhaseCode::MILITARY);

        for (id, expected) in [
            (2, None),
            (3, None),
            (4, None),
            (5, Some(CivilianCompletion::Depot)),
            (6, Some(CivilianCompletion::Port)),
        ] {
            assert_eq!(
                finished_work(entity(CivilianUnitId::new(id), world), world),
                expected
            );
        }
        assert!(
            world.resource_mut::<MapMgr>()[prospect_tile]
                .development
                .resource_visible_to_majors[MajorNationId::new(0)]
        );
        assert_eq!(
            world.resource_mut::<MapMgr>()[purchase_tile].secondary_owner_nation,
            Some(MajorNationId::new(0))
        );
        assert!(
            world.resource_mut::<MapMgr>()[capital]
                .flags
                .contains(TileFlags::PROVINCE_CAPITAL_FORTIFICATION)
        );
        assert_eq!(fort_level(ProvinceId::new(0), world), FortLevel::One);
        assert!(
            world.resource_mut::<MapMgr>()[depot_tile]
                .flags
                .contains(TileFlags::DEPOT)
        );
        assert!(
            nation_records(world)
                .major(MajorNationId::new(0))
                .towns
                .get(&depot_tile)
                .is_some_and(|town| town.enabled == 0 && town.active)
        );
        assert!(
            world.resource_mut::<MapMgr>()[port_tile]
                .flags
                .contains(TileFlags::PORT)
        );
        assert_eq!(
            nation_records(world)
                .major(ai)
                .auto
                .as_ref()
                .unwrap()
                .zone_targets,
            [AiTargetState::Unmarked]
        );
        assert!(
            nation_records(world)
                .major(MajorNationId::new(0))
                .towns
                .get(&port_tile)
                .is_some_and(|town| town.enabled == 1 && !town.active)
        );
        assert_eq!(advance_turn(OPTIONS, world), TurnStop::TownNaming);
        let depot =
            current_town_naming(world.resource::<TurnContinuation>()).expect("the depot town");
        assert_eq!(
            (depot.nation, depot.tile),
            (MajorNationId::new(0), depot_tile)
        );
        assert!((1..=8).contains(&depot.suggestion));
        let waiting = GameSnapshot::capture(world);
        assert_eq!(advance_turn(OPTIONS, world), TurnStop::TownNaming);
        assert!(
            GameSnapshot::capture(world) == waiting,
            "waiting must not draw another suggestion"
        );

        assert_eq!(
            answer(
                crate::TurnAnswer::TownName("Depot Name".to_owned()),
                OPTIONS,
                world
            )
            .unwrap(),
            TurnStop::TownNaming
        );
        assert_eq!(
            nation_records(world).major(MajorNationId::new(0)).towns[&depot_tile].name,
            "Depot Name"
        );
        let port =
            current_town_naming(world.resource::<TurnContinuation>()).expect("the port town");
        assert_eq!((port.nation, port.tile), (MajorNationId::new(0), port_tile));
        assert!(
            matches!(
                &world.resource::<Ocean>().zones[..],
                [ZoneKind::PortZone(port)] if port.port_tile == port_tile
                    && port.zone.target_tile == Some(sea_tile)
            ),
            "port completion should create a live port zone, got {:?}",
            world.resource_mut::<Ocean>().zones
        );
        assert_eq!(
            world.resource_mut::<MapMgr>()[sea_tile].action,
            TileAction::try_from_retail(3),
            "EnsurePortZone stamps Anchor on the chosen sea tile"
        );
        let mut order_of = |id| {
            let unit = entity(CivilianUnitId::new(id), world);
            world.get::<CivilianWorkOrder>(unit).cloned().unwrap()
        };
        assert_eq!(order_of(7), CivilianWorkOrder::Sleep);
        assert_eq!(order_of(8), CivilianWorkOrder::Idle);
        assert!(matches!(
            order_of(9),
            CivilianWorkOrder::DevelopResource { turns: 2, .. }
        ));
    }

    #[test]
    fn protectorate_can_win_a_dispute_but_cannot_advance_the_purchase() {
        let independent = MajorNationId::new(0);
        let protectorate = MajorNationId::new(1);
        let owner = NationId::new(2);
        let tile = interior().0;
        let mut state = crate::test_support::game_state();
        state.diplomacy.standings[protectorate.nation()][owner] = 60;
        state.diplomacy.standings[independent.nation()][owner] = 50;
        let world = &mut state.start();
        *world.nation_mut::<CountryStatus>(protectorate) = CountryStatus::ProtectorateOf(owner);
        let order = CivilianWorkOrder::PurchaseLand {
            source: tile,
            turns: 1,
        };
        let [loser, winner] = [independent, protectorate].map(|buyer| {
            civilian_on(
                world,
                i32::from(buyer.get()) + 1,
                CivilianUnitKind::Developer,
                tile,
                order.clone(),
                buyer.nation(),
            )
        });
        world.resource_mut::<MapMgr>()[tile].owner_nation = Some(TileOwnerTag::from_nation(owner));
        let rng = *world.resource::<SimulationRng>();

        world.run_schedule(crate::RetailStep::Civilians);

        assert_eq!(*world.resource::<SimulationRng>(), rng);
        assert_eq!(
            world.get::<CivilianWorkOrder>(loser),
            Some(&CivilianWorkOrder::Idle)
        );
        assert_eq!(world.get::<CivilianWorkOrder>(winner), Some(&order));
        assert_eq!(
            world.resource::<MapMgr>()[tile].secondary_owner_nation,
            None
        );
    }

    #[test]
    fn eliminated_owners_no_longer_contest_land_purchases() {
        let world = &mut crate::test_support::game_state().start();
        let tile = interior().0;
        let owner = NationId::new(2);
        let survivor = MajorNationId::new(1);
        let eliminated = MajorNationId::new(0);
        for id in [survivor, eliminated] {
            civilian_on(
                world,
                i32::from(id.get()) + 1,
                CivilianUnitKind::Developer,
                tile,
                CivilianWorkOrder::PurchaseLand {
                    source: tile,
                    turns: 1,
                },
                id.nation(),
            );
            world.resource_mut::<DiplomacyState>().standings[id.nation()][owner] = 45;
        }
        world.resource_mut::<MapMgr>()[tile].owner_nation = Some(TileOwnerTag::from_nation(owner));
        remove_major(eliminated, world);
        let rng = *world.resource_mut::<SimulationRng>();
        world.run_schedule(crate::RetailStep::Civilians);
        assert_eq!(
            world.resource_mut::<MapMgr>()[tile].secondary_owner_nation,
            Some(survivor)
        );
        assert_eq!(*world.resource::<SimulationRng>(), rng);
        assert!(available_land_sales(world).is_empty());
    }

    #[test]
    fn a_tied_purchase_uses_live_tile_order_and_refunds_the_loser_once() {
        let world = &mut crate::test_support::game_state().start();
        let tile = interior().0;
        let owner = NationId::new(2);
        let a = MajorNationId::new(0);
        let b = MajorNationId::new(1);
        let order = CivilianWorkOrder::PurchaseLand {
            source: tile,
            turns: 1,
        };
        let first = civilian_on(
            world,
            21,
            CivilianUnitKind::Developer,
            tile,
            order.clone(),
            a.nation(),
        );
        let second = civilian_on(
            world,
            22,
            CivilianUnitKind::Developer,
            tile,
            order,
            b.nation(),
        );
        world.resource_mut::<MapMgr>()[tile].owner_nation = Some(TileOwnerTag::from_nation(owner));
        world.resource_mut::<MapMgr>()[tile].edge_resources = [Some(ResourceKind::Gems), None];
        for nation in [a, b] {
            world.resource_mut::<DiplomacyState>().standings[nation.nation()][owner] = 45;
            world.nation_mut::<DiplomacyEligible>(nation).0 = true;
        }
        let before = world.nation::<Treasury>(a).0;
        assert_eq!(front(tile, world), Some(second));
        select(first, world);
        assert_eq!(front(tile, world), Some(first));
        let mut expected = *world.resource_mut::<SimulationRng>();
        assert_eq!(expected.next_crt_rand() & 1, 1);
        world.run_schedule(crate::RetailStep::Civilians);
        assert_eq!(*world.resource::<SimulationRng>(), expected);
        assert_eq!(
            world.resource_mut::<MapMgr>()[tile].secondary_owner_nation,
            Some(b)
        );
        assert_eq!(world.nation::<Treasury>(a).0, before + 10_000);
        assert_eq!(
            available_land_sales(world),
            vec![LandSale {
                tile,
                nation: b.nation()
            }]
        );
        assert_eq!(front(tile, world), Some(first));
        world.run_schedule(crate::RetailStep::Civilians);
        assert_eq!(*world.resource::<SimulationRng>(), expected);
        assert_eq!(world.nation::<Treasury>(a).0, before + 10_000);
    }

    #[test]
    fn roster_swaps_preserve_other_nations_and_the_stack_on_the_tile() {
        let world = &mut crate::test_support::game_state().start();
        let tile = interior().0;
        let nation = NationId::new(0);
        let mut add =
            |id, kind, owner| civilian_on(world, id, kind, tile, CivilianWorkOrder::Idle, owner);
        let a = add(1, CivilianUnitKind::Farmer, nation);
        let foreign = add(2, CivilianUnitKind::Engineer, NationId::new(1));
        let b = add(3, CivilianUnitKind::Farmer, nation);
        let miner = add(4, CivilianUnitKind::Miner, nation);
        select(b, world);
        world.run_schedule(crate::RetailStep::Civilians);
        assert_eq!(
            world.access(|civilians: StandingCivilians| civilian_roster(&civilians)),
            [miner, foreign, b, a]
        );
        assert_eq!(first_idle(nation, world).unwrap(), miner);
        assert_eq!(front(tile, world), Some(b));
        move_to(b, interior().1, world);
        assert_eq!(front(tile, world), Some(miner));
        assert_eq!(depth(miner, world), 0);
        assert_eq!(depth(foreign, world), 1);
        assert_eq!(depth(a, world), 2);
        assert!(disband(miner, world).is_ok());
        assert_eq!(front(tile, world), Some(foreign));
        assert_eq!(depth(foreign, world), 0);
        assert_eq!(depth(a, world), 1);
        assert_eq!(
            world.access(|civilians: StandingCivilians, work: CurrentWork| {
                selectable_civilian_on_tile(tile, nation, &civilians, &work)
            }),
            Some(a)
        );
    }

    #[test]
    fn protectorates_are_skipped_and_humans_sort_by_unit_kind() {
        let world = &mut crate::test_support::game_state().start();
        let (first, second) = interior();
        let nation = NationId::new(0);
        let farmer = civilian_on(
            world,
            2,
            CivilianUnitKind::Farmer,
            first,
            CivilianWorkOrder::Idle,
            nation,
        );
        let miner = civilian_on(
            world,
            3,
            CivilianUnitKind::Miner,
            second,
            CivilianWorkOrder::DevelopResource {
                source: second,
                turns: 1,
            },
            nation,
        );

        world.access(
            |nations: Res<NationEntities>, mut statuses: Query<&mut CountryStatus>| {
                set_country_status(
                    nation,
                    CountryStatus::ProtectorateOf(NationId::new(1)),
                    &nations,
                    &mut statuses,
                )
            },
        );
        world.run_schedule(crate::RetailStep::Civilians);
        assert_eq!(
            *world.get::<CivilianUnitKind>(farmer).unwrap(),
            CivilianUnitKind::Farmer
        );
        assert!(matches!(
            *world.get::<CivilianWorkOrder>(miner).unwrap(),
            CivilianWorkOrder::DevelopResource { .. }
        ));

        world.access(
            |nations: Res<NationEntities>, mut statuses: Query<&mut CountryStatus>| {
                set_country_status(nation, CountryStatus::Independent, &nations, &mut statuses)
            },
        );
        world.run_schedule(crate::RetailStep::Civilians);
        assert_eq!(
            *world.get::<CivilianUnitKind>(miner).unwrap(),
            CivilianUnitKind::Miner
        );
        assert_eq!(
            *world.get::<CivilianUnitKind>(farmer).unwrap(),
            CivilianUnitKind::Farmer
        );
        assert_eq!(
            *world.get::<CivilianWorkOrder>(miner).unwrap(),
            CivilianWorkOrder::Idle
        );
    }

    #[test]
    fn civilian_toolbar_orders_preserve_retail_idle_modes() {
        let world = &mut crate::test_support::game_state().start();
        let tile = interior().0;
        let nation = NationId::new(0);
        let unit = civilian_on(
            world,
            2,
            CivilianUnitKind::Engineer,
            tile,
            CivilianWorkOrder::Idle,
            nation,
        );

        assert!(set_aside(unit, CivilianIdleOrderMode::Later, world).is_ok());
        assert_eq!(
            *world.get::<CivilianWorkOrder>(unit).unwrap(),
            CivilianWorkOrder::Later
        );
        assert!(set_aside(unit, CivilianIdleOrderMode::Done, world).is_ok());
        assert_eq!(
            *world.get::<CivilianWorkOrder>(unit).unwrap(),
            CivilianWorkOrder::Done
        );
        assert!(set_aside(unit, CivilianIdleOrderMode::Sleep, world).is_err());
    }

    #[test]
    fn disbanding_specialist_returns_expert_and_unlinks_unit() {
        let world = &mut crate::test_support::game_state().start();
        let tile = interior().0;
        let nation = NationId::new(0);
        let major = MajorNationId::new(0);
        let before = world.nation::<Workforce>(major).clone();
        let unit = civilian_on(
            world,
            2,
            CivilianUnitKind::Engineer,
            tile,
            CivilianWorkOrder::Idle,
            nation,
        );

        assert!(disband(unit, world).is_ok());
        assert!(world.get_entity(unit).is_err());
        assert_eq!(front(tile, world), None);
        let after = world.nation::<Workforce>(major);
        assert_eq!(after.count(), before.count() + 1);
        assert_eq!(after.strength(), before.strength() + 4);
        assert_eq!(
            after.baseline_labor().high,
            before.baseline_labor().high + 1
        );
        assert_eq!(
            after.production_labor().high,
            before.production_labor().high + 1
        );
    }
}
