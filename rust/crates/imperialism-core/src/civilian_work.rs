use crate::ai_civilian::process_ai_civilian_orders;
use crate::civilian_phase::{
    apply_town_transport_links, can_build_port_at_tile, collect_land_resources,
    resource_connection_map,
};
use crate::military_phase::nation_is_eligible_for_optional_phase;
use crate::ocean::ensure_port_zone_for_tile;
use crate::*;
use bevy_ecs::prelude::{Query, Res, ResMut, World};

/// One-shot feedback delivered when TCivMgr::Cycle activates an idle unit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CivilianCompletion {
    MineralsDiscovered,
    Rail,
    Depot,
    Port,
    Development(CivilianUnitKind),
}

/// A recovered civilian work-order kind.
#[derive(Clone, Debug, serde::Deserialize, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CivilianWorkOrder {
    Idle,
    Redeploy { source: TileId, turns: i16 },
    Sleep,
    Later,
    Done,
    LayRail { segment: RailSegment, turns: i16 },
    BuildDepot { source: TileId, turns: i16 },
    BuildPort { source: TileId, turns: i16 },
    Prospect { source: TileId, turns: i16 },
    DevelopResource { source: TileId, turns: i16 },
    BuildFort { source: TileId, turns: i16 },
    PurchaseLand { source: TileId, turns: i16 },
}

impl CivilianUnitState {
    /// Compare units sharing a tile. The preferred nation's front unit
    /// precedes the other owners, whose relative stack order is preserved.
    pub fn stack_priority_for(&self, preferred: NationId) -> impl Ord + use<> {
        (self.owner_nation != preferred, self.stack_depth)
    }
}

impl CivilianWorkOrder {
    pub fn is_selectable(&self) -> bool {
        matches!(self, Self::Idle | Self::Sleep | Self::Later)
    }

    /// True when this order becomes idle on this turn.
    fn advance(&mut self) -> bool {
        let turns = match self {
            Self::LayRail { turns, .. }
            | Self::BuildDepot { turns, .. }
            | Self::BuildPort { turns, .. }
            | Self::Prospect { turns, .. }
            | Self::DevelopResource { turns, .. }
            | Self::BuildFort { turns, .. }
            | Self::PurchaseLand { turns, .. } => turns,
            Self::Sleep | Self::Idle => return false,
            Self::Redeploy { .. } | Self::Later | Self::Done => return true,
        };
        *turns -= 1;
        *turns == 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
pub struct RailSegment {
    origin: TileId,
    destination: TileId,
    direction: HexDirection,
}

impl<'de> serde::Deserialize<'de> for RailSegment {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(serde::Deserialize)]
        struct SerializedRailSegment {
            origin: TileId,
            destination: TileId,
            direction: HexDirection,
        }

        let segment = SerializedRailSegment::deserialize(deserializer)?;
        let valid = Self::between(
            crate::MapTopology::Wrapping,
            segment.origin,
            segment.destination,
        )
        .is_some_and(|valid| valid.direction == segment.direction);
        valid
            .then_some(Self {
                origin: segment.origin,
                destination: segment.destination,
                direction: segment.direction,
            })
            .ok_or_else(|| serde::de::Error::custom("rail segment is not an adjacent direction"))
    }
}
impl RailSegment {
    pub fn between(
        topology: crate::MapTopology,
        origin: TileId,
        destination: TileId,
    ) -> Option<Self> {
        let direction = crate::MapGeometry::new(topology).direction_to(origin, destination)?;
        Some(Self {
            origin,
            destination,
            direction,
        })
    }
    pub const fn origin(self) -> TileId {
        self.origin
    }
    pub const fn destination(self) -> TileId {
        self.destination
    }
    pub const fn direction(self) -> HexDirection {
        self.direction
    }
}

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
    SelectUnit(CivilianUnitId),
    MoveUnit,
    EngineerSameTile,
    EngineerDirection14,
    EngineerDirection03,
    EngineerDirection25,
    Prospect,
    DevelopResource(CivilianUnitKind),
    ShowOrderReport(CivilianUnitId),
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
pub fn activate_civilian_selection(unit: CivilianUnitId, civilian_units: &mut CivilianUnits) {
    if let Some(tile) = civilian_units.get(&unit).and_then(|u| u.location.tile()) {
        move_civilian_to(unit, tile, civilian_units);
    }
}

/// Consume feedback only on an automatic cycle. Manual activation leaves
/// the marker intact, as does a cycle while the unit is still working.
pub(crate) fn take_civilian_completion(
    id: CivilianUnitId,
    turn: &TurnState,
    civilian_units: &mut CivilianUnits,
) -> Option<CivilianCompletion> {
    let unit = civilian_units.get_mut(&id)?;
    if unit.nation != turn.active_nation || unit.order != CivilianWorkOrder::Idle {
        return None;
    }
    unit.completion.take()
}

/// Without a selected civilian, TCivMgr uses CanBeOrdered. With a selection
/// a different unit on the clicked tile must actually be idle.
pub fn unselected_civilian_action(
    tile: TileId,
    turn: &TurnState,
    map: &MapMgr,
    civilian_units: &CivilianUnits,
) -> CivilianTileAction {
    let Some((id, unit)) = civilian_on_tile_for_nation(tile, turn.active_nation, civilian_units)
    else {
        return CivilianTileAction::None;
    };
    if !unit.order.is_selectable() {
        CivilianTileAction::ShowOrderReport(id)
    } else if map[tile].flags.contains(TileFlags::CITY_MARKER) {
        CivilianTileAction::None
    } else {
        CivilianTileAction::SelectUnit(id)
    }
}

/// `TCivMgr::ResolveCivilianTileOrderActionCode` for a selected civilian.
pub fn civilian_tile_action(
    unit: CivilianUnitId,
    tile: TileId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    forts: &Query<&Fortification>,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &Nations,
    civilian_units: &CivilianUnits,
) -> CivilianTileAction {
    let Some(selected) = civilian_units.get(&unit) else {
        return CivilianTileAction::Blocked;
    };
    let Some(origin) = selected.location().tile() else {
        return CivilianTileAction::Blocked;
    };
    if bounded_seam_tile(map, tile) {
        return CivilianTileAction::Blocked;
    }
    let occupant = civilian_on_tile_for_nation(tile, selected.owner_nation, civilian_units);
    if let Some((clicked, state)) = occupant
        && clicked != unit
    {
        return if matches!(state.order, CivilianWorkOrder::Idle) {
            CivilianTileAction::SelectUnit(clicked)
        } else {
            CivilianTileAction::ShowOrderReport(clicked)
        };
    }
    if !civilian_target_eligible(
        selected, tile, map, provinces, forts, technology, diplomacy, nations,
    ) {
        if let Some((clicked, state)) = occupant {
            return if state.order.is_selectable() {
                CivilianTileAction::SelectUnit(clicked)
            } else {
                CivilianTileAction::ShowOrderReport(clicked)
            };
        }
        return if can_assign_civilian_to_tile(selected, tile, map, diplomacy, nations) {
            CivilianTileAction::MoveUnit
        } else {
            CivilianTileAction::Blocked
        };
    }
    match selected.unit_type {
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
        | CivilianUnitKind::Driller => CivilianTileAction::DevelopResource(selected.unit_type),
    }
}

/// Apply a previously classified order before the unit moves off the source tile.
pub(crate) fn apply_civilian_order(
    unit: CivilianUnitId,
    tile: TileId,
    action: CivilianTileAction,
    map: &mut MapMgr,
    technology: &TechnologyState,
    nations: &mut Nations,
    civilian_units: &mut CivilianUnits,
) -> Result<(), CivilianOrderRejection> {
    let source = civilian_units
        .get(&unit)
        .and_then(|unit| unit.location().tile())
        .ok_or(CivilianOrderRejection::Blocked)?;
    match action {
        CivilianTileAction::Blocked
        | CivilianTileAction::None
        | CivilianTileAction::SelectUnit(_)
        | CivilianTileAction::ShowOrderReport(_) => Err(CivilianOrderRejection::Blocked),
        CivilianTileAction::MoveUnit => {
            set_civilian_work_order(
                unit,
                CivilianWorkOrder::Redeploy { source, turns: 0 },
                civilian_units,
            );
            move_civilian_to(unit, tile, civilian_units);
            Ok(())
        }
        CivilianTileAction::EngineerSameTile => {
            Err(CivilianOrderRejection::ConstructionRequiresChoice)
        }
        CivilianTileAction::EngineerDirection14
        | CivilianTileAction::EngineerDirection03
        | CivilianTileAction::EngineerDirection25 => {
            order_rail_construction(unit, tile, map, technology, nations, civilian_units).map_err(
                |error| match error {
                    RailOrderRejection::InsufficientFunds => {
                        CivilianOrderRejection::InsufficientFunds
                    }
                    RailOrderRejection::IneligibleUnit | RailOrderRejection::InvalidTarget => {
                        CivilianOrderRejection::Blocked
                    }
                },
            )
        }
        CivilianTileAction::Prospect => {
            move_civilian_to(unit, tile, civilian_units);
            set_civilian_work_order(
                unit,
                CivilianWorkOrder::Prospect { source, turns: 1 },
                civilian_units,
            );
            Ok(())
        }
        CivilianTileAction::DevelopResource(kind) => {
            let nation = MajorNationId::from_nation(civilian_units[&unit].owner_nation)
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
            let major = nations.major(nation);
            let available =
                (major.common.treasury + major.economy.diplomacy_budget_base / 10).max(0);
            if available < cost {
                return Err(CivilianOrderRejection::InsufficientFunds);
            }
            nations.major_mut(nation).common.treasury -= cost;
            move_civilian_to(unit, tile, civilian_units);
            set_civilian_work_order(
                unit,
                CivilianWorkOrder::DevelopResource { source, turns: 3 },
                civilian_units,
            );
            // Development sets the marker on issue, unlike construction.
            let worker = civilian_units.get_mut(&unit).expect("selected civilian");
            worker.completion = Some(CivilianCompletion::Development(worker.unit_type));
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
    unit: CivilianUnitId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    forts: &Query<&Fortification>,
    technology: &TechnologyState,
    civilian_units: &CivilianUnits,
) -> Vec<EngineerConstructionOption> {
    let Some((tile, nation)) = construction_engineer(unit, civilian_units) else {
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
    unit: CivilianUnitId,
    turn: &TurnState,
    map_state: &MapMgr,
    provinces: &ProvinceEntities,
    forts: &Query<&Fortification>,
    development: &Query<&Development>,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &Nations,
    civilian_units: &CivilianUnits,
    patrols: &SeaPatrols,
) -> Vec<(EngineerConstructionOption, ResourceTable<i16>)> {
    let Some((origin, nation)) = construction_engineer(unit, civilian_units) else {
        return Vec::new();
    };
    let owner = Some(TileOwnerTag::from_nation(nation.nation()));
    let connected = resource_connection_map(nation, turn, map_state, diplomacy, nations, patrols);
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
        unit,
        map_state,
        provinces,
        forts,
        technology,
        civilian_units,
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
    unit: CivilianUnitId,
    choice: EngineerConstructionChoice,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    forts: &Query<&Fortification>,
    technology: &TechnologyState,
    nations: &mut Nations,
    civilian_units: &mut CivilianUnits,
) -> Result<(), CivilianOrderRejection> {
    let option =
        engineer_construction_options(unit, map, provinces, forts, technology, civilian_units)
            .into_iter()
            .find(|option| option.choice == choice)
            .ok_or(CivilianOrderRejection::Blocked)?;
    let engineer = &civilian_units[&unit];
    let source = engineer
        .location
        .tile()
        .expect("construction engineer is on the strategic map");
    let nation = MajorNationId::from_nation(engineer.owner_nation)
        .expect("engineers belong to major nations");
    if civilian_construction_available_cash(nation, nations) < option.cost {
        return Err(CivilianOrderRejection::InsufficientFunds);
    }
    nations.major_mut(nation).common.treasury -= option.cost;
    // TCivMgr::EngineerClick in the executable sends order 6 for the
    // 'rail' (depot) button at 0x4d3c14 and order 12 for 'fort' at 0x4d3f33.
    let order = match choice {
        EngineerConstructionChoice::Fort => CivilianWorkOrder::BuildFort { source, turns: 4 },
        EngineerConstructionChoice::Depot => CivilianWorkOrder::BuildDepot { source, turns: 3 },
        EngineerConstructionChoice::Port => CivilianWorkOrder::BuildPort { source, turns: 3 },
    };
    set_civilian_work_order(unit, order, civilian_units);
    Ok(())
}

pub fn developer_tile_purchase_cost(tile: TileId, map: &MapMgr, market: &TradeMarketState) -> i32 {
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
    unit: CivilianUnitId,
    tile: TileId,
    map: &MapMgr,
    market: &TradeMarketState,
    nations: &Nations,
    civilian_units: &CivilianUnits,
) -> bool {
    let Some(developer) = civilian_units.get(&unit) else {
        return false;
    };
    let Some(nation) = MajorNationId::from_nation(developer.owner_nation) else {
        return false;
    };
    civilian_construction_available_cash(nation, nations)
        >= developer_tile_purchase_cost(tile, map, market)
}

pub(crate) fn confirm_developer_tile_purchase(
    unit: CivilianUnitId,
    tile: TileId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    forts: &Query<&Fortification>,
    market: &TradeMarketState,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &mut Nations,
    civilian_units: &mut CivilianUnits,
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
        civilian_units,
    ) != CivilianTileAction::PurchaseLand
    {
        return Err(CivilianOrderRejection::Blocked);
    }
    let source = civilian_units[&unit]
        .location
        .tile()
        .expect("selected developer is on the strategic map");
    let nation = MajorNationId::from_nation(civilian_units[&unit].owner_nation)
        .expect("developers belong to major nations");
    let cost = developer_tile_purchase_cost(tile, map, market);
    if civilian_construction_available_cash(nation, nations) < cost {
        return Err(CivilianOrderRejection::InsufficientFunds);
    }
    nations.major_mut(nation).common.treasury -= cost;
    move_civilian_to(unit, tile, civilian_units);
    set_civilian_work_order(
        unit,
        CivilianWorkOrder::PurchaseLand { source, turns: 1 },
        civilian_units,
    );
    Ok(())
}

/// Retail `TCivMgr::HandleCivilianReportDecision` cancel branch.
pub(crate) fn cancel_civilian_work_order(
    unit: CivilianUnitId,
    map: &mut MapMgr,
    provinces: &ProvinceEntities,
    forts: &Query<&Fortification>,
    market: &TradeMarketState,
    nations: &mut Nations,
    civilian_units: &mut CivilianUnits,
) -> Result<(), CivilianOrderRejection> {
    let Some(civilian) = civilian_units.get(&unit) else {
        return Err(CivilianOrderRejection::Blocked);
    };
    let nation = MajorNationId::from_nation(civilian.owner_nation)
        .expect("civilian work orders belong to major nations");
    let tile = civilian
        .location
        .tile()
        .ok_or(CivilianOrderRejection::Blocked)?;
    let order = civilian.order.clone();
    let (source, refund) = match order {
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
            let extractive = matches!(
                civilian.unit_type,
                CivilianUnitKind::Miner | CivilianUnitKind::Driller
            );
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
    nations.major_mut(nation).common.treasury += refund;
    civilian_units
        .get_mut(&unit)
        .expect("civilian remains present")
        .order = CivilianWorkOrder::Idle;
    move_civilian_to(unit, source, civilian_units);
    activate_civilian_selection(unit, civilian_units);
    Ok(())
}

fn civilian_construction_available_cash(nation: MajorNationId, nations: &Nations) -> i32 {
    let major = nations.major(nation);
    (major.common.treasury + major.economy.diplomacy_budget_base / 100).max(0)
}

pub fn is_civilian_target_eligible(
    unit: CivilianUnitId,
    tile: TileId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    forts: &Query<&Fortification>,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &Nations,
    civilian_units: &CivilianUnits,
) -> bool {
    civilian_units.get(&unit).is_some_and(|state| {
        civilian_target_eligible(
            state, tile, map, provinces, forts, technology, diplomacy, nations,
        )
    })
}

fn civilian_target_eligible(
    unit: &CivilianUnitState,
    tile: TileId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    forts: &Query<&Fortification>,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &Nations,
) -> bool {
    let Some(nation) = MajorNationId::from_nation(unit.owner_nation) else {
        return false;
    };
    let state = &map[tile];
    let kind = unit.unit_type;
    match kind {
        CivilianUnitKind::Engineer => unit.location.tile().is_some_and(|origin| {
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
        CivilianUnitKind::Fisherman => {
            fishing_target_eligible(nation, tile, map, technology, nations)
        }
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
    unit: CivilianUnitId,
    destination: TileId,
    map: &mut MapMgr,
    technology: &TechnologyState,
    nations: &mut Nations,
    civilian_units: &mut CivilianUnits,
) -> Result<(), RailOrderRejection> {
    let (origin, nation) =
        construction_engineer(unit, civilian_units).ok_or(RailOrderRejection::IneligibleUnit)?;
    let segment = rail_construction_target(origin, nation, destination, map, technology)?;
    let cost = rail_cost(map[segment.destination()].terrain);
    let major = nations.major(nation);
    if major
        .economy
        .available_diplomacy_budget(major.common.treasury)
        < cost
    {
        return Err(RailOrderRejection::InsufficientFunds);
    }
    nations.major_mut(nation).common.treasury -= cost;
    map[segment.origin()]
        .pending_rail_links
        .insert_direction(segment.direction());
    map[segment.destination()]
        .pending_rail_links
        .insert_direction(segment.direction().opposite());
    civilian_units
        .get_mut(&unit)
        .expect("rail construction unit remains present")
        .order = CivilianWorkOrder::LayRail { segment, turns: 1 };
    move_civilian_to(unit, segment.destination(), civilian_units);
    Ok(())
}

/// Neighbor tiles `DimByEngineering` would leave undimmed for a rail click.
pub fn rail_construction_destinations(
    unit: CivilianUnitId,
    map: &MapMgr,
    technology: &TechnologyState,
    civilian_units: &CivilianUnits,
) -> [Option<TileId>; 6] {
    let Some((origin, nation)) = construction_engineer(unit, civilian_units) else {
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
    id: CivilianUnitId,
    civilian_units: &CivilianUnits,
) -> Option<(TileId, MajorNationId)> {
    let unit = civilian_units.get(&id)?;
    if unit.unit_type != CivilianUnitKind::Engineer || !unit.order.is_selectable() {
        return None;
    }
    let origin = unit.location.tile()?;
    let nation =
        MajorNationId::from_nation(unit.owner_nation).expect("engineers belong to a major nation");
    Some((origin, nation))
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
    unit: &CivilianUnitState,
    tile: TileId,
    map: &MapMgr,
    diplomacy: &DiplomacyState,
    nations: &Nations,
) -> bool {
    if unit.location.tile() == Some(tile)
        || map[tile].gate == 0
        || (map[tile].flags.contains(TileFlags::BASE_TRANSPORT)
            && unit.unit_type != CivilianUnitKind::Engineer)
    {
        return false;
    }
    let Some(owner) = map[tile].owner_nation.and_then(TileOwnerTag::nation) else {
        return false;
    };
    if MajorNationId::from_nation(owner).is_some() {
        return owner == unit.owner_nation;
    }
    unit.unit_type != CivilianUnitKind::Engineer
        && (diplomacy.mission_levels[unit.owner_nation][owner] == DiplomaticMissionLevel::Embassy
            || nations.country_status(owner) == Some(CountryStatus::ColonyOf(unit.owner_nation)))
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
    nations: &Nations,
) -> bool {
    map[tile].terrain == TerrainKind::Water
        && nations.major(nation).towns.iter().any(|(&town, state)| {
            state.enabled != 0
                && map
                    .geometry()
                    .neighbors(town)
                    .into_iter()
                    .flatten()
                    .any(|neighbor| neighbor == tile && map[neighbor].region == map[town].region)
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
    civilian_units: &CivilianUnits,
) -> Option<CivilianUnitId> {
    civilians_on_tile(tile, civilian_units)
        .filter(|(_, unit)| unit.owner_nation == nation && unit.order.is_selectable())
        .min_by_key(|(_, unit)| unit.stack_depth)
        .map(|(id, _)| id)
}

/// Owner-matched civilian standing on `tile`, idle or not.
pub fn civilian_on_tile_for_nation(
    tile: TileId,
    nation: NationId,
    civilian_units: &CivilianUnits,
) -> Option<(CivilianUnitId, &CivilianUnitState)> {
    civilians_on_tile(tile, civilian_units)
        .min_by_key(|(_, unit)| unit.stack_priority_for(nation))
        .filter(|(_, unit)| unit.owner_nation == nation)
}

/// `TCivMgr::ResetCycle` only brings back units deferred with Later.
pub fn reset_civilian_cycle(nation: NationId, civilian_units: &mut CivilianUnits) {
    for unit in civilian_units.values_mut() {
        if unit.nation() == nation && unit.order == CivilianWorkOrder::Later {
            unit.order = CivilianWorkOrder::Idle;
        }
    }
}

/// `TCivMgr::ClearNationCivilianActionModesAndCycleSelection` unit walk.
pub(crate) fn clear_nation_civilian_action_modes(
    nation: NationId,
    civilian_units: &mut CivilianUnits,
) {
    for unit in civilian_units.values_mut() {
        if unit.nation() != nation {
            continue;
        }
        if matches!(
            unit.order,
            CivilianWorkOrder::Sleep | CivilianWorkOrder::Later | CivilianWorkOrder::Done
        ) {
            unit.order = CivilianWorkOrder::Idle;
        }
    }
}

/// `TCivMgr::OrderAndCycle` world-state mutation; selection cycling is app-side.
pub(crate) fn set_civilian_idle_order(
    id: CivilianUnitId,
    mode: CivilianIdleOrderMode,
    civilian_units: &mut CivilianUnits,
) -> Result<(), OrderRefused> {
    let Some(unit) = civilian_units.get_mut(&id) else {
        return Err(OrderRefused);
    };
    if !unit.order.is_selectable() {
        return Err(OrderRefused);
    }
    unit.order = match mode {
        CivilianIdleOrderMode::Sleep => CivilianWorkOrder::Sleep,
        CivilianIdleOrderMode::Later => CivilianWorkOrder::Later,
        CivilianIdleOrderMode::Done => CivilianWorkOrder::Done,
    };
    Ok(())
}

/// `TCivUnit::ResetCivWorkOrderAndRefreshCounters` used by confirmed disband.
pub(crate) fn remove_disbanded_civilian(
    id: CivilianUnitId,
    turn: &TurnState,
    nations: &mut Nations,
    civilian_units: &mut CivilianUnits,
    pending: &mut PendingWorkState,
) -> Result<(), OrderRefused> {
    let Some(unit) = remove_civilian_unit(id, civilian_units) else {
        return Err(OrderRefused);
    };
    let kind = unit.unit_type;
    let nation = unit.owner_nation;
    if kind == CivilianUnitKind::Developer {
        let audience = MajorNationId::from_nation(turn.active_nation);
        pending.queue_newspaper_event(PendingNewspaperEvent::Miscellaneous {
            audience,
            story_code: 0,
        });
    } else {
        let nation = MajorNationId::from_nation(nation)
            .expect("civilian specialists belong to a major nation");
        nations.city_mut(nation).population.add_expert(1);
    }
    Ok(())
}

/// Retail `TSimMgr::DoCivilians`.
pub fn do_civilians(world: &mut World) {
    world.access(
        |map: Res<MapMgr>,
         mut rng: ResMut<RngState>,
         market: Res<TradeMarketState>,
         diplomacy: Res<DiplomacyState>,
         mut nations: ResMut<Nations>,
         mut civilian_units: ResMut<CivilianUnits>,
         mut pending: ResMut<PendingWorkState>| {
            resolve_civilian_disputes(
                &map,
                &mut rng,
                &market,
                &diplomacy,
                &mut nations,
                &mut civilian_units,
                &mut pending,
            )
        },
    );
    for nation in MajorNationId::all() {
        if world.access(|nations: Res<Nations>| {
            !nation_is_eligible_for_optional_phase(nation.nation(), &nations)
        }) {
            continue;
        }
        if world.resource::<Nations>().major(nation).auto.is_none() {
            continue_civilian_orders(nation, world);
            world.access(|mut civilian_units: ResMut<CivilianUnits>| {
                sort_tracked_orders_by_type_priority(nation, &mut civilian_units)
            });
        } else {
            process_ai_civilian_orders(nation, world);
        }
    }
}

pub fn advance_civilian_work(civilian: CivilianUnitId, world: &mut World) {
    assert!(
        world.resource::<CivilianUnits>().contains_key(&civilian),
        "work advances a present unit"
    );
    continue_civilian_order(civilian, world);
}

pub(crate) fn continue_civilian_orders(nation: MajorNationId, world: &mut World) {
    let ids: Vec<CivilianUnitId> = world
        .resource::<CivilianUnits>()
        .iter()
        .filter(|(_, unit)| unit.nation == nation.nation())
        .map(|(&id, _)| id)
        .collect();
    for id in ids {
        continue_civilian_order(id, world);
    }
}

fn continue_civilian_order(id: CivilianUnitId, world: &mut World) {
    let mut civilian_units = world.resource_mut::<CivilianUnits>();
    let unit = civilian_units
        .get_mut(&id)
        .expect("civilian remains present");
    if !unit.order.advance() {
        return;
    }
    match std::mem::replace(&mut unit.order, CivilianWorkOrder::Idle) {
        CivilianWorkOrder::LayRail { segment, .. } => {
            unit.completion = Some(CivilianCompletion::Rail);
            complete_rail_construction(segment, &mut world.resource_mut::<MapMgr>());
        }
        CivilianWorkOrder::BuildDepot { .. } => {
            unit.completion = Some(CivilianCompletion::Depot);
            complete_depot_construction(id, world);
        }
        CivilianWorkOrder::BuildPort { .. } => {
            unit.completion = Some(CivilianCompletion::Port);
            complete_port_construction(id, world);
        }
        CivilianWorkOrder::Prospect { .. } => world.access(
            |mut map: ResMut<MapMgr>,
             technology: Res<TechnologyState>,
             nations: Res<Nations>,
             mut civilian_units: ResMut<CivilianUnits>| {
                complete_prospecting(id, &mut map, &technology, &nations, &mut civilian_units)
            },
        ),
        CivilianWorkOrder::DevelopResource { .. } => world.access(
            |mut map: ResMut<MapMgr>, civilian_units: Res<CivilianUnits>| {
                complete_resource_development(id, &mut map, &civilian_units)
            },
        ),
        CivilianWorkOrder::BuildFort { .. } => world.access(
            |mut map: ResMut<MapMgr>,
             provinces: Res<ProvinceEntities>,
             mut forts: Query<&mut Fortification>,
             civilian_units: Res<CivilianUnits>| {
                complete_fort_construction(id, &mut map, &provinces, &mut forts, &civilian_units)
            },
        ),
        CivilianWorkOrder::PurchaseLand { .. } => world.access(
            |mut map: ResMut<MapMgr>, civilian_units: Res<CivilianUnits>| {
                complete_land_purchase(id, &mut map, &civilian_units)
            },
        ),
        CivilianWorkOrder::Idle
        | CivilianWorkOrder::Later
        | CivilianWorkOrder::Done
        | CivilianWorkOrder::Sleep
        | CivilianWorkOrder::Redeploy { .. } => {}
    }
}

fn sort_tracked_orders_by_type_priority(nation: MajorNationId, civilian_units: &mut CivilianUnits) {
    // Sort only this nation's roster slots. Retail swaps each better
    // candidate immediately, which can reverse units of equal priority.
    let slots: Vec<_> = civilian_units
        .values()
        .enumerate()
        .filter_map(|(slot, unit)| (unit.nation == nation.nation()).then_some(slot))
        .collect();
    for (index, &outer) in slots.iter().enumerate() {
        for &inner in &slots[index + 1..] {
            if CIVILIAN_SORT_PRIORITY[civilian_units[inner].unit_type]
                < CIVILIAN_SORT_PRIORITY[civilian_units[outer].unit_type]
            {
                civilian_units.swap_indices(outer, inner);
            }
        }
    }
}

fn resolve_civilian_disputes(
    map: &MapMgr,
    rng: &mut RngState,
    market: &TradeMarketState,
    diplomacy: &DiplomacyState,
    nations: &mut Nations,
    civilian_units: &mut CivilianUnits,
    pending: &mut PendingWorkState,
) {
    // Only purchases can compete. Tile order and front-to-back order
    // within a tile both affect the sequence of random tie breaks.
    let mut purchases: Vec<_> = civilian_units
        .iter()
        .filter_map(|(&id, unit)| {
            if unit.unit_type == CivilianUnitKind::Developer
                && matches!(unit.order, CivilianWorkOrder::PurchaseLand { .. })
                && nations.common(unit.owner_nation).is_some()
            {
                Some((unit.location.tile()?, unit.stack_depth, id))
            } else {
                None
            }
        })
        .collect();
    purchases.sort_by_key(|&(tile, depth, _)| (tile, depth));
    for competing in purchases.chunk_by(|a, b| a.0 == b.0) {
        if competing.len() < 2 {
            continue;
        }
        let (tile, _, first) = competing[0];
        let tile_owner = map[tile]
            .owner_nation
            .and_then(TileOwnerTag::nation)
            .unwrap_or_else(|| NationId::new(0));
        let mut winner = first;
        let mut winning_standing =
            diplomacy.standings[civilian_units[&winner].owner_nation][tile_owner];
        for &(_, _, candidate) in &competing[1..] {
            let candidate_standing =
                diplomacy.standings[civilian_units[&candidate].owner_nation][tile_owner];
            if candidate_standing > winning_standing
                || (candidate_standing == winning_standing && rng.next_crt_rand() & 1 != 0)
            {
                winner = candidate;
                winning_standing = candidate_standing;
            }
        }

        let refund = developer_tile_purchase_cost(tile, map, market);
        let winner_nation = civilian_units[&winner].owner_nation;
        for &(_, _, loser) in competing {
            if loser == winner {
                continue;
            }
            let loser_nation = civilian_units[&loser].owner_nation;
            civilian_units
                .get_mut(&loser)
                .expect("civilian remains present")
                .order = CivilianWorkOrder::Idle;
            if let Some(major) = MajorNationId::from_nation(loser_nation) {
                nations.major_mut(major).common.treasury += refund;
                if nations.major(major).economy.diplomacy_eligible {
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

fn complete_resource_development(
    id: CivilianUnitId,
    map: &mut MapMgr,
    civilian_units: &CivilianUnits,
) {
    let unit = &civilian_units[&id];
    let tile = unit
        .location
        .tile()
        .expect("development orders are normalized with an on-map location");
    let uses_extractive_development = matches!(
        unit.unit_type,
        CivilianUnitKind::Miner | CivilianUnitKind::Driller
    );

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

fn complete_prospecting(
    id: CivilianUnitId,
    map: &mut MapMgr,
    technology: &TechnologyState,
    nations: &Nations,
    civilian_units: &mut CivilianUnits,
) {
    let unit = &civilian_units[&id];
    let tile = unit
        .location
        .tile()
        .expect("prospecting orders are normalized with an on-map location");
    let owner = MajorNationId::from_nation(unit.owner_nation)
        .expect("prospectors belong to a major nation");
    map[tile].development.resource_visible_to_majors[owner] = true;
    // TMapMgr::AreMineralsPresent checks raw code zero (cotton) before
    // scanning either slot. An absent resource is encoded as -1.
    let resources = map[tile].edge_resources;
    if nations.major(owner).economy.diplomacy_eligible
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
    {
        civilian_units.get_mut(&id).expect("prospector").completion =
            Some(CivilianCompletion::MineralsDiscovered);
    }
}

fn complete_land_purchase(id: CivilianUnitId, map: &mut MapMgr, civilian_units: &CivilianUnits) {
    let unit = &civilian_units[&id];
    let tile = unit
        .location
        .tile()
        .expect("land-purchase orders are normalized with an on-map location");
    let owner =
        MajorNationId::from_nation(unit.owner_nation).expect("developers belong to a major nation");
    map[tile].secondary_owner_nation = Some(owner);
}

fn complete_fort_construction(
    id: CivilianUnitId,
    map: &mut MapMgr,
    provinces: &ProvinceEntities,
    forts: &mut Query<&mut Fortification>,
    civilian_units: &CivilianUnits,
) {
    let tile = civilian_units[&id]
        .location
        .tile()
        .expect("fort orders are normalized with an on-map location");
    if let Some(province) = map[tile].province
        && let Some(capital) = map.provinces[province].city_tile
    {
        map[capital]
            .flags
            .insert(TileFlags::PROVINCE_CAPITAL_FORTIFICATION);
        provinces.write(province, forts).increment();
    }
}

fn complete_depot_construction(id: CivilianUnitId, world: &mut World) {
    let unit = &world.resource::<CivilianUnits>()[&id];
    let tile = unit
        .location
        .tile()
        .expect("depot orders are normalized with an on-map location");
    let nation =
        MajorNationId::from_nation(unit.owner_nation).expect("engineers belong to a major nation");
    queue_depot_construction(tile, nation, world);
    let _ = world.access(
        |turn: Res<TurnState>,
         map: Res<MapMgr>,
         diplomacy: Res<DiplomacyState>,
         mut nations: ResMut<Nations>,
         patrols: SeaPatrols| {
            apply_town_transport_links(nation, &turn, &map, &diplomacy, &mut nations, &patrols)
        },
    );
}

fn complete_port_construction(id: CivilianUnitId, world: &mut World) {
    let unit = &world.resource::<CivilianUnits>()[&id];
    let tile = unit
        .location
        .tile()
        .expect("port orders are normalized with an on-map location");
    let nation =
        MajorNationId::from_nation(unit.owner_nation).expect("engineers belong to a major nation");
    queue_port_construction(tile, nation, world);
    let _ = world.access(
        |turn: Res<TurnState>,
         map: Res<MapMgr>,
         diplomacy: Res<DiplomacyState>,
         mut nations: ResMut<Nations>,
         patrols: SeaPatrols| {
            apply_town_transport_links(nation, &turn, &map, &diplomacy, &mut nations, &patrols)
        },
    );
}

pub(crate) fn queue_depot_construction(tile: TileId, nation: MajorNationId, world: &mut World) {
    if world.resource::<MapMgr>()[tile]
        .flags
        .contains(TileFlags::PORT)
    {
        world.access(|mut nations: ResMut<Nations>| {
            if let Some(town) = find_town_at_mut(nation, tile, &mut nations) {
                town.active = true;
            }
        })
    } else {
        push_new_town(tile, nation, 0, world);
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
    world.access(|mut map: ResMut<MapMgr>, mut nations: ResMut<Nations>| {
        if !nations.major(nation).economy.diplomacy_eligible {
            nations.major_mut(nation).common.treasury -= 2_000;
        }
        map[tile].flags.insert(TileFlags::DEPOT);
    });
}

pub(crate) fn queue_port_construction(tile: TileId, nation: MajorNationId, world: &mut World) {
    if world.resource::<MapMgr>()[tile]
        .flags
        .contains(TileFlags::DEPOT)
    {
        world.access(|mut nations: ResMut<Nations>| {
            if let Some(town) = find_town_at_mut(nation, tile, &mut nations) {
                town.enabled = 1;
            }
        })
    } else {
        push_new_town(tile, nation, 1, world);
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
    world.access(
        |mut map: ResMut<MapMgr>,
         mut ocean: ResMut<Ocean>,
         mut rng: ResMut<RngState>,
         mut nations: ResMut<Nations>,
         provinces: Res<ProvinceEntities>,
         names: Query<&ProvinceName>| {
            if !nations.major(nation).economy.diplomacy_eligible {
                nations.major_mut(nation).common.treasury -= 3_000;
            }
            map[tile].flags.insert(TileFlags::PORT);
            let name = map[tile]
                .province
                .map_or("", |province| &provinces.read(province, &names).0);
            ensure_port_zone_for_tile(tile, name, &mut map, &mut ocean, &mut rng, &mut nations);
        },
    );
}

fn push_new_town(tile: TileId, nation: MajorNationId, enabled: u8, world: &mut World) {
    let needs_naming = world.resource::<Nations>().major(nation).auto.is_none();
    let mut town = TownState::constructed(
        tile,
        nation.nation(),
        enabled,
        world.resource::<TurnState>().economic_turn as i16,
    );
    town.needs_naming = needs_naming;
    world
        .resource_mut::<Nations>()
        .major_mut(nation)
        .towns
        .insert(tile, town);
}

fn finish_new_town(
    tile: TileId,
    nation: MajorNationId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    development: &Query<&Development>,
    nations: &mut Nations,
) {
    let yields = new_town_raw_resources(tile, nation, map, provinces, development, nations);
    nations.majors[&nation].towns[&tile].resource_yield_by_type = yields;
}

/// Retail `TNewTownView::StuffValues` calls `TTown::CalculateRawResources`
/// before presenting the variable list of resource bars.
fn new_town_raw_resources(
    town_tile: TileId,
    nation: MajorNationId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    development: &Query<&Development>,
    nations: &Nations,
) -> ResourceTable<i16> {
    let town = &nations.majors[&nation].towns[&town_tile];
    let town_region = map[town_tile].region;
    let owner = Some(TileOwnerTag::from_nation(nation.nation()));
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
            if resource == ResourceKind::Fish && town.enabled == 0 {
                continue;
            }
            yields[resource] += tile.development.developed_yield(resource);
        }
        if tile.terrain == TerrainKind::Water && town.enabled != 0 {
            yields[ResourceKind::Fish] += 1;
        }
        if tile.river().is_some() && town.enabled != 0 {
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

fn next_unnamed_town(nations: &Nations) -> Option<(MajorNationId, TileId)> {
    MajorNationId::all().find_map(|nation| {
        nations
            .majors
            .get(&nation)?
            .towns
            .iter()
            .find_map(|(&tile, town)| town.needs_naming.then_some((nation, tile)))
    })
}

/// Retail `TNewTownView::StuffValues` computes raw resources when the naming
/// view is presented, not when `TTown` is constructed. Then
/// `TTownNameDialog::DoPostCreate` selects one of eight STR# 7250 entries.
pub(crate) fn begin_town_naming(
    map: &MapMgr,
    provinces: &ProvinceEntities,
    development: &Query<&Development>,
    rng: &mut RngState,
    nations: &mut Nations,
) -> Option<TownNaming> {
    let (nation, tile) = next_unnamed_town(nations)?;
    finish_new_town(tile, nation, map, provinces, development, nations);
    Some(TownNaming {
        nation,
        tile,
        suggestion: (rng.next_crt_rand() % 8 + 1) as u8,
    })
}

pub(crate) fn name_town(naming: TownNaming, name: String, nations: &mut Nations) {
    let town = find_town_at_mut(naming.nation, naming.tile, nations)
        .expect("the town being named remains present");
    town.name = name;
    town.needs_naming = false;
}

fn find_town_at_mut(
    nation: MajorNationId,
    tile: TileId,
    nations: &mut Nations,
) -> Option<&mut TownState> {
    nations.major_mut(nation).towns.get_mut(&tile)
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

pub(crate) fn move_civilian_to(
    id: CivilianUnitId,
    tile: TileId,
    civilian_units: &mut CivilianUnits,
) {
    place_civilian(id, CivilianLocation::OnMap(tile), civilian_units);
}

fn place_civilian(
    id: CivilianUnitId,
    destination: CivilianLocation,
    civilian_units: &mut CivilianUnits,
) {
    let moving = &civilian_units[&id];
    let source = moving.location;
    let depth = moving.stack_depth;
    if source == destination && depth == 0 {
        return;
    }
    // Moving within a tile only pushes back the peers ahead of this unit.
    // Moving between tiles also closes the gap left in the old stack.
    for peer in civilian_units.values_mut() {
        if peer.location == destination && destination != CivilianLocation::OffMap {
            if source != destination || peer.stack_depth < depth {
                peer.stack_depth += 1;
            }
        } else if peer.location == source && peer.stack_depth > depth {
            peer.stack_depth -= 1;
        }
    }
    let moving = &mut civilian_units[&id];
    moving.location = destination;
    moving.stack_depth = 0;
}

pub(crate) fn remove_civilian_unit(
    id: CivilianUnitId,
    civilian_units: &mut CivilianUnits,
) -> Option<CivilianUnitState> {
    if civilian_units.get(&id)?.location.tile().is_some() {
        place_civilian(id, CivilianLocation::OffMap, civilian_units);
    }
    civilian_units.shift_remove(&id)
}

pub(crate) fn remove_civilians_where(
    remove: impl Fn(&CivilianUnitState, &MapMgr) -> bool,
    map: &MapMgr,
    civilian_units: &mut CivilianUnits,
) {
    // Removing in reverse keeps the remaining roster slots valid.
    for slot in (0..civilian_units.len()).rev() {
        let (&id, unit) = civilian_units
            .get_index(slot)
            .expect("existing civilian slot");
        if remove(unit, map) {
            remove_civilian_unit(id, civilian_units);
        }
    }
}

pub fn civilian_chain_head_on_tile(
    tile: TileId,
    civilian_units: &CivilianUnits,
) -> Option<CivilianUnitId> {
    civilians_on_tile(tile, civilian_units)
        .min_by_key(|(_, unit)| unit.stack_depth)
        .map(|(id, _)| id)
}

pub(crate) fn civilians_on_tile(
    tile: TileId,
    civilian_units: &CivilianUnits,
) -> impl DoubleEndedIterator<Item = (CivilianUnitId, &CivilianUnitState)> {
    civilian_units
        .iter()
        .filter_map(move |(&id, unit)| (unit.location.tile() == Some(tile)).then_some((id, unit)))
}

pub(crate) fn insert_civilian_unit(
    id: CivilianUnitId,
    mut unit: CivilianUnitState,
    world: &mut World,
) {
    let destination = unit.location;
    unit.location = CivilianLocation::OffMap;
    world.access(|mut civilian_units: ResMut<CivilianUnits>| {
        civilian_units.insert(id, unit);
        place_civilian(id, destination, &mut civilian_units);
    });
}

pub(crate) fn set_civilian_work_order(
    id: CivilianUnitId,
    order: CivilianWorkOrder,
    civilian_units: &mut CivilianUnits,
) {
    civilian_units
        .get_mut(&id)
        .expect("civilian order requires a present unit")
        .order = order;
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
    use crate::order_cycle::first_idle_civilian;
    use crate::strategic_map::{resolve_strategic_click, strategic_map_action};
    use crate::territory::set_country_status;
    use crate::test_support::OPTIONS;
    use crate::turn_advice::pending_land_sales;
    use crate::turn_flow::{advance_turn, answer, current_town_naming};
    use bevy_ecs::prelude::{Query, With};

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

    fn interior() -> (TileId, TileId) {
        let geometry = MapGeometry::new(MapTopology::Bounded);
        let origin = geometry.tile(2, 10).unwrap();
        let destination = geometry.neighbor(origin, HexDirection::East).unwrap();
        (origin, destination)
    }

    fn engineer_on(
        state: &mut GameSnapshot,
        origin: TileId,
        destination: TileId,
    ) -> CivilianUnitId {
        let nation = NationId::new(0);
        let owner = Some(TileOwnerTag::from_nation(nation));
        state.map[origin].owner_nation = owner;
        state.map[origin].terrain = TerrainKind::Plains;
        state.map[destination].owner_nation = owner;
        state.map[destination].terrain = TerrainKind::Plains;
        let id = CivilianUnitId::new(1);
        state.run(|world| {
            insert_civilian_unit(
                id,
                CivilianUnitState::new(
                    nation,
                    CivilianUnitKind::Engineer,
                    CivilianLocation::OnMap(origin),
                    CivilianWorkOrder::Idle,
                    nation,
                    0,
                    false,
                )
                .unwrap(),
                world,
            )
        });
        id
    }

    #[test]
    fn off_map_civilians_are_skipped_in_list_order_and_cannot_receive_stale_clicks() {
        let mut game = crate::test_support::game_state();
        let nation = game.turn.active_nation;
        let (origin, destination) = interior();
        let missing = engineer_on(&mut game, origin, destination);
        game.map[destination].gate = 1;
        place_civilian(missing, CivilianLocation::OffMap, &mut game.civilian_units);
        assert!(first_idle_civilian(nation, &game.civilian_units).is_none());
        let [first, _] = [2, 3].map(|id| {
            civilian_on(
                &mut game,
                id,
                CivilianUnitKind::Miner,
                origin,
                CivilianWorkOrder::Idle,
                nation,
            )
        });
        assert_eq!(
            first_idle_civilian(nation, &game.civilian_units).unwrap().0,
            first
        );
        let stale = StrategicSelection::Civilian(Some(missing));
        assert_eq!(
            game.read(
                |provinces: Res<ProvinceEntities>,
                 forts: Query<&Fortification>,
                 map: Res<MapMgr>,
                 technology: Res<TechnologyState>,
                 diplomacy: Res<DiplomacyState>,
                 nations: Res<Nations>,
                 civilian_units: Res<CivilianUnits>| civilian_tile_action(
                    missing,
                    destination,
                    &map,
                    &provinces,
                    &forts,
                    &technology,
                    &diplomacy,
                    &nations,
                    &civilian_units
                )
            ),
            CivilianTileAction::Blocked
        );
        assert_eq!(
            game.run(|world| resolve_strategic_click(stale, destination, world)),
            StrategicMapClick::CivilianOrderRejected(missing, CivilianOrderRejection::Blocked)
        );
        remove_civilian_unit(missing, &mut game.civilian_units);
        assert_eq!(
            game.run(|world| resolve_strategic_click(stale, destination, world)),
            StrategicMapClick::SelectCivilian(None)
        );
    }

    fn map_action(
        game: &GameSnapshot,
        selection: StrategicSelection,
        tile: TileId,
    ) -> StrategicMapAction {
        game.read(
            |turn: Res<TurnState>,
             map: Res<MapMgr>,
             provinces: Res<ProvinceEntities>,
             owners: ProvinceOwners,
             (forts, explored): (Query<&Fortification>, Query<&ExploredBy>),
             ocean: Res<Ocean>,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<Nations>,
             units: StandingOrders,
             civilian_units: Res<CivilianUnits>,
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
                    &units,
                    &civilian_units,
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
        let mut game = crate::test_support::game_state();
        let (origin, tile) = interior();
        let engineer = engineer_on(&mut game, origin, tile);
        let unit = civilian_on(
            &mut game,
            2,
            CivilianUnitKind::Miner,
            tile,
            CivilianWorkOrder::Idle,
            NationId::new(0),
        );
        let civilian = StrategicSelection::Civilian(Some(engineer));
        let army = StrategicSelection::Army(ProvinceId::new(1));
        game.map[tile].action = TileAction::try_from_retail(2);
        game.map[tile].per_tile_visited = 1;
        assert_eq!(
            map_action(&game, civilian, tile),
            Action::Army(ArmyMapCursorState::MarchOverlay)
        );
        assert_eq!(
            game.run(|world| resolve_strategic_click(civilian, tile, world)),
            Click::Marched
        );

        game.map[tile].per_tile_visited = 0;
        assert_eq!(
            map_action(&game, civilian, tile),
            Action::Navy(NavyMapAction::InspectForce)
        );
        assert_eq!(
            game.run(|world| resolve_strategic_click(civilian, tile, world)),
            Click::StaleMarker
        );
        assert_eq!(
            map_action(&game, army, tile),
            Action::Civilian(CivilianTileAction::SelectUnit(unit))
        );
        assert_eq!(
            game.run(|world| resolve_strategic_click(army, tile, world)),
            Click::SelectCivilian(Some(unit))
        );
        assert_eq!(
            game.civilian_units[&engineer].location().tile(),
            Some(origin)
        );
    }

    #[test]
    fn civilian_click_returns_the_occupant_and_respects_the_current_selection() {
        let mut state = crate::test_support::game_state();
        let (origin, tile) = interior();
        let engineer = engineer_on(&mut state, origin, tile);
        let nation = NationId::new(0);
        state.turn.active_nation = nation;
        let other = civilian_on(
            &mut state,
            2,
            CivilianUnitKind::Miner,
            tile,
            CivilianWorkOrder::Sleep,
            nation,
        );
        assert_eq!(
            unselected_civilian_action(tile, &state.turn, &state.map, &state.civilian_units),
            CivilianTileAction::SelectUnit(other)
        );
        assert_eq!(
            state.run(|world| resolve_strategic_click(
                StrategicSelection::Civilian(Some(engineer)),
                tile,
                world
            )),
            StrategicMapClick::CivilianReport(other)
        );
        set_civilian_work_order(other, CivilianWorkOrder::Idle, &mut state.civilian_units);
        assert_eq!(
            state.run(|world| resolve_strategic_click(
                StrategicSelection::Civilian(Some(engineer)),
                tile,
                world
            )),
            StrategicMapClick::SelectCivilian(Some(other))
        );
        assert_eq!(
            state.civilian_units[&engineer].location(),
            CivilianLocation::OnMap(origin)
        );
    }

    #[test]
    fn issuing_rail_writes_both_pending_ends_moves_the_unit_and_completes() {
        let mut state = crate::test_support::game_state();
        let (origin, destination) = interior();
        let unit = engineer_on(&mut state, origin, destination);
        state
            .nations
            .major_mut(MajorNationId::new(0))
            .common
            .treasury = 1_000;
        state.map[origin]
            .pending_rail_links
            .insert_direction(HexDirection::NorthEast);

        assert_eq!(
            state.run(|world| resolve_strategic_click(
                StrategicSelection::Civilian(Some(unit)),
                destination,
                world
            )),
            StrategicMapClick::CivilianOrderIssued(CivilianTileAction::EngineerDirection14)
        );

        let east = TileTransportLinks::for_direction(HexDirection::East);
        let west = TileTransportLinks::for_direction(HexDirection::West);
        assert_eq!(
            state.civilian_units[&unit].location(),
            CivilianLocation::OnMap(destination)
        );
        assert_eq!(
            state.civilian_units[&unit].order(),
            &CivilianWorkOrder::LayRail {
                segment: RailSegment::between(state.map.topology, origin, destination).unwrap(),
                turns: 1,
            }
        );
        assert!(state.map[origin].pending_rail_links.contains(east));
        assert!(
            state.map[origin]
                .pending_rail_links
                .contains(TileTransportLinks::for_direction(HexDirection::NorthEast))
        );
        assert!(state.map[destination].pending_rail_links.contains(west));
        assert!(!state.map[origin].transport_links.contains(east));
        assert_eq!(
            state.nations.major(MajorNationId::new(0)).common.treasury,
            900
        );

        assert_eq!(
            take_civilian_completion(unit, &state.turn, &mut state.civilian_units),
            None
        );
        state.run(|world| advance_civilian_work(unit, world));
        activate_civilian_selection(unit, &mut state.civilian_units);
        assert_eq!(
            take_civilian_completion(unit, &state.turn, &mut state.civilian_units),
            Some(CivilianCompletion::Rail)
        );
        assert_eq!(
            take_civilian_completion(unit, &state.turn, &mut state.civilian_units),
            None
        );
        assert!(state.map[origin].transport_links.contains(east));
        assert!(state.map[destination].transport_links.contains(west));
        assert_eq!(
            state.civilian_units[&unit].order(),
            &CivilianWorkOrder::Idle
        );
    }

    #[test]
    fn rejects_unaffordable_and_illegal_rail_targets_without_mutation() {
        let mut state = crate::test_support::game_state();
        let (origin, destination) = interior();
        let unit = engineer_on(&mut state, origin, destination);
        state
            .nations
            .major_mut(MajorNationId::new(0))
            .common
            .treasury = 0;
        assert_eq!(
            order_rail_construction(
                unit,
                destination,
                &mut state.map,
                &state.technology,
                &mut state.nations,
                &mut state.civilian_units
            ),
            Err(RailOrderRejection::InsufficientFunds)
        );

        state
            .nations
            .major_mut(MajorNationId::new(0))
            .common
            .treasury = 1_000;
        state.map[destination].terrain = TerrainKind::Water;
        assert_eq!(
            order_rail_construction(
                unit,
                destination,
                &mut state.map,
                &state.technology,
                &mut state.nations,
                &mut state.civilian_units
            ),
            Err(RailOrderRejection::InvalidTarget)
        );
        state.map[destination].terrain = TerrainKind::Hills;
        assert_eq!(
            order_rail_construction(
                unit,
                destination,
                &mut state.map,
                &state.technology,
                &mut state.nations,
                &mut state.civilian_units
            ),
            Err(RailOrderRejection::InvalidTarget)
        );
        state.map[destination].terrain = TerrainKind::Plains;
        state.map[destination].owner_nation = Some(TileOwnerTag::from_nation(NationId::new(1)));
        assert_eq!(
            order_rail_construction(
                unit,
                destination,
                &mut state.map,
                &state.technology,
                &mut state.nations,
                &mut state.civilian_units
            ),
            Err(RailOrderRejection::InvalidTarget)
        );
        state.map[destination].owner_nation = Some(TileOwnerTag::from_nation(NationId::new(0)));
        state.map[origin]
            .transport_links
            .insert_direction(HexDirection::East);
        assert_eq!(
            order_rail_construction(
                unit,
                destination,
                &mut state.map,
                &state.technology,
                &mut state.nations,
                &mut state.civilian_units
            ),
            Err(RailOrderRejection::InvalidTarget)
        );
        assert!(state.map[origin].pending_rail_links.is_empty());
        assert_eq!(
            state.civilian_units[&unit].location(),
            CivilianLocation::OnMap(origin)
        );
    }

    #[test]
    fn bounded_seam_is_not_a_rail_target() {
        let mut state = crate::test_support::game_state();
        let geometry = state.map.geometry();
        let origin = geometry.tile(2, 1).unwrap();
        let seam = geometry.tile(2, 0).unwrap();
        let unit = engineer_on(&mut state, origin, seam);
        assert_eq!(
            order_rail_construction(
                unit,
                seam,
                &mut state.map,
                &state.technology,
                &mut state.nations,
                &mut state.civilian_units
            ),
            Err(RailOrderRejection::InvalidTarget)
        );
    }

    #[test]
    fn only_a_selectable_engineer_can_preview_or_issue_a_rail_order() {
        let mut state = crate::test_support::game_state();
        let (origin, destination) = interior();
        let unit = engineer_on(&mut state, origin, destination);
        assert!(
            rail_construction_destinations(
                unit,
                &state.map,
                &state.technology,
                &state.civilian_units
            )
            .contains(&Some(destination))
        );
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
            state.civilian_units[&unit].unit_type = kind;
            state.civilian_units[&unit].order = order;
            let before = state.clone();
            assert_eq!(
                rail_construction_destinations(
                    unit,
                    &state.map,
                    &state.technology,
                    &state.civilian_units
                ),
                [None; 6]
            );
            assert_eq!(
                order_rail_construction(
                    unit,
                    destination,
                    &mut state.map,
                    &state.technology,
                    &mut state.nations,
                    &mut state.civilian_units
                ),
                Err(RailOrderRejection::IneligibleUnit)
            );
            assert_eq!(state, before);
        }
    }

    #[test]
    fn missing_civilian_is_an_ineligible_rail_unit() {
        let mut state = crate::test_support::game_state();
        let missing = CivilianUnitId::from_serialized(99);
        assert_eq!(
            order_rail_construction(
                missing,
                TileId::new(0),
                &mut state.map,
                &state.technology,
                &mut state.nations,
                &mut state.civilian_units
            ),
            Err(RailOrderRejection::IneligibleUnit)
        );
        assert_eq!(
            rail_construction_destinations(
                missing,
                &state.map,
                &state.technology,
                &state.civilian_units
            ),
            [None; 6]
        );
    }

    #[test]
    fn wrapping_edge_neighbors_are_not_rail_targets() {
        let mut state = crate::test_support::game_state();
        state.map.topology = MapTopology::Wrapping;
        let geometry = MapGeometry::new(MapTopology::Wrapping);
        let origin = geometry.tile(2, 0).unwrap();
        let wrapped = geometry.neighbor(origin, HexDirection::West).unwrap();
        let unit = engineer_on(&mut state, origin, wrapped);
        assert_eq!(
            order_rail_construction(
                unit,
                wrapped,
                &mut state.map,
                &state.technology,
                &mut state.nations,
                &mut state.civilian_units
            ),
            Err(RailOrderRejection::InvalidTarget)
        );
    }

    #[test]
    fn hills_become_legal_after_the_recovered_technology_unlock() {
        let mut state = crate::test_support::game_state();
        let (origin, destination) = interior();
        let unit = engineer_on(&mut state, origin, destination);
        state.map[destination].terrain = TerrainKind::Hills;
        assert!(!state.read(
            |provinces: Res<ProvinceEntities>,
             forts: Query<&Fortification>,
             map: Res<MapMgr>,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<Nations>,
             civilian_units: Res<CivilianUnits>| is_civilian_target_eligible(
                unit,
                destination,
                &map,
                &provinces,
                &forts,
                &technology,
                &diplomacy,
                &nations,
                &civilian_units
            )
        ));
        assert!(
            !rail_construction_destinations(
                unit,
                &state.map,
                &state.technology,
                &state.civilian_units
            )
            .contains(&Some(destination))
        );
        assert_eq!(
            order_rail_construction(
                unit,
                destination,
                &mut state.map,
                &state.technology,
                &mut state.nations,
                &mut state.civilian_units
            ),
            Err(RailOrderRejection::InvalidTarget)
        );
        state.technology.research_status_by_nation[MajorNationId::new(0)]
            [Technology::CompoundSteamEngine] = TechnologyResearchStatus::Researched;
        assert!(state.read(
            |provinces: Res<ProvinceEntities>,
             forts: Query<&Fortification>,
             map: Res<MapMgr>,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<Nations>,
             civilian_units: Res<CivilianUnits>| is_civilian_target_eligible(
                unit,
                destination,
                &map,
                &provinces,
                &forts,
                &technology,
                &diplomacy,
                &nations,
                &civilian_units
            )
        ));
        assert!(
            rail_construction_destinations(
                unit,
                &state.map,
                &state.technology,
                &state.civilian_units
            )
            .contains(&Some(destination))
        );
        order_rail_construction(
            unit,
            destination,
            &mut state.map,
            &state.technology,
            &mut state.nations,
            &mut state.civilian_units,
        )
        .unwrap();
        assert_eq!(
            rail_construction_destinations(
                unit,
                &state.map,
                &state.technology,
                &state.civilian_units
            ),
            [None; 6]
        );
        assert_eq!(
            state.nations.major(MajorNationId::new(0)).common.treasury,
            800
        );
    }

    #[test]
    fn civilian_target_dispatch_keeps_retail_kind_specific_branches() {
        let mut state = crate::test_support::game_state();
        let (origin, destination) = interior();
        let engineer = engineer_on(&mut state, origin, destination);
        state.map[origin].region = None;
        state.map[origin].province = None;

        activate_civilian_selection(engineer, &mut state.civilian_units);
        assert_eq!(
            state.read(
                |provinces: Res<ProvinceEntities>,
                 forts: Query<&Fortification>,
                 map: Res<MapMgr>,
                 technology: Res<TechnologyState>,
                 diplomacy: Res<DiplomacyState>,
                 nations: Res<Nations>,
                 civilian_units: Res<CivilianUnits>| civilian_tile_action(
                    engineer,
                    origin,
                    &map,
                    &provinces,
                    &forts,
                    &technology,
                    &diplomacy,
                    &nations,
                    &civilian_units
                )
            ),
            CivilianTileAction::EngineerSameTile
        );
        assert_eq!(
            state.run(|world| resolve_strategic_click(
                StrategicSelection::Civilian(Some(engineer)),
                origin,
                world
            )),
            StrategicMapClick::CivilianOrderRejected(
                engineer,
                CivilianOrderRejection::ConstructionRequiresChoice
            )
        );
        assert_eq!(
            state.read(
                |provinces: Res<ProvinceEntities>,
                 forts: Query<&Fortification>,
                 map: Res<MapMgr>,
                 technology: Res<TechnologyState>,
                 diplomacy: Res<DiplomacyState>,
                 nations: Res<Nations>,
                 civilian_units: Res<CivilianUnits>| civilian_tile_action(
                    engineer,
                    destination,
                    &map,
                    &provinces,
                    &forts,
                    &technology,
                    &diplomacy,
                    &nations,
                    &civilian_units
                )
            ),
            CivilianTileAction::EngineerDirection14
        );

        let miner_tile = state.map.geometry().tile(3, 10).unwrap();
        let worker_origin = state.map.geometry().tile(3, 9).unwrap();
        let miner = civilian_on(
            &mut state,
            2,
            CivilianUnitKind::Miner,
            worker_origin,
            CivilianWorkOrder::Idle,
            NationId::new(0),
        );
        state.map[miner_tile].owner_nation = Some(TileOwnerTag::from_nation(NationId::new(0)));
        state.map[miner_tile].edge_resources = [Some(ResourceKind::Oil), None];
        state.map[miner_tile].development.resource_visible_to_majors[MajorNationId::new(0)] = true;
        activate_civilian_selection(miner, &mut state.civilian_units);
        assert_eq!(
            state.read(
                |provinces: Res<ProvinceEntities>,
                 forts: Query<&Fortification>,
                 map: Res<MapMgr>,
                 technology: Res<TechnologyState>,
                 diplomacy: Res<DiplomacyState>,
                 nations: Res<Nations>,
                 civilian_units: Res<CivilianUnits>| civilian_tile_action(
                    miner,
                    miner_tile,
                    &map,
                    &provinces,
                    &forts,
                    &technology,
                    &diplomacy,
                    &nations,
                    &civilian_units
                )
            ),
            CivilianTileAction::Blocked
        );
        state.civilian_units[&miner].unit_type = CivilianUnitKind::Driller;
        state.technology.university_by_nation[MajorNationId::new(0)].requirement_levels
            [ResourceKind::Oil] = UniversityRequirementLevel::One;
        activate_civilian_selection(miner, &mut state.civilian_units);
        assert_eq!(
            state.read(
                |provinces: Res<ProvinceEntities>,
                 forts: Query<&Fortification>,
                 map: Res<MapMgr>,
                 technology: Res<TechnologyState>,
                 diplomacy: Res<DiplomacyState>,
                 nations: Res<Nations>,
                 civilian_units: Res<CivilianUnits>| civilian_tile_action(
                    miner,
                    miner_tile,
                    &map,
                    &provinces,
                    &forts,
                    &technology,
                    &diplomacy,
                    &nations,
                    &civilian_units
                )
            ),
            CivilianTileAction::DevelopResource(CivilianUnitKind::Driller)
        );

        let move_tile = state.map.geometry().tile(3, 12).unwrap();
        state.map[move_tile].owner_nation = Some(TileOwnerTag::from_nation(NationId::new(0)));
        state.map[move_tile].gate = 1;
        assert_eq!(
            state.read(
                |provinces: Res<ProvinceEntities>,
                 forts: Query<&Fortification>,
                 map: Res<MapMgr>,
                 technology: Res<TechnologyState>,
                 diplomacy: Res<DiplomacyState>,
                 nations: Res<Nations>,
                 civilian_units: Res<CivilianUnits>| civilian_tile_action(
                    miner,
                    move_tile,
                    &map,
                    &provinces,
                    &forts,
                    &technology,
                    &diplomacy,
                    &nations,
                    &civilian_units
                )
            ),
            CivilianTileAction::MoveUnit
        );
        assert_eq!(
            state.run(|world| resolve_strategic_click(
                StrategicSelection::Civilian(Some(miner)),
                move_tile,
                world
            )),
            StrategicMapClick::CivilianOrderIssued(CivilianTileAction::MoveUnit)
        );
        assert_eq!(
            state.civilian_units[&miner].order,
            CivilianWorkOrder::Redeploy {
                source: worker_origin,
                turns: 0,
            }
        );
    }

    #[test]
    fn mining_targets_use_the_retail_nonzero_discovery_bitfield_gate() {
        let mut state = crate::test_support::game_state();
        let origin = state.map.geometry().tile(3, 9).unwrap();
        let target = state.map.geometry().tile(3, 10).unwrap();
        let nation = NationId::new(0);
        let major = MajorNationId::new(0);
        let miner = civilian_on(
            &mut state,
            2,
            CivilianUnitKind::Miner,
            origin,
            CivilianWorkOrder::Idle,
            nation,
        );
        state.map[target].owner_nation = Some(TileOwnerTag::from_nation(nation));
        state.map[target].edge_resources = [Some(ResourceKind::Coal), None];
        state.technology.university_by_nation[major].requirement_levels[ResourceKind::Coal] =
            UniversityRequirementLevel::One;
        state.map[target].development.resource_visible_to_majors[MajorNationId::new(1)] = true;

        activate_civilian_selection(miner, &mut state.civilian_units);
        assert_eq!(
            state.read(
                |provinces: Res<ProvinceEntities>,
                 forts: Query<&Fortification>,
                 map: Res<MapMgr>,
                 technology: Res<TechnologyState>,
                 diplomacy: Res<DiplomacyState>,
                 nations: Res<Nations>,
                 civilian_units: Res<CivilianUnits>| civilian_tile_action(
                    miner,
                    target,
                    &map,
                    &provinces,
                    &forts,
                    &technology,
                    &diplomacy,
                    &nations,
                    &civilian_units
                )
            ),
            CivilianTileAction::DevelopResource(CivilianUnitKind::Miner)
        );

        state.nations.major_mut(major).common.treasury = 100;
        assert_eq!(
            state.run(|world| resolve_strategic_click(
                StrategicSelection::Civilian(Some(miner)),
                target,
                world
            )),
            StrategicMapClick::CivilianOrderIssued(CivilianTileAction::DevelopResource(
                CivilianUnitKind::Miner
            ))
        );
        assert_eq!(
            take_civilian_completion(miner, &state.turn, &mut state.civilian_units),
            None
        );
        state
            .access(
                |provinces: Res<ProvinceEntities>,
                 forts: Query<&Fortification>,
                 mut map: ResMut<MapMgr>,
                 market: Res<TradeMarketState>,
                 mut nations: ResMut<Nations>,
                 mut civilian_units: ResMut<CivilianUnits>| {
                    cancel_civilian_work_order(
                        miner,
                        &mut map,
                        &provinces,
                        &forts,
                        &market,
                        &mut nations,
                        &mut civilian_units,
                    )
                },
            )
            .unwrap();
        assert_eq!(
            take_civilian_completion(miner, &state.turn, &mut state.civilian_units),
            Some(CivilianCompletion::Development(CivilianUnitKind::Miner))
        );

        state.map[target].development.resource_visible_to_majors[MajorNationId::new(1)] = false;
        activate_civilian_selection(miner, &mut state.civilian_units);
        assert_eq!(
            state.read(
                |provinces: Res<ProvinceEntities>,
                 forts: Query<&Fortification>,
                 map: Res<MapMgr>,
                 technology: Res<TechnologyState>,
                 diplomacy: Res<DiplomacyState>,
                 nations: Res<Nations>,
                 civilian_units: Res<CivilianUnits>| civilian_tile_action(
                    miner,
                    target,
                    &map,
                    &provinces,
                    &forts,
                    &technology,
                    &diplomacy,
                    &nations,
                    &civilian_units
                )
            ),
            CivilianTileAction::Blocked
        );
    }

    #[test]
    fn engineer_previews_exclude_connected_and_foreign_land_and_include_local_industry() {
        let mut state = crate::test_support::game_state();
        let (origin, east) = interior();
        let unit = engineer_on(&mut state, origin, east);
        let nation = MajorNationId::new(0);
        let geometry = state.map.geometry();
        let west = geometry.neighbor(origin, HexDirection::West).unwrap();
        let home = geometry.neighbor(east, HexDirection::East).unwrap();
        let major = state.nations.major_mut(nation);
        major.common.home_tile = Some(home);
        major.towns.clear();
        major
            .towns
            .insert(home, TownState::constructed(home, nation.nation(), 0, 0));
        for id in geometry.neighbors(origin).into_iter().flatten() {
            if id != east && id != west {
                state.map[id].terrain = TerrainKind::Water;
                state.map[id].gate = 0;
            }
        }
        // East is already collected from the home marker two hexes away.
        // West is a foreign river and contributes neither land output nor fish.
        state.map[west].owner_nation = Some(TileOwnerTag::from_nation(NationId::new(1)));
        for id in [east, west] {
            state.map[id].terrain = TerrainKind::Plains;
            state.map[id].gate = 1;
            state.map[id].edge_resources = [Some(ResourceKind::Cotton), None];
            state.map[id].rendering.river_sprite = RiverSprite::from_retail(0x0b);
        }
        state.map[origin].gate = 1;
        state.map[origin].rendering.river_sprite = RiverSprite::from_retail(0x0b);
        state.map[origin].edge_resources = [Some(ResourceKind::Grain), Some(ResourceKind::Timber)];
        state.map[origin].development.surface = DevelopmentLevel::new(1);
        let province = ProvinceId::new(0);
        state.map[origin].province = Some(province);
        let mut industry = ResourceTable::default();
        industry[ResourceKind::Fabric] = 3;
        state.map.provinces[province] = ProvinceLand {
            former_owner: Some(nation.nation()),
            region_class: Some(0),
            city_tile: Some(origin),
            ..ProvinceLand::default()
        };
        state.provinces[province] = ProvinceRecord {
            owner: Some(nation.nation()),
            last_turn_tick: 0,
            resource_development_by_type: industry,
            ..ProvinceRecord::default()
        };

        let previews = state.read(
            |turn: Res<TurnState>,
             map: Res<MapMgr>,
             provinces: Res<ProvinceEntities>,
             forts: Query<&Fortification>,
             development: Query<&Development>,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<Nations>,
             civilian_units: Res<CivilianUnits>,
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
                    &civilian_units,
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
        assert!(!state.nations.major(nation).towns[&home].transport_linked);
    }

    #[test]
    fn civilian_modal_orders_queue_and_rescind_with_retail_payloads_and_refunds() {
        let mut state = crate::test_support::game_state();
        let geometry = MapGeometry::new(MapTopology::Bounded);
        let origin = geometry.tile(4, 10).unwrap();
        let rail_target = geometry
            .neighbor(origin, HexDirection::East)
            .expect("interior tile has an eastern neighbor");
        let nation = NationId::new(0);
        let major = MajorNationId::new(0);
        state.map[origin].owner_nation = Some(TileOwnerTag::from_nation(nation));
        state.map[origin].terrain = TerrainKind::Plains;
        state.map[origin].gate = 1;
        state.map[rail_target].owner_nation = Some(TileOwnerTag::from_nation(nation));
        state.map[rail_target].terrain = TerrainKind::Plains;
        state.map[rail_target].gate = 1;
        state.map.provinces[ProvinceId::new(0)] = ProvinceLand {
            former_owner: Some(nation),
            region_class: Some(0),
            city_tile: Some(origin),
            ..ProvinceLand::default()
        };
        state.provinces[ProvinceId::new(0)] = ProvinceRecord {
            owner: Some(nation),
            last_turn_tick: 0,
            name: "Capital".to_owned(),
            ..ProvinceRecord::default()
        };
        state.map[origin].province = Some(ProvinceId::new(0));
        state.nations.major_mut(major).common.treasury = 10_000;
        let engineer = civilian_on(
            &mut state,
            20,
            CivilianUnitKind::Engineer,
            origin,
            CivilianWorkOrder::Idle,
            nation,
        );

        assert!(
            state
                .read(
                    |provinces: Res<ProvinceEntities>,
                     forts: Query<&Fortification>,
                     map: Res<MapMgr>,
                     technology: Res<TechnologyState>,
                     civilian_units: Res<CivilianUnits>| {
                        engineer_construction_options(
                            engineer,
                            &map,
                            &provinces,
                            &forts,
                            &technology,
                            &civilian_units,
                        )
                    }
                )
                .iter()
                .any(|option| option.choice == EngineerConstructionChoice::Fort
                    && option.cost == 5_000)
        );
        state
            .access(
                |provinces: Res<ProvinceEntities>,
                 forts: Query<&Fortification>,
                 map: Res<MapMgr>,
                 technology: Res<TechnologyState>,
                 mut nations: ResMut<Nations>,
                 mut civilian_units: ResMut<CivilianUnits>| {
                    queue_engineer_construction(
                        engineer,
                        EngineerConstructionChoice::Fort,
                        &map,
                        &provinces,
                        &forts,
                        &technology,
                        &mut nations,
                        &mut civilian_units,
                    )
                },
            )
            .unwrap();
        assert_eq!(state.nations.major(major).common.treasury, 5_000);
        assert_eq!(
            state.civilian_units[&engineer].order,
            CivilianWorkOrder::BuildFort {
                source: origin,
                turns: 4,
            }
        );
        let mut completed = state.clone();
        for _ in 0..3 {
            completed.run(|world| continue_civilian_orders(major, world));
        }
        let province = ProvinceId::new(0);
        assert_eq!(completed.provinces[province].fort_level, FortLevel::None);
        completed.run(|world| continue_civilian_orders(major, world));
        assert_eq!(completed.provinces[province].fort_level, FortLevel::One);
        assert!(!completed.map[origin].flags.contains(TileFlags::DEPOT));
        state
            .access(
                |provinces: Res<ProvinceEntities>,
                 forts: Query<&Fortification>,
                 mut map: ResMut<MapMgr>,
                 market: Res<TradeMarketState>,
                 mut nations: ResMut<Nations>,
                 mut civilian_units: ResMut<CivilianUnits>| {
                    cancel_civilian_work_order(
                        engineer,
                        &mut map,
                        &provinces,
                        &forts,
                        &market,
                        &mut nations,
                        &mut civilian_units,
                    )
                },
            )
            .unwrap();
        assert_eq!(state.nations.major(major).common.treasury, 10_000);

        state
            .access(
                |provinces: Res<ProvinceEntities>,
                 forts: Query<&Fortification>,
                 map: Res<MapMgr>,
                 technology: Res<TechnologyState>,
                 mut nations: ResMut<Nations>,
                 mut civilian_units: ResMut<CivilianUnits>| {
                    queue_engineer_construction(
                        engineer,
                        EngineerConstructionChoice::Depot,
                        &map,
                        &provinces,
                        &forts,
                        &technology,
                        &mut nations,
                        &mut civilian_units,
                    )
                },
            )
            .unwrap();
        assert_eq!(state.nations.major(major).common.treasury, 8_000);
        assert_eq!(
            state.civilian_units[&engineer].order,
            CivilianWorkOrder::BuildDepot {
                source: origin,
                turns: 3,
            }
        );
        let mut completed = state.clone();
        for _ in 0..2 {
            completed.run(|world| continue_civilian_orders(major, world));
        }
        assert!(!completed.map[origin].flags.contains(TileFlags::DEPOT));
        completed.run(|world| continue_civilian_orders(major, world));
        assert!(completed.map[origin].flags.contains(TileFlags::DEPOT));
        assert_eq!(completed.provinces[province].fort_level, FortLevel::None);
        state
            .access(
                |provinces: Res<ProvinceEntities>,
                 forts: Query<&Fortification>,
                 mut map: ResMut<MapMgr>,
                 market: Res<TradeMarketState>,
                 mut nations: ResMut<Nations>,
                 mut civilian_units: ResMut<CivilianUnits>| {
                    cancel_civilian_work_order(
                        engineer,
                        &mut map,
                        &provinces,
                        &forts,
                        &market,
                        &mut nations,
                        &mut civilian_units,
                    )
                },
            )
            .unwrap();
        assert_eq!(state.nations.major(major).common.treasury, 10_000);
        assert_eq!(
            state.civilian_units[&engineer].order,
            CivilianWorkOrder::Idle
        );

        order_rail_construction(
            engineer,
            rail_target,
            &mut state.map,
            &state.technology,
            &mut state.nations,
            &mut state.civilian_units,
        )
        .unwrap();
        assert!(!state.map[origin].pending_rail_links.is_empty());
        state
            .access(
                |provinces: Res<ProvinceEntities>,
                 forts: Query<&Fortification>,
                 mut map: ResMut<MapMgr>,
                 market: Res<TradeMarketState>,
                 mut nations: ResMut<Nations>,
                 mut civilian_units: ResMut<CivilianUnits>| {
                    cancel_civilian_work_order(
                        engineer,
                        &mut map,
                        &provinces,
                        &forts,
                        &market,
                        &mut nations,
                        &mut civilian_units,
                    )
                },
            )
            .unwrap();
        assert_eq!(
            state.civilian_units[&engineer].location.tile(),
            Some(origin)
        );
        assert!(state.map[origin].pending_rail_links.is_empty());
        assert!(state.map[rail_target].pending_rail_links.is_empty());
        assert_eq!(state.nations.major(major).common.treasury, 10_000);
    }

    #[test]
    fn confirmed_land_purchase_uses_retail_cost_and_rescinds_to_the_source_tile() {
        let mut state = crate::test_support::game_state();
        let geometry = MapGeometry::new(MapTopology::Bounded);
        let source = geometry.tile(5, 10).unwrap();
        let target = geometry.tile(5, 12).unwrap();
        let nation = NationId::new(0);
        let major = MajorNationId::new(0);
        let minor = NationId::new(7);
        state.map[source].owner_nation = Some(TileOwnerTag::from_nation(nation));
        state.map[target].owner_nation = Some(TileOwnerTag::from_nation(minor));
        state.map[target].terrain = TerrainKind::Plains;
        state.map[target].gate = 8;
        state.map[target].edge_resources[0] = Some(ResourceKind::Gems);
        state.map[target].development.resource_visible_to_majors[major] = true;
        state.diplomacy.mission_levels[nation][minor] = DiplomaticMissionLevel::Embassy;
        state.nations.major_mut(major).common.treasury = 10_000;
        let developer = civilian_on(
            &mut state,
            21,
            CivilianUnitKind::Developer,
            source,
            CivilianWorkOrder::Idle,
            nation,
        );
        activate_civilian_selection(developer, &mut state.civilian_units);

        assert_eq!(
            developer_tile_purchase_cost(target, &state.map, &state.market),
            10_000
        );
        assert!(can_afford_developer_tile_purchase(
            developer,
            target,
            &state.map,
            &state.market,
            &state.nations,
            &state.civilian_units
        ));
        state
            .access(
                |provinces: Res<ProvinceEntities>,
                 forts: Query<&Fortification>,
                 map: Res<MapMgr>,
                 market: Res<TradeMarketState>,
                 technology: Res<TechnologyState>,
                 diplomacy: Res<DiplomacyState>,
                 mut nations: ResMut<Nations>,
                 mut civilian_units: ResMut<CivilianUnits>| {
                    confirm_developer_tile_purchase(
                        developer,
                        target,
                        &map,
                        &provinces,
                        &forts,
                        &market,
                        &technology,
                        &diplomacy,
                        &mut nations,
                        &mut civilian_units,
                    )
                },
            )
            .unwrap();
        assert_eq!(state.nations.major(major).common.treasury, 0);
        assert_eq!(
            state.civilian_units[&developer].location.tile(),
            Some(target)
        );
        assert_eq!(
            state.civilian_units[&developer].order,
            CivilianWorkOrder::PurchaseLand { source, turns: 1 }
        );
        state
            .access(
                |provinces: Res<ProvinceEntities>,
                 forts: Query<&Fortification>,
                 mut map: ResMut<MapMgr>,
                 market: Res<TradeMarketState>,
                 mut nations: ResMut<Nations>,
                 mut civilian_units: ResMut<CivilianUnits>| {
                    cancel_civilian_work_order(
                        developer,
                        &mut map,
                        &provinces,
                        &forts,
                        &market,
                        &mut nations,
                        &mut civilian_units,
                    )
                },
            )
            .unwrap();
        assert_eq!(state.nations.major(major).common.treasury, 10_000);
        assert_eq!(
            state.civilian_units[&developer].location.tile(),
            Some(source)
        );
        assert_eq!(
            state.civilian_units[&developer].order,
            CivilianWorkOrder::Idle
        );
    }

    fn civilian_on(
        state: &mut GameSnapshot,
        id: i32,
        kind: CivilianUnitKind,
        tile: TileId,
        order: CivilianWorkOrder,
        nation: NationId,
    ) -> CivilianUnitId {
        state.map[tile].owner_nation = Some(TileOwnerTag::from_nation(nation));
        let id = CivilianUnitId::new(id);
        state.run(|world| {
            insert_civilian_unit(
                id,
                CivilianUnitState::new(
                    nation,
                    kind,
                    CivilianLocation::OnMap(tile),
                    order,
                    nation,
                    0,
                    false,
                )
                .unwrap(),
                world,
            )
        });
        id
    }

    #[test]
    fn prospecting_always_reveals_but_only_eligible_discoveries_notify() {
        use ResourceKind::*;
        let mut state = crate::test_support::game_state();
        let tile = interior().0;
        let nation = MajorNationId::new(0);
        let id = civilian_on(
            &mut state,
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
            state.nations.major_mut(nation).economy.diplomacy_eligible = eligible;
            state.technology.global_unlocks_by_technology[Technology::OilDrilling] = oil;
            state.map[tile].edge_resources = resources;
            state.map[tile].development.resource_visible_to_majors[nation] = false;
            set_civilian_work_order(
                id,
                CivilianWorkOrder::Prospect {
                    source: tile,
                    turns: 1,
                },
                &mut state.civilian_units,
            );
            state.run(|world| advance_civilian_work(id, world));
            assert!(state.map[tile].development.resource_visible_to_majors[nation]);
            assert_eq!(
                take_civilian_completion(id, &state.turn, &mut state.civilian_units),
                notify.then_some(CivilianCompletion::MineralsDiscovered)
            );
        }
    }

    #[test]
    fn do_civilians_completes_remaining_work_orders_and_idles_redeploy() {
        let mut state = crate::test_support::game_state();
        // Completing a port updates the zone targets of the remaining AI powers.
        state.nations.remove_major(MajorNationId::new(1));
        let ai = MajorNationId::new(2);
        state.nations.major_mut(ai).auto = Some(AutoGreatPowerState::default());
        set_country_status(
            ai.nation(),
            CountryStatus::ProtectorateOf(NationId::new(0)),
            &mut state.nations,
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
        state.map[TileId::new(1)].owner_nation = Some(TileOwnerTag::from_nation(nation));

        state.map.provinces[ProvinceId::new(0)] = ProvinceLand {
            former_owner: Some(nation),
            region_class: Some(0),
            city_tile: Some(capital),
            ..ProvinceLand::default()
        };
        state.provinces[ProvinceId::new(0)] = ProvinceRecord {
            owner: Some(nation),
            last_turn_tick: 0,
            ..ProvinceRecord::default()
        };
        state.map[fort_tile].province = Some(ProvinceId::new(0));

        civilian_on(
            &mut state,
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
            &mut state,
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
            &mut state,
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
            &mut state,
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
            &mut state,
            6,
            CivilianUnitKind::Engineer,
            port_tile,
            CivilianWorkOrder::BuildPort {
                source: port_tile,
                turns: 1,
            },
            nation,
        );
        state.map[port_tile].flags.insert(TileFlags::BASE_TRANSPORT);
        let sea_tile = geometry
            .neighbor(
                port_tile,
                HexDirection::ALL[usize::from(port_tile.get()) % 6],
            )
            .expect("port tile has a bounded neighbor");
        state.map[sea_tile].terrain = TerrainKind::Water;
        state.map[sea_tile].owner_nation = Some(TileOwnerTag::new(0x17));
        civilian_on(
            &mut state,
            7,
            CivilianUnitKind::Farmer,
            sleep_tile,
            CivilianWorkOrder::Sleep,
            nation,
        );
        civilian_on(
            &mut state,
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
            &mut state,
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
        state.map[TileId::new(1)].province = province;
        state.map[capital].province = province;
        for unit in state.civilian_units.values() {
            if let Some(tile) = unit.location.tile() {
                state.map[tile].province = province;
            }
        }

        state.run(do_civilians);

        for (id, expected) in [
            (2, None),
            (3, None),
            (4, None),
            (5, Some(CivilianCompletion::Depot)),
            (6, Some(CivilianCompletion::Port)),
        ] {
            assert_eq!(
                take_civilian_completion(
                    CivilianUnitId::new(id),
                    &state.turn,
                    &mut state.civilian_units
                ),
                expected
            );
        }
        assert!(
            state.map[prospect_tile]
                .development
                .resource_visible_to_majors[MajorNationId::new(0)]
        );
        assert_eq!(
            state.map[purchase_tile].secondary_owner_nation,
            Some(MajorNationId::new(0))
        );
        assert!(
            state.map[capital]
                .flags
                .contains(TileFlags::PROVINCE_CAPITAL_FORTIFICATION)
        );
        assert_eq!(
            state.provinces[ProvinceId::new(0)].fort_level,
            FortLevel::One
        );
        assert!(state.map[depot_tile].flags.contains(TileFlags::DEPOT));
        assert!(
            state
                .nations
                .major(MajorNationId::new(0))
                .towns
                .get(&depot_tile)
                .is_some_and(|town| town.enabled == 0 && town.active)
        );
        assert!(state.map[port_tile].flags.contains(TileFlags::PORT));
        assert_eq!(
            state.nations.major(ai).auto.as_ref().unwrap().zone_targets,
            [AiTargetState::Unmarked]
        );
        assert!(
            state
                .nations
                .major(MajorNationId::new(0))
                .towns
                .get(&port_tile)
                .is_some_and(|town| town.enabled == 1 && !town.active)
        );
        assert_eq!(
            state.run(|world| advance_turn(OPTIONS, world)),
            TurnStop::TownNaming
        );
        let depot = current_town_naming(&state.continuation).expect("the depot town");
        assert_eq!(
            (depot.nation, depot.tile),
            (MajorNationId::new(0), depot_tile)
        );
        assert!((1..=8).contains(&depot.suggestion));
        let waiting = state.clone();
        assert_eq!(
            state.run(|world| advance_turn(OPTIONS, world)),
            TurnStop::TownNaming
        );
        assert!(state == waiting, "waiting must not draw another suggestion");

        assert_eq!(
            state
                .run(|world| answer(
                    crate::TurnAnswer::TownName("Depot Name".to_owned()),
                    OPTIONS,
                    world
                ))
                .unwrap(),
            TurnStop::TownNaming
        );
        assert_eq!(
            state.nations.major(MajorNationId::new(0)).towns[&depot_tile].name,
            "Depot Name"
        );
        let port = current_town_naming(&state.continuation).expect("the port town");
        assert_eq!((port.nation, port.tile), (MajorNationId::new(0), port_tile));
        assert!(
            matches!(
                &state.ocean.zones[..],
                [ZoneKind::PortZone(port)] if port.port_tile == port_tile
                    && port.zone.target_tile == Some(sea_tile)
            ),
            "port completion should create a live port zone, got {:?}",
            state.ocean.zones
        );
        assert_eq!(
            state.map[sea_tile].action,
            TileAction::try_from_retail(3),
            "EnsurePortZone stamps Anchor on the chosen sea tile"
        );
        assert!(
            state
                .civilian_units
                .values()
                .any(|unit| unit.unit_type == CivilianUnitKind::Farmer
                    && matches!(unit.order, CivilianWorkOrder::Sleep))
        );
        assert!(
            state
                .civilian_units
                .values()
                .any(|unit| unit.unit_type == CivilianUnitKind::Rancher
                    && matches!(unit.order, CivilianWorkOrder::Idle))
        );
        assert!(state.civilian_units.values().any(|unit| {
            unit.unit_type == CivilianUnitKind::Miner
                && matches!(
                    unit.order,
                    CivilianWorkOrder::DevelopResource { turns, .. } if turns == 2
                )
        }));
    }

    #[test]
    fn eliminated_owners_no_longer_contest_land_purchases() {
        let mut game = crate::test_support::game_state();
        let tile = interior().0;
        let owner = NationId::new(2);
        let survivor = MajorNationId::new(1);
        let eliminated = MajorNationId::new(0);
        for id in [survivor, eliminated] {
            civilian_on(
                &mut game,
                i32::from(id.get()) + 1,
                CivilianUnitKind::Developer,
                tile,
                CivilianWorkOrder::PurchaseLand {
                    source: tile,
                    turns: 1,
                },
                id.nation(),
            );
            game.diplomacy.standings[id.nation()][owner] = 45;
        }
        game.map[tile].owner_nation = Some(TileOwnerTag::from_nation(owner));
        game.nations.remove_major(eliminated);
        let rng = game.rng;
        game.run(do_civilians);
        assert_eq!(game.map[tile].secondary_owner_nation, Some(survivor));
        assert_eq!(game.rng, rng);
        assert!(
            pending_land_sales(&game.turn, &game.nations, &game.pending)
                .next()
                .is_none()
        );
    }

    #[test]
    fn a_tied_purchase_uses_live_tile_order_and_refunds_the_loser_once() {
        let mut game = crate::test_support::game_state();
        let tile = interior().0;
        let owner = NationId::new(2);
        let a = MajorNationId::new(0);
        let b = MajorNationId::new(1);
        let order = CivilianWorkOrder::PurchaseLand {
            source: tile,
            turns: 1,
        };
        let first = civilian_on(
            &mut game,
            21,
            CivilianUnitKind::Developer,
            tile,
            order.clone(),
            a.nation(),
        );
        let second = civilian_on(
            &mut game,
            22,
            CivilianUnitKind::Developer,
            tile,
            order,
            b.nation(),
        );
        game.map[tile].owner_nation = Some(TileOwnerTag::from_nation(owner));
        game.map[tile].edge_resources = [Some(ResourceKind::Gems), None];
        for nation in [a, b] {
            game.diplomacy.standings[nation.nation()][owner] = 45;
            game.nations.major_mut(nation).economy.diplomacy_eligible = true;
        }
        let before = game.nations.major(a).common.treasury;
        assert_eq!(
            civilian_chain_head_on_tile(tile, &game.civilian_units),
            Some(second)
        );
        activate_civilian_selection(first, &mut game.civilian_units);
        assert_eq!(
            civilian_chain_head_on_tile(tile, &game.civilian_units),
            Some(first)
        );
        let mut expected = game.rng;
        assert_eq!(expected.next_crt_rand() & 1, 1);
        game.run(do_civilians);
        assert_eq!(game.rng, expected);
        assert_eq!(game.map[tile].secondary_owner_nation, Some(b));
        assert_eq!(game.nations.major(a).common.treasury, before + 10_000);
        assert_eq!(
            pending_land_sales(&game.turn, &game.nations, &game.pending).collect::<Vec<_>>(),
            vec![LandSale {
                tile,
                nation: b.nation()
            }]
        );
        assert_eq!(
            civilian_chain_head_on_tile(tile, &game.civilian_units),
            Some(first)
        );
        game.run(do_civilians);
        assert_eq!(game.rng, expected);
        assert_eq!(game.nations.major(a).common.treasury, before + 10_000);
    }

    #[test]
    fn roster_swaps_preserve_other_nations_and_the_stack_on_the_tile() {
        let mut game = crate::test_support::game_state();
        let tile = interior().0;
        let nation = NationId::new(0);
        let mut add = |id, kind, owner| {
            civilian_on(&mut game, id, kind, tile, CivilianWorkOrder::Idle, owner)
        };
        let a = add(1, CivilianUnitKind::Farmer, nation);
        let foreign = add(2, CivilianUnitKind::Engineer, NationId::new(1));
        let b = add(3, CivilianUnitKind::Farmer, nation);
        let miner = add(4, CivilianUnitKind::Miner, nation);
        activate_civilian_selection(b, &mut game.civilian_units);
        sort_tracked_orders_by_type_priority(MajorNationId::new(0), &mut game.civilian_units);
        assert_eq!(
            game.civilian_units.keys().copied().collect::<Vec<_>>(),
            [miner, foreign, b, a]
        );
        assert_eq!(
            first_idle_civilian(nation, &game.civilian_units).unwrap().0,
            miner
        );
        assert_eq!(
            civilian_chain_head_on_tile(tile, &game.civilian_units),
            Some(b)
        );
        move_civilian_to(b, interior().1, &mut game.civilian_units);
        assert_eq!(
            civilian_chain_head_on_tile(tile, &game.civilian_units),
            Some(miner)
        );
        assert_eq!(game.civilian_units[&miner].stack_depth, 0);
        assert_eq!(game.civilian_units[&foreign].stack_depth, 1);
        assert_eq!(game.civilian_units[&a].stack_depth, 2);
        assert!(
            remove_disbanded_civilian(
                miner,
                &game.turn,
                &mut game.nations,
                &mut game.civilian_units,
                &mut game.pending
            )
            .is_ok()
        );
        assert_eq!(
            civilian_chain_head_on_tile(tile, &game.civilian_units),
            Some(foreign)
        );
        assert_eq!(game.civilian_units[&foreign].stack_depth, 0);
        assert_eq!(game.civilian_units[&a].stack_depth, 1);
        assert_eq!(
            selectable_civilian_on_tile(tile, nation, &game.civilian_units),
            Some(a)
        );
    }

    #[test]
    fn protectorates_are_skipped_and_humans_sort_by_unit_kind() {
        let mut state = crate::test_support::game_state();
        let (first, second) = interior();
        let nation = NationId::new(0);
        let farmer = civilian_on(
            &mut state,
            2,
            CivilianUnitKind::Farmer,
            first,
            CivilianWorkOrder::Idle,
            nation,
        );
        let miner = civilian_on(
            &mut state,
            3,
            CivilianUnitKind::Miner,
            second,
            CivilianWorkOrder::DevelopResource {
                source: second,
                turns: 1,
            },
            nation,
        );

        set_country_status(
            nation,
            CountryStatus::ProtectorateOf(NationId::new(1)),
            &mut state.nations,
        );
        state.run(do_civilians);
        assert_eq!(
            state.civilian_units[&farmer].unit_type,
            CivilianUnitKind::Farmer
        );
        assert!(matches!(
            state.civilian_units[&miner].order,
            CivilianWorkOrder::DevelopResource { .. }
        ));

        set_country_status(nation, CountryStatus::Independent, &mut state.nations);
        state.run(do_civilians);
        assert_eq!(
            state.civilian_units[&miner].unit_type,
            CivilianUnitKind::Miner
        );
        assert_eq!(
            state.civilian_units[&farmer].unit_type,
            CivilianUnitKind::Farmer
        );
        assert_eq!(state.civilian_units[&miner].order, CivilianWorkOrder::Idle);
    }

    #[test]
    fn civilian_toolbar_orders_preserve_retail_idle_modes() {
        let mut state = crate::test_support::game_state();
        let tile = interior().0;
        let nation = NationId::new(0);
        let unit = civilian_on(
            &mut state,
            2,
            CivilianUnitKind::Engineer,
            tile,
            CivilianWorkOrder::Idle,
            nation,
        );

        assert!(
            set_civilian_idle_order(
                unit,
                CivilianIdleOrderMode::Later,
                &mut state.civilian_units
            )
            .is_ok()
        );
        assert_eq!(state.civilian_units[&unit].order, CivilianWorkOrder::Later);
        assert!(
            set_civilian_idle_order(unit, CivilianIdleOrderMode::Done, &mut state.civilian_units)
                .is_ok()
        );
        assert_eq!(state.civilian_units[&unit].order, CivilianWorkOrder::Done);
        assert!(
            set_civilian_idle_order(
                unit,
                CivilianIdleOrderMode::Sleep,
                &mut state.civilian_units
            )
            .is_err()
        );
    }

    #[test]
    fn disbanding_specialist_returns_expert_and_unlinks_unit() {
        let mut state = crate::test_support::game_state();
        let tile = interior().0;
        let nation = NationId::new(0);
        let major = MajorNationId::new(0);
        let before = state.nations.city(major).population.clone();
        let unit = civilian_on(
            &mut state,
            2,
            CivilianUnitKind::Engineer,
            tile,
            CivilianWorkOrder::Idle,
            nation,
        );

        assert!(
            remove_disbanded_civilian(
                unit,
                &state.turn,
                &mut state.nations,
                &mut state.civilian_units,
                &mut state.pending
            )
            .is_ok()
        );
        assert!(state.civilian_units.get(&unit).is_none());
        assert!(!civilians_on_tile(tile, &state.civilian_units).any(|(id, _)| id == unit));
        let after = &state.nations.city(major).population;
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
