use crate::*;
use bevy_ecs::prelude::Resource;
use enum_map::{Enum, EnumMap};
use serde::{Deserialize, Serialize};

/// TCivUnit specialization of `TUnit::orderType`.
#[derive(
    Clone, Copy, Debug, Deserialize, Enum, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize,
)]
#[repr(u8)]
#[serde(rename_all = "snake_case")]
pub enum CivilianUnitKind {
    Miner,
    Prospector,
    Farmer,
    Forester,
    Engineer,
    Rancher,
    Fisherman,
    Developer,
    Driller,
}

impl CivilianUnitKind {
    pub const LENGTH: usize = enum_map::enum_len::<Self>();

    pub const fn retail(self) -> u8 {
        self as u8
    }
}

pub type CivilianUnitTable<T> = EnumMap<CivilianUnitKind, T>;

/// Dense retail-index array form used by the C++ `game_state` capture.
pub fn serialize_civilian_unit_table<T, S>(
    table: &CivilianUnitTable<T>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    T: Serialize,
    S: serde::Serializer,
{
    use serde::ser::SerializeTuple;
    let mut tuple = serializer.serialize_tuple(CivilianUnitKind::LENGTH)?;
    for value in table.values() {
        tuple.serialize_element(value)?;
    }
    tuple.end()
}

pub fn deserialize_civilian_unit_table<'de, T, D>(
    deserializer: D,
) -> Result<CivilianUnitTable<T>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    let values = <[T; CivilianUnitKind::LENGTH]>::deserialize(deserializer)?;
    Ok(EnumMap::from_array(values))
}

impl CivilianUnitKind {
    pub fn from_index(index: u8) -> Option<Self> {
        let index = usize::from(index);
        (index < Self::LENGTH).then(|| Self::from_usize(index))
    }
}

/// TMilitaryUnit specialization of `TUnit::orderType`.
#[derive(
    Clone, Copy, Debug, Deserialize, Enum, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize,
)]
#[repr(u8)]
#[serde(rename_all = "snake_case")]
pub enum MilitaryUnitKind {
    Minutemen,
    Skirmishers,
    Regulars,
    Grenadiers,
    Hussars,
    Cuirassiers,
    LightArtillery,
    Artillery,
    Militia,
    Sharpshooters,
    RifleInfantry,
    Guards,
    Scouts,
    CarbineCavalry,
    FieldArtillery,
    SiegeArtillery,
    Conscripts,
    Rangers,
    Infantry,
    MachineGunners,
    MechanizedInfantry,
    Armor,
    MobileArtillery,
    RailroadGuns,
    Sappers,
    CombatEngineers,
    Saboteurs,
    GeneralEra1,
    GeneralEra2,
    GeneralEra3,
}

pub type MilitaryUnitTable<T> = EnumMap<MilitaryUnitKind, T>;

impl MilitaryUnitKind {
    pub const fn retail(self) -> u8 {
        self as u8
    }
}

/// The five tactical AI composition classes used by land-battle scoring.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
pub enum TacticalCombatClass {
    Infantry,
    Cavalry,
    Artillery,
    Armor,
    Support,
}

pub type TacticalCombatClassTable<T> = EnumMap<TacticalCombatClass, T>;

/// Retail's three strategic stack-composition classes.
///
/// Their numeric labels have not been recovered; unlike
/// [`TacticalCombatClass`], they are only used to select strategic stack
/// ordering scores.
#[derive(Clone, Copy, Debug, Enum, Eq, Ord, PartialEq, PartialOrd)]
pub enum StrategicCombatClass {
    First,
    Second,
    Third,
}

pub type StrategicCombatClassTable<T> = EnumMap<StrategicCombatClass, T>;

/// Retail's ten land-unit toolbar and tactical groups.
#[derive(
    Clone, Copy, Debug, Deserialize, Enum, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize,
)]
#[repr(u8)]
pub enum ArmyUnitCategory {
    Garrison,
    LightInfantry,
    LineInfantry,
    EliteInfantry,
    LightCavalry,
    HeavyCavalry,
    FieldArtillery,
    SiegeArtillery,
    Engineers,
    Generals,
}

pub type ArmyCategoryTable<T> = EnumMap<ArmyUnitCategory, T>;

/// Dense retail-index array form used by the C++ army-toolbar capture.
pub fn deserialize_army_category_table<'de, T, D>(
    deserializer: D,
) -> Result<ArmyCategoryTable<T>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    let values = <[T; ArmyUnitCategory::LENGTH]>::deserialize(deserializer)?;
    Ok(EnumMap::from_array(values))
}

/// Retail tactical category ordinal used only by native-capture JSON.
pub fn deserialize_army_unit_category<'de, D>(deserializer: D) -> Result<ArmyUnitCategory, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let ordinal = u8::deserialize(deserializer)?;
    ArmyUnitCategory::from_index(ordinal)
        .ok_or_else(|| serde::de::Error::custom("unknown retail army category"))
}

impl ArmyUnitCategory {
    pub const LENGTH: usize = enum_map::enum_len::<Self>();

    pub fn from_index(index: u8) -> Option<Self> {
        let index = usize::from(index);
        (index < Self::LENGTH).then(|| Self::from_usize(index))
    }

    pub fn all() -> impl DoubleEndedIterator<Item = Self> + ExactSizeIterator {
        (0..Self::LENGTH).map(Self::from_usize)
    }
}

const ARMS_BY_MILITARY_UNIT: MilitaryUnitTable<i32> = MilitaryUnitTable::from_array([
    0, 1, 1, 1, 1, 1, 2, 2, 0, 2, 2, 2, 2, 2, 4, 4, 0, 4, 4, 4, 4, 10, 6, 8, 2, 2, 3, 0, 0, 0,
]);

/// Dense retail-index array form used by the C++ `game_state` capture.
pub fn serialize_military_unit_table<T, S>(
    table: &MilitaryUnitTable<T>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    T: Serialize,
    S: serde::Serializer,
{
    use serde::ser::SerializeTuple;
    let mut tuple = serializer.serialize_tuple(MilitaryUnitKind::LENGTH)?;
    for value in table.values() {
        tuple.serialize_element(value)?;
    }
    tuple.end()
}

pub fn deserialize_military_unit_table<'de, T, D>(
    deserializer: D,
) -> Result<MilitaryUnitTable<T>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    let values = <[T; MilitaryUnitKind::LENGTH]>::deserialize(deserializer)?;
    Ok(EnumMap::from_array(values))
}

impl MilitaryUnitKind {
    pub const LENGTH: usize = enum_map::enum_len::<Self>();

    pub fn from_index(index: u8) -> Option<Self> {
        let index = usize::from(index);
        (index < Self::LENGTH).then(|| Self::from_usize(index))
    }

    pub(crate) const fn spawn_era(self) -> MilitaryEra {
        match self {
            Self::Minutemen
            | Self::Skirmishers
            | Self::Regulars
            | Self::Grenadiers
            | Self::Hussars
            | Self::Cuirassiers
            | Self::LightArtillery
            | Self::Artillery => MilitaryEra::First,
            Self::Militia
            | Self::Sharpshooters
            | Self::RifleInfantry
            | Self::Guards
            | Self::Scouts
            | Self::CarbineCavalry
            | Self::FieldArtillery
            | Self::SiegeArtillery => MilitaryEra::Second,
            Self::Conscripts
            | Self::Rangers
            | Self::Infantry
            | Self::MachineGunners
            | Self::MechanizedInfantry
            | Self::Armor
            | Self::MobileArtillery
            | Self::RailroadGuns => MilitaryEra::Third,
            Self::Sappers
            | Self::CombatEngineers
            | Self::Saboteurs
            | Self::GeneralEra1
            | Self::GeneralEra2
            | Self::GeneralEra3 => MilitaryEra::Fourth,
        }
    }

    pub(crate) const fn roster_name(self) -> Option<&'static str> {
        match self {
            Self::Minutemen => Some("Minutemen"),
            Self::Skirmishers => Some("Skirmishers"),
            Self::Regulars => Some("Regulars"),
            Self::Grenadiers => Some("Grenadiers"),
            Self::Hussars => Some("Hussars"),
            Self::Cuirassiers => Some("Cuirassiers"),
            Self::LightArtillery => Some("Light Artillery"),
            Self::Artillery => Some("Artillery"),
            _ => None,
        }
    }

    pub(crate) const fn upgrade_successor(self) -> Option<Self> {
        match self {
            Self::Minutemen => Some(Self::Militia),
            Self::Skirmishers => Some(Self::Sharpshooters),
            Self::Regulars => Some(Self::RifleInfantry),
            Self::Grenadiers => Some(Self::Guards),
            Self::Hussars => Some(Self::Scouts),
            Self::Cuirassiers => Some(Self::CarbineCavalry),
            Self::LightArtillery => Some(Self::FieldArtillery),
            Self::Artillery => Some(Self::SiegeArtillery),
            Self::Militia => Some(Self::Conscripts),
            Self::Sharpshooters => Some(Self::Rangers),
            Self::RifleInfantry => Some(Self::Infantry),
            Self::Guards => Some(Self::MachineGunners),
            Self::Scouts => Some(Self::MechanizedInfantry),
            Self::CarbineCavalry => Some(Self::Armor),
            Self::FieldArtillery => Some(Self::MobileArtillery),
            Self::SiegeArtillery => Some(Self::RailroadGuns),
            Self::Sappers => Some(Self::CombatEngineers),
            Self::CombatEngineers => Some(Self::Saboteurs),
            Self::GeneralEra1 => Some(Self::GeneralEra2),
            Self::GeneralEra2 => Some(Self::GeneralEra3),
            Self::Conscripts
            | Self::Rangers
            | Self::Infantry
            | Self::MachineGunners
            | Self::MechanizedInfantry
            | Self::Armor
            | Self::MobileArtillery
            | Self::RailroadGuns
            | Self::Saboteurs
            | Self::GeneralEra3 => None,
        }
    }

    pub(crate) fn arms_required(self) -> i32 {
        ARMS_BY_MILITARY_UNIT[self]
    }

    pub fn tactical_category(self) -> ArmyUnitCategory {
        const CATEGORY: MilitaryUnitTable<ArmyUnitCategory> = MilitaryUnitTable::from_array([
            ArmyUnitCategory::Garrison,
            ArmyUnitCategory::LightInfantry,
            ArmyUnitCategory::LineInfantry,
            ArmyUnitCategory::EliteInfantry,
            ArmyUnitCategory::LightCavalry,
            ArmyUnitCategory::HeavyCavalry,
            ArmyUnitCategory::FieldArtillery,
            ArmyUnitCategory::SiegeArtillery,
            ArmyUnitCategory::Garrison,
            ArmyUnitCategory::LightInfantry,
            ArmyUnitCategory::LineInfantry,
            ArmyUnitCategory::EliteInfantry,
            ArmyUnitCategory::LightCavalry,
            ArmyUnitCategory::HeavyCavalry,
            ArmyUnitCategory::FieldArtillery,
            ArmyUnitCategory::SiegeArtillery,
            ArmyUnitCategory::Garrison,
            ArmyUnitCategory::LightInfantry,
            ArmyUnitCategory::LineInfantry,
            ArmyUnitCategory::EliteInfantry,
            ArmyUnitCategory::LightCavalry,
            ArmyUnitCategory::HeavyCavalry,
            ArmyUnitCategory::FieldArtillery,
            ArmyUnitCategory::SiegeArtillery,
            ArmyUnitCategory::Engineers,
            ArmyUnitCategory::Engineers,
            ArmyUnitCategory::Engineers,
            ArmyUnitCategory::Generals,
            ArmyUnitCategory::Generals,
            ArmyUnitCategory::Generals,
        ]);
        CATEGORY[self]
    }

    pub(crate) fn is_militia_category(self) -> bool {
        matches!(self, Self::Minutemen | Self::Militia | Self::Conscripts)
    }

    pub(crate) fn arms_carried(self) -> i32 {
        match self {
            Self::GeneralEra1 | Self::GeneralEra2 | Self::GeneralEra3 => 1,
            other => other.arms_required(),
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[repr(i16)]
pub enum MilitaryEra {
    First = 0,
    Second = 1,
    Third = 2,
    Fourth = 3,
}

impl MilitaryEra {
    pub const fn from_retail(value: i16) -> Option<Self> {
        match value {
            0 => Some(Self::First),
            1 => Some(Self::Second),
            2 => Some(Self::Third),
            3 => Some(Self::Fourth),
            _ => None,
        }
    }

    pub const fn retail(self) -> i16 {
        match self {
            Self::First => 0,
            Self::Second => 1,
            Self::Third => 2,
            Self::Fourth => 3,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Resource, Serialize)]
#[serde(transparent)]
pub struct UnitIdAllocator(i32);
impl UnitIdAllocator {
    pub const fn from_retail(value: i32) -> Self {
        Self(value)
    }
    pub const fn current(self) -> i32 {
        self.0
    }
    pub(crate) fn next_civilian(&mut self) -> CivilianUnitId {
        self.0 += 1;
        CivilianUnitId::new(self.0)
    }
    pub(crate) fn next_military(&mut self) -> MilitaryUnitId {
        self.0 += 1;
        MilitaryUnitId::new(self.0)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MilitaryUnitState {
    pub(crate) nation: NationId,
    pub(crate) unit_type: MilitaryUnitKind,
    pub(crate) stationed_province: Option<ProvinceId>,
    pub(crate) order: MilitaryOrder,
    pub(crate) owner_nation: NationId,
    pub(crate) roster_id: i16,
    pub(crate) registered: bool,
    pub(crate) name: String,
    pub(crate) strength: i16,
    pub(crate) era: MilitaryEra,
    pub(crate) experience: i16,
    pub(crate) battle_flags: i16,
}

impl MilitaryUnitState {
    pub(crate) fn spawn(
        nation: NationId,
        unit_type: MilitaryUnitKind,
        stationed_province: Option<ProvinceId>,
        code: MilitaryOrderCode,
    ) -> Self {
        Self {
            nation,
            unit_type,
            stationed_province,
            order: MilitaryOrder::at(code, stationed_province),
            owner_nation: nation,
            roster_id: 0,
            registered: true,
            name: String::new(),
            strength: 500,
            era: unit_type.spawn_era(),
            experience: 0,
            battle_flags: 0,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        nation: NationId,
        unit_type: MilitaryUnitKind,
        stationed_province: Option<ProvinceId>,
        order: MilitaryOrder,
        owner_nation: NationId,
        roster_id: i16,
        registered: bool,
        name: String,
        strength: i16,
        era: MilitaryEra,
        experience: i16,
        battle_flags: i16,
    ) -> Self {
        Self {
            nation,
            unit_type,
            stationed_province,
            order,
            owner_nation,
            roster_id,
            registered,
            name,
            strength,
            era,
            experience,
            battle_flags,
        }
    }

    pub const fn nation(&self) -> NationId {
        self.nation
    }

    pub const fn unit_type(&self) -> MilitaryUnitKind {
        self.unit_type
    }

    pub const fn order(&self) -> &MilitaryOrder {
        &self.order
    }

    pub const fn stationed_province(&self) -> Option<ProvinceId> {
        self.stationed_province
    }

    pub const fn owner_nation(&self) -> NationId {
        self.owner_nation
    }

    pub const fn roster_id(&self) -> i16 {
        self.roster_id
    }

    pub const fn registered(&self) -> bool {
        self.registered
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub const fn strength(&self) -> i16 {
        self.strength
    }

    pub const fn era(&self) -> MilitaryEra {
        self.era
    }

    pub const fn experience(&self) -> i16 {
        self.experience
    }

    pub const fn battle_flags(&self) -> i16 {
        self.battle_flags
    }
}

/// The current order and destination can change independently of either saved path.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(from = "CapturedMilitaryOrder", into = "CapturedMilitaryOrder")]
pub struct MilitaryOrder {
    pub code: MilitaryOrderCode,
    pub target: Option<ProvinceId>,
    pub targets: [Option<ProvinceId>; 3],
    pub target_mirrors: [Option<ProvinceId>; 3],
}

impl MilitaryOrder {
    pub const fn at(code: MilitaryOrderCode, province: Option<ProvinceId>) -> Self {
        Self {
            code,
            target: None,
            targets: [province; 3],
            target_mirrors: [province; 3],
        }
    }

    pub(crate) fn set(&mut self, code: MilitaryOrderCode, target: Option<ProvinceId>) {
        self.code = code;
        self.target = target;
    }
}

// CaptureMilitaryOrder omits the code only for idle units without a destination.
#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum CapturedMilitaryOrder {
    Idle {
        targets: [Option<ProvinceId>; 3],
        target_mirrors: [Option<ProvinceId>; 3],
    },
    Retail {
        code: MilitaryOrderCode,
        target: Option<ProvinceId>,
        targets: [Option<ProvinceId>; 3],
        target_mirrors: [Option<ProvinceId>; 3],
    },
}

impl From<CapturedMilitaryOrder> for MilitaryOrder {
    fn from(order: CapturedMilitaryOrder) -> Self {
        match order {
            CapturedMilitaryOrder::Idle {
                targets,
                target_mirrors,
            } => Self {
                targets,
                target_mirrors,
                ..Self::default()
            },
            CapturedMilitaryOrder::Retail {
                code,
                target,
                targets,
                target_mirrors,
            } => Self {
                code,
                target,
                targets,
                target_mirrors,
            },
        }
    }
}

impl From<MilitaryOrder> for CapturedMilitaryOrder {
    fn from(order: MilitaryOrder) -> Self {
        let MilitaryOrder {
            code,
            target,
            targets,
            target_mirrors,
        } = order;
        if code == MilitaryOrderCode::Idle && target.is_none() {
            Self::Idle {
                targets,
                target_mirrors,
            }
        } else {
            Self::Retail {
                code,
                target,
                targets,
                target_mirrors,
            }
        }
    }
}

/// Land-unit order discriminator recovered from retail `UnitOrder`.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(try_from = "i32", into = "i32")]
#[repr(i32)]
pub enum MilitaryOrderCode {
    #[default]
    Idle = 0,
    Redeploy = 1,
    Sleep = 2,
    Latr = 3,
    Done = 4,
    Dismiss = 14,
}

impl TryFrom<i32> for MilitaryOrderCode {
    type Error = &'static str;

    fn try_from(value: i32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Idle),
            1 => Ok(Self::Redeploy),
            2 => Ok(Self::Sleep),
            3 => Ok(Self::Latr),
            4 => Ok(Self::Done),
            14 => Ok(Self::Dismiss),
            _ => Err("invalid military order code"),
        }
    }
}

impl From<MilitaryOrderCode> for i32 {
    fn from(code: MilitaryOrderCode) -> Self {
        code as i32
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CivilianUnitState {
    pub(crate) nation: NationId,
    pub(crate) unit_type: CivilianUnitKind,
    pub(crate) location: CivilianLocation,
    /// Relative order on this tile, front first. Only comparisons within a tile matter.
    pub(crate) stack_depth: usize,
    pub(crate) order: CivilianWorkOrder,
    // TCivUnit::WriteTo omits the pending notification, even during development.
    #[serde(skip)]
    pub(crate) completion: Option<CivilianCompletion>,
    pub(crate) owner_nation: NationId,
    pub(crate) roster_id: i16,
    pub(crate) registered: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum CivilianLocation {
    OnMap(TileId),
    OffMap,
}
impl CivilianLocation {
    pub const fn tile(self) -> Option<TileId> {
        match self {
            Self::OnMap(tile) => Some(tile),
            Self::OffMap => None,
        }
    }
}

impl CivilianUnitState {
    pub(crate) fn idle(
        nation: NationId,
        unit_type: CivilianUnitKind,
        location: CivilianLocation,
    ) -> Self {
        Self {
            nation,
            unit_type,
            location,
            stack_depth: 0,
            order: CivilianWorkOrder::Idle,
            completion: None,
            owner_nation: nation,
            roster_id: 0,
            registered: false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        nation: NationId,
        unit_type: CivilianUnitKind,
        location: CivilianLocation,
        order: CivilianWorkOrder,
        owner_nation: NationId,
        roster_id: i16,
        registered: bool,
    ) -> Option<Self> {
        let valid_location = match order {
            CivilianWorkOrder::Idle
            | CivilianWorkOrder::Sleep
            | CivilianWorkOrder::Later
            | CivilianWorkOrder::Done
            | CivilianWorkOrder::Redeploy { .. } => true,
            CivilianWorkOrder::LayRail { segment, .. } => {
                location.tile() == Some(segment.destination())
            }
            _ => location.tile().is_some(),
        };
        valid_location.then_some(Self {
            nation,
            unit_type,
            location,
            stack_depth: 0,
            order,
            completion: None,
            owner_nation,
            roster_id,
            registered,
        })
    }
    pub const fn nation(&self) -> NationId {
        self.nation
    }
    pub const fn location(&self) -> CivilianLocation {
        self.location
    }
    pub const fn unit_type(&self) -> CivilianUnitKind {
        self.unit_type
    }

    pub const fn order(&self) -> &CivilianWorkOrder {
        &self.order
    }

    pub const fn owner_nation(&self) -> NationId {
        self.owner_nation
    }

    pub const fn roster_id(&self) -> i16 {
        self.roster_id
    }

    pub const fn registered(&self) -> bool {
        self.registered
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{from_value, json, to_value};

    #[test]
    fn native_idle_orders_distinguish_a_live_destination() {
        let mut capture = json!({
            "kind": "idle", "targets": [1, null, 2], "target_mirrors": [null, 3, 1]
        });
        let idle: MilitaryOrder = from_value(capture.clone()).unwrap();
        assert_eq!(idle.code, MilitaryOrderCode::Idle);
        assert_eq!(idle.target, None);
        assert_eq!(to_value(idle).unwrap(), capture);

        capture["kind"] = json!("retail");
        capture["code"] = json!(0);
        capture["target"] = json!(2);
        let targeted: MilitaryOrder = from_value(capture.clone()).unwrap();
        assert_eq!(
            targeted,
            MilitaryOrder {
                target: Some(ProvinceId::new(2)),
                ..idle
            }
        );
        assert_eq!(to_value(targeted).unwrap(), capture);
    }

    #[test]
    fn native_dismissal_order_preserves_both_stationed_paths() {
        let capture = json!({
            "kind": "retail", "code": 14, "target": null,
            "targets": [1, null, 2], "target_mirrors": [null, 3, 1]
        });
        let marked: MilitaryOrder = from_value(capture.clone()).unwrap();
        assert_eq!(marked.code, MilitaryOrderCode::Dismiss);
        assert_eq!(to_value(marked).unwrap(), capture);
    }

    #[test]
    fn native_orders_reject_missing_or_inconsistent_discriminators() {
        let mut capture = json!({"targets": [1, 2, 3], "target_mirrors": [3, 2, 1]});
        assert!(from_value::<MilitaryOrder>(capture.clone()).is_err());
        capture["kind"] = json!("retail");
        assert!(from_value::<MilitaryOrder>(capture.clone()).is_err());
        capture["code"] = json!(5);
        assert!(from_value::<MilitaryOrder>(capture.clone()).is_err());
        capture["kind"] = json!("idle");
        capture["code"] = json!(1);
        assert!(from_value::<MilitaryOrder>(capture).is_err());
    }
}
