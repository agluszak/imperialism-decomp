//! Military units. Each one is an entity listed in a [`Roster`].
//!
//! [`MilitaryUnits`] reads the units and [`MilitaryUnitsMut`] changes their
//! facts. Raising and removing units needs the world.

use crate::components::{Experience, Owner, Strength, UnitName};
use crate::roster::{GameObject, Records, Roster};
use crate::{
    AdmiralId, MilitaryEra, MilitaryOrder, MilitaryOrderCode, MilitaryUnitId, MilitaryUnitKind,
    MissionId, NationId, ProvinceId, ShipId, TaskForceId,
};
use bevy_ecs::prelude::*;
use bevy_ecs::query::QueryData;
use bevy_ecs::system::SystemParam;
use serde::{Deserialize, Serialize};

/// The nation whose roster lists a unit. Retail stores it beside the owner.
#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct EnlistedBy(pub NationId);

/// The province a unit stands in. A detached unit has none until it is removed.
#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct StationedIn(pub Option<ProvinceId>);

/// The unit's number in its nation's naming sequence, or zero before it is named.
#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct RosterNumber(pub i16);

#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct Registered(pub bool);

/// Retail's tactical flags of a unit.
#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct BattleFlags(pub i16);

#[derive(QueryData)]
#[query_data(mutable)]
pub struct MilitaryUnitParts {
    pub(crate) id: &'static MilitaryUnitId,
    pub(crate) nation: &'static mut EnlistedBy,
    pub(crate) unit_type: &'static mut MilitaryUnitKind,
    pub(crate) stationed_province: &'static mut StationedIn,
    pub(crate) order: &'static mut MilitaryOrder,
    pub(crate) owner_nation: &'static mut Owner,
    pub(crate) roster_id: &'static mut RosterNumber,
    pub(crate) registered: &'static mut Registered,
    pub(crate) name: &'static mut UnitName,
    pub(crate) strength: &'static mut Strength,
    pub(crate) era: &'static mut MilitaryEra,
    pub(crate) experience: &'static mut Experience,
    pub(crate) battle_flags: &'static BattleFlags,
}

/// What the rules read about one military unit.
#[derive(Clone, Copy, Debug)]
pub struct MilitaryUnit<'a> {
    pub id: MilitaryUnitId,
    pub nation: NationId,
    pub unit_type: MilitaryUnitKind,
    pub stationed_province: Option<ProvinceId>,
    pub order: &'a MilitaryOrder,
    pub owner_nation: NationId,
    pub roster_id: i16,
    pub registered: bool,
    pub name: &'a str,
    pub strength: i16,
    pub era: MilitaryEra,
    pub experience: i16,
}

impl MilitaryUnit<'_> {
    pub(crate) fn is_idle_movable(&self) -> bool {
        self.order.code == MilitaryOrderCode::Idle && !self.unit_type.is_militia_category()
    }
}

macro_rules! unit_view {
    ($unit:expr) => {
        MilitaryUnit {
            id: *$unit.id,
            nation: $unit.nation.0,
            unit_type: *$unit.unit_type,
            stationed_province: $unit.stationed_province.0,
            order: &*$unit.order,
            owner_nation: $unit.owner_nation.0,
            roster_id: $unit.roster_id.0,
            registered: $unit.registered.0,
            name: &$unit.name.0,
            strength: $unit.strength.0,
            era: *$unit.era,
            experience: $unit.experience.0,
        }
    };
}

impl MilitaryUnitPartsItem<'_, '_> {
    pub(crate) fn view(&self) -> MilitaryUnit<'_> {
        unit_view!(self)
    }
}

/// Military units share some components with other kinds of game object.
type OnlyMilitaryUnits = (
    Without<AdmiralId>,
    Without<MissionId>,
    Without<ShipId>,
    Without<TaskForceId>,
);

/// Reads the military units.
#[derive(SystemParam)]
pub struct MilitaryUnits<'w, 's> {
    roster: Res<'w, Roster<MilitaryUnitId>>,
    units: Query<'w, 's, MilitaryUnitPartsReadOnly, OnlyMilitaryUnits>,
}

macro_rules! read_units {
    ($param:ident) => {
        impl $param<'_, '_> {
            /// Every unit in the order they were raised.
            pub fn iter(&self) -> impl DoubleEndedIterator<Item = MilitaryUnit<'_>> {
                self.units.iter_many(self.roster.entities()).map(|unit| {
                    let unit = unit.expect("the roster lists military units");
                    unit_view!(unit)
                })
            }

            pub fn get(&self, id: MilitaryUnitId) -> Option<MilitaryUnit<'_>> {
                let unit = self.units.get(self.roster.get(id)?).ok()?;
                Some(unit_view!(unit))
            }

            /// A unit known to exist.
            pub fn unit(&self, id: MilitaryUnitId) -> MilitaryUnit<'_> {
                self.get(id).expect("the military unit exists")
            }
        }
    };
}

read_units!(MilitaryUnits);
read_units!(MilitaryUnitsMut);

/// Changes facts about existing military units.
#[derive(SystemParam)]
pub struct MilitaryUnitsMut<'w, 's> {
    roster: Res<'w, Roster<MilitaryUnitId>>,
    units: Query<'w, 's, MilitaryUnitParts, OnlyMilitaryUnits>,
}

impl<'s> MilitaryUnitsMut<'_, 's> {
    pub fn as_readonly(&self) -> MilitaryUnits<'_, 's> {
        MilitaryUnits {
            roster: Res::clone(&self.roster),
            units: self.units.as_readonly(),
        }
    }

    pub(crate) fn iter_mut(&mut self) -> impl Iterator<Item = MilitaryUnitPartsItem<'_, 's>> {
        self.units
            .iter_many_unique_mut(self.roster.entity_set())
            .map(|unit| unit.expect("the roster lists military units"))
    }

    pub(crate) fn get_mut(&mut self, id: MilitaryUnitId) -> Option<MilitaryUnitPartsItem<'_, 's>> {
        self.units.get_mut(self.roster.get(id)?).ok()
    }

    /// A unit known to exist.
    pub(crate) fn unit_mut(&mut self, id: MilitaryUnitId) -> MilitaryUnitPartsItem<'_, 's> {
        self.get_mut(id).expect("the military unit exists")
    }
}

/// Tells a view whether any military unit changed since the view last looked.
#[derive(SystemParam)]
pub struct MilitaryUnitChanges<'w, 's> {
    roster: Option<Res<'w, Roster<MilitaryUnitId>>>,
    units: Query<'w, 's, (), (With<MilitaryUnitId>, UnitChanged)>,
}

type UnitChanged = Or<(
    Changed<EnlistedBy>,
    Changed<MilitaryUnitKind>,
    Changed<StationedIn>,
    Changed<MilitaryOrder>,
    Changed<Owner>,
    Changed<RosterNumber>,
    Changed<Registered>,
    Changed<UnitName>,
    Changed<Strength>,
    Changed<MilitaryEra>,
    Changed<Experience>,
)>;

impl MilitaryUnitChanges<'_, '_> {
    pub fn is_changed(&self) -> bool {
        // Whatever comes or goes changes the roster.
        self.roster
            .as_ref()
            .is_some_and(|roster| roster.is_changed())
            || !self.units.is_empty()
    }
}

/// A military unit outside a running game.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MilitaryUnitRecord {
    pub nation: NationId,
    pub unit_type: MilitaryUnitKind,
    pub stationed_province: Option<ProvinceId>,
    pub order: MilitaryOrder,
    pub owner_nation: NationId,
    pub roster_id: i16,
    pub registered: bool,
    pub name: String,
    pub strength: i16,
    pub era: MilitaryEra,
    pub experience: i16,
    pub battle_flags: i16,
}

impl MilitaryUnitRecord {
    /// A fresh unit as its nation raises it.
    pub fn raised(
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
}

pub type MilitaryUnitRecords = Records<MilitaryUnitId>;

impl GameObject for MilitaryUnitId {
    type Record = MilitaryUnitRecord;

    fn components(unit: MilitaryUnitRecord) -> impl Bundle {
        (
            EnlistedBy(unit.nation),
            unit.unit_type,
            StationedIn(unit.stationed_province),
            unit.order,
            Owner(unit.owner_nation),
            RosterNumber(unit.roster_id),
            Registered(unit.registered),
            UnitName(unit.name),
            Strength(unit.strength),
            unit.era,
            Experience(unit.experience),
            BattleFlags(unit.battle_flags),
        )
    }

    fn record(entity: EntityRef<'_>) -> MilitaryUnitRecord {
        let unit = entity
            .get_components::<MilitaryUnitPartsReadOnly>()
            .expect("a military unit has all its components");
        MilitaryUnitRecord {
            nation: unit.nation.0,
            unit_type: *unit.unit_type,
            stationed_province: unit.stationed_province.0,
            order: *unit.order,
            owner_nation: unit.owner_nation.0,
            roster_id: unit.roster_id.0,
            registered: unit.registered.0,
            name: unit.name.0.clone(),
            strength: unit.strength.0,
            era: *unit.era,
            experience: unit.experience.0,
            battle_flags: unit.battle_flags.0,
        }
    }
}
