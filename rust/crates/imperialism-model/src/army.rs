//! Military units. Each one is an entity that stands in a province, unless it was
//! detached in battle and awaits removal.

use crate::components::{Experience, Owner, Strength, UnitName};
use crate::game::GamePart;
use crate::{
    MilitaryEra, MilitaryOrderCode, MilitaryOrderRecord, MilitaryUnitId, MilitaryUnitKind,
    MilitaryUnitRecord, MilitaryUnitRecords, ProvinceEntities, ProvinceId,
};
use bevy_ecs::prelude::*;

/// When a unit was raised, compared with the others. Rules that go through the
/// units in order follow it.
#[derive(Clone, Copy, Component, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Seniority(pub u32);

/// The province a unit stands in.
#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct StationedIn(pub Entity);

/// The unit's number in its nation's naming sequence, or zero before it is named.
#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct RosterNumber(pub i16);

#[derive(Clone, Copy, Component, Debug, Default, Eq, PartialEq)]
pub struct MilitaryOrder {
    pub code: MilitaryOrderCode,
    /// The province that the unit marches to.
    pub target: Option<Entity>,
}

impl MilitaryOrder {
    pub fn new(code: MilitaryOrderCode) -> Self {
        Self { code, target: None }
    }

    pub fn march(target: Entity) -> Self {
        Self {
            code: MilitaryOrderCode::Redeploy,
            target: Some(target),
        }
    }

    /// Whether the unit waits for an order that it can carry out.
    pub fn awaits(&self, kind: MilitaryUnitKind) -> bool {
        self.code == MilitaryOrderCode::Idle && !kind.is_militia_category()
    }
}

/// Fields of a unit that no rule reads. Saves keep them.
#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct RetailUnitFields {
    registered: bool,
    era: MilitaryEra,
    battle_flags: i16,
    paths: [[Option<ProvinceId>; 3]; 2],
}

impl RetailUnitFields {
    pub fn newly_raised(kind: MilitaryUnitKind, province: Option<ProvinceId>) -> Self {
        Self {
            registered: true,
            era: kind.spawn_era(),
            battle_flags: 0,
            paths: [[province; 3]; 2],
        }
    }

    pub fn clear_paths(&mut self) {
        self.paths = Default::default();
    }
}

pub fn insert_unit(
    id: MilitaryUnitId,
    seniority: Seniority,
    unit: MilitaryUnitRecord,
    world: &mut World,
) -> Entity {
    let provinces = world.resource::<ProvinceEntities>();
    let stationed = unit.stationed_province.map(|id| StationedIn(provinces[id]));
    let order = MilitaryOrder {
        code: unit.order.code,
        target: unit.order.target.map(|id| provinces[id]),
    };
    let mut entity = world.spawn((
        (id, seniority),
        Owner(unit.nation),
        unit.unit_type,
        order,
        RosterNumber(unit.roster_id),
        UnitName(unit.name),
        Strength(unit.strength),
        Experience(unit.experience),
        RetailUnitFields {
            registered: unit.registered,
            era: unit.era,
            battle_flags: unit.battle_flags,
            paths: [unit.order.targets, unit.order.target_mirrors],
        },
    ));
    if let Some(stationed) = stationed {
        entity.insert(stationed);
    }
    entity.id()
}

impl GamePart for MilitaryUnitRecords {
    fn install(self, world: &mut World) {
        Self::remove(world);
        for (place, (id, unit)) in self.into_iter().enumerate() {
            insert_unit(id, Seniority(place as u32), unit, world);
        }
    }

    fn capture(world: &World) -> Self {
        let mut units: Vec<_> = world
            .try_query::<(&Seniority, EntityRef)>()
            .map(|mut units| units.iter(world).collect())
            .unwrap_or_default();
        units.sort_unstable_by_key(|&(&seniority, _)| seniority);
        units
            .into_iter()
            .map(|(_, unit)| record(unit, world))
            .collect()
    }

    fn remove(world: &mut World) {
        let units: Vec<_> = world
            .query_filtered::<Entity, With<MilitaryUnitId>>()
            .iter(world)
            .collect();
        for unit in units {
            world.despawn(unit);
        }
    }
}

fn record(unit: EntityRef, world: &World) -> (MilitaryUnitId, MilitaryUnitRecord) {
    let province = |entity| *world.get(entity).expect("units stand in provinces");
    let ((&id, &unit_type), nation, order, number, name, strength, experience, retail) = unit
        .get_components::<(
            (&MilitaryUnitId, &MilitaryUnitKind),
            &Owner,
            &MilitaryOrder,
            &RosterNumber,
            &UnitName,
            &Strength,
            &Experience,
            &RetailUnitFields,
        )>()
        .expect("a unit has all its components");
    let [targets, target_mirrors] = retail.paths;
    let record = MilitaryUnitRecord {
        nation: nation.0,
        unit_type,
        stationed_province: unit
            .get::<StationedIn>()
            .map(|stationed| province(stationed.0)),
        order: MilitaryOrderRecord {
            code: order.code,
            target: order.target.map(province),
            targets,
            target_mirrors,
        },
        roster_id: number.0,
        registered: retail.registered,
        name: name.0.clone(),
        strength: strength.0,
        era: retail.era,
        experience: experience.0,
        battle_flags: retail.battle_flags,
    };
    (id, record)
}
