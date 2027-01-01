//! Civilian work and the tiles affected by each order.

use super::province_index;
use bevy_ecs::prelude::*;
use imperialism_model::*;
use imperialism_simulation::*;
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize)]
struct ResourceDevelopmentCase {
    extractive_worker: CivilianUnitId,
    surface_worker: CivilianUnitId,
}

#[derive(Debug, Deserialize)]
struct EngineerCase {
    civilian: CivilianUnitId,
}

#[derive(Debug, Deserialize)]
struct IssuedRailSectionCase {
    civilian: CivilianUnitId,
    destination: TileId,
}

#[derive(Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct DevelopmentResult {
    tiles: [TouchedTile; 2],
}

#[derive(Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct TouchedTile {
    tile: TileId,
    owner: i32,
    adjacency: u8,
    dev_nibbles: u8,
    pending: u8,
    rail_flags: u8,
    active_flags: u16,
    province: i32,
}

fn development_result(world: &World, touched: [TileId; 2]) -> DevelopmentResult {
    let tiles = touched.map(|tile| {
        let record = &world.resource::<MapMgr>()[tile];
        let development = &record.development;
        let pending = MajorNationId::all().fold(0, |mask, nation| {
            mask | (u8::from(development.resource_visible_to_majors[nation]) << nation.get())
        });
        TouchedTile {
            tile,
            owner: record
                .owner_nation
                .map_or(-1, |owner| i32::from(owner.get())),
            adjacency: record.transport_links.bits(),
            dev_nibbles: development.surface.get() | (development.extractive.get() << 4),
            pending,
            rail_flags: record.pending_rail_links.bits(),
            active_flags: record.flags.bits(),
            province: province_index(record.province),
        }
    });
    DevelopmentResult { tiles }
}

fn civilian_tile(world: &World, worker: CivilianUnitId) -> TileId {
    GameSnapshot::capture(world)
        .civilian_units
        .get(&worker)
        .unwrap()
        .location
        .tile()
        .unwrap()
}

fn worker(id: CivilianUnitId, world: &mut World) -> Entity {
    world.access(|ids: Query<(Entity, &CivilianUnitId)>| {
        let (worker, _) = ids.iter().find(|(_, other)| **other == id).unwrap();
        worker
    })
}

fn build(engineer: CivilianUnitId, choice: EngineerConstructionChoice, world: &mut World) -> bool {
    {
        let engineer = worker(engineer, world);
        world
            .access(
                |map: Res<MapMgr>,
                 provinces: Res<ProvinceEntities>,
                 forts: Query<&Fortification>,
                 technology: Res<TechnologyState>,
                 nations: Res<NationEntities>,
                 mut treasuries: Query<&mut Treasury>,
                 credits: Query<&Credit>,
                 civilians: StandingCivilians,
                 mut work: CivilianWork| {
                    queue_engineer_construction(
                        engineer,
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
            .is_ok()
    }
}

native!(
    completed_resource_development,
    |world, case: ResourceDevelopmentCase| {
        let workers = [case.extractive_worker, case.surface_worker];
        let touched = workers.map(|worker| civilian_tile(world, worker));
        let selected = workers.map(|id| worker(id, world));
        differential::advance_selected_workers(world, &selected);
        development_result(world, touched)
    }
);

native!(
    [completed_rail_section, rail_section_at_zero_turns],
    |world, case: EngineerCase| {
        let CivilianWorkOrder::LayRail { segment, .. } = GameSnapshot::capture(world)
            .civilian_units
            .get(&case.civilian)
            .unwrap()
            .order
        else {
            panic!("engineer must be laying rail");
        };
        let touched = [segment.origin(), segment.destination()];
        let engineer = worker(case.civilian, world);
        differential::advance_selected_workers(world, &[engineer]);
        development_result(world, touched)
    }
);

native!(issued_depot, |world, case: EngineerCase| {
    build(case.civilian, EngineerConstructionChoice::Depot, world)
});

native!(issued_port, |world, case: EngineerCase| {
    build(case.civilian, EngineerConstructionChoice::Port, world)
});

native!(issued_fort, |world, case: EngineerCase| {
    build(case.civilian, EngineerConstructionChoice::Fort, world)
});

native!(issued_rail_section, |world, case: IssuedRailSectionCase| {
    let origin = civilian_tile(world, case.civilian);
    {
        let engineer = worker(case.civilian, world);
        world.access(
            |mut map: ResMut<MapMgr>,
             technology: Res<TechnologyState>,
             nations: Res<NationEntities>,
             mut treasuries: Query<&mut Treasury>,
             credits: Query<&Credit>,
             mut civilians: CivilianPlaces,
             mut work: CivilianWork| {
                order_rail_construction(
                    engineer,
                    case.destination,
                    &mut map,
                    &technology,
                    &nations,
                    &mut treasuries,
                    &credits,
                    &mut civilians,
                    &mut work,
                )
                .unwrap();
            },
        );
    };
    development_result(world, [origin, case.destination])
});

native!(
    [civilians_phase, second_turn_civilians_phase],
    |world, (): ()| {
        world.run_schedule(RetailStep::Civilians);
    }
);
