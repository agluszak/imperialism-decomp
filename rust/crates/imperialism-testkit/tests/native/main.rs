//! One libtest binary for the live C++ differentials. Each test still runs
//! against a fresh game process and its own captures.
#![forbid(unsafe_code)]

use bevy_ecs::world::World;
use imperialism_model::{MajorNationId, TurnState};
use imperialism_simulation::TurnOptions;
use serde::Deserialize;

#[derive(Deserialize)]
struct NationCase {
    nation: MajorNationId,
}

// Some C++ operations pass an empty object, others pass JSON null (Rust ()).
#[derive(Deserialize)]
struct EmptyCase {}

#[derive(Deserialize)]
struct NewspaperCase {
    story_ids: Vec<i32>,
}

fn province_index(province: Option<imperialism_model::ProvinceId>) -> i32 {
    province.map_or(-1, |id| i32::from(id.get()))
}

/// The preferences of the native process: no turn alerts, and the captured music.
fn turn_options(world: &World) -> TurnOptions {
    TurnOptions {
        alerts: false,
        tactical_battles: true,
        music: !world.resource::<TurnState>().music_muted,
    }
}

macro_rules! oracle {
    ($name:ident, $run:expr $(,)?) => {
        oracle!([$name], $run);
    };
    ([$($name:ident),+ $(,)?], $run:expr $(,)?) => {
        $(
            #[test]
            #[ignore = "requires the native C++ oracle"]
            fn $name() -> anyhow::Result<()> {
                ($run)(stringify!($name))
            }
        )+
    };
}

macro_rules! native {
    ($names:tt, $apply:expr $(,)?) => {
        oracle!($names, |name| imperialism_testkit::compare_native(
            name, $apply
        ));
    };
}

mod army;
mod battle;
mod city;
mod city_transport;
mod development;
mod diplomacy;
mod map;
mod military;
mod navy;
mod phase;
mod saves;
mod technology;
mod trade;
mod transport;
mod turn_flow;
mod turn_tail;
mod yields;
