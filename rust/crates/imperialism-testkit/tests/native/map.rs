//! Runtime scenarios that capture generated terrain and localized names.

use imperialism_formats::RetailAssets;
use imperialism_model::{
    Difficulty, MajorNationId, MapTopology, ProvinceId, RetailCrtRng, RetailLcg,
};
use imperialism_simulation::differential::{RandomMapTerrainTrace, trace_random_map_terrain};
use imperialism_simulation::{create_random_game, generate_random_setup_preview};
use imperialism_testkit::{assert_capture_eq, run_runtime};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
struct RetailTopologyByte(u8);

impl RetailTopologyByte {
    const fn topology(self) -> MapTopology {
        if self.0 == 0 {
            MapTopology::Wrapping
        } else {
            MapTopology::Bounded
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct RandomMapTerrainCapture {
    scenario_tag: String,
    retail_topology: RetailTopologyByte,
    generation: RandomMapTerrainTrace,
}

/// Compare the complete terrain trace, including rejected attempts and RNG.
fn compare_map_generation_terrain(scenario: &str) -> anyhow::Result<()> {
    let runtime = run_runtime(scenario)?;
    let capture: RandomMapTerrainCapture = runtime.capture("random_map_terrain")?;
    let mut rng = RetailLcg::from_state(capture.generation.initial_map_lcg);
    let actual = trace_random_map_terrain(
        capture.scenario_tag.as_bytes(),
        capture.retail_topology.topology(),
        &mut rng,
    );
    assert_capture_eq("terrain", &capture.generation, &actual)
}

/// The controls paired with a random-game setup boundary.
///
/// Map-generation scenarios capture the initial or explicitly regenerated preview
/// before scripted edits. Game-start scenarios capture the accepted controls after
/// those edits and immediately before retail commits them.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct RandomGameSetupCapture {
    planet_seed: String,
    topology: RetailTopologyByte,
    nation: MajorNationId,
    country_name: String,
    difficulty: Difficulty,
    localized_names: bool,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
struct RandomProvinceNameCapture {
    id: u16,
    name_hex: String,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
struct RandomNationNameCapture {
    slot: u8,
    name_hex: String,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
struct RandomZoneNameCapture {
    ordinal: u16,
    status_code: i16,
    display_name_hex: String,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
struct RandomGameNameCapture {
    provinces: Vec<RandomProvinceNameCapture>,
    nations: Vec<RandomNationNameCapture>,
    zones: Vec<RandomZoneNameCapture>,
}

/// Replay an accepted random setup and compare its mapped-flavor names with retail.
fn compare_random_game_names(scenario: &str) -> anyhow::Result<()> {
    let runtime = run_runtime(scenario)?;
    let setup: RandomGameSetupCapture = runtime.capture("random_game_setup")?;
    let expected: RandomGameNameCapture = runtime.capture("random_game_names")?;
    let mut marker_crt = RetailCrtRng::from_state(1);
    let _ = marker_crt.next_rand();
    let preview = generate_random_setup_preview(
        setup.planet_seed.as_bytes(),
        setup.topology.topology(),
        marker_crt,
    )?;
    let names = RetailAssets::open(runtime.game_dir())?.random_game_names()?;
    let actual = create_random_game(
        &preview,
        setup.nation,
        setup.difficulty,
        &setup.country_name,
        setup.localized_names,
        1,
        &names,
    );
    let actual = RandomGameNameCapture {
        provinces: ProvinceId::all()
            .filter(|&id| !actual.map.provinces[id].linked_tiles.is_empty())
            .map(|id| RandomProvinceNameCapture {
                id: id.get(),
                name_hex: retail_text_hex(&actual.provinces[id].name),
            })
            .collect(),
        nations: imperialism_model::NationId::all()
            .filter_map(|nation| {
                actual
                    .nations
                    .common(nation)
                    .map(|common| RandomNationNameCapture {
                        slot: nation.get(),
                        name_hex: retail_text_hex(&common.display_name.0),
                    })
            })
            .collect(),
        zones: actual
            .ocean
            .zones
            .iter()
            .enumerate()
            // TZone pushes each new zone onto the front of the list.
            .rev()
            .map(|(ordinal, zone)| {
                let zone = zone.zone();
                RandomZoneNameCapture {
                    ordinal: u16::try_from(ordinal).expect("zone ordinal fits u16"),
                    status_code: zone.status_code.expect("fresh zone has a status code"),
                    display_name_hex: retail_text_hex(&zone.display_name),
                }
            })
            .collect(),
    };
    assert_capture_eq("random-game names", &expected, &actual)
}

fn retail_text_hex(text: &str) -> String {
    text.chars()
        .flat_map(|ch| {
            let byte = u8::try_from(ch).expect("mapped flavor text is Latin-1");
            [
                char::from_digit(u32::from(byte >> 4), 16).unwrap(),
                char::from_digit(u32::from(byte & 0x0f), 16).unwrap(),
            ]
        })
        .collect()
}

oracle!(random_name_game_normal_start, compare_random_game_names);
oracle!(
    [
        random_map_terrain_ordinary,
        random_map_terrain_tuned,
        random_map_terrain_dune,
        random_map_terrain_mirkwood,
        random_map_terrain_eclectia
    ],
    compare_map_generation_terrain
);
