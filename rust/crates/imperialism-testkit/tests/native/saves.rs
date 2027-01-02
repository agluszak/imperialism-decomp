use bevy_ecs::prelude::Res;
use bevy_ecs::system::RunSystemOnce;
use imperialism_formats::LegacySaveV62;
use imperialism_model::{GameSnapshot, TurnState};
use imperialism_simulation::{CivilianCycle, StartGame};
use imperialism_testkit::{assert_game_state_eq, run_runtime};

fn compare_load(scenario: &str, bytes: &[u8]) -> anyhow::Result<()> {
    let runtime = run_runtime(scenario)?;
    let expected = runtime.save_backed_game_state("game_state")?;
    let save = LegacySaveV62::parse(bytes)?;
    let mut world = save.game_state(expected.rng)?.start();

    // Reproduce the strategic-map entry that the runtime oracle completed before capture:
    // retail selects the first idle civilian, prepares its targets, and centers on it.
    world
        .run_system_once(|turn: Res<TurnState>, mut civilians: CivilianCycle| {
            if let Some((unit, _)) = civilians.first_idle(turn.active_nation) {
                civilians.activate(unit);
            }
        })
        .unwrap();

    assert_game_state_eq(&expected, &GameSnapshot::capture(&world))
}

oracle!(load_saved_game, |name| compare_load(
    name,
    include_bytes!("../../../../../fixtures/retail/beginning_of_game.imp")
));

oracle!(load_midgame_navy, |name| compare_load(
    name,
    include_bytes!("../../../../../fixtures/retail/midgame_navy.imp")
));

oracle!(load_midgame_city_tasks, |name| compare_load(
    name,
    include_bytes!("../../../../../fixtures/retail/midgame_city_tasks.imp")
));

oracle!(load_midgame_transport_requests, |name| compare_load(
    name,
    include_bytes!("../../../../../fixtures/retail/midgame_transport_requests.imp")
));
