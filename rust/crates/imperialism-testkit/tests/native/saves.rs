use imperialism_core::{activate_civilian_selection, first_idle_civilian};
use imperialism_formats::LegacySaveV62;
use imperialism_testkit::{assert_game_state_eq, run_runtime};

fn compare_load(scenario: &str, bytes: &[u8]) -> anyhow::Result<()> {
    let runtime = run_runtime(scenario)?;
    let expected = runtime.save_backed_game_state("game_state")?;
    let save = LegacySaveV62::parse(bytes)?;
    let mut actual = save.game_state(expected.rng)?;

    // Reproduce the strategic-map entry that the runtime oracle completed before capture:
    // retail selects the first idle civilian, prepares its targets, and centers on it.
    if let Some((unit, _)) = first_idle_civilian(actual.turn.active_nation, &actual.civilian_units)
    {
        activate_civilian_selection(unit, &mut actual.civilian_units);
    }

    assert_game_state_eq(&expected, &actual)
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
