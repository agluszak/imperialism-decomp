use super::generated;
use super::linger::{Minister, bind_linger_dialog, spawn_linger_dialog};
use super::retail::{RetailTextAssets, RetailTree, RetailUiAssets};
use super::session::{GameSession, ScreenAction};
use super::window::{bind_modal_keys, bind_window_action, queue_screen_menu};
use crate::AppState;
use bevy::prelude::*;
use bevy::ui::InteractionDisabled;
use bevy::ui_widgets::Activate;
use imperialism_formats::{FourCc, RetailTextStylePreset, fourcc};

const QUERY_LABELS: [(FourCc, u16); 8] = [
    (fourcc!("titl"), 1),
    (fourcc!("tex0"), 2),
    (fourcc!("tex1"), 3),
    (fourcc!("tex2"), 4),
    (fourcc!("tex3"), 5),
    (fourcc!("tex4"), 6),
    (fourcc!("tex5"), 7),
    (fourcc!("tex6"), 8),
];

#[derive(Component)]
struct QueryFloaterRoot;

pub(crate) struct QueryFloaterPlugin;

impl Plugin for QueryFloaterPlugin {
    fn build(&self, app: &mut App) {
        super::game_status::register(app);
        app.add_systems(Update, (bind_query_floaters, bind_notices));
    }
}

pub(crate) fn bind_query_floater_control(
    commands: &mut Commands,
    root: Entity,
    tree: &RetailTree,
) -> Entity {
    let query = tree.find(root, fourcc!("quer"));
    commands
        .entity(query)
        .remove::<InteractionDisabled>()
        .observe(on_open_query_floater.run_if(super::session::screen_accepts_input()));
    query
}

fn on_open_query_floater(
    _activate: On<Activate>,
    state: Res<State<AppState>>,
    mut commands: Commands,
) {
    queue_screen_menu(
        &mut commands,
        generated::linger_4122(),
        QueryFloaterRoot,
        *state.get(),
    );
}

#[derive(Component, Clone, Copy)]
enum UnavailableReport {
    Newspaper,
    DealBook,
    Battle,
}

#[derive(Clone, Copy)]
enum Action {
    Cancel,
    Help(fn(&mut Commands, AppState)),
    Report(AppState),
}

fn bind_query_floaters(
    mut commands: Commands,
    roots: Query<Entity, Added<QueryFloaterRoot>>,
    tree: RetailTree,
    assets: RetailTextAssets,
    session: Option<Res<GameSession>>,
) {
    for root in &roots {
        let view = tree.view(root);
        for (tag, index) in QUERY_LABELS {
            let alignment = i32::from(matches!(index, 1 | 8));
            let (font, layout, height, _) =
                assets.text_style(RetailTextStylePreset::built(12, alignment));
            commands.entity(view.find(tag)).insert((
                Text::new(assets.ui_string(0x2757, index)),
                font,
                layout,
                height,
                TextColor(assets.palette_color(if index == 1 { 0x5c } else { 0x28 })),
            ));
        }
        for (tag, action) in [
            (fourcc!("cncl"), Action::Cancel),
            (fourcc!("advi"), Action::Help(super::map_help::spawn)),
            (
                fourcc!("oref"),
                Action::Help(super::map_help::spawn_reference),
            ),
            (fourcc!("char"), Action::Report(AppState::GameStatus)),
            (fourcc!("batt"), Action::Report(AppState::BattleReport)),
            (fourcc!("news"), Action::Report(AppState::Newspaper)),
            (fourcc!("deal"), Action::Report(AppState::DealBook)),
        ] {
            let button = view.find(tag);
            if matches!(action, Action::Report(_)) && session.is_none() {
                commands.entity(button).insert(InteractionDisabled);
                continue;
            }
            commands.entity(button).remove::<InteractionDisabled>();
            bind_window_action(
                &mut commands,
                root,
                button,
                move |_: On<ScreenAction>,
                      session: Option<Res<GameSession>>,
                      state: Res<State<AppState>>,
                      mut next: ResMut<NextState<AppState>>,
                      mut commands: Commands| {
                    match action {
                        Action::Cancel => commands.entity(root).try_despawn(),
                        Action::Help(show) => {
                            commands.entity(root).try_despawn();
                            show(&mut commands, *state.get());
                        }
                        Action::Report(report) => {
                            if let Some(session) = session {
                                open_report(
                                    &mut commands,
                                    root,
                                    report,
                                    &session.game,
                                    *state.get(),
                                    &mut next,
                                );
                            }
                        }
                    }
                },
            );
            if matches!(action, Action::Cancel) {
                bind_modal_keys(&mut commands, root, None, Some(button));
            }
        }
    }
}

fn open_report(
    commands: &mut Commands,
    menu: Entity,
    report: AppState,
    game: &imperialism_core::GameState,
    state: AppState,
    next: &mut NextState<AppState>,
) {
    let player = game.turn().active_nation;
    // TQueryFloater leaves the menu under the military minister's notices.
    // A request for the paper always closes the menu.
    let notice = match report {
        AppState::BattleReport if !game.has_battles_involving(player) => {
            Some(UnavailableReport::Battle)
        }
        AppState::DealBook if game.turn().economic_turn == 1 => Some(UnavailableReport::DealBook),
        AppState::Newspaper if !game.can_reopen_newspaper() => Some(UnavailableReport::Newspaper),
        _ => None,
    };
    if matches!(notice, None | Some(UnavailableReport::Newspaper)) {
        commands.entity(menu).try_despawn();
    }
    if let Some(notice) = notice {
        spawn_linger_dialog(commands, notice, state);
    } else if report != AppState::DealBook || game.nation_is_eligible_for_optional_phase(player) {
        next.set(report);
    }
}

fn bind_notices(
    mut commands: Commands,
    notices: Query<(Entity, &UnavailableReport), Added<UnavailableReport>>,
    tree: RetailTree,
    mut assets: RetailUiAssets,
    session: Option<Res<GameSession>>,
) {
    let Some(session) = session else { return };
    let turn = session.game.turn();
    for (root, report) in &notices {
        let (minister, text) = match report {
            UnavailableReport::Newspaper => (Minister::Interior, assets.ui_string(0x275e, 6)),
            UnavailableReport::DealBook => (Minister::Military, assets.get_string(0x2741, 9)),
            UnavailableReport::Battle => (
                Minister::Military,
                assets.get_string(0x273d, if turn.economic_turn == 1 { 0x1e } else { 0x12 }),
            ),
        };
        let controls = bind_linger_dialog(&mut commands, root, &tree);
        controls.set_minister(&mut commands, &mut assets, turn.active_nation, minister);
        controls.set_notice_body(&mut commands, &assets, text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::{self, retail::RetailTag, test_support};
    use bevy::ecs::system::RunSystemOnce;

    fn open_menu(game: imperialism_core::GameState) -> anyhow::Result<App> {
        let mut app = test_support::retail_app(AppState::StrategicMap)?;
        ui::insert_game_session_world(app.world_mut(), game);
        app.add_plugins(QueryFloaterPlugin);
        app.update();
        let query = app
            .world_mut()
            .spawn_empty()
            .observe(on_open_query_floater)
            .id();
        for _ in 0..2 {
            app.world_mut().trigger(Activate { entity: query });
        }
        app.update();
        Ok(app)
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn inactive_menu_button_cannot_open_a_prompt() -> anyhow::Result<()> {
        let mut app = open_menu(test_support::beginning_of_game())?;
        let root = app
            .world_mut()
            .query_filtered::<Entity, With<QueryFloaterRoot>>()
            .single(app.world())?;
        let world = app.world_mut();
        let entity = world
            .run_system_once(move |tree: RetailTree| tree.find(root, fourcc!("batt")))
            .unwrap();
        let mut notices = world.query::<&UnavailableReport>();
        world.entity_mut(entity).insert(InteractionDisabled);
        world.trigger(Activate { entity });
        world.flush();
        assert!(notices.iter(world).next().is_none());
        world
            .entity_mut(entity)
            .remove::<InteractionDisabled>()
            .insert(Visibility::Hidden);
        world.trigger(Activate { entity });
        world.flush();
        assert!(notices.iter(world).next().is_none());
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn notice_blocks_queued_and_direct_choices_until_dismissed() -> anyhow::Result<()> {
        let mut app = open_menu(test_support::beginning_of_game())?;
        let menu = app
            .world_mut()
            .query_filtered::<Entity, With<QueryFloaterRoot>>()
            .single(app.world())?;
        let [battle, status, cancel] = app
            .world_mut()
            .run_system_once(move |tree: RetailTree| {
                [fourcc!("batt"), fourcc!("char"), fourcc!("cncl")].map(|tag| tree.find(menu, tag))
            })
            .unwrap();
        for entity in [battle, battle, status, cancel] {
            app.world_mut().trigger(Activate { entity });
        }
        app.update();
        let mut notices = app
            .world_mut()
            .query_filtered::<Entity, With<UnavailableReport>>();
        let notice = notices.single(app.world())?;
        let okay = app
            .world_mut()
            .run_system_once(move |tree: RetailTree| tree.find(notice, fourcc!("okay")))
            .unwrap();
        // The notice is still on top until the dismissal command runs.
        for entity in [okay, status, cancel] {
            app.world_mut().trigger(Activate { entity });
        }
        app.update();
        assert!(notices.iter(app.world()).next().is_none());
        assert!(app.world().get_entity(menu).is_ok());
        assert_eq!(
            *app.world().resource::<State<AppState>>().get(),
            AppState::StrategicMap
        );
        app.world_mut().trigger(Activate { entity: cancel });
        app.update();
        assert!(app.world().get_entity(menu).is_err());
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn first_turn_notices_restore_the_correct_window() -> anyhow::Result<()> {
        let game = test_support::beginning_of_game();
        let mut app = open_menu(game.clone())?;
        let mut menus = app
            .world_mut()
            .query_filtered::<Entity, With<QueryFloaterRoot>>();
        let mut notices = app.world_mut().query::<&UnavailableReport>();
        let mut tags = app.world_mut().query::<(Entity, &RetailTag)>();
        for tag in [fourcc!("batt"), fourcc!("deal"), fourcc!("news")] {
            for target in [tag, fourcc!("okay")] {
                let entity = tags
                    .iter(app.world())
                    .find(|(_, id)| id.0 == target)
                    .unwrap()
                    .0;
                assert!(app.world().get::<InteractionDisabled>(entity).is_none());
                app.world_mut().trigger(Activate { entity });
                app.update();
                assert_eq!(
                    notices.iter(app.world()).count(),
                    usize::from(target == tag)
                );
                assert_eq!(
                    menus.iter(app.world()).count(),
                    usize::from(tag != fourcc!("news"))
                );
            }
        }
        assert_eq!(app.world().resource::<GameSession>().game, game);
        Ok(())
    }
}
