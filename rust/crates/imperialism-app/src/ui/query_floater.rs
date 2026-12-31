use super::generated;
use super::linger::{Minister, bind_linger_dialog, spawn_linger_dialog};
use super::retail::{RetailTextAssets, RetailUiAssets, SceneParts};
use super::session::{GameSession, ScreenAction, bind_screen_action};
use super::window::{bind_modal_keys, bind_window_action, spawn_modal_window};
use crate::AppState;
use bevy::prelude::*;
use bevy::ui::InteractionDisabled;
use imperialism_formats::RetailTextStylePreset;

pub(crate) fn bind_query_floater_control(commands: &mut Commands, query: Entity) {
    commands.entity(query).remove::<InteractionDisabled>();
    bind_screen_action(commands, query, open_query_floater);
}

fn open_query_floater(_: On<ScreenAction>, state: Res<State<AppState>>, mut commands: Commands) {
    let root = spawn_modal_window(&mut commands, generated::linger_4122(), *state.get());
    commands.run_system_cached_with(bind_query_floater, root);
}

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

fn bind_query_floater(
    In(root): In<Entity>,
    mut commands: Commands,
    scenes: SceneParts<generated::Linger4122>,
    assets: RetailTextAssets,
    session: Option<Res<GameSession>>,
) {
    let scene = scenes.of(root);
    for (control, index) in [
        (scene.titl, 1),
        (scene.tex0, 2),
        (scene.tex1, 3),
        (scene.tex2, 4),
        (scene.tex3, 5),
        (scene.tex4, 6),
        (scene.tex5, 7),
        (scene.tex6, 8),
    ] {
        let alignment = i32::from(matches!(index, 1 | 8));
        let (font, layout, height, _) =
            assets.text_style(RetailTextStylePreset::built(12, alignment));
        commands.entity(control).insert((
            Text::new(assets.ui_string(0x2757, index)),
            font,
            layout,
            height,
            TextColor(assets.palette_color(if index == 1 { 0x5c } else { 0x28 })),
        ));
    }
    for (button, action) in [
        (scene.cncl, Action::Cancel),
        (scene.advi, Action::Help(super::map_help::spawn)),
        (scene.oref, Action::Help(super::map_help::spawn_reference)),
        (scene.char, Action::Report(AppState::GameStatus)),
        (scene.batt, Action::Report(AppState::BattleReport)),
        (scene.news, Action::Report(AppState::Newspaper)),
        (scene.deal, Action::Report(AppState::DealBook)),
    ] {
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
                                session.game(),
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
        let root = spawn_linger_dialog(commands, state);
        commands.run_system_cached_with(bind_notice, (root, notice));
    } else if report != AppState::DealBook || game.nation_is_eligible_for_optional_phase(player) {
        next.set(report);
    }
}

fn bind_notice(
    In((root, report)): In<(Entity, UnavailableReport)>,
    mut commands: Commands,
    scenes: SceneParts<generated::Linger2020>,
    mut assets: RetailUiAssets,
    session: Res<GameSession>,
) {
    let turn = session.game().turn();
    let (minister, text) = match report {
        UnavailableReport::Newspaper => (Minister::Interior, assets.ui_string(0x275e, 6)),
        UnavailableReport::DealBook => (Minister::Military, assets.get_string(0x2741, 9)),
        UnavailableReport::Battle => (
            Minister::Military,
            assets.get_string(0x273d, if turn.economic_turn == 1 { 0x1e } else { 0x12 }),
        ),
    };
    let controls = bind_linger_dialog(&mut commands, root, scenes.of(root));
    controls.set_minister(&mut commands, &mut assets, turn.active_nation, minister);
    controls.set_notice_body(&mut commands, &assets, text);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::window::ModalWindow;
    use crate::ui::{self, test_support};
    use bevy::ui_widgets::Activate;

    fn open_menu(game: imperialism_core::GameState) -> anyhow::Result<App> {
        let mut app = test_support::retail_app(AppState::StrategicMap)?;
        ui::insert_game_session_world(app.world_mut(), game);
        let query = app.world_mut().spawn(Node::default()).id();
        bind_screen_action(&mut app.world_mut().commands(), query, open_query_floater);
        app.update();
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
        let world = app.world_mut();
        let mut modals = world.query_filtered::<Entity, With<ModalWindow>>();
        let root = modals.single(world)?;
        let entity = test_support::scene::<generated::Linger4122>(world).batt;
        world.entity_mut(entity).insert(InteractionDisabled);
        world.trigger(Activate { entity });
        world.flush();
        assert_eq!(modals.single(world)?, root);
        world
            .entity_mut(entity)
            .remove::<InteractionDisabled>()
            .insert(Visibility::Hidden);
        world.trigger(Activate { entity });
        world.flush();
        assert_eq!(modals.single(world)?, root);
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn notice_blocks_queued_and_direct_choices_until_dismissed() -> anyhow::Result<()> {
        let mut app = open_menu(test_support::beginning_of_game())?;
        let menu = app
            .world_mut()
            .query_filtered::<Entity, With<ModalWindow>>()
            .single(app.world())?;
        let generated::Linger4122 {
            batt: battle,
            char: status,
            cncl: cancel,
            ..
        } = test_support::scene(app.world_mut());
        for entity in [battle, battle, status, cancel] {
            app.world_mut().trigger(Activate { entity });
        }
        app.update();
        let notice = test_support::nested_modal(app.world_mut(), menu);
        let okay = test_support::scene::<generated::Linger2020>(app.world_mut()).okay;
        // The notice is still on top until the dismissal command runs.
        for entity in [okay, status, cancel] {
            app.world_mut().trigger(Activate { entity });
        }
        app.update();
        assert!(app.world().get_entity(notice).is_err());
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
            .query_filtered::<Entity, With<ModalWindow>>();
        let menu = menus.single(app.world())?;
        let scene = test_support::scene::<generated::Linger4122>(app.world_mut());
        for report in [scene.batt, scene.deal, scene.news] {
            for dismiss in [false, true] {
                let entity = if dismiss {
                    test_support::scene::<generated::Linger2020>(app.world_mut()).okay
                } else {
                    report
                };
                assert!(app.world().get::<InteractionDisabled>(entity).is_none());
                app.world_mut().trigger(Activate { entity });
                app.update();
                assert_eq!(
                    menus
                        .iter(app.world())
                        .filter(|&entity| entity != menu)
                        .count(),
                    usize::from(!dismiss)
                );
                assert_eq!(
                    usize::from(app.world().get_entity(menu).is_ok()),
                    usize::from(report != scene.news)
                );
            }
        }
        assert_eq!(*app.world().resource::<GameSession>().game(), game);
        Ok(())
    }
}
