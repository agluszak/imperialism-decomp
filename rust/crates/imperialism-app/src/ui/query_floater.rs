use super::generated;
use super::linger::{Minister, bind_linger_dialog, spawn_linger_dialog};
use super::retail::{RetailTextAssets, RetailTree, RetailUiAssets};
use super::session::GameSession;
use super::window::{bind_modal_keys, dismiss_on_activate, spawn_modal_window};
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
    let (modal, _window) = spawn_modal_window(&mut commands, generated::linger_4122());
    commands
        .entity(modal)
        .insert((QueryFloaterRoot, DespawnOnExit(*state.get())));
}

#[derive(Component, Clone, Copy)]
enum UnavailableReport {
    Newspaper,
    DealBook,
    Battle,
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
        let cancel = view.find(fourcc!("cncl"));
        commands.entity(cancel).remove::<InteractionDisabled>();
        dismiss_on_activate(&mut commands, cancel, root);
        bind_modal_keys(&mut commands, root, None, Some(cancel));
        for (tag, show) in [
            (
                fourcc!("advi"),
                super::map_help::spawn as fn(&mut Commands, AppState),
            ),
            (fourcc!("oref"), super::map_help::spawn_reference),
        ] {
            commands
                .entity(view.find(tag))
                .remove::<InteractionDisabled>()
                .observe(
                    move |_: On<Activate>, state: Res<State<AppState>>, mut commands: Commands| {
                        commands.entity(root).try_despawn();
                        show(&mut commands, *state.get());
                    },
                );
        }
        for (tag, report) in [
            (fourcc!("char"), AppState::GameStatus),
            (fourcc!("batt"), AppState::BattleReport),
            (fourcc!("news"), AppState::Newspaper),
            (fourcc!("deal"), AppState::DealBook),
        ] {
            let mut button = commands.entity(view.find(tag));
            if session.is_none() {
                button.insert(InteractionDisabled);
                continue;
            }
            button
                .remove::<InteractionDisabled>()
                .insert(ReportLink { menu: root, report })
                .observe(open_report);
        }
    }
}

#[derive(Component)]
struct ReportLink {
    menu: Entity,
    report: AppState,
}

fn open_report(
    activate: On<Activate>,
    links: Query<&ReportLink>,
    session: Res<GameSession>,
    state: Res<State<AppState>>,
    mut next: ResMut<NextState<AppState>>,
    mut commands: Commands,
) {
    let &ReportLink { menu, report } = links.get(activate.entity).expect("bound report control");
    let game = &session.game;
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
        spawn_linger_dialog(&mut commands, notice, *state.get());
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
        controls.set_body(&mut commands, &mut assets, text);
        commands.entity(controls.cancel).insert(Visibility::Hidden);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::{self, retail::RetailTag, test_support};

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn first_turn_notices_restore_the_correct_window() -> anyhow::Result<()> {
        let mut app = test_support::retail_app(AppState::StrategicMap)?;
        let game = test_support::beginning_of_game();
        ui::insert_game_session_world(app.world_mut(), game.clone());
        app.add_plugins(QueryFloaterPlugin);
        app.update();
        let query = app
            .world_mut()
            .spawn_empty()
            .observe(on_open_query_floater)
            .id();
        app.world_mut().trigger(Activate { entity: query });
        app.update();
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
