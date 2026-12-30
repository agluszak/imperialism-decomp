mod flag_menu;

use crate::AppState;
use crate::RetailAssetsResource;
use crate::ui::GameSession;
use crate::ui::format_currency;
use crate::ui::hover_help::HoverHelpText;
use crate::ui::map_help;
use crate::ui::query_floater::bind_query_floater_control;
use crate::ui::retail::{RetailTextAssets, RetailTree};
use crate::ui::session::{ScreenAction, bind_screen_action, screen_accepts_input};
use crate::ui::strategic_map::MapSelection;
use crate::ui::widgets::EnabledControls;
use bevy::ecs::system::IntoObserverSystem;
use bevy::input::{ButtonState, keyboard::KeyboardInput};
use bevy::input_focus::FocusedInput;
use bevy::prelude::*;
use bevy::ui::{Checked, InteractionDisabled};
use bevy::ui_widgets::Activate;
use bevy::window::PrimaryWindow;
use imperialism_core::{ManagementScreen, StrategicSelection};
use imperialism_formats::{SoundId, TRADE, fourcc};

#[derive(Component)]
pub(crate) struct GameStatusView {
    date: Entity,
    treasury: Entity,
}

pub(crate) struct GameShellPlugin;

impl Plugin for GameShellPlugin {
    fn build(&self, app: &mut App) {
        map_help::register(app);
        super::game_status::register(app);
        use ManagementScreen::*;
        // All navigation routes (map controls, keyboard and screen-to-screen
        // transitions) record the same visit once the destination is entered.
        for (state, screen, sound) in [
            (AppState::City, City, Some(0x1b5d)),
            (AppState::Diplomacy, Diplomacy, Some(0x1b5c)),
            (AppState::Trade, Trade, Some(0x1b5b)),
            (AppState::Transport, Transport, Some(0x1b5e)),
            (AppState::TechnologyStore, Technology, None),
        ] {
            app.add_systems(
                OnEnter(state),
                (move |mut session: ResMut<GameSession>,
                       mut audio: crate::media::RetailAudioAssets,
                       mut commands: Commands| {
                    // TViewMgr::DispatchTurnEvent plays these only for optional
                    // visits, never for a diplomatic response during turn processing.
                    if session.game.turn().phase() == imperialism_core::PhaseCode::STRATEGIC_MAP
                        && let Some(id) = sound
                    {
                        audio.play(&mut commands, SoundId::new(id));
                    }
                    session.game.visit_management_screen(screen);
                })
                .run_if(resource_exists::<GameSession>),
            );
        }
        app.add_observer(
            game_window_key.run_if(screen_accepts_input().and_then(resource_exists::<GameSession>)),
        );
        app.add_systems(
            Update,
            render_game_status.run_if(resource_exists::<GameSession>),
        )
        .add_systems(
            Update,
            sync_status_date_hover.run_if(in_state(AppState::StrategicMap)),
        );
    }
}

pub(crate) fn bind_game_status_display(
    commands: &mut Commands,
    assets: &RetailTextAssets,
    root: Entity,
    tree: &RetailTree,
) {
    // Retail draws the nominal text first, then its offset "shadow" copy over it.
    // Bevy draws shadows behind text, so use the retail shadow as the visible face.
    let mut bind = |tag, alignment| {
        let entity = tree.find(root, tag);
        let (font, layout, line_height, _) = assets.text_style(
            imperialism_formats::RetailTextStylePreset::explicit(1, 0, 12, alignment),
        );
        commands.entity(entity).insert((
            Text::default(),
            font,
            layout,
            line_height,
            TextColor(assets.palette_color(0x28)),
            TextShadow {
                offset: Vec2::ONE,
                color: assets.palette_color(0),
            },
        ));
        entity
    };
    let date = bind(fourcc!("seas"), -2);
    let treasury = bind(fourcc!("trea"), 1);
    commands.entity(date).insert(date_help(assets));
    commands
        .entity(treasury)
        .insert(HoverHelpText(assets.get_string(0x2730, 9)));
    commands
        .entity(root)
        .insert(GameStatusView { date, treasury });
}

fn render_game_status(
    session: Res<GameSession>,
    retail: Res<RetailAssetsResource>,
    views: Query<Ref<GameStatusView>>,
    mut texts: Query<&mut Text>,
) {
    let session_changed = session.is_changed();
    if views.is_empty() || (!session_changed && !views.iter().any(|view| view.is_added())) {
        return;
    }
    let date = retail.turn_date(session.game.turn().economic_turn, ", ");
    let nation = session.active_major_nation();
    let treasury = format_currency(session.game.nations().major(nation).common.treasury);
    for view in &views {
        if !session_changed && !view.is_added() {
            continue;
        }
        for (entity, value) in [(view.date, &date), (view.treasury, &treasury)] {
            let mut caption = texts.get_mut(entity).expect("bound status text");
            if caption.0 != *value {
                caption.0.clone_from(value);
            }
        }
    }
}

fn date_help(assets: &RetailAssetsResource) -> HoverHelpText {
    HoverHelpText(format!(
        "{}, {}",
        assets.get_string(0x2730, 0x12),
        assets.get_string(0x2730, 8)
    ))
}

fn sync_status_date_hover(
    view: Single<(&GameStatusView, &MapSelection), Changed<MapSelection>>,
    assets: Res<RetailAssetsResource>,
    mut labels: Query<&mut HoverHelpText>,
) {
    let (view, selection) = *view;
    let army = matches!(selection.0, StrategicSelection::Army(_));
    let help = if army {
        HoverHelpText(assets.get_string(0x2732, 0x11))
    } else {
        date_help(&assets)
    };
    labels
        .get_mut(view.date)
        .expect("bound date help")
        .set_if_neq(help);
}

/// Bound once to controls on the active game screen. Mandatory diplomacy
/// prompts have their own input and never install this component.
#[derive(Component)]
pub(super) enum GameNavigation {
    Map { flag: Entity, query: Entity },
    Management { end: Entity },
    Report { end: Option<Entity> },
}

/// Register the keyboard exit and both report buttons together. Each
/// report owns the operation that resumes the turn or returns to the map.
pub(super) fn bind_report_navigation<M: 'static>(
    commands: &mut Commands,
    root: Entity,
    end: Entity,
    help: Entity,
    close: impl IntoObserverSystem<ScreenAction, M>,
) {
    commands
        .entity(root)
        .insert(GameNavigation::Report { end: Some(end) });
    bind_screen_action(commands, end, close);
    bind_screen_action(
        commands,
        help,
        |_: On<ScreenAction>, state: Res<State<AppState>>, mut commands: Commands| {
            map_help::spawn(&mut commands, *state.get());
        },
    );
}

// CIncludeView sends F1 to the game window as the help command ('h').
fn help_key(key: KeyCode) -> bool {
    matches!(key, KeyCode::KeyH | KeyCode::F1)
}

impl GameNavigation {
    fn control(&self, key: KeyCode) -> Option<Entity> {
        match (self, key) {
            (Self::Map { flag, .. }, KeyCode::Escape) => Some(*flag),
            (Self::Map { query, .. }, key) if help_key(key) => Some(*query),
            (
                Self::Management { end } | Self::Report { end: Some(end) },
                KeyCode::Escape | KeyCode::Enter | KeyCode::NumpadEnter | KeyCode::Space,
            ) => Some(*end),
            _ => None,
        }
    }
}

const MANAGEMENT_SCREENS: [(ManagementScreen, KeyCode); 5] = [
    (ManagementScreen::Transport, KeyCode::Digit1),
    (ManagementScreen::City, KeyCode::Digit2),
    (ManagementScreen::Trade, KeyCode::Digit3),
    (ManagementScreen::Diplomacy, KeyCode::Digit4),
    (ManagementScreen::Technology, KeyCode::Digit5),
];

fn management_state(screen: ManagementScreen) -> AppState {
    match screen {
        ManagementScreen::City => AppState::City,
        ManagementScreen::Diplomacy => AppState::Diplomacy,
        ManagementScreen::Trade => AppState::Trade,
        ManagementScreen::Transport => AppState::Transport,
        ManagementScreen::Technology => AppState::TechnologyStore,
    }
}

fn management_destination(key: KeyCode, current: AppState) -> Option<AppState> {
    let (screen, _) = MANAGEMENT_SCREENS
        .into_iter()
        .find(|&(_, shortcut)| shortcut == key)?;
    let destination = management_state(screen);
    (current != destination).then_some(destination)
}

/// TGameWindow::DoKeyEvent and TWorldView::DoKeyEvent. Only handle keys that
/// reached the window after focused controls had a chance to consume them.
fn game_window_key(
    input: On<FocusedInput<KeyboardInput>>,
    windows: Query<(), With<PrimaryWindow>>,
    navigation: Query<&GameNavigation>,
    enabled: EnabledControls,
    state: Res<State<AppState>>,
    session: Res<GameSession>,
    mut audio: crate::media::RetailAudioAssets,
    mut commands: Commands,
    mut next_state: ResMut<NextState<AppState>>,
) {
    if !windows.contains(input.focused_entity)
        || input.input.state != ButtonState::Pressed
        || input.input.repeat
    {
        return;
    }
    let Ok(nav) = navigation.single() else { return };
    let key = input.input.key_code;
    if let Some(entity) = nav.control(key) {
        if enabled.contains(entity) {
            commands.trigger(Activate { entity });
        }
        return;
    }
    if help_key(key) {
        audio.play(&mut commands, SoundId::UI_CLICK);
        map_help::spawn(&mut commands, *state.get());
    } else if !matches!(nav, GameNavigation::Report { .. })
        && let Some(destination) = management_destination(key, *state.get())
    {
        audio.play(&mut commands, SoundId::UI_CLICK);
        open_management_screen(&session, destination, &mut next_state);
    }
}

pub(super) fn bind_management_control(
    commands: &mut Commands,
    entity: Entity,
    screen: ManagementScreen,
    help: impl Fn(u16) -> String,
) {
    let destination = management_state(screen);
    let hint = match screen {
        ManagementScreen::Trade => Some(0x13),
        ManagementScreen::Diplomacy => Some(0x14),
        ManagementScreen::City => Some(0x15),
        ManagementScreen::Transport => Some(0x16),
        ManagementScreen::Technology => None,
    };
    if let Some(index) = hint {
        commands
            .entity(entity)
            .insert(HoverHelpText(help(index)))
            .remove::<Checked>();
    }
    let open = move |_: On<ScreenAction>,
                     session: Res<GameSession>,
                     mut next: ResMut<NextState<AppState>>| {
        open_management_screen(&session, destination, &mut next);
    };
    commands.entity(entity).remove::<InteractionDisabled>();
    bind_screen_action(commands, entity, open);
}

fn open_management_screen(
    session: &GameSession,
    destination: AppState,
    next_state: &mut NextState<AppState>,
) {
    if session
        .game
        .nation_is_eligible_for_optional_phase(session.game.turn().active_nation)
    {
        next_state.set(destination);
    }
}

pub(super) fn bind_map_nav(
    commands: &mut Commands,
    root: Entity,
    tree: &RetailTree,
    help: impl Fn(u16) -> String,
) {
    let query = bind_query_floater_control(commands, root, tree);
    let flag = tree.find(root, fourcc!("Flag"));
    commands.entity(flag).insert(HoverHelpText(help(0)));
    commands.entity(query).insert(HoverHelpText(help(2)));
    flag_menu::bind_open_control(commands, flag);
    commands
        .entity(root)
        .insert(GameNavigation::Map { flag, query });
}

pub(super) fn bind_management_nav(
    commands: &mut Commands,
    root: Entity,
    tree: &RetailTree,
    current: ManagementScreen,
    help: impl Fn(u16) -> String,
) {
    let query = if current == ManagementScreen::Technology {
        tree.find(root, fourcc!("quer"))
    } else {
        bind_query_floater_control(commands, root, tree)
    };
    commands.entity(query).insert(HoverHelpText(help(2)));
    let toolbar = tree.find(root, fourcc!("topB"));
    for (tag, destination) in [
        (TRADE, ManagementScreen::Trade),
        (fourcc!("tran"), ManagementScreen::Transport),
        (fourcc!("city"), ManagementScreen::City),
        (fourcc!("dipl"), ManagementScreen::Diplomacy),
    ] {
        let entity = tree.find(toolbar, tag);
        if destination == current {
            commands
                .entity(entity)
                .insert((Checked, InteractionDisabled));
        } else {
            bind_management_control(commands, entity, destination, &help);
        }
    }

    let (leave_toolbar, hint) = match current {
        ManagementScreen::City => (fourcc!("tool"), 0xe),
        ManagementScreen::Diplomacy => (fourcc!("too3"), 0xf),
        ManagementScreen::Trade => (fourcc!("tool"), 0x10),
        ManagementScreen::Transport | ManagementScreen::Technology => (fourcc!("tool"), 0xc),
    };
    let end = tree.find(tree.find(root, leave_toolbar), fourcc!("end "));
    commands
        .entity(root)
        .insert(GameNavigation::Management { end });
    let return_to_map = |_: On<ScreenAction>, mut next: ResMut<NextState<AppState>>| {
        next.set(AppState::StrategicMap);
    };
    commands
        .entity(end)
        .insert(HoverHelpText(help(hint)))
        .remove::<InteractionDisabled>();
    bind_screen_action(commands, end, return_to_map);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::retail::RetailTag;
    use bevy::ecs::system::RunSystemOnce;

    #[test]
    fn numeric_shortcuts_skip_the_current_management_screen() {
        for (key, destination) in [
            (KeyCode::Digit1, AppState::Transport),
            (KeyCode::Digit2, AppState::City),
            (KeyCode::Digit3, AppState::Trade),
            (KeyCode::Digit4, AppState::Diplomacy),
            (KeyCode::Digit5, AppState::TechnologyStore),
        ] {
            assert_eq!(
                management_destination(key, AppState::StrategicMap),
                Some(destination)
            );
            assert_eq!(management_destination(key, destination), None);
        }
        assert_eq!(
            management_destination(KeyCode::Digit6, AppState::City),
            None
        );
    }

    fn disabled_control(
        world: &mut World,
        parent: Entity,
        tag: imperialism_formats::FourCc,
    ) -> Entity {
        world
            .spawn((RetailTag(tag), InteractionDisabled, ChildOf(parent)))
            .id()
    }

    #[test]
    fn management_exit_keys_leave_orders_untouched_on_the_map() {
        let mut world = World::new();
        let root = world.spawn_empty().id();
        let flag = disabled_control(&mut world, root, fourcc!("Flag"));
        let query = disabled_control(&mut world, root, fourcc!("quer"));
        let end = world.spawn_empty().id();
        world
            .run_system_once(move |mut commands: Commands, tree: RetailTree| {
                bind_map_nav(&mut commands, root, &tree, |i| i.to_string());
            })
            .unwrap();
        let map = world.get::<GameNavigation>(root).unwrap();
        assert!(!world.entity(flag).contains::<InteractionDisabled>());
        assert!(!world.entity(query).contains::<InteractionDisabled>());
        let management = GameNavigation::Management { end };
        for key in [KeyCode::Enter, KeyCode::NumpadEnter, KeyCode::Space] {
            assert_eq!(map.control(key), None);
            assert_eq!(management.control(key), Some(end));
            assert_eq!(
                GameNavigation::Report { end: Some(end) }.control(key),
                Some(end)
            );
            assert_eq!(GameNavigation::Report { end: None }.control(key), None);
        }
        assert_eq!(management.control(KeyCode::Escape), Some(end));
        assert_eq!(map.control(KeyCode::Escape), Some(flag));
        for key in [KeyCode::KeyH, KeyCode::F1] {
            assert_eq!(map.control(key), Some(query));
            assert_eq!(management.control(key), None);
        }
    }

    #[test]
    fn management_nav_scopes_tabs_and_binds_the_screen_specific_controls() {
        use ManagementScreen::*;
        let tool = fourcc!("tool");
        for (current, exit_bar, active) in [
            (City, tool, Some(fourcc!("city"))),
            (Diplomacy, fourcc!("too3"), Some(fourcc!("dipl"))),
            (Technology, tool, None),
            (Trade, tool, Some(TRADE)),
            (Transport, tool, Some(fourcc!("tran"))),
        ] {
            let mut world = World::new();
            let root = world.spawn_empty().id();
            let top = world
                .spawn((RetailTag(fourcc!("topB")), ChildOf(root)))
                .id();
            let tabs = [TRADE, fourcc!("tran"), fourcc!("city"), fourcc!("dipl")].map(|tag| {
                let entity = world.spawn((RetailTag(tag), Checked, ChildOf(top))).id();
                (tag, entity)
            });
            // Diplomacy also has a trade panel outside the navigation bar.
            world.spawn((RetailTag(TRADE), ChildOf(root)));
            let leave = world.spawn((RetailTag(exit_bar), ChildOf(root))).id();
            let end = disabled_control(&mut world, leave, fourcc!("end "));
            let query = disabled_control(&mut world, root, fourcc!("quer"));

            world
                .run_system_once(move |mut commands: Commands, tree: RetailTree| {
                    bind_management_nav(&mut commands, root, &tree, current, |i| i.to_string());
                })
                .unwrap();

            for (tag, tab) in tabs {
                assert_eq!(
                    world.entity(tab).contains::<HoverHelpText>(),
                    active != Some(tag)
                );
                assert_eq!(world.entity(tab).contains::<Checked>(), active == Some(tag));
                assert_eq!(
                    world.entity(tab).contains::<InteractionDisabled>(),
                    active == Some(tag)
                );
            }
            assert_eq!(
                world.entity(query).contains::<InteractionDisabled>(),
                current == Technology
            );
            assert!(!world.entity(end).contains::<InteractionDisabled>());
            let nav = world.get::<GameNavigation>(root).unwrap();
            assert_eq!(nav.control(KeyCode::Escape), Some(end));
        }
    }
}
