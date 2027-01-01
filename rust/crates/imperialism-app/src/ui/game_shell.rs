mod flag_menu;

use crate::ui::generated::ManagementToolbar;
use crate::ui::hover_help::HoverHelpText;
use crate::ui::input::{ScreenAction, bind_screen_action, screen_accepts_input};
use crate::ui::query_floater::bind_query_floater_control;
use crate::ui::retail::RetailTextAssets;
use crate::ui::strategic_map::MapSelection;
use crate::ui::widgets::EnabledControls;
use crate::ui::{format_currency, map_help};
use crate::{AppState, RetailAssetsResource};
use bevy::ecs::system::IntoObserverSystem;
use bevy::input::{ButtonState, keyboard::KeyboardInput};
use bevy::input_focus::FocusedInput;
use bevy::prelude::*;
use bevy::ui::{Checked, InteractionDisabled};
use bevy::ui_widgets::Activate;
use bevy::window::PrimaryWindow;
use imperialism_formats::SoundId;
use imperialism_model::{CountryStatus, ManagementScreen, NationEntities, Treasury, TurnState};
use imperialism_simulation::{
    StrategicSelection, VisitScreen, nation_is_eligible_for_optional_phase,
};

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
                (move |turn: Res<TurnState>,
                       mut audio: crate::media::RetailAudioAssets,
                       mut commands: Commands| {
                    // TViewMgr::DispatchTurnEvent plays these only for optional
                    // visits, never for a diplomatic response during turn processing.
                    if turn.phase() == imperialism_model::PhaseCode::STRATEGIC_MAP
                        && let Some(id) = sound
                    {
                        audio.play(&mut commands, SoundId::new(id));
                    }
                    commands.trigger(VisitScreen(screen));
                })
                .run_if(resource_exists::<TurnState>),
            );
        }
        app.add_observer(
            game_window_key.run_if(screen_accepts_input().and_then(resource_exists::<TurnState>)),
        )
        .add_observer(
            apply_shortcut.run_if(screen_accepts_input().and_then(resource_exists::<TurnState>)),
        );
        app.add_systems(
            Update,
            render_game_status
                .run_if(resource_exists::<TurnState>)
                .run_if(
                    resource_exists_and_changed::<TurnState>.or_eager(
                        any_match_filter::<Or<(Changed<Treasury>, Added<GameStatusView>)>>,
                    ),
                ),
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
    [date, treasury]: [Entity; 2],
) {
    // Retail draws the nominal text first, then its offset "shadow" copy over it.
    // Bevy draws shadows behind text, so use the retail shadow as the visible face.
    for (entity, alignment) in [(date, -2), (treasury, 1)] {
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
    }
    commands.entity(date).insert(date_help(assets));
    commands
        .entity(treasury)
        .insert(HoverHelpText(assets.get_string(0x2730, 9)));
    commands
        .entity(root)
        .insert(GameStatusView { date, treasury });
}

fn render_game_status(
    turn: Res<TurnState>,
    nations: Res<NationEntities>,
    treasuries: Query<&Treasury>,
    retail: Res<RetailAssetsResource>,
    views: Query<&GameStatusView>,
    mut texts: Query<&mut Text>,
) {
    if views.is_empty() {
        return;
    }
    let date = retail.turn_date(turn.economic_turn, ", ");
    let nation = turn.active_major_nation();
    let treasury = format_currency(nations.read(nation, &treasuries).0);
    for view in &views {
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

/// A key without a button of its own on the active screen. It takes its turn
/// behind the controls pressed before it.
#[derive(Event)]
enum GameShortcut {
    Help,
    Open(AppState),
}

/// TGameWindow::DoKeyEvent and TWorldView::DoKeyEvent. Only handle keys that
/// reached the window after focused controls had a chance to consume them.
fn game_window_key(
    input: On<FocusedInput<KeyboardInput>>,
    windows: Query<(), With<PrimaryWindow>>,
    navigation: Query<&GameNavigation>,
    enabled: EnabledControls,
    state: Res<State<AppState>>,
    mut commands: Commands,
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
        commands.trigger(GameShortcut::Help);
    } else if !matches!(nav, GameNavigation::Report { .. })
        && let Some(destination) = management_destination(key, *state.get())
    {
        commands.trigger(GameShortcut::Open(destination));
    }
}

fn apply_shortcut(
    shortcut: On<GameShortcut>,
    state: Res<State<AppState>>,
    turn: Res<TurnState>,
    nations: Res<NationEntities>,
    statuses: Query<&CountryStatus>,
    mut audio: crate::media::RetailAudioAssets,
    mut commands: Commands,
    mut next_state: ResMut<NextState<AppState>>,
) {
    audio.play(&mut commands, SoundId::UI_CLICK);
    match *shortcut {
        GameShortcut::Help => map_help::spawn(&mut commands, *state.get()),
        GameShortcut::Open(screen) => {
            open_management_screen(screen, &mut next_state, &turn, &nations, &statuses)
        }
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
                     turn: Res<TurnState>,
                     nations: Res<NationEntities>,
                     statuses: Query<&CountryStatus>,
                     mut next: ResMut<NextState<AppState>>| {
        open_management_screen(destination, &mut next, &turn, &nations, &statuses);
    };
    commands.entity(entity).remove::<InteractionDisabled>();
    bind_screen_action(commands, entity, open);
}

fn open_management_screen(
    destination: AppState,
    next_state: &mut NextState<AppState>,
    turn: &TurnState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
) {
    if nation_is_eligible_for_optional_phase(
        turn.active_nation,
        nations.get(turn.active_nation, statuses),
    ) {
        next_state.set(destination);
    }
}

pub(super) fn bind_map_nav(
    commands: &mut Commands,
    root: Entity,
    flag: Entity,
    query: Entity,
    help: impl Fn(u16) -> String,
) {
    bind_query_floater_control(commands, query);
    commands.entity(flag).insert(HoverHelpText(help(0)));
    commands.entity(query).insert(HoverHelpText(help(2)));
    flag_menu::bind_open_control(commands, flag);
    commands
        .entity(root)
        .insert(GameNavigation::Map { flag, query });
}

/// Recovered controls that every management screen has in common.
pub(super) struct ManagementNav {
    pub toolbar: ManagementToolbar,
    pub query: Entity,
    pub end: Entity,
}

pub(super) fn bind_management_nav(
    commands: &mut Commands,
    root: Entity,
    &ManagementNav {
        toolbar,
        query,
        end,
    }: &ManagementNav,
    current: ManagementScreen,
    help: impl Fn(u16) -> String,
) {
    if current != ManagementScreen::Technology {
        bind_query_floater_control(commands, query);
    }
    commands.entity(query).insert(HoverHelpText(help(2)));
    for (entity, destination) in [
        (toolbar.trad, ManagementScreen::Trade),
        (toolbar.tran, ManagementScreen::Transport),
        (toolbar.city, ManagementScreen::City),
        (toolbar.dipl, ManagementScreen::Diplomacy),
    ] {
        if destination == current {
            commands
                .entity(entity)
                .insert((Checked, InteractionDisabled));
        } else {
            bind_management_control(commands, entity, destination, &help);
        }
    }

    let hint = match current {
        ManagementScreen::City => 0xe,
        ManagementScreen::Diplomacy => 0xf,
        ManagementScreen::Trade => 0x10,
        ManagementScreen::Transport | ManagementScreen::Technology => 0xc,
    };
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

    #[test]
    fn management_exit_keys_leave_orders_untouched_on_the_map() {
        let mut world = World::new();
        let root = world.spawn_empty().id();
        let flag = world.spawn(InteractionDisabled).id();
        let query = world.spawn(InteractionDisabled).id();
        let end = world.spawn_empty().id();
        bind_map_nav(&mut world.commands(), root, flag, query, |i| i.to_string());
        world.flush();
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
    fn management_nav_marks_the_current_tab_and_binds_the_shared_controls() {
        use ManagementScreen::*;
        for current in [City, Diplomacy, Technology, Trade, Transport] {
            let mut world = World::new();
            let root = world.spawn_empty().id();
            let tabs = [Trade, Transport, City, Diplomacy]
                .map(|screen| (screen, world.spawn(Checked).id()));
            let nav = ManagementNav {
                toolbar: ManagementToolbar {
                    node: root,
                    trad: tabs[0].1,
                    tran: tabs[1].1,
                    city: tabs[2].1,
                    dipl: tabs[3].1,
                },
                query: world.spawn(InteractionDisabled).id(),
                end: world.spawn(InteractionDisabled).id(),
            };
            bind_management_nav(&mut world.commands(), root, &nav, current, |i| {
                i.to_string()
            });
            world.flush();

            for (screen, tab) in tabs {
                let tab = world.entity(tab);
                assert_eq!(tab.contains::<HoverHelpText>(), screen != current);
                assert_eq!(tab.contains::<Checked>(), screen == current);
                assert_eq!(tab.contains::<InteractionDisabled>(), screen == current);
            }
            assert_eq!(
                world.entity(nav.query).contains::<InteractionDisabled>(),
                current == Technology
            );
            assert!(!world.entity(nav.end).contains::<InteractionDisabled>());
            let navigation = world.get::<GameNavigation>(root).unwrap();
            assert_eq!(navigation.control(KeyCode::Escape), Some(nav.end));
        }
    }
}
