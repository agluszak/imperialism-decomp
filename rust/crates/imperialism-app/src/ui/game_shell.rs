mod flag_menu;

use super::linger::bind_linger_dialog;
use crate::AppState;
use crate::RetailAssetsResource;
use crate::ui::GameSession;
use crate::ui::format_currency;
use crate::ui::hover_help::HoverHelpText;
use crate::ui::map_help;
use crate::ui::query_floater::bind_query_floater_control;
use crate::ui::retail::{RetailTextAssets, RetailTree};
use crate::ui::session::screen_accepts_input;
use crate::ui::strategic_map::StrategicMapSession;
use crate::ui::widgets::EnabledControls;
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
        flag_menu::register(app);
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
            (sync_status_date_hover, bind_turn_summary_notice)
                .chain()
                .run_if(in_state(AppState::StrategicMap)),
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
    map: Res<StrategicMapSession>,
    assets: Res<RetailAssetsResource>,
    view: Single<Ref<GameStatusView>>,
    mut commands: Commands,
    mut last_army: Local<bool>,
) {
    let army = matches!(map.selection, StrategicSelection::Army(_));
    if !view.is_added() && army == *last_army {
        return;
    }
    *last_army = army;
    let help = if army {
        HoverHelpText(assets.get_string(0x2732, 0x11))
    } else {
        date_help(&assets)
    };
    commands.entity(view.date).insert(help);
}

/// Bound once to controls on the active game screen. Mandatory diplomacy
/// prompts have their own input and never install this component.
#[derive(Component)]
pub(super) enum GameNavigation {
    Map { flag: Entity, query: Entity },
    Management { end: Entity },
    Report { end: Option<Entity> },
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

fn management_destination(key: KeyCode, current: AppState) -> Option<AppState> {
    let destination = match key {
        KeyCode::Digit1 => AppState::Transport,
        KeyCode::Digit2 => AppState::City,
        KeyCode::Digit3 => AppState::Trade,
        KeyCode::Digit4 => AppState::Diplomacy,
        KeyCode::Digit5 => AppState::TechnologyStore,
        _ => return None,
    };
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
    destination: AppState,
) {
    let open =
        move |_: On<Activate>, session: Res<GameSession>, mut next: ResMut<NextState<AppState>>| {
            open_management_screen(&session, destination, &mut next);
        };
    commands
        .entity(entity)
        .remove::<InteractionDisabled>()
        .observe(open.run_if(screen_accepts_input()));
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

// TToolBarCluster::AddInfoBehaviors gives each screen a different exit hint.
pub(crate) fn bind_native_game_screen_nav(
    commands: &mut Commands,
    root: Entity,
    tree: &RetailTree,
    assets: &RetailAssetsResource,
    current: AppState,
) {
    let help = |index| assets.get_string(0x2730, index);
    let query = if current == AppState::TechnologyStore {
        // The store opens technology help directly.
        tree.find(root, fourcc!("quer"))
    } else {
        bind_query_floater_control(commands, root, tree)
    };
    commands.entity(query).insert(HoverHelpText(help(2)));
    let toolbar_tag = if current == AppState::StrategicMap {
        fourcc!("tool")
    } else {
        fourcc!("topB")
    };
    let toolbar = tree.find(root, toolbar_tag);
    bind_management_buttons(commands, toolbar, tree, current, help);

    let (leave_toolbar_tag, exit_hint) = match current {
        AppState::StrategicMap => {
            let flag = tree.find(root, fourcc!("Flag"));
            commands.entity(flag).insert(HoverHelpText(help(0)));
            flag_menu::bind_open_control(commands, flag);
            commands
                .entity(root)
                .insert(GameNavigation::Map { flag, query });
            return;
        }
        AppState::City => (fourcc!("tool"), 0xe),
        AppState::Diplomacy => (fourcc!("too3"), 0xf),
        AppState::Trade => (fourcc!("tool"), 0x10),
        AppState::Transport | AppState::TechnologyStore => (fourcc!("tool"), 0xc),
        _ => unreachable!("only the map and management screens bind screen navigation"),
    };
    let toolbar = tree.find(root, leave_toolbar_tag);
    let leave = tree.find(toolbar, fourcc!("end "));
    commands
        .entity(root)
        .insert(GameNavigation::Management { end: leave });
    let return_to_map = |_: On<Activate>, mut next: ResMut<NextState<AppState>>| {
        next.set(AppState::StrategicMap);
    };
    commands
        .entity(leave)
        .insert(HoverHelpText(help(exit_hint)))
        .remove::<InteractionDisabled>()
        .observe(return_to_map.run_if(screen_accepts_input()));
}

fn bind_management_buttons(
    commands: &mut Commands,
    toolbar: Entity,
    tree: &RetailTree,
    current: AppState,
    help: impl Fn(u16) -> String,
) {
    for (tag, destination, hint) in [
        (TRADE, AppState::Trade, 0x13),
        (fourcc!("tran"), AppState::Transport, 0x16),
        (fourcc!("city"), AppState::City, 0x15),
        (fourcc!("dipl"), AppState::Diplomacy, 0x14),
    ] {
        let entity = tree.find(toolbar, tag);
        if destination == current {
            commands
                .entity(entity)
                .insert((Checked, InteractionDisabled));
            continue;
        }
        commands
            .entity(entity)
            .insert(HoverHelpText(help(hint)))
            .remove::<Checked>();
        bind_management_control(commands, entity, destination);
    }
}

#[derive(Component)]
pub(crate) struct TurnSummaryNotice(pub(crate) String);

fn bind_turn_summary_notice(
    mut commands: Commands,
    notice: Option<Single<(Entity, &TurnSummaryNotice), Added<TurnSummaryNotice>>>,
    tree: RetailTree,
    assets: RetailTextAssets,
) {
    let Some(notice) = notice else {
        return;
    };
    let (root, notice) = notice.into_inner();
    let linger = bind_linger_dialog(&mut commands, root, &tree);
    linger.set_notice(&mut commands, &assets, "Imperialism", &notice.0);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::retail::RetailTag;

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
        let flag = world.spawn_empty().id();
        let query = world.spawn_empty().id();
        let end = world.spawn_empty().id();
        let map = GameNavigation::Map { flag, query };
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
    fn management_nav_marks_only_the_current_screen_checked() {
        #[derive(Component)]
        struct TestNavRoot;

        fn bind_city_nav(
            mut commands: Commands,
            root: Single<Entity, Added<TestNavRoot>>,
            tree: RetailTree,
        ) {
            let toolbar = tree.find(*root, fourcc!("topB"));
            bind_management_buttons(&mut commands, toolbar, &tree, AppState::City, |index| {
                index.to_string()
            });
        }

        let mut app = App::new();
        app.add_plugins(MinimalPlugins)
            .add_systems(Update, bind_city_nav);
        let root = app.world_mut().spawn((TestNavRoot, Node::default())).id();
        let toolbar = app
            .world_mut()
            .spawn((RetailTag(fourcc!("topB")), Node::default(), ChildOf(root)))
            .id();
        for tag in [TRADE, fourcc!("tran"), fourcc!("city"), fourcc!("dipl")] {
            app.world_mut()
                .spawn((RetailTag(tag), Node::default(), ChildOf(toolbar)));
        }
        app.update();

        let mut checked = Vec::new();
        let mut enabled = Vec::new();
        let nav_tags = [TRADE, fourcc!("tran"), fourcc!("city"), fourcc!("dipl")];
        for (tag, has_checked, disabled, hint) in app
            .world_mut()
            .query::<(
                &RetailTag,
                Has<Checked>,
                Has<InteractionDisabled>,
                Option<&HoverHelpText>,
            )>()
            .iter(app.world())
        {
            if !nav_tags.contains(&tag.0) {
                continue;
            }
            assert_eq!(hint.is_some(), !disabled);
            if has_checked {
                checked.push(tag.0);
            }
            if !disabled {
                enabled.push(tag.0);
            }
        }
        assert_eq!(checked, vec![fourcc!("city")]);
        assert_eq!(enabled.len(), 3);
        assert!(!enabled.contains(&fourcc!("city")));
    }
}
