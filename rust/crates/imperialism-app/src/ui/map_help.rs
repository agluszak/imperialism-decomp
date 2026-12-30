use super::generated;
use super::retail::RetailTree;
use super::session::{Briefings, screen_accepts_input};
use super::window::CaptionedWindowParts;
use super::{GamePreferences, GameSession, RetailUiAssets};
use crate::{AppState, RetailAssetsResource};
use bevy::prelude::*;
use bevy::ui_widgets::{Activate, Button as UiButton};
use imperialism_core::{CouncilStage, MajorNationId};
use imperialism_formats::{FourCc, HelpIndex, HelpSet, PictureId, RetailTextStylePreset, fourcc};

const TOPIC_TAGS: [FourCc; 5] = [
    fourcc!("nam1"),
    fourcc!("nam2"),
    fourcc!("nam3"),
    fourcc!("nam4"),
    fourcc!("nam5"),
];
const LINK_BLUE: Color = Color::srgb(0.05, 0.08, 0.65);

#[derive(Component)]
struct MapHelpView {
    set: HelpSet,
    topic: Option<usize>,
    subject: Entity,
    scroll: Entity,
    body: Entity,
    topics: [Entity; 5],
    previous: Entity,
    next: Entity,
    toggle: Entity,
}

// THelpMgr selects records by the turn event that opened the window.
fn briefing_event(state: AppState) -> Option<i16> {
    Some(match state {
        AppState::StrategicMap => 0x07dd,
        AppState::City => 0x07db,
        AppState::Trade => 0x07d9,
        AppState::OfferSheet => 0x2134,
        AppState::Diplomacy => 0x07d8,
        AppState::Transport => 0x07de,
        AppState::TechnologyStore => 0x08fc,
        AppState::LandBattle => 0x0ed8,
        AppState::CouncilOfGovernors => 0x07e0,
        AppState::CitySite => 0x03b8,
        AppState::Preferences => 0x1036,
        AppState::Newspaper => 0x2103,
        AppState::BattleReport => 0x0547,
        AppState::DealBook => 0x2260,
        AppState::GameStatus => 0x10cc,
        _ => return None,
    })
}

// TViewMgr::ClassifyTurnStateForOverlayMode uses the underlying screen
// for both context-specific briefings and the reference book.
fn help_book(state: AppState, stage: Option<CouncilStage>) -> u16 {
    match state {
        AppState::CouncilOfGovernors => match stage {
            Some(CouncilStage::Victory | CouncilStage::Defeat) => 1,
            _ => 0,
        },
        AppState::Trade | AppState::Diplomacy | AppState::Newspaper | AppState::DealBook => 0,
        AppState::LandBattle | AppState::BattleReport => 1,
        _ => 2,
    }
}

pub(crate) fn register(app: &mut App) {
    app.init_resource::<Briefings>()
        .add_systems(
            StateTransition,
            queue_automatic_help
                .after(ExitSchedules::<AppState>::default())
                .before(EnterSchedules::<AppState>::default())
                .run_if(state_changed::<AppState>),
        )
        .add_systems(
            Update,
            (
                open_help.run_if(resource_exists::<HelpRequest>),
                bind_added_help.run_if(any_match_filter::<Added<PendingMapHelp>>),
                project_map_help.run_if(any_match_filter::<Changed<MapHelpView>>),
            )
                .chain(),
        );
}

pub(crate) fn spawn(commands: &mut Commands, state: AppState) {
    commands.insert_resource(HelpRequest::Latest(state));
}

pub(crate) fn spawn_reference(commands: &mut Commands, state: AppState) {
    commands.insert_resource(HelpRequest::Reference(state));
}

pub(crate) fn spawn_technology(commands: &mut Commands) {
    spawn(commands, AppState::TechnologyStore);
}

// Multiple requests in the same frame share one pending dialog.
#[derive(Resource, Clone, Copy)]
enum HelpRequest {
    Automatic(AppState, HelpSet),
    Latest(AppState),
    Reference(AppState),
}

impl HelpRequest {
    fn select(self, state: AppState, index: &HelpIndex, turn: i32) -> Option<HelpSet> {
        match self {
            Self::Automatic(owner, set) if owner == state => Some(set),
            Self::Latest(owner) if owner == state => index.latest(briefing_event(state)?, turn),
            // THelpMgr::SelectAndActivatePendingEventType1A0A walks the saved list
            // in order, ignoring the rank, seen flag and previous link.
            Self::Reference(owner) if owner == state => index.first_in_context(0x1a0a),
            _ => None,
        }
    }
}

// Update the history before the newspaper autosave. The window itself
// opens in Update, after the new screen and its controls have spawned.
fn queue_automatic_help(
    mut commands: Commands,
    state: Res<State<AppState>>,
    session: Option<Res<GameSession>>,
    preferences: Res<GamePreferences>,
    mut briefings: ResMut<Briefings>,
) {
    let (Some(session), Some(context)) = (session, briefing_event(*state.get())) else {
        return;
    };
    let turn = session.game.turn();
    if preferences.automatic_help()
        && turn.turn_cooldown_defer_counter < 1
        && let Some(set) = briefings.0.automatic(context, turn.economic_turn)
    {
        briefings.0.mark_shown(set.group, turn.active_nation);
        commands.insert_resource(HelpRequest::Automatic(*state.get(), set));
    }
}

#[derive(Component)]
struct PendingMapHelp(HelpSet);

fn open_help(
    mut commands: Commands,
    request: Res<HelpRequest>,
    state: Res<State<AppState>>,
    session: Option<Res<GameSession>>,
    mut briefings: ResMut<Briefings>,
    mut views: Query<&mut MapHelpView>,
) {
    commands.remove_resource::<HelpRequest>();
    let turn = session
        .as_ref()
        .map_or(0, |session| session.game.turn().economic_turn);
    let Some(set) = request.select(*state.get(), &briefings.0, turn) else {
        return;
    };
    if !matches!(*request, HelpRequest::Automatic(..))
        && let Some(session) = session
    {
        briefings
            .0
            .mark_shown(set.group, session.game.turn().active_nation);
    }
    if let Ok(mut view) = views.single_mut() {
        view.set = set;
        view.topic = None;
        return;
    }
    let root = commands.spawn_scene(generated::linger_3000()).id();
    commands
        .entity(root)
        .insert((DespawnOnExit(*state.get()), PendingMapHelp(set)));
}

fn bind_added_help(
    mut commands: Commands,
    pending: Query<(Entity, &PendingMapHelp), Added<PendingMapHelp>>,
    state: Res<State<AppState>>,
    captioned_parts: Query<&CaptionedWindowParts>,
    tree: RetailTree,
    mut assets: RetailUiAssets,
    session: Option<Res<GameSession>>,
) {
    for (root, PendingMapHelp(set)) in &pending {
        if let Ok(parts) = captioned_parts.get(root) {
            super::window::bind_captioned_close(&mut commands, parts, root);
        }
        // Retail ShowHelpSet (0x503556, 0x503679) reuses the book index
        // for the picture and minister title. The context ID only picks the set.
        let book = help_book(
            *state.get(),
            session
                .as_ref()
                .and_then(|session| session.game.council_stage()),
        );
        commands
            .entity(tree.find(root, fourcc!("DLOG")))
            .insert(ImageNode::new(
                assets.picture(PictureId::new(3000 + book as i16)),
            ));
        let coat = tree.find(root, fourcc!("coat"));
        if let Some(player) = session
            .as_ref()
            .and_then(|session| MajorNationId::from_nation(session.game.turn().active_nation))
        {
            commands.entity(coat).insert(ImageNode::new(
                assets.picture(PictureId::new(9500 + i16::from(player.get()))),
            ));
        } else {
            commands.entity(coat).insert(Visibility::Hidden);
        }
        let title = assets.fill_brackets(
            &assets.get_string(0x2749, 6),
            &[&assets.get_string(0x2749, book)],
        );
        set_text(
            &mut commands,
            &mut assets,
            tree.find(root, fourcc!("titl")),
            &title,
            12,
            1,
            Color::BLACK,
        );
        let subject = tree.find(root, fourcc!("subj"));
        let scroll = tree.find(root, fourcc!("swin"));
        let body = commands
            .spawn((
                Node {
                    width: percent(100),
                    ..default()
                },
                Pickable::IGNORE,
                ChildOf(scroll),
            ))
            .id();
        set_text(&mut commands, &mut assets, subject, "", 12, 1, Color::BLACK);
        set_text(&mut commands, &mut assets, body, "", 12, 3, Color::BLACK);

        let topics = TOPIC_TAGS.map(|tag| tree.find(root, tag));
        let previous = tree.find(root, fourcc!("prev"));
        let next = tree.find(root, fourcc!("next"));
        let toggle = tree.find(root, fourcc!("togl"));
        for entity in topics.into_iter().chain([previous, next]) {
            commands.entity(entity).insert((
                UiButton,
                Pickable::default(),
                Text::default(),
                TextColor(LINK_BLUE),
                Underline,
            ));
        }
        let topics_label = assets.ui_string(0x2749, 9);
        set_text(
            &mut commands,
            &mut assets,
            toggle,
            &topics_label,
            12,
            3,
            LINK_BLUE,
        );
        commands
            .entity(toggle)
            .insert((UiButton, Pickable::default()));

        let view = MapHelpView {
            set: *set,
            topic: None,
            subject,
            scroll,
            body,
            topics,
            previous,
            next,
            toggle,
        };

        commands.spawn(
            Observer::new(on_help_link)
                .with_entities(topics.into_iter().chain([previous, next, toggle]))
                .run_if(screen_accepts_input()),
        );

        commands
            .entity(tree.find(root, fourcc!("more")))
            .insert(Visibility::Hidden);
        commands
            .entity(root)
            .insert(view)
            .remove::<PendingMapHelp>();
    }
}

fn on_help_link(
    activate: On<Activate>,
    mut view: Single<&mut MapHelpView>,
    visibility: Query<&Visibility>,
    briefings: Res<Briefings>,
) {
    // A hidden button can retain keyboard focus. Also check the active page
    // because several activations may arrive before the next projection.
    let link = activate.entity;
    if *visibility.get(link).expect("bound help link") == Visibility::Hidden {
        return;
    }
    if view.topic.is_some() {
        if link == view.toggle {
            view.topic = None;
        }
        return;
    }
    if let Some(index) = view.topics.iter().position(|&entity| entity == link) {
        if index < view.set.topic_count {
            view.topic = Some(index);
        }
        return;
    }
    let group = if link == view.previous {
        view.set.previous
    } else if link == view.next {
        view.set.next
    } else {
        return;
    };
    // THelpPicture follows the links without marking the page as shown.
    if let Some(set) = group.and_then(|id| briefings.0.get(id)) {
        view.set = set;
    }
}

fn project_map_help(
    view: Single<&MapHelpView>,
    assets: Res<RetailAssetsResource>,
    mut texts: Query<&mut Text>,
    mut visibilities: Query<&mut Visibility>,
    mut scrolls: Query<&mut ScrollPosition>,
) {
    if let Some(topic) = view.topic {
        let group = view.set.group;
        texts.get_mut(view.subject).expect("bound help subject").0 =
            assets.ui_string(group as u16, topic as u16 + 2);
        texts.get_mut(view.body).expect("bound help body").0 =
            assets.text(group as u16 + topic as u16 + 1);
        *scrolls.get_mut(view.scroll).expect("bound help scroll") = ScrollPosition::default();
        *visibilities
            .get_mut(view.scroll)
            .expect("bound help scroll") = Visibility::Inherited;
        for entity in view.topics {
            *visibilities.get_mut(entity).expect("bound help topic") = Visibility::Hidden;
        }
        for entity in [view.previous, view.next] {
            *visibilities.get_mut(entity).expect("bound help nav") = Visibility::Hidden;
        }
        *visibilities
            .get_mut(view.toggle)
            .expect("bound help toggle") = Visibility::Inherited;
        return;
    }

    let group = view.set.group;
    texts.get_mut(view.subject).expect("bound help subject").0 = assets.ui_string(group as u16, 1);
    *visibilities
        .get_mut(view.scroll)
        .expect("bound help scroll") = Visibility::Hidden;
    for (index, entity) in view.topics.into_iter().enumerate() {
        let mut visibility = visibilities.get_mut(entity).expect("bound help topic");
        if index >= view.set.topic_count {
            *visibility = Visibility::Hidden;
            continue;
        }
        let label = assets.ui_string(group as u16, index as u16 + 2);
        // The fifth topic of Terrain Map Briefing #4 is blank in STR#ENU.
        *visibility = if label.is_empty() {
            Visibility::Hidden
        } else {
            Visibility::Inherited
        };
        texts.get_mut(entity).expect("bound help topic").0 = label;
    }
    for (entity, index, visible) in [
        (view.previous, 14, view.set.previous.is_some()),
        (view.next, 15, view.set.next.is_some()),
    ] {
        texts.get_mut(entity).expect("bound help nav").0 = assets.ui_string(0x2749, index);
        *visibilities.get_mut(entity).expect("bound help nav") = if visible {
            Visibility::Inherited
        } else {
            Visibility::Hidden
        };
    }
    *visibilities
        .get_mut(view.toggle)
        .expect("bound help toggle") = Visibility::Hidden;
}

fn set_text(
    commands: &mut Commands,
    assets: &mut RetailUiAssets,
    entity: Entity,
    text: &str,
    size: i32,
    font_family: i32,
    color: Color,
) {
    let (font, layout, line_height, _) =
        assets.text_style(RetailTextStylePreset::explicit(font_family, 0, size, -2));
    commands
        .entity(entity)
        .insert((Text::new(text), font, layout, line_height, TextColor(color)));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn hidden_help_links_cannot_change_a_topic_or_reset_its_scroll() -> anyhow::Result<()> {
        let mut app = crate::ui::test_support::retail_app(AppState::StrategicMap)?;
        register(&mut app);
        spawn(&mut app.world_mut().commands(), AppState::StrategicMap);
        app.update();
        let mut views = app.world_mut().query::<&MapHelpView>();
        let view = views.single(app.world())?;
        let (topic, toggle, next, scroll) = (view.topics[0], view.toggle, view.next, view.scroll);
        assert_eq!(view.set.group, 3010);

        app.world_mut().trigger(Activate { entity: topic });
        app.update();
        assert_eq!(views.single(app.world())?.topic, Some(0));
        app.world_mut().get_mut::<ScrollPosition>(scroll).unwrap().y = 24.0;
        // A button can still receive keyboard activation after it has been hidden.
        for entity in [topic, next] {
            assert_eq!(
                app.world().get::<Visibility>(entity),
                Some(&Visibility::Hidden)
            );
            app.world_mut().trigger(Activate { entity });
            app.update();
            let view = views.single(app.world())?;
            assert_eq!((view.set.group, view.topic), (3010, Some(0)));
            assert_eq!(app.world().get::<ScrollPosition>(scroll).unwrap().y, 24.0);
        }
        for entity in [toggle, next] {
            app.world_mut().trigger(Activate { entity });
            app.update();
        }
        let view = views.single(app.world())?;
        assert_eq!((view.set.group, view.topic), (3020, None));
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn automatic_help_opens_once_on_entry_and_respects_the_preference() -> anyhow::Result<()> {
        use crate::ui::{insert_game_session_world, test_support};
        use imperialism_core::{Difficulty, GameState};
        let mut app = test_support::retail_app(AppState::StrategicMap)?;
        let mut parts = test_support::beginning_of_game_parts();
        parts.turn.economic_turn = 8;
        parts.turn.turn_cooldown_defer_counter = 0;
        parts.turn.difficulty = Difficulty::Introductory;
        insert_game_session_world(app.world_mut(), GameState::from_parts(parts));
        register(&mut app);
        app.update();
        app.update();
        let world = app.world_mut();
        let mut views = world.query::<&MapHelpView>();
        assert_eq!(views.single(world)?.set.group, 3240);
        assert_eq!(
            world
                .resource::<Briefings>()
                .0
                .automatic(0x07dd, 8)
                .unwrap()
                .group,
            3230
        );

        world
            .resource_mut::<GamePreferences>()
            .restore_settings(default());
        world
            .resource_mut::<NextState<AppState>>()
            .set(AppState::City);
        app.update();
        assert!(views.iter(app.world()).next().is_none());
        app.world_mut()
            .insert_resource(HelpRequest::Latest(AppState::City));
        app.update();
        assert_eq!(views.single(app.world())?.set.group, 3150);
        Ok(())
    }

    #[test]
    fn help_events_select_the_first_link_at_turn_zero() {
        let index = HelpIndex::default();
        for (state, group, count) in [
            (AppState::StrategicMap, 3010, 5),
            (AppState::City, 3030, 5),
            (AppState::Trade, 3050, 5),
            (AppState::Diplomacy, 3070, 5),
            (AppState::TechnologyStore, 3080, 4),
            (AppState::OfferSheet, 3120, 4),
            (AppState::Transport, 3130, 5),
            (AppState::BattleReport, 3170, 3),
            (AppState::LandBattle, 3180, 5),
            (AppState::CouncilOfGovernors, 3190, 5),
            (AppState::DealBook, 3210, 4),
            (AppState::Preferences, 3250, 3),
            (AppState::Newspaper, 3260, 5),
            (AppState::CitySite, 3280, 5),
            (AppState::GameStatus, 3290, 2),
        ] {
            let set = HelpRequest::Latest(state).select(state, &index, 0).unwrap();
            assert_eq!(set.group, group);
            assert_eq!(set.topic_count, count);
            assert_eq!(set.previous, None);
        }
        let trade = index.get(3050).unwrap();
        let next = index.get(trade.next.unwrap()).unwrap();
        assert_eq!(next.topic_count, 4);
        assert_eq!(next.previous, Some(trade.group));
    }

    #[test]
    fn reference_uses_first_saved_record_even_when_seen_and_discards_stale_requests() {
        let mut index = HelpIndex::default();
        let state = AppState::StrategicMap;
        let request = HelpRequest::Reference(state);
        assert_eq!(request.select(state, &index, 0), index.get(3270));
        index.mark_shown(3270, MajorNationId::new(1).nation());
        assert_eq!(request.select(state, &index, 12), index.get(3270));
        assert_eq!(request.select(AppState::City, &index, 12), None);
    }

    #[test]
    fn result_and_tactical_screens_show_the_military_minister() {
        assert_eq!(help_book(AppState::LandBattle, None), 1);
        assert_eq!(help_book(AppState::BattleReport, None), 1);
        assert_eq!(help_book(AppState::Newspaper, None), 0);
        assert_eq!(help_book(AppState::DealBook, None), 0);
        let council = AppState::CouncilOfGovernors;
        assert_eq!(help_book(council, Some(CouncilStage::Vote)), 0);
        assert_eq!(help_book(council, Some(CouncilStage::VictoryDecision)), 0);
        assert_eq!(help_book(council, Some(CouncilStage::Victory)), 1);
        assert_eq!(help_book(council, Some(CouncilStage::Defeat)), 1);
    }
}
