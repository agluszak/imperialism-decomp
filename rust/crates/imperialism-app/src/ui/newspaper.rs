//! TNewspaperView displays the active nation's already selected stories.
//! Opening a back issue must not build the page again or consume randomness.

use super::fill_brackets;
use super::game_shell::GameNavigation;
use super::generated;
use super::retail::{RetailTextAssets, RetailTree};
use super::session::{GameSession, TurnNavigation};
use crate::AppState;
use crate::media::RetailAudioAssets;
use bevy::prelude::*;
use bevy::ui_widgets::{Activate, ScrollArea};
use imperialism_core::{GameState, MajorNationId, NewsArgument, NewsPage};
use imperialism_formats::{RetailTextStylePreset, SoundId, fourcc};

#[derive(Component)]
struct NewspaperRoot;

pub(crate) struct NewspaperPlugin;

impl Plugin for NewspaperPlugin {
    fn build(&self, app: &mut App) {
        app.add_systems(
            OnEnter(AppState::Newspaper),
            (spawn_newspaper, bind_newspaper).chain(),
        );
    }
}

fn spawn_newspaper(mut commands: Commands) {
    let root = commands.spawn_scene(generated::flagview_8451()).id();
    commands
        .entity(root)
        .insert((NewspaperRoot, DespawnOnExit(AppState::Newspaper)));
}

fn bind_newspaper(
    mut commands: Commands,
    root: Single<Entity, Added<NewspaperRoot>>,
    tree: RetailTree,
    assets: RetailTextAssets,
    mut audio: RetailAudioAssets,
    session: Res<GameSession>,
) {
    // TViewMgr::ShowNewspaper plays the page sound for both entry paths.
    audio.play(&mut commands, SoundId::new(0x14b4));
    let view = tree.view(*root);
    let game = &session.game;
    let turn = game.turn().economic_turn;
    let nation = MajorNationId::from_nation(game.turn().active_nation)
        .filter(|&id| game.nations().major_is_present(id));
    commands
        .entity(view.find(fourcc!("date")))
        .insert(Text::new(assets.turn_date(turn, ", ")));
    let summary = nation
        .map(|id| seasonal_summary(&assets, game, id))
        .unwrap_or_default();
    commands
        .entity(view.find(fourcc!("spec")))
        .insert(Text::new(summary));
    if let Some(page) = nation.and_then(|id| game.news().pages[id].as_ref()) {
        populate_stories(
            &mut commands,
            &assets,
            view.find(fourcc!("main")),
            game,
            page,
        );
    }

    let end = view.find(fourcc!("end "));
    commands.entity(end).observe(on_newspaper_activate);
    commands
        .entity(*root)
        .insert(GameNavigation::Report { end: Some(end) });
    commands.entity(view.find(fourcc!("quer"))).observe(
        |_: On<Activate>, mut commands: Commands| {
            super::map_help::spawn(&mut commands, AppState::Newspaper);
        },
    );
}

fn seasonal_summary(assets: &RetailTextAssets, game: &GameState, nation: MajorNationId) -> String {
    let season = (game.turn().economic_turn % 4) as u16;
    let value = match season {
        0 => game
            .nations()
            .major(nation)
            .economy
            .escalation_counter
            .to_string(),
        1 => match game.market().price_change() {
            change if change > 0 => format!("+{change}"),
            change => change.to_string(),
        },
        2 => game.newspaper_commodity_power(nation).to_string(),
        3 => game.newspaper_military_power(nation).to_string(),
        _ => unreachable!("economic turn modulo four is in range"),
    };
    fill_brackets(&assets.get_string(0x275e, season), &[&value])
}

fn populate_stories(
    commands: &mut Commands,
    assets: &RetailTextAssets,
    main: Entity,
    game: &GameState,
    page: &NewsPage,
) {
    let newspaper = assets.assets().news_table();
    // TNewspaperView::AddTextView stacks each block at its measured text
    // height plus a four-pixel inset on every side. Headlines are centered.
    for (left, stories) in [24, 226, 428].into_iter().zip(&page.stories) {
        let column = commands
            .spawn((
                Node {
                    position_type: PositionType::Absolute,
                    left: px(left),
                    top: px(80),
                    width: px(188),
                    height: px(396),
                    overflow: Overflow::scroll_y(),
                    flex_direction: FlexDirection::Column,
                    ..default()
                },
                // Keep the original text sizes and let the reader scroll
                // whenever the three selected stories exceed the paper.
                ScrollArea,
                Pickable::default(),
                ChildOf(main),
            ))
            .id();
        for story in stories.iter().flatten().filter(|story| story.story_id != 0) {
            let tokens = story
                .arguments
                .each_ref()
                .map(|arg| story_token(assets, game, arg));
            let args = tokens.each_ref().map(String::as_str);
            // The original uses a plain headline for features and bold for events.
            let heading = RetailTextStylePreset::explicit(2, i32::from(!story.feature), 14, 1);
            let body = RetailTextStylePreset::explicit(2, 0, 12, -2);
            for (template, style) in [
                (newspaper.headline(story.template_index), heading),
                (newspaper.body(story.template_index), body),
            ] {
                let (font, layout, height, _) = assets.text_style(style);
                commands.spawn((
                    Node {
                        width: percent(100),
                        padding: UiRect::all(px(4)),
                        flex_shrink: 0.0,
                        ..default()
                    },
                    Text::new(fill_brackets(template, &args)),
                    font,
                    layout,
                    height,
                    TextColor(Color::BLACK),
                    Pickable::IGNORE,
                    ChildOf(column),
                ));
            }
        }
    }
}

fn story_token(assets: &RetailTextAssets, game: &GameState, argument: &NewsArgument) -> String {
    match argument {
        NewsArgument::NationMask { nations } => {
            let names: Vec<_> = game
                .nations()
                .common_states()
                .filter(|(id, _)| nations[*id])
                .map(|(_, nation)| nation.display_name.as_str())
                .collect();
            join_names(&names, &assets.get_string(0x275e, 4))
        }
        // Parameter kind 2 is a 23-bit resource list, indexed into STR#10001.
        NewsArgument::ResourceList { resources } => {
            let names: Vec<_> = resources
                .iter()
                .map(|resource| assets.get_string(0x2711, resource.retail().into()))
                .collect();
            join_names(&names, " and ")
        }
        NewsArgument::Province { province } => game.map().provinces[*province].name.clone(),
        NewsArgument::Zone { ordinal } => game.ocean().zones
            [usize::try_from(*ordinal).expect("newspaper ocean-zone ordinal is nonnegative")]
        .zone()
        .display_name
        .clone(),
        NewsArgument::Empty => String::new(),
    }
}

fn join_names<S: AsRef<str>>(names: &[S], conjunction: &str) -> String {
    let mut list = String::new();
    for (index, name) in names.iter().enumerate() {
        if index != 0 {
            list.push_str(if index == names.len() - 1 {
                conjunction
            } else {
                ", "
            });
        }
        list.push_str(name.as_ref());
    }
    list
}

fn on_newspaper_activate(
    _activate: On<Activate>,
    mut commands: Commands,
    mut session: ResMut<GameSession>,
    mut navigation: TurnNavigation,
) {
    if navigation.is_leaving_screen() {
        return;
    }
    // The optional newspaper returns directly to ShowMap, even when opened
    // from Game Status. Only the original issue runs the turn-start phase.
    if let Some(destination) = session.optional_report_return() {
        navigation.next.set(destination);
        return;
    }
    super::turn_messages::queue_land_sales(&mut commands, session.game.pending_land_sales());
    let stop = session
        .game
        .close_newspaper(navigation.preferences.music_volume() != 0);
    navigation.apply(&mut session.game, stop);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::test_support;

    #[test]
    fn story_lists_only_use_the_conjunction_before_the_last_entry() {
        assert_eq!(join_names::<&str>(&[], " and "), "");
        assert_eq!(join_names(&["Cotton"], " and "), "Cotton");
        assert_eq!(join_names(&["Wool", "Arms"], " and "), "Wool and Arms");
        assert_eq!(join_names(&["A", "B", "C"], " + "), "A, B + C");
    }

    #[test]
    fn dismissing_a_back_issue_returns_to_map_without_advancing_the_game() {
        let mut game = test_support::beginning_of_game();
        game.resume_retail_save_on_strategic_map();
        let mut app = App::new();
        app.add_plugins((MinimalPlugins, bevy::state::app::StatesPlugin))
            .insert_state(AppState::Newspaper)
            .init_resource::<crate::ui::GamePreferences>()
            .insert_resource(GameSession::new(game.clone()));
        let entity = app
            .world_mut()
            .spawn_empty()
            .observe(on_newspaper_activate)
            .id();
        app.world_mut().trigger(Activate { entity });
        app.update();
        assert_eq!(
            *app.world().resource::<State<AppState>>().get(),
            AppState::StrategicMap
        );
        assert_eq!(app.world().resource::<GameSession>().game, game);
    }
}
