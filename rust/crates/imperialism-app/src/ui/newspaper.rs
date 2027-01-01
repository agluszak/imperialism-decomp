//! TNewspaperView displays the active nation's already selected stories.
//! Opening a back issue must not build the page again or consume randomness.

use super::game_shell::bind_report_navigation;
use super::generated;
use super::input::ScreenAction;
use super::retail::{RetailTextAssets, absolute_node};
use super::session::{TurnResponse, player_map};
use crate::AppState;
use crate::media::RetailAudioAssets;
use bevy::prelude::*;
use bevy::ui_widgets::ScrollArea;
use imperialism_formats::{RetailTextStylePreset, SoundId};
use imperialism_model::{
    CityOrders, CountryName, CountryStatus, Credit, DiplomacyState, Holdings, MajorNationId,
    NationEntities, NewsArgument, NewsPage, NewsState, Ocean, PendingWorkState, ProvinceEntities,
    ProvinceName, TradeMarket, TurnState, Workforce,
};
use imperialism_simulation::{
    FightingShips, FightingUnits, TurnAnswer, newspaper_commodity_power, newspaper_military_power,
    pending_land_sales,
};
use std::borrow::Cow;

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
        .insert(DespawnOnExit(AppState::Newspaper));
}

fn bind_newspaper(
    mut commands: Commands,
    scene: Single<(Entity, &generated::Flagview8451), Added<generated::Flagview8451>>,
    assets: RetailTextAssets,
    mut audio: RetailAudioAssets,
    turn_state: Res<TurnState>,
    provinces: Res<ProvinceEntities>,
    province_names: Query<&ProvinceName>,
    ocean: Res<Ocean>,
    market: Res<TradeMarket>,
    diplomacy: Res<DiplomacyState>,
    nations: Res<NationEntities>,
    (names, statuses, holdings, credits): (
        Query<&CountryName>,
        Query<&CountryStatus>,
        Query<&Holdings>,
        Query<&Credit>,
    ),
    (city_orders, workforces): (Query<&CityOrders>, Query<&Workforce>),
    units: FightingUnits,
    navy: FightingShips,
    news: Res<NewsState>,
) {
    let (root, scene) = *scene;
    // TViewMgr::ShowNewspaper plays the page sound for both entry paths.
    audio.play(&mut commands, SoundId::new(0x14b4));

    let turn = turn_state.economic_turn;
    let nation =
        MajorNationId::from_nation(turn_state.active_nation).filter(|&id| nations.contains(id));
    commands
        .entity(scene.date)
        .insert(Text::new(assets.turn_date(turn, ", ")));
    let summary = nation
        .map(|id| {
            seasonal_summary(
                &assets,
                id,
                &turn_state,
                &market,
                &diplomacy,
                &nations,
                &statuses,
                &holdings,
                &credits,
                &city_orders,
                &workforces,
                &units,
                &navy,
            )
        })
        .unwrap_or_default();
    commands.entity(scene.spec).insert(Text::new(summary));
    if let Some(page) = nation.and_then(|id| news.pages[id].as_ref()) {
        populate_stories(
            &mut commands,
            &assets,
            scene.main,
            page,
            &provinces,
            &province_names,
            &ocean,
            &nations,
            &names,
        );
    }

    bind_report_navigation(&mut commands, root, scene.end, scene.quer, close_newspaper);
}

fn seasonal_summary(
    assets: &RetailTextAssets,
    nation: MajorNationId,
    turn: &TurnState,
    market: &TradeMarket,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    holdings: &Query<&Holdings>,
    credits: &Query<&Credit>,
    city_orders: &Query<&CityOrders>,
    workforces: &Query<&Workforce>,
    units: &FightingUnits,
    navy: &FightingShips,
) -> String {
    let season = (turn.economic_turn % 4) as u16;
    let value = match season {
        0 => nations.read(nation, credits).escalation_counter.to_string(),
        1 => match market.price_change() {
            change if change > 0 => format!("+{change}"),
            change => change.to_string(),
        },
        2 => newspaper_commodity_power(
            nation,
            diplomacy,
            nations,
            statuses,
            holdings,
            city_orders,
            workforces,
            units,
            navy,
        )
        .to_string(),
        3 => newspaper_military_power(
            nation,
            diplomacy,
            nations,
            statuses,
            holdings,
            city_orders,
            workforces,
            units,
            navy,
        )
        .to_string(),
        _ => unreachable!("economic turn modulo four is in range"),
    };
    assets.fill_brackets(&assets.get_string(0x275e, season), &[&value])
}

fn populate_stories(
    commands: &mut Commands,
    assets: &RetailTextAssets,
    main: Entity,
    page: &NewsPage,
    provinces: &ProvinceEntities,
    province_names: &Query<&ProvinceName>,
    ocean: &Ocean,
    nations: &NationEntities,
    names: &Query<&CountryName>,
) {
    let newspaper = assets.assets().news_table();
    let conjunction = assets.get_string(0x275e, 4);
    let feature = assets.text_style(RetailTextStylePreset::explicit(2, 0, 14, 1));
    let event = assets.text_style(RetailTextStylePreset::explicit(2, 1, 14, 1));
    let body = assets.text_style(RetailTextStylePreset::explicit(2, 0, 12, -2));
    // TNewspaperView::AddTextView stacks each block at its measured text
    // height plus a four-pixel inset on every side. Headlines are centered.
    for (left, stories) in [24, 226, 428].into_iter().zip(&page.stories) {
        let column = commands
            .spawn((
                Node {
                    overflow: Overflow::scroll_y(),
                    flex_direction: FlexDirection::Column,
                    ..absolute_node(left, 80, 188, 396)
                },
                // Keep the original text sizes and let the reader scroll
                // whenever the three selected stories exceed the paper.
                ScrollArea,
                Pickable::default(),
                ChildOf(main),
            ))
            .id();
        for story in stories.iter().flatten().filter(|story| story.story_id != 0) {
            let tokens = story.arguments.each_ref().map(|arg| {
                story_token(
                    assets,
                    arg,
                    &conjunction,
                    provinces,
                    province_names,
                    ocean,
                    nations,
                    names,
                )
            });
            let args = tokens.each_ref().map(AsRef::as_ref);
            let (headline, article) = newspaper.template(story.template_index);
            let heading = if story.feature { &feature } else { &event };
            for (template, (font, layout, height, _)) in [(headline, heading), (article, &body)] {
                commands.spawn((
                    Node {
                        width: percent(100),
                        padding: UiRect::all(px(4)),
                        flex_shrink: 0.0,
                        ..default()
                    },
                    Text::new(assets.fill_brackets(template, &args)),
                    font.clone(),
                    *layout,
                    *height,
                    TextColor(Color::BLACK),
                    Pickable::IGNORE,
                    ChildOf(column),
                ));
            }
        }
    }
}

fn story_token<'a>(
    assets: &RetailTextAssets,
    argument: &NewsArgument,
    conjunction: &str,
    provinces: &ProvinceEntities,
    province_names: &'a Query<&ProvinceName>,
    ocean: &'a Ocean,
    nation_entities: &NationEntities,
    names: &'a Query<&CountryName>,
) -> Cow<'a, str> {
    match argument {
        NewsArgument::NationMask { nations } => {
            let names = nation_entities
                .ids()
                .filter(|&id| nations[id])
                .map(|id| nation_entities.read(id, names).0.as_str());
            join_names(names, conjunction)
        }
        // Parameter kind 2 is a 23-bit resource list, indexed into STR#10001.
        NewsArgument::ResourceList { resources } => {
            let names = resources
                .iter()
                .map(|resource| assets.get_string(0x2711, resource.retail().into()));
            join_names(names, " and ")
        }
        NewsArgument::Province { province } => {
            Cow::Borrowed(&provinces.read(*province, province_names).0)
        }
        NewsArgument::Zone { ordinal } => {
            let index =
                usize::try_from(*ordinal).expect("newspaper ocean-zone ordinal is nonnegative");
            Cow::Borrowed(&ocean.zones[index].zone().display_name)
        }
        NewsArgument::Empty => Cow::Borrowed(""),
    }
}

fn join_names<'a>(
    names: impl IntoIterator<Item = impl Into<Cow<'a, str>>>,
    conjunction: &str,
) -> Cow<'a, str> {
    let mut names = names.into_iter().map(Into::into).peekable();
    let Some(mut list) = names.next() else {
        return Cow::Borrowed("");
    };
    while let Some(name) = names.next() {
        let text = list.to_mut();
        text.push_str(if names.peek().is_none() {
            conjunction
        } else {
            ", "
        });
        text.push_str(&name);
    }
    list
}

fn close_newspaper(
    _: On<ScreenAction>,
    turn_state: Res<TurnState>,
    pending: Res<PendingWorkState>,
    mut commands: Commands,
    turn: TurnResponse,
    nations: Res<NationEntities>,
    statuses: Query<&CountryStatus>,
) {
    // A back issue opened from the map leaves the turn alone.
    if player_map(&turn_state).is_none() {
        super::turn_messages::queue_land_sales(
            &mut commands,
            pending_land_sales(
                &turn_state,
                nations.get(turn_state.active_nation, &statuses),
                &pending,
            ),
        );
    }
    turn.close_report(TurnAnswer::CloseNewspaper);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::test_support::OPTIONS;
    use crate::ui::{
        self, game_shell::GameNavigation, input::bind_screen_action, session::Briefings,
        test_support,
    };
    use imperialism_model::{
        Difficulty, GameSnapshot, NationTable, NewsStory, PhaseCode, ProvinceId, TurnContinuation,
        TurnReward, TurnState, resume_retail_save_on_strategic_map,
    };
    use imperialism_simulation::StartGame;
    use imperialism_simulation::answer;

    use bevy::ui_widgets::Activate;

    #[test]
    fn story_lists_only_use_the_conjunction_before_the_last_entry() {
        assert_eq!(join_names(std::iter::empty::<&str>(), " and "), "");
        assert_eq!(join_names(["Cotton"], " and "), "Cotton");
        assert_eq!(join_names(["Wool", "Arms"], " and "), "Wool and Arms");
        assert_eq!(join_names(["A", "B", "C"], " + "), "A, B + C");
    }

    #[test]
    fn dismissing_a_back_issue_returns_to_map_without_advancing_the_game() {
        let mut game = test_support::beginning_of_game();
        resume_retail_save_on_strategic_map(&mut game.turn);
        let mut app = App::new();
        app.init_resource::<ButtonInput<KeyCode>>();
        app.add_plugins((MinimalPlugins, bevy::state::app::StatesPlugin))
            .insert_state(AppState::Newspaper)
            .init_resource::<crate::ui::GamePreferences>();
        game.clone().install(app.world_mut());
        let world = app.world_mut();
        let entity = world
            .spawn((Visibility::Inherited, InheritedVisibility::VISIBLE))
            .id();
        bind_screen_action(&mut world.commands(), entity, close_newspaper);
        world.flush();
        world.trigger(Activate { entity });
        world.flush();
        app.update();
        assert_eq!(
            *app.world().resource::<State<AppState>>().get(),
            AppState::StrategicMap
        );
        assert_eq!(GameSnapshot::capture(app.world()), game);
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR pointing at an English GOG installation"]
    fn generated_back_issue_formats_the_saved_rows_without_reselecting_stories()
    -> anyhow::Result<()> {
        let mut parts = test_support::beginning_of_game_parts();
        let nation = parts.turn.active_nation;
        let player = MajorNationId::from_nation(nation).unwrap();
        let province = ProvinceId::new(21);
        parts.provinces[province].name = "Ironbridge".into();
        let mut nations = NationTable::default();
        nations[nation] = true;
        let mut page = NewsPage::default();
        page.stories[1][0] = Some(NewsStory {
            template_index: 0,
            story_id: -25,
            feature: false,
            arguments: [
                NewsArgument::Province { province },
                NewsArgument::NationMask { nations },
                NewsArgument::Empty,
                NewsArgument::Empty,
            ],
        });
        page.stories[1][2] = Some(NewsStory {
            template_index: u16::MAX,
            story_id: 1,
            feature: true,
            arguments: default(),
        });
        parts.news.pages[player] = Some(page);
        let mut game = parts.with_loaded_stacks();
        resume_retail_save_on_strategic_map(&mut game.turn);
        let mut app = test_support::retail_app(AppState::Newspaper)?;
        ui::insert_game_session_world(app.world_mut(), game.clone());
        app.add_plugins(NewspaperPlugin);
        app.update();

        let world = app.world_mut();
        let (column, blocks) = world
            .query_filtered::<(&Node, &Children), With<ScrollArea>>()
            .single(world)?;
        assert_eq!(column.left, px(226));
        assert_eq!(blocks.len(), 4);
        let text = |index: usize| world.get::<Text>(blocks[index]).unwrap().0.as_str();
        assert_eq!(text(0), "Attack on Ironbridge Repulsed");
        assert!(text(1).contains("Ironbridge"));
        assert!(text(1).contains(game.nations.common(nation).unwrap().display_name.0.as_str()));
        assert!(!text(1).contains('['));
        assert_eq!((text(2), text(3)), ("", ""));
        assert_eq!(
            world.get::<TextLayout>(blocks[0]).unwrap().justify,
            Justify::Center
        );
        assert_eq!(
            world.get::<TextLayout>(blocks[1]).unwrap().justify,
            Justify::Left
        );
        let GameNavigation::Report { end: Some(end) } =
            *world.query::<&GameNavigation>().single(world)?
        else {
            panic!("newspaper must route keyboard dismissal through its end button");
        };
        world.entity_mut(end).insert(bevy::ui::InteractionDisabled);
        world.trigger(Activate { entity: end });
        world.flush();
        assert!(matches!(
            world.resource::<NextState<AppState>>(),
            NextState::Unchanged
        ));
        world
            .entity_mut(end)
            .remove::<bevy::ui::InteractionDisabled>();
        world.trigger(Activate { entity: end });
        world.flush();
        assert_eq!(GameSnapshot::capture(world), game);
        app.update();
        assert_eq!(
            *app.world().resource::<State<AppState>>().get(),
            AppState::StrategicMap
        );
        assert_eq!(GameSnapshot::capture(app.world()), game);
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn generated_newspaper_controls_wait_for_every_turn_notice_then_resume_once()
    -> anyhow::Result<()> {
        let mut parts = test_support::beginning_of_game_parts();
        let turn = parts.turn;
        parts.turn = TurnState::new(
            turn.scenario_map,
            4,
            turn.diplomacy_year_term_raw,
            turn.selected_asset_set,
            PhaseCode::RETURN_TO_MAP,
            turn.turn_flow_status_flags,
            turn.phase_state_by_decade,
            Difficulty::Normal,
            turn.active_nation,
        );
        parts.continuation = TurnContinuation::Newspaper { advice: Vec::new() };
        parts.news.rewards = vec![
            TurnReward::ShipyardIronworkingUpgrade,
            TurnReward::RailyardExpansion,
        ];
        let expected = parts.with_loaded_stacks();
        let mut app = test_support::retail_app(AppState::Newspaper)?;
        ui::insert_game_session_world(app.world_mut(), expected.clone());
        ui::map_help::register(&mut app);
        app.add_plugins((NewspaperPlugin, ui::TurnMessagesPlugin));
        app.update();
        let generated::Flagview8451 {
            end, quer: help, ..
        } = test_support::scene(app.world_mut());
        let history = app.world().resource::<Briefings>().0.clone();
        for first in [true, false] {
            let world = app.world_mut();
            let okay = test_support::scene::<generated::Minister9480>(world).okay;
            for entity in [help, end, okay] {
                world.trigger(Activate { entity });
            }
            world.flush();
            if first {
                // The next dialog is queued, but its barrier does not exist until Update.
                for entity in [help, end] {
                    world.trigger(Activate { entity });
                }
            }
            app.update();
            assert_eq!(app.world().resource::<Briefings>().0, history);
            assert_eq!(GameSnapshot::capture(app.world()), expected);
        }
        app.world_mut().trigger(Activate { entity: help });
        app.update();
        assert_ne!(app.world().resource::<Briefings>().0, history);
        let music = app.world().resource::<ui::GamePreferences>().music_volume() != 0;
        let expected = &mut expected.start();
        answer(
            TurnAnswer::CloseNewspaper,
            imperialism_simulation::TurnOptions { music, ..OPTIONS },
            expected,
        )
        .unwrap();
        for entity in [end, end, help] {
            app.world_mut().trigger(Activate { entity });
        }
        app.update();
        assert_eq!(
            *app.world().resource::<State<AppState>>().get(),
            AppState::StrategicMap
        );
        assert_eq!(
            GameSnapshot::capture(app.world()),
            GameSnapshot::capture(expected)
        );
        Ok(())
    }
}
