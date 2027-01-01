//! TStatusPicture draws the active comparison on Linger.rsrc:4300.

use super::game_shell::bind_report_navigation;
use super::generated;
use super::hover_help::HoverHelpText;
use super::input::{ScreenAction, bind_screen_action};
use super::retail::palette::major_nation_palette;
use super::retail::{RetailBaseline, RetailUiAssets};
use super::widgets::RetailPictureSwap;
use crate::{AppState, media::RetailAudioAssets};
use bevy::prelude::*;
use bevy::ui::InteractionDisabled;
#[cfg(test)]
use bevy::ui_widgets::Activate;
use imperialism_formats::{PictureId, RetailTextStylePreset, SoundId};
use imperialism_model::{
    AidAllocation, CityOrders, CountryName, CountryStatus, DiplomacyState, Holdings,
    MajorNationTable, NationCapacities, NationEntities, Production, TradeLedger, TurnState,
    Workforce,
};
use imperialism_simulation::{FightingShips, FightingUnits, StatusMetric, status_chart};

#[derive(Component)]
struct StatusChart {
    selected: Entity,
    title: Entity,
    rows: MajorNationTable<Option<StatusRow>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct StatusRow {
    root: Entity,
    bars: [Entity; 2],
}

#[derive(Component)]
struct StatusTab(StatusMetric);

pub(super) fn register(app: &mut App) {
    app.add_systems(OnEnter(AppState::GameStatus), (spawn, bind).chain());
}

fn spawn(mut commands: Commands) {
    let root = commands.spawn_scene(generated::linger_4300()).id();
    commands
        .entity(root)
        .insert(DespawnOnExit(AppState::GameStatus));
}

fn bind(
    mut commands: Commands,
    scene: Single<(Entity, &generated::Linger4300), Added<generated::Linger4300>>,
    mut assets: RetailUiAssets,
    diplomacy: Res<DiplomacyState>,
    nations: Res<NationEntities>,
    (names, statuses, holdings, capacities): (
        Query<&CountryName>,
        Query<&CountryStatus>,
        Query<&Holdings>,
        Query<&NationCapacities>,
    ),
    (ledgers, aid, city_orders, production): (
        Query<&TradeLedger>,
        Query<&AidAllocation>,
        Query<&CityOrders>,
        Query<&Production>,
    ),
    workforces: Query<&Workforce>,
    units: FightingUnits,
    navy: FightingShips,
    mut images: Query<&mut ImageNode>,
) {
    let (root, scene) = *scene;
    let end = scene.end;
    commands
        .entity(end)
        .insert(HoverHelpText(assets.ui_string(0x2730, 0xd)));
    let help = scene.quer;
    commands
        .entity(help)
        .insert(HoverHelpText(assets.ui_string(0x2730, 3)));
    bind_report_navigation(&mut commands, root, end, help, close);
    let tags = [
        scene.tab0, scene.tab1, scene.tab2, scene.tab3, scene.tab4, scene.tab5, scene.tab6,
        scene.tab7, scene.tab8, scene.tab9,
    ];
    // Each tab's first image is its selected overlay. The unselected icons
    // are already present in the background and must still accept clicks.
    let main = scene.main;
    let tabs = tags;
    let selected = tabs[0];
    let foreground = TextColor(assets.palette_color(0x5c));
    let (font, layout, height, _) = assets.text_style(RetailTextStylePreset::built(14, 1));
    let title = commands
        .spawn((
            Node {
                width: px(640),
                ..at(0, 46)
            },
            font,
            layout,
            height,
            foreground,
            RetailBaseline(60.),
            Pickable::IGNORE,
            ChildOf(main),
        ))
        .id();
    for (index, (entity, metric)) in tabs.into_iter().zip(StatusMetric::ALL).enumerate() {
        let caption = assets.ui_string(0x2757, 9 + index as u16);
        let mut image = images.get_mut(entity).expect("comparison tab picture");
        if entity == selected {
            image.color = Color::WHITE;
            commands.entity(title).insert(Text::new(caption.clone()));
        } else {
            image.color = Color::NONE;
        }
        commands
            .entity(entity)
            .remove::<(InteractionDisabled, RetailPictureSwap)>()
            .insert((StatusTab(metric), HoverHelpText(caption)));
        bind_screen_action(&mut commands, entity, select_tab);
    }
    let rows = spawn_rows(
        &mut commands,
        &mut assets,
        main,
        foreground,
        &diplomacy,
        &nations,
        &names,
        &statuses,
        &holdings,
        &capacities,
        &ledgers,
        &aid,
        &city_orders,
        &production,
        &workforces,
        &units,
        &navy,
    );
    commands.entity(root).insert(StatusChart {
        selected,
        title,
        rows,
    });
}

fn spawn_rows(
    commands: &mut Commands,
    assets: &mut RetailUiAssets,
    main: Entity,
    foreground: TextColor,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    names: &Query<&CountryName>,
    statuses: &Query<&CountryStatus>,
    holdings: &Query<&Holdings>,
    capacities: &Query<&NationCapacities>,
    ledgers: &Query<&TradeLedger>,
    aid: &Query<&AidAllocation>,
    city_orders: &Query<&CityOrders>,
    production: &Query<&Production>,
    workforces: &Query<&Workforce>,
    units: &FightingUnits,
    navy: &FightingShips,
) -> MajorNationTable<Option<StatusRow>> {
    let mut rows = MajorNationTable::default();
    let (font, layout, height, _) = assets.text_style(RetailTextStylePreset::built(12, 0));
    // The eligible nations are fixed for the lifetime of this report. Each coat,
    // name and pair of bars moves as a single row when the ranking changes.
    for (rank, (id, value)) in status_chart(
        StatusMetric::CouncilProjection,
        diplomacy,
        nations,
        statuses,
        holdings,
        capacities,
        ledgers,
        aid,
        city_orders,
        production,
        workforces,
        units,
        navy,
    )
    .into_iter()
    .enumerate()
    {
        let row = commands
            .spawn((
                Node {
                    width: px(640),
                    height: px(55),
                    ..at(0, row_top(rank))
                },
                Pickable::IGNORE,
                ChildOf(main),
            ))
            .id();
        let coat = PictureId::new(4311).offset(i16::from(id.get()));
        commands.spawn((
            Node {
                width: px(35),
                height: px(52),
                ..at(113, 0)
            },
            ImageNode::new(assets.picture(coat)),
            Pickable::IGNORE,
            ChildOf(row),
        ));
        commands.spawn((
            at(154, 0),
            Text::new(
                nations
                    .get(id.nation(), names)
                    .map(|name| name.0.as_str())
                    .unwrap_or_default(),
            ),
            font.clone(),
            layout,
            height,
            foreground,
            RetailBaseline(12.),
            Pickable::IGNORE,
            ChildOf(row),
        ));
        let color = assets.palette_color(major_nation_palette(id));
        let bars = [(1, Color::BLACK), (0, color)].map(|(shift, fill)| {
            commands
                .spawn((
                    Node {
                        width: px(value.max(0)),
                        height: px(12),
                        ..at(151 + shift, 20 + shift)
                    },
                    BackgroundColor(fill),
                    Pickable::IGNORE,
                    ChildOf(row),
                ))
                .id()
        });
        rows[id] = Some(StatusRow { root: row, bars });
    }
    rows
}

fn row_top(rank: usize) -> i32 {
    80 + 55 * rank as i32
}

fn select_tab(
    activate: On<ScreenAction>,
    tabs: Query<(&StatusTab, &HoverHelpText)>,
    mut chart: Single<&mut StatusChart>,
    mut images: Query<&mut ImageNode>,
    mut texts: Query<&mut Text>,
    mut nodes: Query<&mut Node>,
    diplomacy: Res<DiplomacyState>,
    nations: Res<NationEntities>,
    (statuses, holdings, capacities, ledgers): (
        Query<&CountryStatus>,
        Query<&Holdings>,
        Query<&NationCapacities>,
        Query<&TradeLedger>,
    ),
    (aid, city_orders, production, workforces): (
        Query<&AidAllocation>,
        Query<&CityOrders>,
        Query<&Production>,
        Query<&Workforce>,
    ),
    units: FightingUnits,
    navy: FightingShips,
    mut audio: RetailAudioAssets,
    mut commands: Commands,
) {
    if chart.selected == activate.entity {
        return;
    }
    let (tab, caption) = tabs.get(activate.entity).expect("bound comparison tab");
    images.get_mut(chart.selected).unwrap().color = Color::NONE;
    chart.selected = activate.entity;
    images.get_mut(chart.selected).unwrap().color = Color::WHITE;
    texts.get_mut(chart.title).unwrap().0.clone_from(&caption.0);
    for (rank, (id, value)) in status_chart(
        tab.0,
        &diplomacy,
        &nations,
        &statuses,
        &holdings,
        &capacities,
        &ledgers,
        &aid,
        &city_orders,
        &production,
        &workforces,
        &units,
        &navy,
    )
    .into_iter()
    .enumerate()
    {
        let row = chart.rows[id].as_ref().expect("eligible nation has a row");
        let mut node = nodes.get_mut(row.root).unwrap();
        let top = px(row_top(rank));
        if node.top != top {
            node.top = top;
        }
        let width = px(value.max(0));
        for bar in row.bars {
            let mut node = nodes.get_mut(bar).unwrap();
            if node.width != width {
                node.width = width;
            }
        }
    }
    audio.play(&mut commands, SoundId::new(0x13f0));
}

fn at(x: i32, y: i32) -> Node {
    Node {
        position_type: PositionType::Absolute,
        left: px(x),
        top: px(y),
        ..default()
    }
}

fn close(_: On<ScreenAction>, turn: Res<TurnState>, mut next: ResMut<NextState<AppState>>) {
    next.set(super::session::player_map(&turn).unwrap_or(AppState::StrategicMap));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::{self, test_support};
    use imperialism_model::{GameSnapshot, resume_retail_save_on_strategic_map};
    use imperialism_simulation::StartGame;
    use imperialism_simulation::WorldAccess;

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn all_tabs_change_the_chart_without_changing_the_turn() -> anyhow::Result<()> {
        let mut app = test_support::retail_app(AppState::GameStatus)?;
        let mut game = test_support::beginning_of_game();
        resume_retail_save_on_strategic_map(&mut game.turn);
        ui::insert_game_session_world(app.world_mut(), game.clone());
        register(&mut app);
        app.update();
        let tabs = app
            .world_mut()
            .query::<(Entity, &StatusTab)>()
            .iter(app.world())
            .map(|(entity, tab)| (entity, tab.0))
            .collect::<Vec<_>>();
        assert_eq!(tabs.len(), StatusMetric::ALL.len());
        let mut charts = app.world_mut().query::<&StatusChart>();
        let rows = charts.single(app.world())?.rows;
        let selected = charts.single(app.world())?.selected;
        let other = tabs
            .iter()
            .find(|(entity, _)| *entity != selected)
            .unwrap()
            .0;
        let cover = app.world_mut().spawn(ui::window::ModalWindow).id();
        app.world_mut().trigger(Activate { entity: other });
        app.update();
        assert_eq!(charts.single(app.world())?.selected, selected);
        app.world_mut().despawn(cover);
        let game = &mut game.start();
        for &(entity, metric) in &tabs {
            assert!(app.world().get::<InteractionDisabled>(entity).is_none());
            app.world_mut().trigger(Activate { entity });
            app.update();
            let caption = app.world().get::<HoverHelpText>(entity).unwrap().0.clone();
            let mut labels = app
                .world_mut()
                .query_filtered::<&Text, With<RetailBaseline>>();
            let labels = labels.iter(app.world()).collect::<Vec<_>>();
            assert!(labels.iter().any(|label| label.0 == caption));
            let ranked = game.access(
                |diplomacy: Res<DiplomacyState>,
                 nations: Res<NationEntities>,
                 statuses: Query<&CountryStatus>,
                 holdings: Query<&Holdings>,
                 capacities: Query<&NationCapacities>,
                 ledgers: Query<&TradeLedger>,
                 aid: Query<&AidAllocation>,
                 city_orders: Query<&CityOrders>,
                 production: Query<&Production>,
                 workforces: Query<&Workforce>,
                 units: FightingUnits,
                 navy: FightingShips| {
                    status_chart(
                        metric,
                        &diplomacy,
                        &nations,
                        &statuses,
                        &holdings,
                        &capacities,
                        &ledgers,
                        &aid,
                        &city_orders,
                        &production,
                        &workforces,
                        &units,
                        &navy,
                    )
                },
            );
            assert_eq!(labels.len(), ranked.len() + 1);
            assert_eq!(charts.single(app.world())?.rows, rows);
            for (rank, (id, value)) in ranked.into_iter().enumerate() {
                let row = rows[id].unwrap();
                assert_eq!(
                    app.world().get::<Node>(row.root).unwrap().top,
                    px(80 + 55 * rank as i32)
                );
                for bar in row.bars {
                    assert_eq!(
                        app.world().get::<Node>(bar).unwrap().width,
                        px(value.max(0))
                    );
                }
            }
            for &(id, other) in &tabs {
                let image = app.world().get::<ImageNode>(id).unwrap();
                assert_eq!(
                    image.color,
                    if other == metric {
                        Color::WHITE
                    } else {
                        Color::NONE
                    }
                );
            }
        }
        let end = test_support::scene::<generated::Linger4300>(app.world_mut()).end;
        app.world_mut().trigger(Activate { entity: end });
        app.update();
        assert_eq!(
            app.world().resource::<State<AppState>>().get(),
            &AppState::StrategicMap
        );
        assert_eq!(
            GameSnapshot::capture(app.world()),
            GameSnapshot::capture(game)
        );
        Ok(())
    }
}
