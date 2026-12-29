//! TStatusPicture draws the active comparison on Linger.rsrc:4300.

use super::game_shell::GameNavigation;
use super::generated;
use super::hover_help::HoverHelpText;
use super::retail::{RetailBaseline, RetailPictureSwap, RetailTree, RetailUiAssets};
use super::retail_palette::major_nation_palette;
use super::session::GameSession;
use crate::{AppState, media::RetailAudioAssets};
use bevy::prelude::*;
use bevy::ui::InteractionDisabled;
use bevy::ui_widgets::Activate;
use imperialism_core::StatusMetric;
use imperialism_formats::{PictureId, RetailTextStylePreset, SoundId, fourcc};

#[derive(Component)]
struct StatusRoot;

#[derive(Component)]
struct Comparison(StatusMetric);

#[derive(Component)]
struct StatusTab(StatusMetric);

pub(super) fn register(app: &mut App) {
    app.add_systems(OnEnter(AppState::GameStatus), (spawn, bind).chain())
        .add_systems(Update, draw_chart.run_if(in_state(AppState::GameStatus)));
}

fn spawn(mut commands: Commands) {
    let root = commands.spawn_scene(generated::linger_4300()).id();
    commands
        .entity(root)
        .insert((StatusRoot, DespawnOnExit(AppState::GameStatus)));
}

fn bind(
    mut commands: Commands,
    root: Single<Entity, Added<StatusRoot>>,
    tree: RetailTree,
    assets: Res<crate::RetailAssetsResource>,
) {
    let view = tree.view(*root);
    let end = view.find(fourcc!("end "));
    commands
        .entity(end)
        .insert(HoverHelpText(assets.ui_string(0x2730, 0xd)))
        .observe(close);
    commands
        .entity(*root)
        .insert(GameNavigation::Report { end: Some(end) });
    commands
        .entity(view.find(fourcc!("quer")))
        .insert(HoverHelpText(assets.ui_string(0x2730, 3)))
        .observe(|_: On<Activate>, mut commands: Commands| {
            super::map_help::spawn(&mut commands, AppState::GameStatus);
        });
    let tags = [
        fourcc!("tab0"),
        fourcc!("tab1"),
        fourcc!("tab2"),
        fourcc!("tab3"),
        fourcc!("tab4"),
        fourcc!("tab5"),
        fourcc!("tab6"),
        fourcc!("tab7"),
        fourcc!("tab8"),
        fourcc!("tab9"),
    ];
    // Each tab's first image is its selected overlay. The unselected icons
    // are already present in the background and must still accept clicks.
    for (index, (tag, metric)) in tags.into_iter().zip(StatusMetric::ALL).enumerate() {
        commands
            .entity(view.find(tag))
            .remove::<(InteractionDisabled, RetailPictureSwap)>()
            .insert((
                StatusTab(metric),
                HoverHelpText(assets.ui_string(0x2757, 9 + index as u16)),
            ))
            .observe(select_tab);
    }
    commands.spawn((
        Comparison(StatusMetric::CouncilProjection),
        Node {
            position_type: PositionType::Absolute,
            width: px(640),
            height: px(480),
            ..default()
        },
        Pickable::IGNORE,
        ChildOf(view.find(fourcc!("main"))),
    ));
}

fn select_tab(
    activate: On<Activate>,
    tabs: Query<&StatusTab>,
    mut comparison: Single<&mut Comparison>,
    mut audio: RetailAudioAssets,
    mut commands: Commands,
) {
    let metric = tabs.get(activate.entity).unwrap().0;
    if comparison.0 != metric {
        comparison.0 = metric;
        audio.play(&mut commands, SoundId::new(0x13f0));
    }
}

fn draw_chart(
    mut commands: Commands,
    charts: Query<(Entity, &Comparison), Changed<Comparison>>,
    mut tabs: Query<(&StatusTab, &HoverHelpText, &mut ImageNode)>,
    session: Res<GameSession>,
    mut assets: RetailUiAssets,
) {
    for (chart, comparison) in &charts {
        commands.entity(chart).despawn_children();
        let foreground = TextColor(assets.palette_color(0x5c));
        for (tab, caption, mut image) in &mut tabs {
            let selected = comparison.0 == tab.0;
            image.color = if selected { Color::WHITE } else { Color::NONE };
            if selected {
                let (font, layout, height, _) =
                    assets.text_style(RetailTextStylePreset::built(14, 1));
                commands.spawn((
                    Node {
                        width: px(640),
                        ..at(0, 46)
                    },
                    Text::new(caption.0.clone()),
                    font,
                    layout,
                    height,
                    foreground,
                    RetailBaseline(60.),
                    Pickable::IGNORE,
                    ChildOf(chart),
                ));
            }
        }
        let game = &session.game;
        let (font, layout, height, _) = assets.text_style(RetailTextStylePreset::built(12, 0));
        for (row, (id, value)) in game.status_chart(comparison.0).into_iter().enumerate() {
            let y = 100 + 55 * row as i32;
            let coat = PictureId::new(4311).offset(i16::from(id.get()));
            commands.spawn((
                Node {
                    width: px(35),
                    height: px(52),
                    ..at(113, y - 20)
                },
                ImageNode::new(assets.picture(coat)),
                Pickable::IGNORE,
                ChildOf(chart),
            ));
            commands.spawn((
                at(154, y - 20),
                Text::new(game.nations().display_name(id.nation()).unwrap_or_default()),
                font.clone(),
                layout,
                height,
                foreground,
                RetailBaseline((y - 8) as f32),
                Pickable::IGNORE,
                ChildOf(chart),
            ));
            let color = assets.palette_color(major_nation_palette(id));
            for (shift, fill) in [(1, Color::BLACK), (0, color)] {
                commands.spawn((
                    Node {
                        width: px(value.max(0)),
                        height: px(12),
                        ..at(151 + shift, y + shift)
                    },
                    BackgroundColor(fill),
                    Pickable::IGNORE,
                    ChildOf(chart),
                ));
            }
        }
    }
}

fn at(x: i32, y: i32) -> Node {
    Node {
        position_type: PositionType::Absolute,
        left: px(x),
        top: px(y),
        ..default()
    }
}

fn close(_: On<Activate>, session: Res<GameSession>, mut next: ResMut<NextState<AppState>>) {
    next.set(
        session
            .optional_report_return()
            .unwrap_or(AppState::StrategicMap),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::{self, retail::RetailTag, test_support};

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn all_tabs_change_the_chart_without_changing_the_turn() -> anyhow::Result<()> {
        let mut app = test_support::retail_app(AppState::GameStatus)?;
        let mut game = test_support::beginning_of_game();
        game.resume_retail_save_on_strategic_map();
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
            assert_eq!(labels.len(), game.status_chart(metric).len() + 1);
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
        let end = app
            .world_mut()
            .query::<(Entity, &RetailTag)>()
            .iter(app.world())
            .find(|(_, tag)| tag.0 == fourcc!("end "))
            .unwrap()
            .0;
        app.world_mut().trigger(Activate { entity: end });
        app.update();
        assert_eq!(
            app.world().resource::<State<AppState>>().get(),
            &AppState::StrategicMap
        );
        assert_eq!(app.world().resource::<GameSession>().game, game);
        Ok(())
    }
}
