use super::generated;
use super::hover_help::bind_hover_help_texts;
use super::retail::{
    RetailTextAssets, RetailTree, retail_built_text_style, retail_text_color, retail_text_shadow,
};
use super::retail_palette::view_mgr_color;
use super::satellite_preview::SatellitePreview;
use super::session::{GameCatalog, TurnNavigation};
use crate::{AppState, RetailAssetsResource};
use bevy::picking::events::PointerClick;
use bevy::prelude::*;
use bevy::ui::{InteractionDisabled, RelativeCursorPosition};
use bevy::ui_widgets::{Activate, Button};
use imperialism_core::{MajorNationId, MapMgr, create_scenario_game};
use imperialism_formats::{RetailTextStylePreset, ScenarioInfo, fourcc};

// TTextList draws only complete 16-pixel rows in Startup 1503's list.
const ROW_HEIGHT: usize = 16;
const PAGE_SIZE: usize = 110 / ROW_HEIGHT;

#[derive(Component)]
struct ScenarioRow(usize);

#[derive(Component, Default)]
struct ScenarioPage(usize);

#[derive(Component)]
struct ScenarioSetupRoot;

/// The chooser owns the loaded scenarios until its generated root despawns.
#[derive(Component)]
struct ScenarioSetupView {
    scenario_description: Entity,
    nation_description: Entity,
    map: Entity,
    choices: Vec<ScenarioChoice>,
    selected: usize,
    nation: MajorNationId,
    preview: SatellitePreview,
}

struct ScenarioChoice {
    info: ScenarioInfo,
    // Decoded on first selection and moved into the session on Start.
    map: Option<MapMgr>,
}

impl ScenarioChoice {
    fn preview(&mut self, retail: &RetailAssetsResource) -> SatellitePreview {
        let map = self.map.get_or_insert_with(|| {
            retail
                .assets()
                .scenario_map(self.info.scenario)
                .expect("installed scenario map")
        });
        SatellitePreview::compose(|tile| map[tile].owner_nation)
    }
}

pub(crate) struct ScenarioSetupPlugin;

impl Plugin for ScenarioSetupPlugin {
    fn build(&self, app: &mut App) {
        app.add_systems(
            OnEnter(AppState::ScenarioSetup),
            (enter_scenario_setup, bind_scenario_setup).chain(),
        )
        .add_systems(
            Update,
            render_scenario_setup.run_if(any_match_filter::<Changed<ScenarioSetupView>>),
        );
    }
}

fn enter_scenario_setup(mut commands: Commands) {
    let root = commands.spawn_scene(generated::startup_1503()).id();
    commands
        .entity(root)
        .insert((ScenarioSetupRoot, DespawnOnExit(AppState::ScenarioSetup)));
}

fn bind_scenario_setup(
    mut commands: Commands,
    root: Single<Entity, Added<ScenarioSetupRoot>>,
    tree: RetailTree,
    retail: Res<RetailAssetsResource>,
    fonts: RetailTextAssets,
) {
    let root = *root;
    let mut choices = retail
        .assets()
        .single_player_scenarios()
        .expect("installed scenario metadata")
        .into_iter()
        .map(|info| ScenarioChoice { info, map: None })
        .collect::<Vec<_>>();
    let first = choices
        .first_mut()
        .expect("installed single-player scenarios");
    let nation = first.info.preview_nation;
    let mut preview = first.preview(&retail);
    preview.enhance(nation.nation());

    let list = tree.find(root, fourcc!("list"));
    for (index, choice) in choices.iter().enumerate() {
        commands
            .spawn_scene(scenario_row(choice.info.title.clone(), index))
            .insert((
                ChildOf(list),
                ScenarioRow(index),
                super::hover_help::HoverHelpText(retail.ui_string(0x2758, 0x1a)),
                if index < PAGE_SIZE {
                    Visibility::Inherited
                } else {
                    Visibility::Hidden
                },
                BackgroundColor::default(),
            ))
            .observe(
                move |_: On<Activate>,
                      mut view: Single<&mut ScenarioSetupView>,
                      retail: Res<RetailAssetsResource>| {
                    let nation = view.choices[index].info.preview_nation;
                    if index != view.selected {
                        view.preview = view.choices[index].preview(&retail);
                        view.selected = index;
                    } else if nation == view.nation {
                        return;
                    }
                    // Clicking the current row also restores its default nation.
                    view.nation = nation;
                    view.preview.enhance(nation.nation());
                },
            );
    }

    let more = tree.find(root, fourcc!("more"));
    if choices.len() > PAGE_SIZE {
        let (font, layout, height, _) = fonts.text_style(RetailTextStylePreset::built(14, 1));
        commands
            .entity(more)
            .insert((
                Text::new(retail.get_string(0x2758, 0x20)),
                TextColor(retail.palette_color(0x5c)),
                TextShadow {
                    offset: Vec2::new(-1., -1.),
                    color: retail.palette_color(0x28),
                },
                font,
                layout,
                height,
                Button,
                ScenarioPage::default(),
            ))
            .observe(on_more_scenarios);
    }
    bind_hover_help_texts(
        &mut commands,
        root,
        &tree,
        [
            (fourcc!("exit"), retail.ui_string(0x2737, 0x14)),
            (fourcc!("pmap"), retail.ui_string(0x2737, 0x16)),
            (fourcc!("star"), retail.ui_string(0x2758, 0x19)),
            (fourcc!("list"), retail.ui_string(0x2758, 0x1a)),
            (fourcc!("more"), retail.ui_string(0x2758, 0x1c)),
        ],
    );

    let scenario_description = tree.find(root, fourcc!("sdes"));
    let nation_description = tree.find(root, fourcc!("cdes"));
    let map = tree.find(root, fourcc!("pmap"));
    for entity in [scenario_description, nation_description] {
        let (font, layout, height, _) = fonts.text_style(RetailTextStylePreset::built(12, -2));
        commands.entity(entity).insert((
            Text::default(),
            font,
            layout,
            height,
            TextColor(retail.palette_color(0x5c)),
        ));
    }
    commands
        .entity(map)
        .remove::<InteractionDisabled>()
        .observe(on_map_click);
    commands
        .entity(tree.find(root, fourcc!("star")))
        .remove::<InteractionDisabled>()
        .observe(on_start_scenario);
    commands
        .entity(tree.find(root, fourcc!("exit")))
        .observe(on_exit_scenario_setup);
    commands.entity(root).insert(ScenarioSetupView {
        scenario_description,
        nation_description,
        map,
        choices,
        selected: 0,
        nation,
        preview,
    });
}

fn on_more_scenarios(
    _: On<Activate>,
    mut page: Single<&mut ScenarioPage>,
    view: Single<&ScenarioSetupView>,
    mut rows: Query<(&ScenarioRow, &mut Visibility)>,
) {
    page.0 = (page.0 + 1) % view.choices.len().div_ceil(PAGE_SIZE);
    for (row, mut visibility) in &mut rows {
        *visibility = if row.0 / PAGE_SIZE == page.0 {
            Visibility::Inherited
        } else {
            Visibility::Hidden
        };
    }
}

fn scenario_row(title: String, index: usize) -> impl Scene {
    bsn! {
        Node {
            position_type: PositionType::Absolute,
            left: px(0), top: px((index % PAGE_SIZE * ROW_HEIGHT) as i32), width: percent(100), height: px(ROW_HEIGHT as i32),
        }
        Button
        template(move |_context| Ok(Text::new(title.clone())))
        @retail_built_text_style(14, 1)
        @retail_text_color(0x28)
        @retail_text_shadow(0x5c, 1, 1)
    }
}

fn on_map_click(
    click: On<PointerClick>,
    cursors: Query<&RelativeCursorPosition>,
    mut view: Single<&mut ScenarioSetupView>,
) {
    let cursor = cursors
        .get(click.entity)
        .expect("bound scenario map cursor");
    if let Some(position) = cursor.normalized.filter(|_| cursor.cursor_over())
        && let Some(nation) = view.preview.major_nation_at(position)
        && nation != view.nation
        && view.choices[view.selected].info.difficulty_by_nation[nation].is_some()
    {
        view.nation = nation;
        view.preview.enhance(nation.nation());
    }
}

fn render_scenario_setup(
    mut commands: Commands,
    view: Single<&ScenarioSetupView>,
    retail: Res<RetailAssetsResource>,
    mut images: ResMut<Assets<Image>>,
    mut texts: Query<&mut Text>,
    nodes: Query<&ImageNode>,
    mut rows: Query<(&ScenarioRow, &mut BackgroundColor)>,
) {
    for (row, mut background) in &mut rows {
        background.set_if_neq(BackgroundColor(if row.0 == view.selected {
            retail.palette_color(view_mgr_color(5))
        } else {
            Color::NONE
        }));
    }
    let choice = &view.choices[view.selected];
    if choice.map.is_none() {
        return;
    }
    let info = &choice.info;
    for (entity, value) in [
        (view.scenario_description, &info.description),
        (
            view.nation_description,
            &info.nation_descriptions[view.nation],
        ),
    ] {
        let mut text = texts.get_mut(entity).expect("bound scenario description");
        if text.0 != *value {
            text.0.clone_from(value);
        }
    }
    super::retail_raster::draw_map_image(
        &mut commands,
        &mut images,
        view.map,
        nodes.get(view.map).ok(),
        view.preview.to_image(retail.default_dib_palette()),
    );
}

fn on_start_scenario(
    _activate: On<Activate>,
    mut view: Single<&mut ScenarioSetupView>,
    catalog: Res<GameCatalog>,
    retail: Res<RetailAssetsResource>,
    mut navigation: TurnNavigation,
) {
    let index = view.selected;
    let nation = view.nation;
    let choice = &mut view.choices[index];
    let Some(map) = choice.map.take() else {
        return; // A second activation before the state transition.
    };
    let difficulty = choice.info.difficulty_by_nation[nation]
        .expect("scenario chooser only permits available nations");
    let scenario = choice.info.scenario;
    let instructions = retail
        .assets()
        .scenario_script(scenario)
        .expect("installed scenario script");
    let game = create_scenario_game(
        map,
        scenario,
        &instructions,
        nation,
        difficulty,
        super::session::clock_seed(),
    );
    navigation.start_game(game, &catalog);
}

fn on_exit_scenario_setup(_activate: On<Activate>, mut next_state: ResMut<NextState<AppState>>) {
    next_state.set(AppState::MainMenu);
}

#[cfg(test)]
mod tests {
    use super::super::satellite_preview::{OWNER_MAP_HEIGHT, OWNER_MAP_WIDTH};
    use super::*;
    use bevy::camera::NormalizedRenderTarget;
    use bevy::picking::backend::HitData;
    use bevy::picking::events::Pointer;
    use bevy::picking::pointer::{Location, PointerButton, PointerId};
    use std::time::Duration;

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn scenario_controls_update_only_changed_content_and_release_the_chooser() -> anyhow::Result<()>
    {
        let mut app = crate::ui::test_support::retail_app(AppState::ScenarioSetup)?;
        app.add_plugins(ScenarioSetupPlugin);
        app.update();
        let mut views = app.world_mut().query::<(Entity, &ScenarioSetupView)>();
        let (root, view) = views.single(app.world())?;
        let map = view.map;
        let image = app.world().get::<ImageNode>(map).unwrap().image.clone();
        let description = view.scenario_description;
        assert_eq!(
            view.choices
                .iter()
                .filter(|choice| choice.map.is_some())
                .count(),
            1
        );
        let title = view.choices[0].info.title.clone();
        let next = view.choices[1].info.title.clone();
        let last = view.choices.last().unwrap().info.title.clone();
        let text_version = |world: &World| {
            world
                .entity(description)
                .get_ref::<Text>()
                .unwrap()
                .last_changed()
        };
        let pixels = |world: &World| {
            world
                .resource::<Assets<Image>>()
                .get(&image)
                .unwrap()
                .data
                .clone()
        };
        let mut records = app
            .world_mut()
            .query_filtered::<(Entity, &Text), With<Button>>();
        let mut row = |title: &str| {
            records
                .iter(app.world())
                .find(|(_, text)| text.0 == title)
                .unwrap()
                .0
        };
        let first_row = row(&title);
        let next_row = row(&next);
        let last_row = row(&last);
        assert_eq!(
            app.world().get::<Visibility>(last_row),
            Some(&Visibility::Hidden)
        );
        let more = app
            .world_mut()
            .query_filtered::<Entity, With<ScenarioPage>>()
            .single(app.world())?;
        assert_eq!(
            app.world().get::<Text>(more).unwrap().0,
            app.world()
                .resource::<RetailAssetsResource>()
                .get_string(0x2758, 0x20)
        );
        app.world_mut().trigger(Activate { entity: more });
        app.update();
        assert_eq!(
            app.world().get::<Visibility>(first_row),
            Some(&Visibility::Hidden)
        );
        assert_eq!(
            app.world().get::<Visibility>(last_row),
            Some(&Visibility::Inherited)
        );
        assert_eq!(views.single(app.world())?.1.selected, 0);
        app.world_mut().trigger(Activate { entity: last_row });
        app.update();
        let (_, view) = views.single(app.world())?;
        assert_eq!(view.selected + 1, view.choices.len());
        let current = &view.choices[view.selected].info;
        let initial_nation = view.nation;
        let position = (0..OWNER_MAP_HEIGHT)
            .find_map(|y| {
                (0..OWNER_MAP_WIDTH).find_map(|x| {
                    let position = Vec2::new(
                        (x as f32 + 0.5) / OWNER_MAP_WIDTH as f32 - 0.5,
                        (y as f32 + 0.5) / OWNER_MAP_HEIGHT as f32 - 0.5,
                    );
                    let nation = view.preview.major_nation_at(position)?;
                    (nation != initial_nation && current.difficulty_by_nation[nation].is_none())
                        .then_some(position)
                })
            })
            .expect("a nation unavailable in this scenario");
        let before = text_version(app.world());
        let first = pixels(app.world());
        *app.world_mut()
            .get_mut::<RelativeCursorPosition>(map)
            .unwrap() = RelativeCursorPosition {
            cursor_over: true,
            normalized: Some(position),
        };
        let click = || PointerClick {
            entity: map,
            pointer: Pointer::new(
                PointerId::Mouse,
                Location {
                    target: NormalizedRenderTarget::None {
                        width: 324,
                        height: 180,
                    },
                    position: Vec2::ZERO,
                },
            ),
            button: PointerButton::Primary,
            hit: HitData::new(Entity::PLACEHOLDER, 0.0, None, None),
            duration: Duration::ZERO,
            count: 1,
        };
        let version = |world: &World| {
            world
                .entity(root)
                .get_ref::<ScenarioSetupView>()
                .unwrap()
                .last_changed()
        };
        let after = version(app.world());
        app.world_mut().trigger(click());
        app.update();
        assert_eq!(version(app.world()), after);
        assert_eq!(text_version(app.world()), before);

        app.world_mut().trigger(Activate { entity: last_row });
        app.update();
        assert_eq!(version(app.world()), after);
        assert_eq!(views.single(app.world())?.1.nation, initial_nation);
        assert_eq!(pixels(app.world()), first);
        app.world_mut().trigger(Activate { entity: more });
        app.update();
        assert_eq!(
            app.world().get::<Visibility>(first_row),
            Some(&Visibility::Inherited)
        );
        app.world_mut().trigger(Activate { entity: next_row });
        app.update();
        let (_, selected) = views.single(app.world())?;
        assert_eq!(selected.selected, 1);
        assert_eq!(
            app.world().get::<Text>(description).unwrap().0,
            selected.choices[1].info.description
        );
        assert_eq!(app.world().get::<ImageNode>(map).unwrap().image, image);
        let tile_storage = selected.choices[1].map.as_ref().unwrap().tiles.as_ptr();
        let start = app
            .world_mut()
            .query::<(Entity, &crate::ui::retail::RetailTag)>()
            .iter(app.world())
            .find(|(_, tag)| tag.0 == fourcc!("star"))
            .unwrap()
            .0;
        app.world_mut().trigger(Activate { entity: start });
        app.world_mut().trigger(Activate { entity: start });
        app.world_mut().flush();
        let game = &app.world().resource::<crate::ui::GameSession>().game;
        assert_eq!(game.map().tiles.as_ptr(), tile_storage);
        app.update();
        assert!(app.world().get_entity(root).is_err());
        assert!(app.world().get_entity(next_row).is_err());
        Ok(())
    }
}
