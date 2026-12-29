use super::building_layout_generated::{CITY_BUILDING_ACTIONS, CITY_BUILDINGS};
use super::generated;
use super::*;
use crate::ui::retail::PlacardParts;
use crate::ui::retail::apply_index_transparency;
use crate::ui::retail_raster::IndexedRasterExt;

pub(crate) struct CityBuildingVisual {
    pub(crate) slot: CityFacilitySlot,
    pub(crate) origin: [i32; 2],
}

pub(crate) struct CityBuildingActionVisual {
    pub(crate) slot: CityFacilitySlot,
    pub(crate) level: u8,
    pub(crate) picture_id: PictureId,
    pub(crate) frame_count: u8,
    pub(crate) origin: [i32; 2],
    pub(crate) frame_size: [i32; 2],
}

pub(in crate::ui::city) struct CityBuildingHitRegion {
    pub(in crate::ui::city) origin: IVec2,
    pub(in crate::ui::city) slot: CityFacilitySlot,
    pub(in crate::ui::city) mask: CityBuildingHitMask,
}

#[derive(Component)]
pub(in crate::ui::city) struct CityCanvas {
    pub(in crate::ui::city) buildings: Vec<CityBuildingHitRegion>,
}

impl CityCanvas {
    pub(super) fn building_at(&self, cursor: &RelativeCursorPosition) -> Option<CityFacilitySlot> {
        let normalized = cursor.normalized.filter(|_| cursor.cursor_over())?;
        let point = IVec2::new(
            ((normalized.x + 0.5) * CITY_WIDTH).floor() as i32,
            ((normalized.y + 0.5) * CITY_HEIGHT).floor() as i32,
        );
        self.buildings
            .iter()
            .rev()
            .find(|building| building.mask.contains(point - building.origin))
            .map(|building| building.slot)
    }
}

#[derive(Clone, Copy)]
struct PlacardView {
    root: Entity,
    text: Entity,
}

#[derive(Component)]
pub(in crate::ui::city) struct CitySceneRoot;

#[derive(Clone, Copy)]
struct CitySummaryUi {
    labor: [PlacardView; 3],
    population: PlacardView,
    power: PlacardView,
    needs: [(ResourceKind, PlacardView); 6],
}

#[derive(Component)]
pub(in crate::ui::city) struct CityScreenView {
    summary: CitySummaryUi,
    hover_title: Entity,
}

#[derive(Component)]
pub(in crate::ui::city) struct CityBuildingSprite {
    slot: CityFacilitySlot,
    picture: Option<PictureId>,
}

#[derive(Component)]
pub(in crate::ui::city) struct CityBuildingActionAnimation {
    pub(in crate::ui::city) slot: CityFacilitySlot,
    pub(in crate::ui::city) frame_count: u8,
    pub(in crate::ui::city) frame_size: [i32; 2],
    pub(in crate::ui::city) frame: u8,
    pub(in crate::ui::city) timer: Timer,
}

pub(in crate::ui::city) const CITY_WIDTH: f32 = 640.0;
pub(in crate::ui::city) const CITY_HEIGHT: f32 = 480.0;

pub(in crate::ui::city) struct CityBuildingHitMask {
    pub(in crate::ui::city) width: i32,
    pub(in crate::ui::city) height: i32,
    pub(in crate::ui::city) polygon: Vec<IVec2>,
}

impl CityBuildingHitMask {
    pub(in crate::ui::city) fn from_indexed_picture(image: &IndexedPicture) -> Option<Self> {
        let width = image.width as usize;
        let height = image.height as usize;
        if width == 0 || height == 0 || image.pixels.len() != width * height {
            return None;
        }
        let transparent = image.pixels[(height - 1) * width];

        let mut edges = Vec::new();
        for y in (0..height).rev().step_by(2) {
            let row = &image.pixels[y * width..(y + 1) * width];
            let left = row.iter().position(|&pixel| pixel != transparent);
            let right = row.iter().rposition(|&pixel| pixel != transparent);
            if let (Some(left), Some(right)) = (left, right) {
                edges.push((y as i32, left as i32, right as i32));
            }
        }
        if edges.is_empty() {
            return None;
        }
        let mut polygon = Vec::with_capacity(edges.len() * 2);
        polygon.extend(edges.iter().map(|&(y, left, _)| IVec2::new(left, y)));
        polygon.extend(
            edges
                .iter()
                .rev()
                .map(|&(y, _, right)| IVec2::new(right, y)),
        );
        Some(Self {
            width: width as i32,
            height: height as i32,
            polygon,
        })
    }

    pub(in crate::ui::city) fn contains(&self, point: IVec2) -> bool {
        if point.x < 0 || point.y < 0 || point.x >= self.width || point.y >= self.height {
            return false;
        }
        let mut winding = 0_i32;
        let mut previous = self.polygon[self.polygon.len() - 1];
        for &current in &self.polygon {
            let side = i64::from(current.x - previous.x) * i64::from(point.y - previous.y)
                - i64::from(point.x - previous.x) * i64::from(current.y - previous.y);
            if previous.y <= point.y {
                if current.y > point.y && side > 0 {
                    winding += 1;
                }
            } else if current.y <= point.y && side < 0 {
                winding -= 1;
            }
            previous = current;
        }
        winding != 0
    }
}

fn city_oil_industry_unlocked_for(slot: CityFacilitySlot, oil_drilling: bool) -> bool {
    !matches!(
        slot,
        CityFacilitySlot::OilRefinery | CityFacilitySlot::PowerPlant
    ) || oil_drilling
}

fn city_oil_industry_unlocked(
    state: &GameState,
    nation: MajorNationId,
    slot: CityFacilitySlot,
) -> bool {
    city_oil_industry_unlocked_for(
        slot,
        state
            .technology()
            .researched(nation, Technology::OilDrilling),
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::ui::city) enum CityBuildingClick {
    Construction,
    Production,
}

fn city_building_click_action(
    slot: CityFacilitySlot,
    building_type: i16,
    oil_drilling: bool,
) -> Option<CityBuildingClick> {
    if slot.is_capacity_center() && building_type == 0 {
        return city_oil_industry_unlocked_for(slot, oil_drilling)
            .then_some(CityBuildingClick::Construction);
    }
    Some(CityBuildingClick::Production)
}

pub(in crate::ui::city) fn city_building_click(
    state: &GameState,
    nation: MajorNationId,
    slot: CityFacilitySlot,
) -> Option<CityBuildingClick> {
    let major = state.nations().major(nation);
    city_building_click_action(
        slot,
        major
            .city
            .building_type(slot, &major.economy, major.common.owned_region_count()),
        state
            .technology()
            .researched(nation, Technology::OilDrilling),
    )
}

pub(in crate::ui::city) fn city_building_level(
    state: &GameState,
    nation: MajorNationId,
    slot: CityFacilitySlot,
) -> i16 {
    let major = state.nations().major(nation);
    major.city.next_building_type(
        slot,
        &major.economy,
        major.common.owned_region_count(),
        state
            .technology()
            .researched(nation, Technology::AdvancedIronWorking),
    )
}

pub(in crate::ui::city) fn city_is_expanding(city: &CityState, slot: CityFacilitySlot) -> bool {
    ExpandableFacility::try_from_slot(slot)
        .is_some_and(|facility| city.orders.expansions[facility].progress.quantity > 0)
}

pub(in crate::ui::city) fn city_building_picture(
    city: &CityState,
    slot: CityFacilitySlot,
    level: i16,
) -> Option<PictureId> {
    let expanding = city_is_expanding(city, slot);
    let should_draw = level >= 1
        || (ExpandableFacility::try_from_slot(slot).is_some() && expanding)
        || (slot == CityFacilitySlot::PowerPlant && city.power_plant_upgrade_queued);
    if !should_draw {
        return None;
    }
    if slot == CityFacilitySlot::PowerPlant {
        return Some(if city.power_plant_upgrade_queued {
            PictureId::new(7011)
        } else {
            PictureId::new(7027)
        });
    }
    Some(slot.city_view_picture(level, expanding))
}

pub(in crate::ui::city) fn enter_city_screen(mut commands: Commands) {
    let root = commands.spawn_scene(generated::citymain_2011()).id();
    commands
        .entity(root)
        .insert((CitySceneRoot, DespawnOnExit(AppState::City)));
}

pub(in crate::ui::city) fn bind_city_screen(
    mut commands: Commands,
    root: Single<Entity, Added<CitySceneRoot>>,
    tree: RetailTree,
    placard_parts: Query<&PlacardParts>,
    mut assets: RetailUiAssets,
    session: Res<GameSession>,
) {
    bind_native_game_screen_nav(
        &mut commands,
        *root,
        &tree,
        fourcc!("topB"),
        Some(fourcc!("tool")),
        true,
        AppState::City,
    );

    let nation = session.active_major_nation();
    bind_game_status_display(&mut commands, &assets, *root, &tree);
    // `TCityProductionView::Draw` composites the 640x480 backdrop before facility blits.
    let main = tree.find(*root, fourcc!("main"));
    commands.spawn((
        Node {
            position_type: PositionType::Absolute,
            left: Val::Px(0.0),
            top: Val::Px(0.0),
            width: Val::Px(640.0),
            height: Val::Px(480.0),
            ..default()
        },
        ImageNode::new(assets.picture(PictureId::new(6000))),
        Pickable::IGNORE,
        ZIndex(-1),
        ChildOf(main),
    ));
    let summary = bind_city_summary_values(*root, &tree, &placard_parts);
    let hover_title = tree.find(*root, fourcc!("curs"));
    spawn_city_buildings(
        &mut commands,
        *root,
        &tree,
        CITY_BUILDINGS,
        CITY_BUILDING_ACTIONS,
        &session.game,
        nation,
        &mut assets,
    );
    commands.entity(*root).insert(CityScreenView {
        summary,
        hover_title,
    });
}

fn bind_city_summary_values(
    root: Entity,
    tree: &RetailTree,
    placard_parts: &Query<&PlacardParts>,
) -> CitySummaryUi {
    let placard = |tag: FourCc| {
        let root = tree.find(root, tag);
        PlacardView {
            root,
            text: placard_parts.get(root).expect("placard parts").text,
        }
    };
    CitySummaryUi {
        labor: [
            placard(fourcc!("untr")),
            placard(fourcc!("trai")),
            placard(fourcc!("prof")),
        ],
        population: placard(fourcc!("labP")),
        power: placard(fourcc!("powe")),
        needs: [
            (ResourceKind::Grain, placard(fourcc!("grai"))),
            (ResourceKind::Fruit, placard(fourcc!("prod"))),
            (ResourceKind::Livestock, placard(fourcc!("meat"))),
            (ResourceKind::Hardware, placard(fourcc!("hard"))),
            (ResourceKind::Clothing, placard(fourcc!("clot"))),
            (ResourceKind::Furniture, placard(fourcc!("furn"))),
        ],
    }
}

pub(in crate::ui::city) fn spawn_city_buildings(
    commands: &mut Commands,
    root: Entity,
    tree: &RetailTree,
    visuals: &[CityBuildingVisual],
    actions: &[CityBuildingActionVisual],
    state: &GameState,
    nation: MajorNationId,
    assets: &mut RetailUiAssets,
) {
    let main = tree.find(root, fourcc!("main"));
    let mut hit_regions = Vec::new();
    for (draw_order, visual) in visuals.iter().enumerate() {
        let level = city_building_level(state, nation, visual.slot);
        let mask_picture = visual.slot.city_hit_mask_picture(level);
        let indexed = assets.indexed_picture(mask_picture);
        let Some(mask) = CityBuildingHitMask::from_indexed_picture(&indexed) else {
            warn!("city building mask {mask_picture} has no usable silhouette");
            continue;
        };
        commands.spawn((
            Node {
                position_type: PositionType::Absolute,
                left: Val::Px(visual.origin[0] as f32),
                top: Val::Px(visual.origin[1] as f32),
                width: Val::Px(mask.width as f32),
                height: Val::Px(mask.height as f32),
                ..default()
            },
            ImageNode::default(),
            Visibility::Hidden,
            ZIndex(draw_order as i32),
            Pickable::IGNORE,
            ChildOf(main),
            CityBuildingSprite {
                slot: visual.slot,
                picture: None,
            },
            Name::new(format!("city-building:{:?}", visual.slot)),
        ));
        hit_regions.push(CityBuildingHitRegion {
            origin: IVec2::from_array(visual.origin),
            slot: visual.slot,
            mask,
        });
    }
    commands
        .entity(main)
        .insert((
            CityCanvas {
                buildings: hit_regions,
            },
            RelativeCursorPosition::default(),
        ))
        .observe(on_city_canvas_click);
    spawn_city_building_actions(commands, main, actions, state, nation, assets);
}

pub(in crate::ui::city) fn apply_city_action_transparency(
    image: &mut Image,
    indexed: &IndexedPicture,
    frame_size: [i32; 2],
    frame_count: u8,
    occlusions: &[[i32; 4]],
) {
    let mut mask = indexed.clone();
    for &[left, top, right, bottom] in occlusions {
        for frame in 0..i32::from(frame_count) {
            let frame_x = frame * frame_size[0];
            mask.fill_rect(
                IRect::new(left + frame_x, top, right + frame_x, bottom),
                0x10,
            );
        }
    }
    apply_index_transparency(image, &mask, 0x10);
}

pub(in crate::ui::city) fn city_building_action_enabled(
    city: &CityState,
    slot: CityFacilitySlot,
) -> bool {
    if slot == CityFacilitySlot::PowerPlant {
        !city.power_plant_upgrade_queued && city.orders.power_plant.progress.quantity > 0
    } else {
        assert!(
            ExpandableFacility::try_from_slot(slot).is_some(),
            "generated city action belongs to a supported retail building"
        );
        !city_is_expanding(city, slot) && city.production_accum[slot] < city.production_orders[slot]
    }
}

pub(in crate::ui::city) fn spawn_city_building_actions(
    commands: &mut Commands,
    main: Entity,
    actions: &[CityBuildingActionVisual],
    state: &GameState,
    nation: MajorNationId,
    assets: &mut RetailUiAssets,
) {
    let active_actions: Vec<_> = actions
        .iter()
        .filter(|action| city_building_level(state, nation, action.slot) == i16::from(action.level))
        .collect();
    for (draw_order, action) in active_actions.iter().enumerate() {
        let indexed = assets.indexed_picture(action.picture_id);
        let strip_width = u32::try_from(action.frame_size[0] * i32::from(action.frame_count))
            .expect("generated city action strip has a positive width");
        let frame_height = u32::try_from(action.frame_size[1])
            .expect("generated city action strip has a positive height");
        if indexed.width < strip_width || indexed.height < frame_height {
            warn!(
                "city action strip {} is smaller than its recovered frame table",
                action.picture_id
            );
            continue;
        }
        let mut occlusions = Vec::new();
        let action_right = action.origin[0] + action.frame_size[0];
        let action_bottom = action.origin[1] + action.frame_size[1];
        for later in &active_actions[draw_order + 1..] {
            let left = action.origin[0].max(later.origin[0]);
            let top = action.origin[1].max(later.origin[1]);
            let right = action_right.min(later.origin[0] + later.frame_size[0]);
            let bottom = action_bottom.min(later.origin[1] + later.frame_size[1]);
            if left < right && top < bottom {
                occlusions.push([
                    left - action.origin[0],
                    top - action.origin[1],
                    right - action.origin[0],
                    bottom - action.origin[1],
                ]);
            }
        }
        let handle = assets.transformed_picture(action.picture_id, |image| {
            apply_city_action_transparency(
                image,
                &indexed,
                action.frame_size,
                action.frame_count,
                &occlusions,
            );
        });
        let frame_width = action.frame_size[0] as f32;
        let frame_height = action.frame_size[1] as f32;
        commands.spawn((
            Node {
                position_type: PositionType::Absolute,
                left: Val::Px(action.origin[0] as f32),
                top: Val::Px(action.origin[1] as f32),
                width: Val::Px(frame_width),
                height: Val::Px(frame_height),
                ..default()
            },
            ImageNode {
                image: handle,
                rect: Some(Rect::new(0.0, 0.0, frame_width, frame_height)),
                ..default()
            },
            CityBuildingActionAnimation {
                slot: action.slot,
                frame_count: action.frame_count,
                frame_size: action.frame_size,
                frame: 0,
                timer: Timer::new(
                    Duration::from_millis(if action.slot == CityFacilitySlot::PowerPlant {
                        160
                    } else {
                        224
                    }),
                    TimerMode::Repeating,
                ),
            },
            Visibility::Hidden,
            ZIndex(16 + draw_order as i32),
            Pickable::IGNORE,
            ChildOf(main),
            Name::new(format!("city-action:{}", action.picture_id)),
        ));
    }
}

pub(in crate::ui::city) fn animate_city_building_actions(
    time: Res<Time>,
    mut actions: Query<(&mut CityBuildingActionAnimation, &mut ImageNode)>,
) {
    for (mut action, mut image) in &mut actions {
        action.timer.tick(time.delta());
        let advanced = action.timer.times_finished_this_tick();
        if advanced == 0 {
            continue;
        }
        let frame_count = u32::from(action.frame_count);
        let shown_frame = (u32::from(action.frame) + advanced - 1) % frame_count;
        action.frame = ((shown_frame + 1) % frame_count) as u8;
        let left = shown_frame as f32 * action.frame_size[0] as f32;
        image.rect = Some(Rect::new(
            left,
            0.0,
            left + action.frame_size[0] as f32,
            action.frame_size[1] as f32,
        ));
    }
}

pub(super) fn render_city_summary(
    session: Res<GameSession>,
    screen: Single<Ref<CityScreenView>>,
    mut placards: Query<(&Node, &mut Visibility), With<PlacardParts>>,
    mut labels: Query<(&mut Node, &mut Text), Without<PlacardParts>>,
) {
    if !session.is_changed() && !screen.is_added() {
        return;
    }
    let mut show = |view: PlacardView, value: i16| {
        let (node, mut visibility) = placards.get_mut(view.root).expect("bound placard");
        if value == 0 {
            visibility.set_if_neq(Visibility::Hidden);
            return;
        }
        visibility.set_if_neq(Visibility::Visible);
        let (Val::Px(width), Val::Px(height)) = (node.width, node.height) else {
            return;
        };
        let (left, top) = placard_text_layout(width, height, value);
        let (mut label, mut text) = labels.get_mut(view.text).expect("bound placard label");
        text.set_if_neq(Text::new(value.to_string()));
        if (label.left, label.top) != (px(left), px(top)) {
            label.left = px(left);
            label.top = px(top);
        }
    };
    let city = &session
        .game
        .nations()
        .major(session.active_major_nation())
        .city;
    let labor = city.population.baseline_labor();
    let summary = &screen.summary;
    show(summary.labor[0], labor.low);
    show(summary.labor[1], labor.medium);
    show(summary.labor[2], labor.high);
    show(summary.population, city.population.strength());
    show(summary.power, city.power_available);
    for &(resource, placard) in &summary.needs {
        show(
            placard,
            city.population
                .predicted_need_after_refresh(resource, city.orders.population_growth.quantity),
        );
    }
}

pub(super) fn render_city_hover(
    session: Res<GameSession>,
    screen: Single<Ref<CityScreenView>>,
    canvas: Single<(Ref<RelativeCursorPosition>, &CityCanvas)>,
    assets: Res<RetailAssetsResource>,
    mut texts: Query<&mut Text>,
) {
    let (cursor, canvas) = canvas.into_inner();
    if !session.is_changed() && !screen.is_added() && !cursor.is_changed() {
        return;
    }
    let nation = session.active_major_nation();
    let title = canvas
        .building_at(&cursor)
        .filter(|&slot| city_oil_industry_unlocked(&session.game, nation, slot))
        .map(|slot| assets.string(slot.name_string()))
        .unwrap_or_default();
    texts
        .get_mut(screen.hover_title)
        .expect("city hover title")
        .set_if_neq(Text::new(title));
}

pub(in crate::ui::city) fn render_city_buildings(
    session: Res<GameSession>,
    new_screens: Query<(), Added<CityScreenView>>,
    mut assets: RetailUiAssets,
    mut pictures: Query<(&mut CityBuildingSprite, &mut ImageNode, &mut Visibility)>,
    mut actions: Query<
        (&CityBuildingActionAnimation, &mut Visibility),
        Without<CityBuildingSprite>,
    >,
) {
    if !session.is_changed() && new_screens.is_empty() {
        return;
    }
    let nation = session.active_major_nation();
    let city = &session.game.nations().major(nation).city;
    for (mut sprite, mut image, mut visibility) in &mut pictures {
        let level = city_building_level(&session.game, nation, sprite.slot);
        let Some(picture) = city_building_picture(city, sprite.slot, level) else {
            sprite
                .map_unchanged(|sprite| &mut sprite.picture)
                .set_if_neq(None);
            visibility.set_if_neq(Visibility::Hidden);
            continue;
        };
        if sprite.picture == Some(picture) {
            visibility.set_if_neq(Visibility::Visible);
            continue;
        }
        let indexed = assets.indexed_picture(picture);
        if indexed.width == 0 || indexed.height == 0 {
            warn!("city building picture {picture} has no pixels");
            continue;
        }
        let transparent = indexed.pixels[(indexed.height as usize - 1) * indexed.width as usize];
        image.image = assets.transformed_picture(picture, |picture_image| {
            apply_index_transparency(picture_image, &indexed, transparent);
        });
        sprite.picture = Some(picture);
        visibility.set_if_neq(Visibility::Visible);
    }
    for (action, mut visibility) in &mut actions {
        visibility.set_if_neq(if city_building_action_enabled(city, action.slot) {
            Visibility::Visible
        } else {
            Visibility::Hidden
        });
    }
}

#[rustfmt::skip]
pub(in crate::ui::city) fn spawn_city_dialog(
    commands: &mut Commands,
    slot: CityFacilitySlot,
) -> Entity {
    match slot {
        CityFacilitySlot::TextileMill => commands.spawn_scene(generated::citydlog_9200()).id(),
        CityFacilitySlot::ClothingFactory => commands.spawn_scene(generated::citydlog_9201()).id(),
        CityFacilitySlot::SteelMill => commands.spawn_scene(generated::citydlog_9202()).id(),
        CityFacilitySlot::Metalworks => commands.spawn_scene(generated::citydlog_9203()).id(),
        CityFacilitySlot::LumberMill => commands.spawn_scene(generated::citydlog_9204()).id(),
        CityFacilitySlot::FurnitureFactory => commands.spawn_scene(generated::citydlog_9205()).id(),
        CityFacilitySlot::OilRefinery => commands.spawn_scene(generated::citydlog_9206()).id(),
        CityFacilitySlot::Shipyard => commands.spawn_scene(generated::shipyard_9207()).id(),
        CityFacilitySlot::Armory => commands.spawn_scene(generated::armory_9208()).id(),
        CityFacilitySlot::TradeSchool => commands.spawn_scene(generated::citydlog_9209()).id(),
        CityFacilitySlot::University => commands.spawn_scene(generated::univ_9210()).id(),
        CityFacilitySlot::PowerPlant => commands.spawn_scene(generated::citydlog_9211()).id(),
        CityFacilitySlot::FoodProcessing => commands.spawn_scene(generated::citydlog_9212()).id(),
        CityFacilitySlot::Warehouse => commands.spawn_scene(generated::citydlog_9213()).id(),
        CityFacilitySlot::Transport => commands.spawn_scene(generated::citydlog_9214()).id(),
        CityFacilitySlot::RegionalPopulation => commands.spawn_scene(generated::citydlog_9215()).id(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use imperialism_formats::DibPalette;

    #[test]
    fn city_summary_writes_only_changed_labels() {
        let mut app = App::new();
        app.insert_resource(GameSession::new(
            crate::ui::test_support::beginning_of_game(),
        ))
        .add_systems(Update, render_city_summary);
        let mut placard = || {
            let text = app
                .world_mut()
                .spawn((Node::default(), Text::default()))
                .id();
            let root = app
                .world_mut()
                .spawn((
                    Node {
                        width: px(20),
                        height: px(14),
                        ..default()
                    },
                    Visibility::Hidden,
                    PlacardParts { text },
                ))
                .id();
            PlacardView { root, text }
        };
        let summary = CitySummaryUi {
            labor: std::array::from_fn(|_| placard()),
            population: placard(),
            power: placard(),
            needs: std::array::from_fn(|_| (ResourceKind::Grain, placard())),
        };
        app.world_mut().spawn(CityScreenView {
            summary,
            hover_title: Entity::PLACEHOLDER,
        });
        app.update();
        let label = summary.population.text;
        let tick = |app: &App| {
            app.world()
                .entity(label)
                .get_ref::<Text>()
                .unwrap()
                .last_changed()
        };
        let first = tick(&app);
        assert!(!app.world().get::<Text>(label).unwrap().0.is_empty());
        app.update();
        assert_eq!(tick(&app), first);
        app.world_mut().resource_mut::<GameSession>().set_changed();
        app.update();
        assert_eq!(tick(&app), first);

        let expected = app.world().get::<Text>(label).unwrap().clone();
        app.world_mut().get_mut::<Text>(label).unwrap().0.clear();
        // An idle frame leaves the widget alone. The next refresh should restore it.
        app.update();
        assert!(app.world().get::<Text>(label).unwrap().0.is_empty());
        app.world_mut().resource_mut::<GameSession>().set_changed();
        app.update();
        assert_eq!(app.world().get::<Text>(label).unwrap(), &expected);
    }

    #[test]
    fn action_occlusions_clear_the_same_rectangle_in_every_frame() {
        let indexed = IndexedPicture {
            width: 6,
            height: 2,
            pixels: vec![1; 12],
        };
        let mut image = indexed.to_image(&DibPalette::default());

        apply_city_action_transparency(&mut image, &indexed, [3, 2], 2, &[[1, 0, 2, 2]]);

        let alpha = image
            .data
            .as_ref()
            .unwrap()
            .chunks_exact(4)
            .map(|pixel| pixel[3])
            .collect::<Vec<_>>();
        assert_eq!(
            alpha,
            [0xff, 0, 0xff, 0xff, 0, 0xff, 0xff, 0, 0xff, 0xff, 0, 0xff]
        );
    }

    #[test]
    fn unbuilt_oil_and_power_stay_closed_without_oil_drilling() {
        for slot in [CityFacilitySlot::OilRefinery, CityFacilitySlot::PowerPlant] {
            assert_eq!(city_building_click_action(slot, 0, false), None);
            assert!(!city_oil_industry_unlocked_for(slot, false));
        }
    }

    #[test]
    fn unbuilt_oil_and_power_open_construction_after_oil_drilling() {
        for slot in [CityFacilitySlot::OilRefinery, CityFacilitySlot::PowerPlant] {
            assert_eq!(
                city_building_click_action(slot, 0, true),
                Some(CityBuildingClick::Construction)
            );
            assert!(city_oil_industry_unlocked_for(slot, true));
        }
    }

    #[test]
    fn built_oil_and_power_open_production_even_without_oil_drilling() {
        for slot in [CityFacilitySlot::OilRefinery, CityFacilitySlot::PowerPlant] {
            assert_eq!(
                city_building_click_action(slot, 1, false),
                Some(CityBuildingClick::Production)
            );
        }
    }

    #[test]
    fn other_unbuilt_capacity_centers_open_construction() {
        assert_eq!(
            city_building_click_action(CityFacilitySlot::TextileMill, 0, false),
            Some(CityBuildingClick::Construction)
        );
        assert_eq!(
            city_building_click_action(CityFacilitySlot::Shipyard, 0, false),
            Some(CityBuildingClick::Production)
        );
    }

    #[test]
    fn beginning_of_game_does_not_open_unbuilt_oil_or_power() {
        let state = crate::ui::test_support::beginning_of_game();
        let nation = MajorNationId::from_nation(state.turn().active_nation).unwrap();
        assert_eq!(
            city_building_click(&state, nation, CityFacilitySlot::OilRefinery),
            None
        );
        assert_eq!(
            city_building_click(&state, nation, CityFacilitySlot::PowerPlant),
            None
        );
        assert!(!city_oil_industry_unlocked(
            &state,
            nation,
            CityFacilitySlot::OilRefinery
        ));
        assert_eq!(
            city_building_click(&state, nation, CityFacilitySlot::TextileMill),
            Some(CityBuildingClick::Production)
        );
    }
}
