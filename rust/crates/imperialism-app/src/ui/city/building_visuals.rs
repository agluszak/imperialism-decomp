use super::building_layout_generated::{CITY_BUILDING_ACTIONS, CITY_BUILDINGS};
use super::generated;
use super::*;
use crate::ui::retail::raster::IndexedRasterExt;
use crate::ui::widgets::PlacardParts;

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

/// Drawing and hit testing use the same recovered building order. A bare
/// site keeps a hit mask even while its sprite is hidden.
struct Building {
    layout: &'static CityBuildingVisual,
    node: Entity,
    mask: CityBuildingHitMask,
    outline: Option<Entity>,
}

#[derive(Component)]
pub(super) struct CityCanvas {
    buildings: Vec<Building>,
}

impl CityCanvas {
    pub(super) fn building_at(&self, normalized: Vec2) -> Option<CityFacilitySlot> {
        let point = IVec2::new(
            ((normalized.x + 0.5) * CITY_WIDTH).floor() as i32,
            ((normalized.y + 0.5) * CITY_HEIGHT).floor() as i32,
        );
        self.buildings
            .iter()
            .rev()
            .find(|building| {
                building
                    .mask
                    .contains(point - IVec2::from_array(building.layout.origin))
            })
            .map(|building| building.layout.slot)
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
    sick: PlacardView,
    dead: PlacardView,
    needs: [(ResourceKind, PlacardView); 6],
}

#[derive(Component)]
pub(in crate::ui::city) struct CityScreenView {
    summary: CitySummaryUi,
}

#[derive(Component)]
pub(super) struct CityBuildingActionAnimation {
    strip: &'static CityBuildingActionVisual,
    frame: u8,
    timer: Timer,
}

const CITY_WIDTH: f32 = 640.0;
const CITY_HEIGHT: f32 = 480.0;

struct CityBuildingHitMask {
    width: i32,
    height: i32,
    polygon: Vec<IVec2>,
}

impl CityBuildingHitMask {
    fn from_indexed_picture(image: &IndexedPicture) -> Option<Self> {
        let width = image.width as usize;
        let height = image.height as usize;
        if width == 0 || height == 0 || image.pixels.len() != width * height {
            return None;
        }
        let transparent = image.bottom_left_index();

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

    fn contains(&self, point: IVec2) -> bool {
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
        || expanding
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
    bind_native_game_screen_nav(&mut commands, *root, &tree, &assets, AppState::City);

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
    let summary = bind_city_summary_values(&mut commands, *root, &tree, &placard_parts);
    spawn_city_buildings(&mut commands, main, &session.game, nation, &mut assets);
    commands.entity(*root).insert(CityScreenView { summary });
}

fn bind_city_summary_values(
    commands: &mut Commands,
    root: Entity,
    tree: &RetailTree,
    placard_parts: &Query<&PlacardParts>,
) -> CitySummaryUi {
    let mut placard = |tag: FourCc| {
        let root = tree.find(root, tag);
        commands.entity(root).insert(HoverHelpText(String::new()));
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
        sick: placard(fourcc!("sick")),
        dead: placard(fourcc!("dead")),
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

// TCityProductionView::InitializeCityProductionDialog uses unmet food needs here.
// The counters themselves display predicted total demand after population growth.
pub(super) fn render_city_summary_help(
    session: Res<GameSession>,
    screen: Single<Ref<CityScreenView>>,
    assets: Res<RetailAssetsResource>,
    mut sources: Query<&mut HoverHelpText>,
) {
    if !session.is_changed() && !screen.is_added() {
        return;
    }
    let summary = &screen.summary;
    let game = &session.game;
    let nation = session.active_major_nation();
    let city = &game.nations().major(nation).city;
    let labor = city.population.baseline_labor();
    let mut set_help = |placard: PlacardView, value: String| {
        sources
            .get_mut(placard.root)
            .expect("bound city placard")
            .set_if_neq(HoverHelpText(value));
    };
    for (placard, value, offset) in [
        (summary.sick, city.food_substitution_count, 1),
        (summary.dead, city.starvation_population_loss, 3),
        (summary.population, city.population.strength(), 0xb),
        (summary.labor[0], labor.low, 0xd),
        (summary.labor[1], labor.medium, 0xf),
        (summary.labor[2], labor.high, 0x11),
        (summary.power, city.power_available, 0x13),
    ] {
        set_help(
            placard,
            assets.get_string(0x2734, offset + u16::from(value == 0)),
        );
    }
    let template = assets.get_string(0x2734, 0x1e);
    for &(resource, placard) in &summary.needs {
        let allocation = match resource {
            ResourceKind::Grain => TransportAllocation::Grain,
            ResourceKind::Fruit => TransportAllocation::Fruit,
            ResourceKind::Livestock => TransportAllocation::FishAndLivestock,
            ResourceKind::Hardware | ResourceKind::Clothing | ResourceKind::Furniture => {
                let offset = match resource {
                    ResourceKind::Clothing => 5,
                    ResourceKind::Hardware => 7,
                    _ => 9,
                };
                let demand = city
                    .population
                    .predicted_need_after_refresh(resource, city.orders.population_growth.quantity);
                set_help(
                    placard,
                    assets.get_string(0x2734, offset + u16::from(demand == 0)),
                );
                continue;
            }
            _ => unreachable!("non-consumer resource in city summary"),
        };
        let status = game.transport_row_status(nation, allocation);
        let name = if resource == ResourceKind::Livestock {
            assets.get_string(0x2734, 0x1f)
        } else {
            assets.string(resource.name_string())
        };
        let needed = status.requirement.expect("food transport requirement");
        set_help(
            placard,
            assets.fill_brackets(
                &template,
                &[&name, &needed.to_string(), &status.allocated.to_string()],
            ),
        );
    }
}

fn spawn_city_buildings(
    commands: &mut Commands,
    main: Entity,
    state: &GameState,
    nation: MajorNationId,
    assets: &mut RetailUiAssets,
) {
    // Capacity changes are committed at turn resolution. Only the construction
    // and activity indicators can change while this screen is open.
    let mut buildings = Vec::with_capacity(CITY_BUILDINGS.len());
    let mut levels = ProductionTable::default();
    for (draw_order, visual) in CITY_BUILDINGS.iter().enumerate() {
        let level = city_building_level(state, nation, visual.slot);
        levels[visual.slot] = level;
        let mask_picture = visual.slot.city_hit_mask_picture(level);
        let indexed = assets.indexed_picture(mask_picture);
        let Some(mask) = CityBuildingHitMask::from_indexed_picture(&indexed) else {
            warn!("city building mask {mask_picture} has no usable silhouette");
            continue;
        };
        let node = Node {
            position_type: PositionType::Absolute,
            left: Val::Px(visual.origin[0] as f32),
            top: Val::Px(visual.origin[1] as f32),
            width: Val::Px(mask.width as f32),
            height: Val::Px(mask.height as f32),
            ..default()
        };
        let outline = if level == 0
            && visual.slot.is_capacity_center()
            && city_oil_industry_unlocked(state, nation, visual.slot)
        {
            // AdjustCursor frames the same clip region used to hit-test an unbuilt site.
            let mut outline =
                crate::ui::retail::raster::indexed_picture(mask.width, mask.height, 0x10);
            let mut previous = *mask.polygon.last().expect("nonempty building silhouette");
            for &point in &mask.polygon {
                outline.line_to_gdi(previous, point, 0, 1);
                previous = point;
            }
            let image = outline.to_keyed_image(assets.default_dib_palette(), 0x10);
            Some(
                commands
                    .spawn((
                        node.clone(),
                        ImageNode::new(assets.add_image(image)),
                        Visibility::Hidden,
                        ZIndex(CITY_BUILDINGS.len() as i32),
                        Pickable::IGNORE,
                        ChildOf(main),
                    ))
                    .id(),
            )
        } else {
            None
        };
        let node = commands
            .spawn((
                node,
                ImageNode::default(),
                Visibility::Hidden,
                ZIndex(draw_order as i32),
                Pickable::IGNORE,
                ChildOf(main),
                Name::new(format!("city-building:{:?}", visual.slot)),
            ))
            .id();
        buildings.push(Building {
            layout: visual,
            node,
            mask,
            outline,
        });
    }
    commands
        .entity(main)
        .insert((CityCanvas { buildings }, HoverHelpText(String::new())));
    bind_canvas_input(commands, main);
    spawn_city_building_actions(commands, main, &levels, assets);
}

const ACTION_TRANSPARENT: u8 = 0x10;

fn mask_action_frames(strip: &mut IndexedPicture, width: i32, frames: u8, overlap: IRect) {
    for frame in 0..i32::from(frames) {
        let offset = IVec2::new(frame * width, 0);
        strip.fill_rect(
            IRect::from_corners(overlap.min + offset, overlap.max + offset),
            ACTION_TRANSPARENT,
        );
    }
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

fn spawn_city_building_actions(
    commands: &mut Commands,
    main: Entity,
    levels: &ProductionTable<i16>,
    assets: &mut RetailUiAssets,
) {
    let active_actions: Vec<_> = CITY_BUILDING_ACTIONS
        .iter()
        .filter(|action| levels[action.slot] == i16::from(action.level))
        .collect();
    for (draw_order, &action) in active_actions.iter().enumerate() {
        let mut indexed = assets.indexed_picture(action.picture_id);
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
        // A later strip can hide part of every frame. Apply the recovered
        // draw order in index space, then expand the pixels to RGBA once.
        let origin = IVec2::from_array(action.origin);
        let bounds = IRect::from_corners(origin, origin + IVec2::from_array(action.frame_size));
        for later in &active_actions[draw_order + 1..] {
            let at = IVec2::from_array(later.origin);
            let overlap = bounds.intersect(IRect::from_corners(
                at,
                at + IVec2::from_array(later.frame_size),
            ));
            if !overlap.is_empty() {
                mask_action_frames(
                    &mut indexed,
                    action.frame_size[0],
                    action.frame_count,
                    IRect::from_corners(overlap.min - origin, overlap.max - origin),
                );
            }
        }
        let handle = assets
            .add_image(indexed.to_keyed_image(assets.default_dib_palette(), ACTION_TRANSPARENT));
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
                strip: action,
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
        let frame_count = u32::from(action.strip.frame_count);
        let shown_frame = (u32::from(action.frame) + advanced - 1) % frame_count;
        action.frame = ((shown_frame + 1) % frame_count) as u8;
        let left = shown_frame as f32 * action.strip.frame_size[0] as f32;
        image.rect = Some(Rect::new(
            left,
            0.0,
            left + action.strip.frame_size[0] as f32,
            action.strip.frame_size[1] as f32,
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
        visibility.set_if_neq(Visibility::Inherited);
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
    show(summary.sick, city.food_substitution_count);
    show(summary.dead, city.starvation_population_loss);
    for &(resource, placard) in &summary.needs {
        show(
            placard,
            city.population
                .predicted_need_after_refresh(resource, city.orders.population_growth.quantity),
        );
    }
}

fn city_building_help(
    assets: &RetailAssetsResource,
    state: &GameState,
    nation: MajorNationId,
    slot: CityFacilitySlot,
) -> String {
    let name = assets.string(slot.name_string());
    if !slot.is_capacity_center() {
        return name;
    }
    let major = state.nations().major(nation);
    let city = &major.city;
    let expanding = if slot == CityFacilitySlot::PowerPlant {
        city.power_plant_upgrade_queued
    } else {
        city_is_expanding(city, slot)
    };
    if city_building_level(state, nation, slot) == 0 {
        let template = assets.get_string(0x2734, if expanding { 0x19 } else { 0x1a });
        return assets.fill_brackets(&template, &[&name]);
    }
    if slot == CityFacilitySlot::PowerPlant {
        let production = city.orders.power_plant.progress.quantity;
        return assets.fill_brackets(
            &assets.get_string(0x2734, 0x1d),
            &[&name, &production.to_string()],
        );
    }
    let capacity = city.building_type(slot, &major.economy, major.common.owned_region_count());
    let production = capacity - city.production_accum[slot];
    let template = assets.get_string(0x2734, if expanding { 0x1c } else { 0x1b });
    assets.fill_brackets(
        &template,
        &[&name, &production.to_string(), &capacity.to_string()],
    )
}

pub(super) fn render_city_hover(
    session: Res<GameSession>,
    canvas: Single<(
        Ref<RelativeCursorPosition>,
        &CityCanvas,
        Ref<bevy::picking::hover::DirectlyHovered>,
        &mut HoverHelpText,
    )>,
    assets: Res<RetailAssetsResource>,
    mut outlines: Query<&mut Visibility>,
) {
    let (cursor, canvas, hovered, mut help) = canvas.into_inner();
    if !session.is_changed() && !hovered.is_changed() && !cursor.is_changed() {
        return;
    }
    let nation = session.active_major_nation();
    let selected = cursor
        .normalized
        .filter(|_| hovered.get() && cursor.cursor_over())
        .and_then(|position| canvas.building_at(position))
        .filter(|&slot| city_oil_industry_unlocked(&session.game, nation, slot));
    let title = selected
        .map(|slot| city_building_help(&assets, &session.game, nation, slot))
        .unwrap_or_default();
    help.set_if_neq(HoverHelpText(title));
    for building in &canvas.buildings {
        let Some(outline) = building.outline else {
            continue;
        };
        let mut visibility = outlines.get_mut(outline).expect("bound city site outline");
        visibility.set_if_neq(if selected == Some(building.layout.slot) {
            Visibility::Inherited
        } else {
            Visibility::Hidden
        });
    }
}

pub(super) fn render_city_buildings(
    session: Res<GameSession>,
    canvas: Single<Ref<CityCanvas>>,
    mut assets: RetailUiAssets,
    mut pictures: Query<(&mut ImageNode, &mut Visibility), Without<CityBuildingActionAnimation>>,
    mut actions: Query<(&CityBuildingActionAnimation, &mut Visibility)>,
) {
    if !session.is_changed() && !canvas.is_added() {
        return;
    }
    let nation = session.active_major_nation();
    let city = &session.game.nations().major(nation).city;
    for building in &canvas.buildings {
        let slot = building.layout.slot;
        let (image, mut visibility) = pictures
            .get_mut(building.node)
            .expect("bound city building");
        let level = city_building_level(&session.game, nation, slot);
        if let Some(picture) = city_building_picture(city, slot, level) {
            image
                .map_unchanged(|node| &mut node.image)
                .set_if_neq(assets.bottom_left_keyed_picture(picture));
            visibility.set_if_neq(Visibility::Inherited);
        } else {
            visibility.set_if_neq(Visibility::Hidden);
        }
    }
    for (action, mut visibility) in &mut actions {
        visibility.set_if_neq(if city_building_action_enabled(city, action.strip.slot) {
            Visibility::Inherited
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
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn repeated_canvas_hits_open_one_live_building_and_respect_earlier_modals() -> anyhow::Result<()>
    {
        use crate::ui::{insert_game_session_world, test_support, window::ModalWindow};
        let mut app = test_support::retail_app(AppState::City)?;
        insert_game_session_world(app.world_mut(), test_support::beginning_of_game());
        app.add_plugins(CityPlugin);
        app.update();
        let world = app.world_mut();
        let (entity, canvas) = world.query::<(Entity, &CityCanvas)>().single(world)?;
        // The click hits the mill while the previous hover is off the canvas.
        let position = Vec2::new(211.0 / CITY_WIDTH - 0.5, 383.0 / CITY_HEIGHT - 0.5);
        let slot = CityFacilitySlot::LumberMill;
        assert_eq!(canvas.building_at(position), Some(slot));
        let click = || test_support::primary_click(entity, position);
        let mut dialogs = world.query::<&CityBuildingDialog>();
        let cover = world.commands().spawn(ModalWindow).id();
        world.trigger(click());
        world.flush();
        assert_eq!(dialogs.iter(world).count(), 0);
        world.trigger(click());
        world.despawn(cover);
        world.flush();
        assert_eq!(dialogs.iter(world).count(), 0);

        world.trigger(click());
        world.trigger(click());
        world.flush();
        app.update();
        assert_eq!(dialogs.single(app.world())?.slot, slot);
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn city_reuses_keyed_sprites_across_screen_visits_and_skips_unchanged_writes()
    -> anyhow::Result<()> {
        use crate::ui::{insert_game_session_world, test_support};
        let mut app = test_support::retail_app(AppState::City)?;
        insert_game_session_world(app.world_mut(), test_support::beginning_of_game());
        app.add_plugins(CityPlugin);
        app.update();

        let mut canvases = app.world_mut().query::<&CityCanvas>();
        let mut mill = |world: &World| {
            let canvas = canvases.single(world).unwrap();
            let node = canvas
                .buildings
                .iter()
                .find(|building| building.layout.slot == CityFacilitySlot::LumberMill)
                .unwrap()
                .node;
            let image = world.entity(node).get_ref::<ImageNode>().unwrap();
            assert_eq!(world.get::<Visibility>(node), Some(&Visibility::Inherited));
            (image.image.clone(), image.last_changed())
        };
        let original = mill(app.world());
        app.world_mut().resource_mut::<GameSession>().set_changed();
        app.update();
        assert_eq!(mill(app.world()), original);
        for state in [AppState::StrategicMap, AppState::City] {
            app.world_mut()
                .resource_mut::<NextState<AppState>>()
                .set(state);
            app.update();
        }
        assert_eq!(mill(app.world()).0, original.0);
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn city_food_counters_and_production_help_use_current_orders() -> anyhow::Result<()> {
        use crate::ui::test_support;
        let mut parts = test_support::beginning_of_game_parts();
        let nation = MajorNationId::from_nation(parts.turn.active_nation).unwrap();
        let mut major = parts.nations.major(nation).clone();
        major.city.food_substitution_count = 2;
        major.city.starvation_population_loss = 1;
        major.city.power_available = 0;
        major.city.orders.power_plant.progress.quantity = 0;
        major.city.stockpile[ResourceKind::Fuel] = 1;
        major.economy.need_target_by_type[ResourceKind::Fish] = 4;
        major.economy.need_target_by_type[ResourceKind::Livestock] = 3;
        let mill = CityFacilitySlot::TextileMill;
        major.city.production_orders[mill] = 8;
        major.city.production_accum[mill] = 5;
        major.city.orders.expansions[ExpandableFacility::TextileMill]
            .progress
            .quantity = 1;
        let site = CityFacilitySlot::ClothingFactory;
        major.city.production_orders[site] = 0;
        parts.nations = Nations::new([(nation, major)], indexmap::IndexMap::new());
        let mut app = test_support::retail_app(AppState::City)?;
        crate::ui::insert_game_session_world(app.world_mut(), GameState::from_parts(parts));
        app.add_plugins(CityPlugin);
        app.update();
        let world = app.world_mut();
        let summary = world.query::<&CityScreenView>().single(world)?.summary;
        let assets = world.resource::<RetailAssetsResource>();
        let game = &world.resource::<GameSession>().game;
        for (placard, value, help) in [(summary.sick, "2", 1), (summary.dead, "1", 3)] {
            assert!(
                world
                    .get::<InheritedVisibility>(placard.root)
                    .unwrap()
                    .get()
            );
            assert_eq!(world.get::<Text>(placard.text).unwrap().0, value);
            assert_eq!(
                world.get::<HoverHelpText>(placard.root).unwrap().0,
                assets.get_string(0x2734, help)
            );
        }
        let (_, meat) = summary
            .needs
            .iter()
            .find(|(kind, _)| *kind == ResourceKind::Livestock)
            .unwrap();
        let needed = game
            .transport_row_status(nation, TransportAllocation::FishAndLivestock)
            .requirement
            .unwrap();
        assert_eq!(
            world.get::<HoverHelpText>(meat.root).unwrap().0,
            assets.fill_brackets(
                &assets.get_string(0x2734, 0x1e),
                &[&assets.get_string(0x2734, 0x1f), &needed.to_string(), "7"]
            )
        );
        assert_eq!(
            city_building_help(assets, game, nation, mill),
            assets.fill_brackets(
                &assets.get_string(0x2734, 0x1c),
                &[&assets.string(mill.name_string()), "3", "8"]
            )
        );
        let site_help = city_building_help(assets, game, nation, site);
        assert_eq!(
            site_help,
            assets.fill_brackets(
                &assets.get_string(0x2734, 0x1a),
                &[&assets.string(site.name_string())]
            )
        );
        let (entity, canvas) = world.query::<(Entity, &CityCanvas)>().single(world)?;
        let building = canvas
            .buildings
            .iter()
            .find(|building| building.layout.slot == site)
            .unwrap();
        let outline = building.outline.expect("unbuilt site outline");
        assert_eq!(world.get::<Visibility>(outline), Some(&Visibility::Hidden));
        // Use the exposed part of the unbuilt site's recovered silhouette.
        let [left, top] = building.layout.origin;
        let position = (top..top + building.mask.height)
            .find_map(|y| {
                (left..left + building.mask.width).find_map(|x| {
                    let position = Vec2::new(
                        (x as f32 + 0.5) / CITY_WIDTH - 0.5,
                        (y as f32 + 0.5) / CITY_HEIGHT - 0.5,
                    );
                    (canvas.building_at(position) == Some(site)).then_some(position)
                })
            })
            .expect("visible part of the construction site");
        world.entity_mut(entity).insert((
            bevy::picking::hover::DirectlyHovered(true),
            RelativeCursorPosition {
                cursor_over: true,
                normalized: Some(position),
            },
        ));
        assert!(
            !world
                .get::<InheritedVisibility>(summary.power.root)
                .unwrap()
                .get()
        );
        assert_eq!(
            world.resource_mut::<GameSession>().game.adjust_city_order(
                nation,
                CityOrderId::PowerPlant,
                6
            ),
            CityOrderUpdate::Applied
        );
        app.update();
        let world = app.world();
        assert!(
            world
                .get::<InheritedVisibility>(summary.power.root)
                .unwrap()
                .get()
        );
        assert_eq!(
            world.get::<HoverHelpText>(summary.power.root).unwrap().0,
            world
                .resource::<RetailAssetsResource>()
                .get_string(0x2734, 0x13)
        );
        assert_eq!(world.get::<HoverHelpText>(entity).unwrap().0, site_help);
        assert!(world.get::<InheritedVisibility>(outline).unwrap().get());

        // Covering the canvas clears the help and outline without cursor motion.
        app.world_mut()
            .entity_mut(entity)
            .insert(bevy::picking::hover::DirectlyHovered(false));
        app.update();
        let world = app.world();
        assert!(world.get::<HoverHelpText>(entity).unwrap().0.is_empty());
        assert!(!world.get::<InheritedVisibility>(outline).unwrap().get());
        Ok(())
    }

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
            sick: placard(),
            dead: placard(),
            needs: std::array::from_fn(|_| (ResourceKind::Grain, placard())),
        };
        app.world_mut().spawn(CityScreenView { summary });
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
        let mut indexed = IndexedPicture {
            width: 6,
            height: 2,
            pixels: vec![1; 12],
        };
        mask_action_frames(&mut indexed, 3, 2, IRect::new(1, 0, 2, 2));
        let image = indexed.to_keyed_image(&DibPalette::default(), ACTION_TRANSPARENT);

        let (rgba, _) = image.data.as_ref().unwrap().as_chunks::<4>();
        let alpha = rgba.iter().map(|pixel| pixel[3]).collect::<Vec<_>>();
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
