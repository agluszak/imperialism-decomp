use super::building_layout_generated::{CITY_BUILDING_ACTIONS, CITY_BUILDINGS};
use super::generated;
use super::*;
use crate::ui::game_shell::ManagementNav;
use crate::ui::retail::raster::IndexedRasterExt;
use crate::ui::retail::{SceneParts, absolute_node};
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
    opened_at: Duration,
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

#[derive(Component)]
pub(super) struct CitySummaryUi {
    labor: [Entity; 3],
    population: Entity,
    power: Entity,
    sick: Entity,
    dead: Entity,
    needs: [(ResourceKind, Entity); 6],
}

#[derive(Component)]
pub(super) struct CityAction(&'static CityBuildingActionVisual);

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
    nation: MajorNationId,
    slot: CityFacilitySlot,
    technology: &TechnologyState,
) -> bool {
    city_oil_industry_unlocked_for(slot, technology.researched(nation, Technology::OilDrilling))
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
    nation: MajorNationId,
    slot: CityFacilitySlot,
    technology: &TechnologyState,
    nations: &NationEntities,
    holdings: &Query<&Holdings>,
    production: &Query<&Production>,
    pending_actions: &Query<&PendingActions>,
) -> Option<CityBuildingClick> {
    city_building_click_action(
        slot,
        nations.city(nation, production).building_type(
            slot,
            nations.read(nation, pending_actions),
            nations.read(nation, holdings).0.len(),
        ),
        technology.researched(nation, Technology::OilDrilling),
    )
}

pub(in crate::ui::city) fn city_building_level(
    nation: MajorNationId,
    slot: CityFacilitySlot,
    technology: &TechnologyState,
    nations: &NationEntities,
    holdings: &Query<&Holdings>,
    production: &Query<&Production>,
    pending_actions: &Query<&PendingActions>,
) -> i16 {
    nations.city(nation, production).next_building_type(
        slot,
        nations.read(nation, pending_actions),
        nations.read(nation, holdings).0.len(),
        technology.researched(nation, Technology::AdvancedIronWorking),
    )
}

pub(in crate::ui::city) fn city_is_expanding(orders: &CityOrders, slot: CityFacilitySlot) -> bool {
    ExpandableFacility::try_from_slot(slot)
        .is_some_and(|facility| orders.expansions[facility].progress.quantity > 0)
}

pub(in crate::ui::city) fn city_building_picture(
    orders: &CityOrders,
    production: &Production,
    slot: CityFacilitySlot,
    level: i16,
) -> Option<PictureId> {
    let expanding = city_is_expanding(orders, slot);
    let should_draw = level >= 1
        || expanding
        || (slot == CityFacilitySlot::PowerPlant && production.power_plant_upgrade_queued);
    if !should_draw {
        return None;
    }
    if slot == CityFacilitySlot::PowerPlant {
        return Some(if production.power_plant_upgrade_queued {
            PictureId::new(7011)
        } else {
            PictureId::new(7027)
        });
    }
    Some(slot.city_view_picture(level, expanding))
}

pub(in crate::ui::city) fn enter_city_screen(mut commands: Commands) {
    let root = commands.spawn_scene(generated::citymain_2011()).id();
    commands.entity(root).insert(DespawnOnExit(AppState::City));
    commands.run_system_cached_with(bind_city_screen, root);
}

fn bind_city_screen(
    In(root): In<Entity>,
    mut commands: Commands,
    scenes: SceneParts<generated::Citymain2011>,
    time: Res<Time>,
    mut assets: RetailUiAssets,
    turn: Res<TurnState>,
    technology: Res<TechnologyState>,
    nations: Res<NationEntities>,
    _statuses: Query<&CountryStatus>,
    holdings: Query<&Holdings>,
    production: Query<&Production>,
    pending_actions: Query<&PendingActions>,
) {
    let scene = scenes.of(root);
    bind_management_nav(
        &mut commands,
        root,
        &ManagementNav {
            toolbar: scene.topb,
            query: scene.quer,
            end: scene.end,
        },
        ManagementScreen::City,
        |i| assets.get_string(0x2730, i),
    );

    let nation = turn.active_major_nation();
    bind_game_status_display(&mut commands, &assets, root, [scene.seas, scene.trea]);
    // `TCityProductionView::Draw` composites the 640x480 backdrop before facility blits.
    let main = scene.main;
    commands.spawn((
        absolute_node(0, 0, CITY_WIDTH, CITY_HEIGHT),
        ImageNode::new(assets.picture(PictureId::new(6000))),
        Pickable::IGNORE,
        ZIndex(-1),
        ChildOf(main),
    ));
    let summary = bind_city_summary_values(&mut commands, scene);
    let buildings = spawn_city_buildings(
        &mut commands,
        main,
        nation,
        &mut assets,
        &technology,
        &nations,
        &holdings,
        &production,
        &pending_actions,
    );
    commands.entity(main).insert((
        CityCanvas {
            buildings,
            // The first Update already includes the current frame's delta.
            opened_at: time.elapsed() - time.delta(),
        },
        HoverHelpText(String::new()),
    ));
    bind_canvas_input(&mut commands, main);
    commands.entity(root).insert(summary);
}

fn bind_city_summary_values(
    commands: &mut Commands,
    scene: &generated::Citymain2011,
) -> CitySummaryUi {
    let mut placard = |entity: Entity| {
        commands.entity(entity).insert(HoverHelpText(String::new()));
        entity
    };
    CitySummaryUi {
        labor: [
            placard(scene.untr),
            placard(scene.trai),
            placard(scene.prof),
        ],
        population: placard(scene.labp),
        power: placard(scene.powe),
        sick: placard(scene.sick),
        dead: placard(scene.dead),
        needs: [
            (ResourceKind::Grain, placard(scene.grai)),
            (ResourceKind::Fruit, placard(scene.prod)),
            (ResourceKind::Livestock, placard(scene.meat)),
            (ResourceKind::Hardware, placard(scene.hard)),
            (ResourceKind::Clothing, placard(scene.clot)),
            (ResourceKind::Furniture, placard(scene.furn)),
        ],
    }
}

// TCityProductionView::InitializeCityProductionDialog uses unmet food needs here.
// The counters themselves display predicted total demand after population growth.
pub(super) fn render_city_summary_help(
    turn: Res<TurnState>,
    nations: Res<NationEntities>,
    holdings: Query<&Holdings>,
    capacities: Query<&NationCapacities>,
    needs: Query<&TransportNeeds>,
    pending_actions: Query<&PendingActions>,
    city_orders: Query<&CityOrders>,
    production: Query<&Production>,
    stockpiles: Query<&Stockpile>,
    workforces: Query<&Workforce>,
    city_phases: Query<&CityPhase>,
    summary: Single<Ref<CitySummaryUi>>,
    assets: Res<RetailAssetsResource>,
    mut sources: Query<(Ref<Visibility>, &mut HoverHelpText)>,
) {
    // A counter is hidden exactly when its value is zero. Its two captions
    // only switch when the counter appears or disappears.
    let mut caption = |entity: Entity, offset: u16| {
        let (visibility, mut help) = sources.get_mut(entity).expect("bound city placard");
        if summary.is_added() || visibility.is_changed() {
            let index = offset + u16::from(*visibility == Visibility::Hidden);
            help.set_if_neq(HoverHelpText(assets.get_string(0x2734, index)));
        }
    };
    caption(summary.sick, 1);
    caption(summary.dead, 3);
    caption(summary.population, 0xb);
    caption(summary.labor[0], 0xd);
    caption(summary.labor[1], 0xf);
    caption(summary.labor[2], 0x11);
    caption(summary.power, 0x13);
    for &(resource, placard) in &summary.needs {
        match resource {
            ResourceKind::Clothing => caption(placard, 5),
            ResourceKind::Hardware => caption(placard, 7),
            ResourceKind::Furniture => caption(placard, 9),
            _ => {}
        }
    }

    let nation = turn.active_major_nation();
    let template = assets.get_string(0x2734, 0x1e);
    for &(resource, placard) in &summary.needs {
        let allocation = match resource {
            ResourceKind::Grain => TransportAllocation::Grain,
            ResourceKind::Fruit => TransportAllocation::Fruit,
            ResourceKind::Livestock => TransportAllocation::FishAndLivestock,
            _ => continue,
        };
        let status = transport_row_status(
            nation,
            allocation,
            &nations,
            &holdings,
            &capacities,
            &needs,
            &pending_actions,
            &city_orders,
            &production,
            &stockpiles,
            &workforces,
            &city_phases,
        );
        let name = if resource == ResourceKind::Livestock {
            assets.get_string(0x2734, 0x1f)
        } else {
            assets.string(resource.name_string())
        };
        let needed = status.requirement.expect("food transport requirement");
        let text = assets.fill_brackets(
            &template,
            &[&name, &needed.to_string(), &status.allocated.to_string()],
        );
        let (_, mut help) = sources.get_mut(placard).expect("bound food placard");
        help.set_if_neq(HoverHelpText(text));
    }
}

fn spawn_city_buildings(
    commands: &mut Commands,
    main: Entity,
    nation: MajorNationId,
    assets: &mut RetailUiAssets,
    technology: &TechnologyState,
    nations: &NationEntities,
    holdings: &Query<&Holdings>,
    production: &Query<&Production>,
    pending_actions: &Query<&PendingActions>,
) -> Vec<Building> {
    // Capacity changes are committed at turn resolution. Only the construction
    // and activity indicators can change while this screen is open.
    let mut buildings = Vec::with_capacity(CITY_BUILDINGS.len());
    let mut levels = ProductionTable::default();
    for (draw_order, visual) in CITY_BUILDINGS.iter().enumerate() {
        let level = city_building_level(
            nation,
            visual.slot,
            technology,
            nations,
            holdings,
            production,
            pending_actions,
        );
        levels[visual.slot] = level;
        let mask_picture = visual.slot.city_hit_mask_picture(level);
        let indexed = assets.indexed_picture(mask_picture);
        let Some(mask) = CityBuildingHitMask::from_indexed_picture(&indexed) else {
            warn!("city building mask {mask_picture} has no usable silhouette");
            continue;
        };
        let node = absolute_node(visual.origin[0], visual.origin[1], mask.width, mask.height);
        let outline = if level == 0
            && visual.slot.is_capacity_center()
            && city_oil_industry_unlocked(nation, visual.slot, technology)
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
    spawn_city_building_actions(commands, main, &levels, assets);
    buildings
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
    orders: &CityOrders,
    production: &Production,
    slot: CityFacilitySlot,
) -> bool {
    if slot == CityFacilitySlot::PowerPlant {
        !production.power_plant_upgrade_queued && orders.power_plant.progress.quantity > 0
    } else {
        assert!(
            ExpandableFacility::try_from_slot(slot).is_some(),
            "generated city action belongs to a supported retail building"
        );
        !city_is_expanding(orders, slot)
            && production.production_accum[slot] < production.production_orders[slot]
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
            absolute_node(
                action.origin[0],
                action.origin[1],
                frame_width,
                frame_height,
            ),
            ImageNode {
                image: handle,
                rect: Some(Rect::new(0.0, 0.0, frame_width, frame_height)),
                ..default()
            },
            CityAction(action),
            Visibility::Hidden,
            ZIndex(16 + draw_order as i32),
            Pickable::IGNORE,
            ChildOf(main),
            Name::new(format!("city-action:{}", action.picture_id)),
        ));
    }
}

pub(super) fn animate_city_building_actions(
    time: Res<Time>,
    canvas: Single<&CityCanvas>,
    mut actions: Query<(&CityAction, Ref<Visibility>, &mut ImageNode)>,
) {
    let elapsed = time.elapsed() - canvas.opened_at;
    let previous = elapsed.saturating_sub(time.delta()).as_millis();
    for (action, visibility, image) in &mut actions {
        if *visibility == Visibility::Hidden {
            continue;
        }
        let strip = action.0;
        let period = if strip.slot == CityFacilitySlot::PowerPlant {
            160
        } else {
            224
        };
        let tick = elapsed.as_millis() / period;
        if !visibility.is_changed() && tick == previous / period {
            continue;
        }
        // Every strip starts together and displays frame zero on its first tick.
        // On reveal jump straight to the current frame, including any hidden time.
        let frame = tick.saturating_sub(1) % u128::from(strip.frame_count);
        let size = IVec2::from_array(strip.frame_size).as_vec2();
        let origin = Vec2::new(frame as f32 * size.x, 0.);
        image
            .map_unchanged(|node| &mut node.rect)
            .set_if_neq(Some(Rect::from_corners(origin, origin + size)));
    }
}

pub(super) fn city_summary_changed() -> impl SystemCondition<()> {
    resource_exists_and_changed::<TurnState>.or_eager(
        any_match_filter::<
            Or<(
                Changed<CityOrders>,
                Changed<Production>,
                Changed<Workforce>,
                Changed<CityCondition>,
                Added<CitySummaryUi>,
            )>,
        >,
    )
}

pub(super) fn render_city_summary(
    turn: Res<TurnState>,
    nations: Res<NationEntities>,
    city_orders: Query<&CityOrders>,
    production: Query<&Production>,
    workforces: Query<&Workforce>,
    conditions: Query<&CityCondition>,
    summary: Single<&CitySummaryUi>,
    mut placards: Query<(&Node, &mut Visibility, &PlacardParts)>,
    mut labels: Query<(&mut Node, &mut Text), Without<PlacardParts>>,
) {
    let mut show = |entity, value: i16| {
        let (node, mut visibility, parts) = placards.get_mut(entity).expect("bound placard");
        if value == 0 {
            visibility.set_if_neq(Visibility::Hidden);
            return;
        }
        visibility.set_if_neq(Visibility::Inherited);
        let (Val::Px(width), Val::Px(height)) = (node.width, node.height) else {
            return;
        };
        let (left, top) = placard_text_layout(width, height, value);
        let (mut label, mut text) = labels.get_mut(parts.text).expect("bound placard label");
        text.set_if_neq(Text::new(value.to_string()));
        if (label.left, label.top) != (px(left), px(top)) {
            label.left = px(left);
            label.top = px(top);
        }
    };

    let labor = nations
        .city(turn.active_major_nation(), &workforces)
        .baseline_labor();
    show(summary.labor[0], labor.low);
    show(summary.labor[1], labor.medium);
    show(summary.labor[2], labor.high);
    show(
        summary.population,
        nations
            .city(turn.active_major_nation(), &workforces)
            .strength(),
    );
    show(
        summary.power,
        nations
            .city(turn.active_major_nation(), &production)
            .power_available,
    );
    show(
        summary.sick,
        nations
            .city(turn.active_major_nation(), &conditions)
            .food_substitution_count,
    );
    show(
        summary.dead,
        nations
            .city(turn.active_major_nation(), &conditions)
            .starvation_population_loss,
    );
    for &(resource, placard) in &summary.needs {
        show(
            placard,
            nations
                .city(turn.active_major_nation(), &workforces)
                .predicted_need_after_refresh(
                    resource,
                    nations
                        .city(turn.active_major_nation(), &city_orders)
                        .population_growth
                        .quantity,
                ),
        );
    }
}

fn city_building_help(
    assets: &RetailAssetsResource,
    nation: MajorNationId,
    slot: CityFacilitySlot,
    technology: &TechnologyState,
    nations: &NationEntities,
    holdings: &Query<&Holdings>,
    city_orders: &Query<&CityOrders>,
    production: &Query<&Production>,
    pending_actions: &Query<&PendingActions>,
) -> String {
    let name = assets.string(slot.name_string());
    if !slot.is_capacity_center() {
        return name;
    }

    let expanding = if slot == CityFacilitySlot::PowerPlant {
        nations.city(nation, production).power_plant_upgrade_queued
    } else {
        city_is_expanding(nations.city(nation, city_orders), slot)
    };
    if city_building_level(
        nation,
        slot,
        technology,
        nations,
        holdings,
        production,
        pending_actions,
    ) == 0
    {
        let template = assets.get_string(0x2734, if expanding { 0x19 } else { 0x1a });
        return assets.fill_brackets(&template, &[&name]);
    }
    if slot == CityFacilitySlot::PowerPlant {
        let production = nations
            .city(nation, city_orders)
            .power_plant
            .progress
            .quantity;
        return assets.fill_brackets(
            &assets.get_string(0x2734, 0x1d),
            &[&name, &production.to_string()],
        );
    }
    let capacity = nations.city(nation, production).building_type(
        slot,
        nations.read(nation, pending_actions),
        nations.read(nation, holdings).0.len(),
    );
    let production = capacity - nations.city(nation, production).production_accum[slot];
    let template = assets.get_string(0x2734, if expanding { 0x1c } else { 0x1b });
    assets.fill_brackets(
        &template,
        &[&name, &production.to_string(), &capacity.to_string()],
    )
}

pub(super) fn render_city_hover(
    turn: Res<TurnState>,
    technology: Res<TechnologyState>,
    nations: Res<NationEntities>,
    holdings: Query<&Holdings>,
    city_orders: Query<&CityOrders>,
    production: Query<&Production>,
    pending_actions: Query<&PendingActions>,
    canvas: Single<(
        &RelativeCursorPosition,
        &CityCanvas,
        &DirectlyHovered,
        &mut HoverHelpText,
    )>,
    assets: Res<RetailAssetsResource>,
    mut outlines: Query<&mut Visibility>,
) {
    let (cursor, canvas, hovered, mut help) = canvas.into_inner();
    let nation = turn.active_major_nation();
    let selected = cursor
        .normalized
        .filter(|_| hovered.get() && cursor.cursor_over())
        .and_then(|position| canvas.building_at(position))
        .filter(|&slot| city_oil_industry_unlocked(nation, slot, &technology));
    let title = selected
        .map(|slot| {
            city_building_help(
                &assets,
                nation,
                slot,
                &technology,
                &nations,
                &holdings,
                &city_orders,
                &production,
                &pending_actions,
            )
        })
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
    turn: Res<TurnState>,
    technology: Res<TechnologyState>,
    nations: Res<NationEntities>,
    holdings: Query<&Holdings>,
    city_orders: Query<&CityOrders>,
    production: Query<&Production>,
    pending_actions: Query<&PendingActions>,
    canvas: Single<&CityCanvas>,
    mut assets: RetailUiAssets,
    mut pictures: Query<(&mut ImageNode, &mut Visibility), Without<CityAction>>,
    mut actions: Query<(&CityAction, &mut Visibility)>,
) {
    let nation = turn.active_major_nation();
    let orders = nations.city(nation, &city_orders);

    for building in &canvas.buildings {
        let slot = building.layout.slot;
        let (image, mut visibility) = pictures
            .get_mut(building.node)
            .expect("bound city building");
        let level = city_building_level(
            nation,
            slot,
            &technology,
            &nations,
            &holdings,
            &production,
            &pending_actions,
        );
        if let Some(picture) =
            city_building_picture(orders, nations.city(nation, &production), slot, level)
        {
            image
                .map_unchanged(|node| &mut node.image)
                .set_if_neq(assets.bottom_left_keyed_picture(picture));
            visibility.set_if_neq(Visibility::Inherited);
        } else {
            visibility.set_if_neq(Visibility::Hidden);
        }
    }
    for (action, mut visibility) in &mut actions {
        visibility.set_if_neq(
            if city_building_action_enabled(
                orders,
                nations.city(nation, &production),
                action.0.slot,
            ) {
                Visibility::Inherited
            } else {
                Visibility::Hidden
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::test_support;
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
        test_support::touch_game(app.world_mut());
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

    fn building_help(
        assets: &RetailAssetsResource,
        nation: MajorNationId,
        slot: CityFacilitySlot,
        world: &mut World,
    ) -> String {
        world.access(
            |technology: Res<TechnologyState>,
             nations: Res<NationEntities>,
             holdings: Query<&Holdings>,
             city_orders: Query<&CityOrders>,
             production: Query<&Production>,
             pending_actions: Query<&PendingActions>| {
                super::city_building_help(
                    assets,
                    nation,
                    slot,
                    &technology,
                    &nations,
                    &holdings,
                    &city_orders,
                    &production,
                    &pending_actions,
                )
            },
        )
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn city_food_counters_and_production_help_use_current_orders() -> anyhow::Result<()> {
        let mut parts = test_support::beginning_of_game_parts();
        let nation = MajorNationId::from_nation(parts.turn.active_nation).unwrap();
        let mut major = parts.nations.major(nation).clone();
        major.city.condition.food_substitution_count = 2;
        major.city.condition.starvation_population_loss = 1;
        major.city.production.power_available = 0;
        major.city.orders.power_plant.progress.quantity = 0;
        major.city.stockpile[ResourceKind::Fuel] = 1;
        major.economy.needs.need_target_by_type[ResourceKind::Fish] = 4;
        major.economy.needs.need_target_by_type[ResourceKind::Livestock] = 3;
        let mill = CityFacilitySlot::TextileMill;
        major.city.production.production_orders[mill] = 8;
        major.city.production.production_accum[mill] = 5;
        major.city.orders.expansions[ExpandableFacility::TextileMill]
            .progress
            .quantity = 1;
        let site = CityFacilitySlot::ClothingFactory;
        major.city.production.production_orders[site] = 0;
        parts.nations = NationRecords::new([(nation, major)], indexmap::IndexMap::new());
        let mut app = test_support::retail_app(AppState::City)?;
        crate::ui::insert_game_session_world(app.world_mut(), parts.with_loaded_stacks());
        app.add_plugins(CityPlugin);
        app.update();
        let world = app.world_mut();
        let summary = world.query::<&CitySummaryUi>().single(world)?;
        let power = summary.power;
        let assets = world.resource::<RetailAssetsResource>();
        let game = GameSnapshot::capture(world);
        for (placard, value, help) in [(summary.sick, "2", 1), (summary.dead, "1", 3)] {
            assert!(world.get::<InheritedVisibility>(placard).unwrap().get());
            let label = world.get::<PlacardParts>(placard).unwrap().text;
            assert_eq!(world.get::<Text>(label).unwrap().0, value);
            assert_eq!(
                world.get::<HoverHelpText>(placard).unwrap().0,
                assets.get_string(0x2734, help)
            );
        }
        let (_, meat) = summary
            .needs
            .iter()
            .find(|(kind, _)| *kind == ResourceKind::Livestock)
            .unwrap();
        let needed = test_support::transport_row_status(
            nation,
            TransportAllocation::FishAndLivestock,
            &mut game.clone().start(),
        )
        .requirement
        .unwrap();
        assert_eq!(
            world.get::<HoverHelpText>(*meat).unwrap().0,
            assets.fill_brackets(
                &assets.get_string(0x2734, 0x1e),
                &[&assets.get_string(0x2734, 0x1f), &needed.to_string(), "7"]
            )
        );
        assert_eq!(
            building_help(assets, nation, mill, &mut game.clone().start()),
            assets.fill_brackets(
                &assets.get_string(0x2734, 0x1c),
                &[&assets.string(mill.name_string()), "3", "8"]
            )
        );
        let site_help = building_help(assets, nation, site, &mut game.clone().start());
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
        assert!(!world.get::<InheritedVisibility>(power).unwrap().get());
        world.trigger(AdjustCityOrder {
            order: CityOrderId::PowerPlant,
            change: 6,
        });
        app.update();
        let world = app.world();
        assert!(world.get::<InheritedVisibility>(power).unwrap().get());
        assert_eq!(
            world.get::<HoverHelpText>(power).unwrap().0,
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
        test_support::beginning_of_game().install(app.world_mut());
        app.add_systems(Update, render_city_summary.run_if(city_summary_changed()));
        let mut placard = || {
            let text = app
                .world_mut()
                .spawn((Node::default(), Text::default()))
                .id();
            app.world_mut()
                .spawn((
                    Node {
                        width: px(20),
                        height: px(14),
                        ..default()
                    },
                    Visibility::Hidden,
                    PlacardParts { text },
                ))
                .id()
        };
        let summary = CitySummaryUi {
            labor: std::array::from_fn(|_| placard()),
            population: placard(),
            power: placard(),
            sick: placard(),
            dead: placard(),
            needs: std::array::from_fn(|_| (ResourceKind::Grain, placard())),
        };
        let population = summary.population;
        app.world_mut().spawn(summary);
        app.update();
        let label = app.world().get::<PlacardParts>(population).unwrap().text;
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
        test_support::touch_game(app.world_mut());
        app.update();
        assert_eq!(tick(&app), first);

        let expected = app.world().get::<Text>(label).unwrap().clone();
        app.world_mut().get_mut::<Text>(label).unwrap().0.clear();
        // An idle frame leaves the widget alone. The next refresh should restore it.
        app.update();
        assert!(app.world().get::<Text>(label).unwrap().0.is_empty());
        test_support::touch_game(app.world_mut());
        app.update();
        assert_eq!(app.world().get::<Text>(label).unwrap(), &expected);
    }

    #[test]
    fn city_strips_share_the_screen_clock_and_skip_hidden_frames() {
        let mut app = App::new();
        app.init_resource::<Time>()
            .add_systems(Update, animate_city_building_actions);
        let opened_at = Duration::from_secs(5);
        app.world_mut().resource_mut::<Time>().advance_by(opened_at);
        app.world_mut().spawn(CityCanvas {
            buildings: Vec::new(),
            opened_at,
        });
        let mut spawn = |slot| {
            let strip = CITY_BUILDING_ACTIONS
                .iter()
                .find(|strip| strip.slot == slot)
                .unwrap();
            let entity = app
                .world_mut()
                .spawn((
                    CityAction(strip),
                    ImageNode::default(),
                    Visibility::Inherited,
                ))
                .id();
            (entity, strip.frame_size[0] as f32)
        };
        let (mill, mill_width) = spawn(CityFacilitySlot::LumberMill);
        let (plant, plant_width) = spawn(CityFacilitySlot::PowerPlant);
        let advance = |app: &mut App, millis| {
            app.world_mut()
                .resource_mut::<Time>()
                .advance_by(Duration::from_millis(millis));
            app.update();
        };
        let shown = |app: &App, entity: Entity| {
            let image = app.world().entity(entity).get_ref::<ImageNode>().unwrap();
            (image.rect.unwrap().min.x, image.last_changed())
        };
        advance(&mut app, 0);
        let first = shown(&app, mill);
        assert_eq!(first.0, 0.);
        advance(&mut app, 320);
        assert_eq!(shown(&app, mill), first);
        assert_eq!(shown(&app, plant).0, plant_width);

        app.world_mut().entity_mut(mill).insert(Visibility::Hidden);
        advance(&mut app, 420);
        assert_eq!(shown(&app, mill), first);
        assert_eq!(shown(&app, plant).0, 3. * plant_width);
        app.world_mut()
            .entity_mut(mill)
            .insert(Visibility::Inherited);
        advance(&mut app, 1);
        assert_eq!(shown(&app, mill).0, 2. * mill_width);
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

    fn building_click(
        nation: MajorNationId,
        slot: CityFacilitySlot,
        world: &mut World,
    ) -> Option<CityBuildingClick> {
        world.access(
            |technology: Res<TechnologyState>,
             nations: Res<NationEntities>,
             holdings: Query<&Holdings>,
             production: Query<&Production>,
             pending_actions: Query<&PendingActions>| {
                super::city_building_click(
                    nation,
                    slot,
                    &technology,
                    &nations,
                    &holdings,
                    &production,
                    &pending_actions,
                )
            },
        )
    }

    #[test]
    fn beginning_of_game_does_not_open_unbuilt_oil_or_power() {
        let state = test_support::beginning_of_game();
        let world = &mut state.clone().start();
        let nation = MajorNationId::from_nation(state.turn.active_nation).unwrap();
        assert_eq!(
            building_click(nation, CityFacilitySlot::OilRefinery, world),
            None
        );
        assert_eq!(
            building_click(nation, CityFacilitySlot::PowerPlant, world),
            None
        );
        assert!(!city_oil_industry_unlocked(
            nation,
            CityFacilitySlot::OilRefinery,
            &state.technology
        ));
        assert_eq!(
            building_click(nation, CityFacilitySlot::TextileMill, world),
            Some(CityBuildingClick::Production)
        );
    }
}
