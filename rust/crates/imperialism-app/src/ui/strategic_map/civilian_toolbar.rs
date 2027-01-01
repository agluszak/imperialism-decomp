//! Right-hand civilian command page (`uciv` / `TCivToolbar` + `TCivDescription`).

use super::super::format_currency;
use super::super::retail::{RetailTextAssets, RetailUiAssets, absolute_node};
use super::MapSelection;
use super::map_modals::{spawn_civilian_disband, spawn_civilian_roster};
use super::toolbar::ToolbarWidgets;
use crate::ui::generated::CivToolbar;
use crate::ui::input::{ScreenAction, bind_screen_action};
use crate::ui::retail::resources::CivilianUnitKindRetailResources;
use crate::ui::strategic_map::map_interaction::{order_from_map, show_next_cycle};
use bevy::prelude::*;
use bevy::ui::InteractionDisabled;
use imperialism_formats::*;
use imperialism_model::*;
use imperialism_simulation::*;

const CIVILIAN_LEGEND_GROUP: u16 = 0x272d;
const RESOURCE_ICON_ATLAS: PictureId = PictureId::new(750);
const DEVELOPMENT_STRIP_ATLAS: PictureId = PictureId::new(751);
const TERRAIN_ICON_ATLAS: PictureId = PictureId::new(801);
const RESOURCE_ICON_SIZE: Vec2 = Vec2::new(20.0, 24.0);
const TERRAIN_ICON_SIZE: Vec2 = Vec2::new(20.0, 20.0);
const DEVELOPMENT_FRAME_SIZE: Vec2 = Vec2::new(38.0, 26.0);
const ENGINEER_BUILDING_ICON_SIZE: Vec2 = Vec2::new(27.0, 20.0);
const LEGEND_PANEL_WIDTH: f32 = 123.0;
const TRANSPARENT_INDEX: u8 = 0x10;
const NAME_PALETTE: u8 = 0x28;
const NAME_SHADOW_PALETTE: u8 = 0;
const LEGEND_PALETTE: u8 = 0x28;

/// `g_anTargetTileProfileByCivilianClassAndSlot`.
const TARGET_TILE_PROFILES: CivilianUnitTable<[Option<i16>; 5]> = CivilianUnitTable::from_array([
    [Some(8), Some(9), None, None, None],
    [Some(8), Some(9), Some(10), Some(11), Some(12)],
    [Some(6), Some(5), Some(2), None, None],
    [Some(13), None, None, None, None],
    [None, None, None, None, Some(0)],
    [Some(3), Some(7), None, None, None],
    [None, None, None, None, Some(0)],
    [None, None, None, None, Some(0)],
    [Some(10), Some(11), Some(12), None, None],
]);

const DEVELOPMENT_STRIP_BASE_X: CivilianUnitTable<Option<i16>> = CivilianUnitTable::from_array([
    Some(228),
    None,
    Some(0),
    Some(114),
    None,
    Some(798),
    Some(912),
    Some(1064),
    Some(684),
]);
const DEVELOPER_MAX_ROWS: CivilianUnitTable<usize> =
    CivilianUnitTable::from_array([2, 0, 3, 1, 0, 2, 0, 0, 3]);
const DEVELOPER_ROW_ICON_X: [i16; 12] =
    [0, 0, 0, 0x237, 0, 0, 0x21c, 0x24c, 0, 0x216, 0x237, 0x258];
/// Window origin of `back` while `uciv` is at the civilian Locate point (0, 0x8f).
const LEGEND_WINDOW_ORIGIN: IVec2 = IVec2::new(517, 182);

pub(super) struct CivilianToolbarView {
    pub(super) page: Entity,
    portrait: Entity,
    legend: Entity,
    commands: [Entity; 4],
    atlases: LegendAtlases,
    layout: Option<LegendLayout>,
    count_labels: [Option<Entity>; 5],
}

struct LegendAtlases {
    resources: Handle<Image>,
    development: Handle<Image>,
    terrain: Handle<Image>,
}

pub(super) fn bind_civilian_toolbar(
    commands: &mut Commands,
    assets: &mut RetailUiAssets,
    scene: &CivToolbar,
) -> CivilianToolbarView {
    commands.entity(scene.unit).insert(Visibility::Hidden);
    let atlases = LegendAtlases {
        resources: transparent_atlas(assets, RESOURCE_ICON_ATLAS),
        development: transparent_atlas(assets, DEVELOPMENT_STRIP_ATLAS),
        terrain: transparent_atlas(assets, TERRAIN_ICON_ATLAS),
    };
    let [sleep, later, done] = [
        (scene.dfnd, CivilianIdleOrderMode::Sleep),
        (scene.latr, CivilianIdleOrderMode::Later),
        (scene.done, CivilianIdleOrderMode::Done),
    ]
    .map(|(entity, mode)| {
        commands.entity(entity).insert(InteractionDisabled);
        bind_screen_action(
            commands,
            entity,
            move |_: On<ScreenAction>, mut commands: Commands| {
                order_from_map(
                    &mut commands,
                    move |from, world| {
                        imperialism_simulation::finish_civilian(from, mode, world).ok()
                    },
                    show_next_cycle,
                );
            },
        );
        entity
    });
    let disband = scene.garr;
    commands.entity(disband).insert(InteractionDisabled);
    bind_screen_action(
        commands,
        disband,
        |press: On<ScreenAction>, mut commands: Commands, selection: Single<&MapSelection>| {
            let Some(unit) = selection.civilian() else {
                return;
            };
            if press.ctrl {
                spawn_civilian_roster(&mut commands);
            } else {
                spawn_civilian_disband(&mut commands, unit);
            }
        },
    );
    CivilianToolbarView {
        page: scene.node,
        portrait: scene.unit,
        legend: scene.back,
        commands: [sleep, later, done, disband],
        atlases,
        layout: None,
        count_labels: [None; 5],
    }
}

/// A change of profession or relevant technology can add/remove icons.
/// Changing tiles or switching between two units of the same profession
/// only affects the counts, which have stable text entities.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LegendLayout {
    Engineer { blocked: [bool; 4] },
    Prospector { columns: usize },
    Developer,
    Specialist(SpecialistLegend),
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct SpecialistLegend {
    kind: CivilianUnitKind,
    strip_x: i16,
    yields: [Option<i16>; 4],
    rows: usize,
}

impl LegendLayout {
    fn new(kind: CivilianUnitKind, turn: &TurnState, technology_state: &TechnologyState) -> Self {
        let nation = MajorNationId::from_nation(turn.active_nation)
            .expect("civilian toolbar requires an active major nation");
        let technology = technology_state;
        match kind {
            CivilianUnitKind::Engineer => {
                let steam = technology.researched(nation, Technology::CompoundSteamEngine);
                Self::Engineer {
                    blocked: [
                        !technology.researched(nation, Technology::IronRailroadBridge),
                        !steam,
                        !steam,
                        !technology.researched(nation, Technology::Dynamite),
                    ],
                }
            }
            CivilianUnitKind::Prospector => Self::Prospector {
                columns: if technology.researched(nation, Technology::StreamlinedHulls) {
                    5
                } else {
                    2
                },
            },
            CivilianUnitKind::Developer => Self::Developer,
            _ => {
                let levels = &technology.university_by_nation[nation].requirement_levels;
                let resources = CIVILIAN_RESOURCE_SPECIALTIES[kind];
                let level = resources
                    .into_iter()
                    .flatten()
                    .map(|r| levels[r].retail())
                    .max()
                    .unwrap_or_default();
                let base = DEVELOPMENT_STRIP_BASE_X[kind].expect("specialist development strip");
                let no_cotton = kind == CivilianUnitKind::Farmer
                    && levels[ResourceKind::Cotton] == UniversityRequirementLevel::None;
                Self::Specialist(SpecialistLegend {
                    kind,
                    strip_x: base + i16::from(level.saturating_sub(1)) * 38,
                    yields: resources.map(|resource| {
                        resource.map(|r| resource_development_yield(r, levels[r].retail()))
                    }),
                    rows: DEVELOPER_MAX_ROWS[kind] - usize::from(no_cotton),
                })
            }
        }
    }
}

impl CivilianToolbarView {
    pub(super) fn render(
        &mut self,
        commands: &mut Commands,
        widgets: &mut ToolbarWidgets,
        civilian: Option<Entity>,
        turn: &TurnState,
        map: &MapMgr,
        provinces: &ProvinceEntities,
        forts: &Query<&Fortification>,
        technology: &TechnologyState,
        diplomacy: &DiplomacyState,
        nations: &NationEntities,
        holdings: &Query<&Holdings>,
        towns: &Query<&Towns>,
        town_tiles: &Query<&TownTile>,
        town_states: &Query<&TownState>,
        civilians: &StandingCivilians,
        work: &CurrentWork,
    ) {
        let Some(((_, _, _, &location, _), (&kind, _))) =
            civilian.and_then(|unit| civilians.get(unit).ok().zip(work.get(unit).ok()))
        else {
            if self.layout.take().is_some() {
                self.count_labels = [None; 5];
                commands.entity(self.legend).despawn_children();
                commands.entity(self.portrait).insert(Visibility::Hidden);
                for &button in &self.commands {
                    commands.entity(button).insert(InteractionDisabled);
                }
            }
            return;
        };
        let layout = LegendLayout::new(kind, turn, technology);
        let counts = match layout {
            LegendLayout::Prospector { .. }
            | LegendLayout::Specialist(SpecialistLegend { rows: 1.., .. }) => {
                civilian_legend_target_counts(
                    kind,
                    location,
                    turn.active_nation,
                    map,
                    provinces,
                    forts,
                    technology,
                    diplomacy,
                    nations,
                    holdings,
                    towns,
                    town_tiles,
                    town_states,
                )
            }
            _ => [0; 5],
        };
        if self.layout == Some(layout) {
            for (label, count) in self.count_labels.into_iter().zip(counts) {
                if let Some(label) = label {
                    widgets.set_count(label, Some(i32::from(count)));
                }
            }
            return;
        }

        if self.layout.is_none() {
            for &button in &self.commands {
                commands.entity(button).remove::<InteractionDisabled>();
            }
        }
        self.layout = Some(layout);
        self.count_labels = [None; 5];
        commands.entity(self.legend).despawn_children();
        let picture = widgets.assets.picture(kind.portrait_picture());
        commands
            .entity(self.portrait)
            .insert((ImageNode::new(picture), Visibility::Inherited));
        self.spawn_legend(commands, &widgets.assets, kind, layout, counts);
    }
}

fn civilian_legend_target_counts(
    kind: CivilianUnitKind,
    location: CivilianLocation,
    nation: NationId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    forts: &Query<&Fortification>,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    holdings: &Query<&Holdings>,
    towns: &Query<&Towns>,
    town_tiles: &Query<&TownTile>,
    town_states: &Query<&TownState>,
) -> [i16; 5] {
    let mut counts = [0; 5];
    let Some(tile) = location.tile() else {
        return counts;
    };
    let Some(owner) = map[tile].owner_nation.and_then(TileOwnerTag::nation) else {
        return counts;
    };
    if !nations.contains(owner) {
        return counts;
    }
    let profiles = TARGET_TILE_PROFILES[kind];
    for &province in &nations.read(owner, holdings).0 {
        for &linked in &map.provinces[province].linked_tiles {
            let profile = i16::from(map[linked].gate);
            if let Some(slot) = profiles
                .iter()
                .position(|&expected| expected == Some(profile))
                && is_civilian_target_eligible(
                    nation,
                    kind,
                    location,
                    linked,
                    map,
                    provinces,
                    forts,
                    technology,
                    diplomacy,
                    nations,
                    towns,
                    town_tiles,
                    town_states,
                )
            {
                counts[slot] += 1;
            }
        }
    }
    counts
}

impl CivilianToolbarView {
    fn spawn_legend(
        &mut self,
        commands: &mut Commands,
        assets: &RetailTextAssets,
        kind: CivilianUnitKind,
        layout: LegendLayout,
        counts: [i16; 5],
    ) {
        let legend = self.legend;
        let labels = &mut self.count_labels;
        let atlases = &self.atlases;
        let name = assets.string(kind.name_string());
        let (name_font, name_layout, name_line_height, _) =
            assets.text_style(RetailTextStylePreset::built(12, 1));
        spawn_legend_text(
            commands,
            legend,
            name,
            0.0,
            0x46 as f32,
            LEGEND_PANEL_WIDTH,
            name_font,
            name_layout,
            name_line_height,
            assets.palette_color(NAME_PALETTE),
            Some(TextShadow {
                offset: Vec2::ONE,
                color: assets.palette_color(NAME_SHADOW_PALETTE),
            }),
        );
        match layout {
            LegendLayout::Prospector { columns } => {
                spawn_prospector_legend(commands, assets, legend, columns, atlases, counts, labels)
            }
            LegendLayout::Engineer { blocked } => {
                spawn_engineer_legend(commands, assets, legend, blocked, atlases)
            }
            LegendLayout::Developer => {}
            LegendLayout::Specialist(details) => {
                spawn_specialist_legend(commands, assets, legend, details, atlases, counts, labels)
            }
        }
    }
}

fn spawn_engineer_legend(
    commands: &mut Commands,
    assets: &RetailTextAssets,
    legend: Entity,
    cannot_build: [bool; 4],
    atlases: &LegendAtlases,
) {
    let (font, layout, line_height, _) = legend_text_style(assets);
    let color = assets.palette_color(LEGEND_PALETTE);
    spawn_legend_text(
        commands,
        legend,
        legend_string(assets, 6),
        12.0,
        96.0,
        100.0,
        font.clone(),
        layout,
        line_height,
        color,
        None,
    );
    let buildings = [
        (7, 2000, 347.0, 110.0, 120.0),
        (8, 3000, 374.0, 134.0, 144.0),
        (9, 5000, 320.0, 158.0, 168.0),
    ];
    for (label, cost, source_x, icon_y, text_y) in buildings {
        spawn_atlas_icon(
            commands,
            legend,
            atlases.terrain.clone(),
            Vec2::new(10.0, icon_y),
            ENGINEER_BUILDING_ICON_SIZE,
            Vec2::new(source_x, 0.0),
        );
        spawn_legend_text(
            commands,
            legend,
            legend_string(assets, label),
            40.0,
            text_y,
            44.0,
            font.clone(),
            layout,
            line_height,
            color,
            None,
        );
        spawn_legend_text(
            commands,
            legend,
            format_currency(cost),
            84.0,
            text_y,
            36.0,
            font.clone(),
            layout,
            line_height,
            color,
            None,
        );
    }
    spawn_legend_text(
        commands,
        legend,
        legend_string(assets, 10),
        0.0,
        212.0,
        LEGEND_PANEL_WIDTH,
        font,
        TextLayout::justify(Justify::Center),
        line_height,
        color,
        None,
    );
    let terrain_icons = [10_i16, 7, 8, 9];
    let mut icon_x = 10.0;
    let mut icon_y = 216.0;
    for (slot, blocked) in cannot_build.into_iter().enumerate() {
        if !blocked {
            continue;
        }
        spawn_atlas_icon(
            commands,
            legend,
            atlases.terrain.clone(),
            Vec2::new(icon_x, icon_y),
            TERRAIN_ICON_SIZE,
            Vec2::new(f32::from(terrain_icons[slot]) * 20.0, 0.0),
        );
        if icon_x < 94.0 {
            icon_x += 28.0;
        } else {
            icon_x = 10.0;
            icon_y += 22.0;
        }
    }
}

fn spawn_prospector_legend(
    commands: &mut Commands,
    assets: &RetailTextAssets,
    legend: Entity,
    column_count: usize,
    atlases: &LegendAtlases,
    counts: [i16; 5],
    labels: &mut [Option<Entity>; 5],
) {
    let (font, layout, line_height, _) = legend_text_style(assets);
    let color = assets.palette_color(LEGEND_PALETTE);
    spawn_legend_text(
        commands,
        legend,
        legend_string(assets, 5),
        5.0,
        96.0,
        110.0,
        font.clone(),
        layout,
        line_height,
        color,
        None,
    );
    let column_resources: [[i16; 4]; 5] = [
        [3, 4, -1, -1],
        [3, 4, 0x16, 0x15],
        [6, -1, -1, -1],
        [6, -1, -1, -1],
        [6, -1, -1, -1],
    ];
    let mut column_top = 0x68 as f32;
    for column in 0..column_count {
        let mut icon_top = column_top;
        if column == 1 {
            icon_top += 12.0;
        }
        let terrain = TARGET_TILE_PROFILES[CivilianUnitKind::Prospector][column]
            .expect("prospector legend columns have terrain profiles");
        spawn_atlas_icon(
            commands,
            legend,
            atlases.terrain.clone(),
            Vec2::new(12.0, icon_top),
            TERRAIN_ICON_SIZE,
            Vec2::new(f32::from(terrain) * 20.0, 0.0),
        );
        labels[column] = Some(spawn_legend_text(
            commands,
            legend,
            counts[column].to_string(),
            34.0,
            icon_top + 20.0,
            24.0,
            font.clone(),
            layout,
            line_height,
            color,
            None,
        ));
        let mut first_row_right = 0x3c as f32;
        let mut second_row_x = 0.0;
        for resource in column_resources[column] {
            if resource == -1 {
                first_row_right += 0x1e as f32;
                second_row_x += 0x20 as f32;
                continue;
            }
            let dest = if first_row_right < 0x78 as f32 {
                Vec2::new(first_row_right - 20.0, column_top - 4.0)
            } else {
                Vec2::new(second_row_x - 24.0, column_top + 24.0)
            };
            spawn_atlas_icon(
                commands,
                legend,
                atlases.resources.clone(),
                dest,
                RESOURCE_ICON_SIZE,
                Vec2::new(f32::from(resource) * 20.0, 0.0),
            );
            first_row_right += 0x1e as f32;
            second_row_x += 0x20 as f32;
        }
        column_top += 0x1c as f32;
        if column == 1 {
            column_top += 0x18 as f32;
        }
    }
}

fn spawn_specialist_legend(
    commands: &mut Commands,
    assets: &RetailTextAssets,
    legend: Entity,
    details: SpecialistLegend,
    atlases: &LegendAtlases,
    counts: [i16; 5],
    labels: &mut [Option<Entity>; 5],
) {
    let SpecialistLegend {
        kind,
        strip_x,
        yields,
        rows,
    } = details;
    let (font, layout, line_height, _) = legend_text_style(assets);
    let color = assets.palette_color(LEGEND_PALETTE);
    spawn_legend_text(
        commands,
        legend,
        legend_string(assets, 1),
        0.0,
        0x6a as f32,
        LEGEND_PANEL_WIDTH,
        font.clone(),
        TextLayout::justify(Justify::Center),
        line_height,
        color,
        None,
    );
    spawn_atlas_icon(
        commands,
        legend,
        atlases.development.clone(),
        Vec2::new(
            LEGEND_PANEL_WIDTH / 2.0 - 11.0,
            0x12c as f32 - LEGEND_WINDOW_ORIGIN.y as f32,
        ),
        DEVELOPMENT_FRAME_SIZE,
        Vec2::new(f32::from(strip_x), 0.0),
    );
    spawn_legend_text(
        commands,
        legend,
        legend_string(assets, 2),
        0.0,
        0xa2 as f32,
        LEGEND_PANEL_WIDTH,
        font.clone(),
        TextLayout::justify(Justify::Center),
        line_height,
        color,
        None,
    );
    let yield_anchors = [
        IVec2::new(540, 353),
        IVec2::new(588, 353),
        IVec2::new(540, 378),
        IVec2::new(588, 378),
    ];
    for (slot, resource) in CIVILIAN_RESOURCE_SPECIALTIES[kind].into_iter().enumerate() {
        let Some(resource) = resource else {
            continue;
        };
        let mut dest = yield_anchors[slot] - LEGEND_WINDOW_ORIGIN;
        if matches!(kind, CivilianUnitKind::Forester | CivilianUnitKind::Driller) {
            dest.x += 0x1b;
        }
        spawn_atlas_icon(
            commands,
            legend,
            atlases.resources.clone(),
            Vec2::new(dest.x as f32, dest.y as f32),
            RESOURCE_ICON_SIZE,
            Vec2::new(f32::from(resource.retail()) * 20.0, 0.0),
        );
        spawn_legend_text(
            commands,
            legend,
            yields[slot].expect("specialty yield").to_string(),
            dest.x as f32 + 24.0,
            dest.y as f32 + 20.0,
            24.0,
            font.clone(),
            layout,
            line_height,
            color,
            None,
        );
    }
    for row in 0..rows {
        let Some(terrain) = TARGET_TILE_PROFILES[kind][row] else {
            continue;
        };
        let icon_x = DEVELOPER_ROW_ICON_X[row + 3 * rows] - LEGEND_WINDOW_ORIGIN.x as i16;
        spawn_atlas_icon(
            commands,
            legend,
            atlases.terrain.clone(),
            Vec2::new(
                f32::from(icon_x),
                0x1a6 as f32 - LEGEND_WINDOW_ORIGIN.y as f32,
            ),
            TERRAIN_ICON_SIZE,
            Vec2::new(f32::from(terrain) * 20.0, 0.0),
        );
        labels[row] = Some(spawn_legend_text(
            commands,
            legend,
            counts[row].to_string(),
            f32::from(icon_x) + 24.0,
            0x100 as f32,
            24.0,
            font.clone(),
            layout,
            line_height,
            color,
            None,
        ));
    }
}

fn legend_string(assets: &crate::RetailAssetsResource, index: i16) -> String {
    assets.ui_string(CIVILIAN_LEGEND_GROUP, (index + 1) as u16)
}

fn legend_text_style(
    assets: &RetailTextAssets,
) -> (TextFont, TextLayout, bevy::text::LineHeight, bool) {
    assets.text_style(RetailTextStylePreset::built(10, -2))
}

#[allow(clippy::too_many_arguments)]
fn spawn_legend_text(
    commands: &mut Commands,
    legend: Entity,
    value: String,
    left: f32,
    top: f32,
    width: f32,
    font: TextFont,
    layout: TextLayout,
    line_height: bevy::text::LineHeight,
    color: Color,
    shadow: Option<TextShadow>,
) -> Entity {
    let mut entity = commands.spawn((
        absolute_node(left, top, width, 16),
        Text::new(value),
        font,
        layout,
        line_height,
        TextColor(color),
        Pickable::IGNORE,
        ChildOf(legend),
    ));
    if let Some(shadow) = shadow {
        entity.insert(shadow);
    }
    entity.id()
}

fn spawn_atlas_icon(
    commands: &mut Commands,
    legend: Entity,
    atlas: Handle<Image>,
    dest: Vec2,
    size: Vec2,
    source: Vec2,
) {
    commands.spawn((
        absolute_node(dest.x, dest.y, size.x, size.y),
        ImageNode {
            image: atlas,
            rect: Some(Rect::from_corners(source, source + size)),
            ..default()
        },
        Pickable::IGNORE,
        ChildOf(legend),
    ));
}

fn transparent_atlas(assets: &mut RetailUiAssets, picture_id: PictureId) -> Handle<Image> {
    assets.keyed_picture(picture_id, TRANSPARENT_INDEX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::test_support::{
        beginning_of_game_parts_with, beginning_of_game_with, strategic_map_beginning_context,
    };

    fn fixture_state() -> GameSnapshot {
        beginning_of_game_with(strategic_map_beginning_context())
    }

    #[test]
    fn legend_counts_owned_unvisited_profile_tiles() {
        let world = &mut fixture_state().start();
        let (kind, counts) = world.access(
            |turn: Res<TurnState>,
             map: Res<MapMgr>,
             provinces: Res<ProvinceEntities>,
             forts: Query<&Fortification>,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<NationEntities>,
             holdings: Query<&Holdings>,
             towns: Query<&Towns>,
             town_tiles: Query<&TownTile>,
             town_states: Query<&TownState>,
             civilians: StandingCivilians,
             work: CurrentWork| {
                use CivilianUnitKind::*;
                let nation = turn.active_nation;
                let (kind, location) = civilians_of(nation, &civilians)
                    .into_iter()
                    .map(|unit| (*work.get(unit).unwrap().0, *civilians.get(unit).unwrap().3))
                    .find(|(kind, _)| !matches!(kind, Engineer | Developer))
                    .expect("the nation has a specialist");
                let counts = civilian_legend_target_counts(
                    kind,
                    location,
                    nation,
                    &map,
                    &provinces,
                    &forts,
                    &technology,
                    &diplomacy,
                    &nations,
                    &holdings,
                    &towns,
                    &town_tiles,
                    &town_states,
                );
                (kind, counts)
            },
        );
        let profiles = TARGET_TILE_PROFILES[kind];
        for (slot, profile) in profiles.iter().copied().enumerate() {
            if profile.is_none() {
                assert_eq!(counts[slot], 0, "unused legend slot {slot} for {:?}", kind);
            }
        }
        assert!(
            counts.iter().any(|&count| count > 0),
            "{:?} legend should count matching owned tiles, got {counts:?}",
            kind
        );
    }

    #[test]
    fn streamlined_hulls_only_changes_the_prospector_layout() {
        let game = |status| {
            let mut parts = beginning_of_game_parts_with(strategic_map_beginning_context());
            let nation = MajorNationId::from_nation(parts.turn.active_nation).unwrap();
            parts.technology.research_status_by_nation[nation][Technology::StreamlinedHulls] =
                status;
            parts.with_loaded_stacks()
        };
        let before = game(TechnologyResearchStatus::Pending);
        let after = game(TechnologyResearchStatus::Researched);
        let layout =
            |game: &GameSnapshot, kind| LegendLayout::new(kind, &game.turn, &game.technology);
        let prospector = CivilianUnitKind::Prospector;
        assert!(matches!(
            layout(&before, prospector),
            LegendLayout::Prospector { columns: 2 }
        ));
        assert!(matches!(
            layout(&after, prospector),
            LegendLayout::Prospector { columns: 5 }
        ));
        for kind in [
            CivilianUnitKind::Engineer,
            CivilianUnitKind::Miner,
            CivilianUnitKind::Developer,
        ] {
            assert!(layout(&before, kind) == layout(&after, kind));
        }
    }
}
