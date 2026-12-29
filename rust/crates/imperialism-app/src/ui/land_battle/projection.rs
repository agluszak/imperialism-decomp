use super::*;
use crate::ui::tactical_viewport::UNIT_SPRITE_LIFT_PX;

#[derive(Component)]
pub(super) struct LandBattleSelection(u128);

/// Non-zero rows from retail `g_aTacticalUnitFacingOffsetTable[29][7][2]`.
const TACTICAL_UNIT_FACING_OFFSETS: [[[(i32, i32); 2]; 7]; 12] = [
    [
        [(7, 18), (7, 18)],
        [(0, 16), (0, 16)],
        [(2, 17), (2, 17)],
        [(-1, 17), (-1, 17)],
        [(7, 18), (7, 18)],
        [(6, 18), (6, 18)],
        [(6, 13), (6, 13)],
    ],
    [
        [(5, 16), (-4, 18)],
        [(6, 17), (-9, 18)],
        [(5, 13), (-11, 18)],
        [(0, 18), (-12, 18)],
        [(7, 16), (-4, 18)],
        [(5, 10), (-3, 15)],
        [(9, 13), (-6, 13)],
    ],
    [
        [(4, 18), (-2, 18)],
        [(2, 16), (-5, 17)],
        [(0, 16), (-7, 17)],
        [(-5, 17), (-10, 18)],
        [(3, 16), (-3, 18)],
        [(3, 16), (-4, 17)],
        [(3, 16), (-3, 17)],
    ],
    [
        [(11, 15), (-7, 17)],
        [(7, 15), (-9, 16)],
        [(5, 15), (-15, 16)],
        [(1, 15), (-15, 16)],
        [(8, 15), (-7, 16)],
        [(9, 15), (-8, 13)],
        [(10, 11), (-10, 11)],
    ],
    [
        [(6, 19), (6, 19)],
        [(2, 16), (2, 16)],
        [(0, 16), (0, 16)],
        [(-6, 20), (-6, 20)],
        [(3, 17), (3, 17)],
        [(5, 16), (5, 16)],
        [(3, 15), (3, 15)],
    ],
    [
        [(9, 15), (-2, 18)],
        [(5, 14), (-5, 16)],
        [(6, 13), (-6, 15)],
        [(1, 15), (-8, 18)],
        [(10, 15), (-3, 16)],
        [(10, 13), (-3, 15)],
        [(9, 14), (-4, 15)],
    ],
    [
        [(3, 18), (-3, 19)],
        [(1, 17), (-5, 18)],
        [(-1, 17), (-8, 17)],
        [(-4, 17), (-10, 19)],
        [(4, 17), (-3, 20)],
        [(5, 17), (-3, 18)],
        [(4, 16), (-4, 18)],
    ],
    [
        [(11, 16), (-3, 19)],
        [(8, 15), (-7, 16)],
        [(5, 14), (-8, 16)],
        [(0, 16), (-9, 19)],
        [(7, 15), (-2, 17)],
        [(12, 14), (0, 14)],
        [(8, 15), (-3, 13)],
    ],
    [
        [(4, 18), (1, 18)],
        [(2, 15), (-2, 16)],
        [(3, 15), (-5, 16)],
        [(-6, 16), (-7, 16)],
        [(6, 17), (0, 17)],
        [(3, 16), (2, 16)],
        [(4, 12), (-1, 16)],
    ],
    [
        [(4, 16), (2, 16)],
        [(-1, 15), (-3, 12)],
        [(-4, 14), (-6, 13)],
        [(-8, 17), (-8, 15)],
        [(2, 15), (3, 14)],
        [(3, 14), (-2, 13)],
        [(0, 13), (0, 13)],
    ],
    [
        [(4, 19), (0, 16)],
        [(2, 16), (-1, 15)],
        [(1, 15), (-5, 15)],
        [(-6, 18), (-5, 18)],
        [(5, 17), (3, 15)],
        [(3, 16), (0, 15)],
        [(3, 15), (0, 14)],
    ],
    [
        [(8, 14), (-6, 13)],
        [(3, 13), (-6, 12)],
        [(4, 13), (-9, 13)],
        [(0, 15), (-8, 13)],
        [(7, 14), (-5, 13)],
        [(6, 13), (-7, 13)],
        [(7, 9), (-6, 8)],
    ],
];

pub(super) fn project_land_battle(
    mut commands: Commands,
    time: Res<Time>,
    session: Res<GameSession>,
    field: Single<(&LandBattlefield, Ref<LandBattleVisuals>)>,
) {
    let (view, visuals) = field.into_inner();
    if !session.is_changed() && !visuals.is_added() {
        return;
    }
    let Some(battle) = session.game.army_battle() else {
        return;
    };
    if visuals.is_added() {
        project_scenery(&mut commands, view.scenery, battle, &visuals);
    }
    let map = land_viewport(battle.column_count(), 0);
    let tiles: Vec<_> = battle.tiles().collect();
    commands.entity(view.pieces).despawn_children();
    project_tile_atlases(&mut commands, view.pieces, battle, &map, &visuals, &tiles);
    project_guides(
        &mut commands,
        view.pieces,
        battle,
        &map,
        &visuals,
        &tiles,
        &session.game.selected_army_unit_reachable_hexes(),
    );
    let selected = session.game.selected_army_unit().map(|unit| unit.id);
    for unit in battle.units() {
        let Some(hex) = unit.hex else { continue };
        project_unit(
            &mut commands,
            view.pieces,
            &map,
            &visuals,
            &tiles,
            unit,
            hex,
            (selected == Some(unit.id)).then_some(time.elapsed().as_millis()),
        );
    }
}

fn project_scenery(
    commands: &mut Commands,
    field: Entity,
    battle: &ArmyBattle,
    visuals: &LandBattleVisuals,
) {
    commands.entity(field).despawn_children();
    let source_offset = (TacticalHex::COLUMNS - battle.column_count()) * TACTICAL_TILE_WIDTH_PX;
    let art = |left, width, image, z| {
        (
            ChildOf(field),
            Node {
                position_type: PositionType::Absolute,
                left: px(left - source_offset),
                top: px(0),
                width: px(width),
                height: px(TACTICAL_SURFACE_HEIGHT_PX),
                ..default()
            },
            ImageNode::new(image),
            Pickable::IGNORE,
            ZIndex(z),
        )
    };
    commands.spawn(art(
        0,
        TACTICAL_SURFACE_WIDTH_PX,
        visuals.backdrop.clone(),
        -2,
    ));
    if battle.fort_level() != FortLevel::None {
        commands.spawn(art(
            TACTICAL_SURFACE_WIDTH_PX - FORT_STRIP_WIDTH_PX,
            FORT_STRIP_WIDTH_PX,
            visuals.fort_strip.clone(),
            -1,
        ));
    }
}

fn project_guides(
    commands: &mut Commands,
    field: Entity,
    battle: &ArmyBattle,
    map: &TacticalViewport,
    visuals: &LandBattleVisuals,
    tiles: &[ArmyTileView],
    reachable: &[TacticalHex],
) {
    if battle.stage() == ArmyBattleStage::Deploying {
        for &hex in reachable {
            if hex.row() > 0 && !tiles[hex.index() as usize].occupied {
                spawn_guide(
                    commands,
                    field,
                    map,
                    hex,
                    [visuals.guide_primary, visuals.guide_secondary],
                );
            }
        }
    }
    let side = battle.active_side();
    for &hex in reachable {
        let accent = if (hex.row() < 2 && side == BattleSide::Attacker)
            || (hex.column() == battle.column_count() - 1 && side == BattleSide::Defender)
        {
            visuals.selection_color
        } else if tiles[hex.index() as usize].threatened {
            visuals.stat_background
        } else {
            visuals.morale_color
        };
        spawn_guide(commands, field, map, hex, [visuals.inset_color, accent]);
    }
}

fn project_unit(
    commands: &mut Commands,
    field: Entity,
    map: &TacticalViewport,
    visuals: &LandBattleVisuals,
    tiles: &[ArmyTileView],
    unit: ArmyUnitView,
    hex: TacticalHex,
    selected_since: Option<u128>,
) {
    let (x, y, width, height) = hex_unit_xywh(map, hex);
    let root = commands
        .spawn((
            LandBattleUnit(unit.id),
            ChildOf(field),
            Node {
                position_type: PositionType::Absolute,
                left: px(x),
                top: px(y),
                width: px(width),
                height: px(height),
                ..default()
            },
            Pickable::IGNORE,
            ZIndex(2),
        ))
        .id();
    if let Some(now) = selected_since {
        spawn_hex_outline(
            commands,
            root,
            visuals.selection_color,
            3,
            UNIT_SPRITE_LIFT_PX,
            Some(now),
        );
        spawn_hex_outline(
            commands,
            root,
            visuals.inset_color,
            4,
            UNIT_SPRITE_LIFT_PX,
            None,
        );
    }
    spawn_unit_stat_bars(
        commands,
        root,
        unit,
        [
            visuals.stat_background,
            visuals.strength_color,
            visuals.morale_color,
        ],
    );
    spawn_unit_status_flag(commands, root, unit, visuals);
    let tile = tiles[hex.index() as usize];
    if (24..=26).contains(&unit.unit_type.retail()) && tile.trench_mask != 0 {
        return;
    }
    let (dx, dy) = if tile.unit_cover {
        tactical_unit_facing_offset(unit, tactical_unit_orientation(tiles, hex))
    } else {
        (0, 0)
    };
    let source = Vec2::new(
        f32::from(unit.unit_type.retail()) * TACTICAL_UNIT_CELL_PX as f32,
        match unit.side {
            BattleSide::Attacker => 0.0,
            BattleSide::Defender => TACTICAL_UNIT_CELL_PX as f32,
        },
    );
    commands.spawn((
        ChildOf(root),
        Node {
            position_type: PositionType::Absolute,
            left: px(dx),
            top: px(dy),
            width: px(width),
            height: px(height),
            ..default()
        },
        ImageNode {
            image: visuals.unit_atlas.clone(),
            rect: Some(Rect::from_corners(
                source,
                source + Vec2::splat(TACTICAL_UNIT_CELL_PX as f32),
            )),
            ..default()
        },
        Pickable::IGNORE,
    ));
}

fn tactical_unit_orientation(tiles: &[ArmyTileView], hex: TacticalHex) -> usize {
    const ORIENTATION: [usize; 8] = [6, 3, 5, 1, 6, 0, 2, 4];
    let neighbors = tactical_neighbors(hex.index());
    let covered = |index: i32| {
        usize::try_from(index)
            .ok()
            .and_then(|index| tiles.get(index))
            .is_some_and(|tile| tile.unit_cover)
    };
    let code = if hex.row() & 1 != 0 {
        usize::from(covered(neighbors[5])) * 2 + usize::from(covered(neighbors[3]))
    } else {
        4 + usize::from(covered(neighbors[0])) * 2 + usize::from(covered(neighbors[2]))
    };
    ORIENTATION[code]
}

fn tactical_unit_facing_offset(unit: ArmyUnitView, orientation: usize) -> (i32, i32) {
    let unit_type = unit.unit_type.retail();
    let row = match unit_type {
        0..=3 => unit_type,
        8..=11 => unit_type - 4,
        16..=19 => unit_type - 8,
        _ => return (0, 0),
    } as usize;
    let side = match unit.side {
        BattleSide::Attacker => 0,
        BattleSide::Defender => 1,
    };
    TACTICAL_UNIT_FACING_OFFSETS[row][orientation][side]
}

fn tactical_neighbors(tile: i32) -> [i32; 6] {
    let mut neighbors = if (tile / TacticalHex::COLUMNS) & 1 != 0 {
        [
            tile - TacticalHex::COLUMNS + 1,
            tile + 1,
            tile + TacticalHex::COLUMNS + 1,
            tile + TacticalHex::COLUMNS,
            tile - 1,
            tile - TacticalHex::COLUMNS,
        ]
    } else {
        [
            tile - TacticalHex::COLUMNS,
            tile + 1,
            tile + TacticalHex::COLUMNS,
            tile + TacticalHex::COLUMNS - 1,
            tile - 1,
            tile - TacticalHex::COLUMNS - 1,
        ]
    };
    if (tile + 1) % TacticalHex::COLUMNS == 0 {
        neighbors[1] = -1;
        if (tile / TacticalHex::COLUMNS) & 1 != 0 {
            neighbors[0] = -1;
            neighbors[2] = -1;
        }
    } else if tile % TacticalHex::COLUMNS == 0 {
        neighbors[4] = -1;
        if (tile / TacticalHex::COLUMNS) & 1 == 0 {
            neighbors[3] = -1;
            neighbors[5] = -1;
        }
    }
    for neighbor in &mut neighbors {
        if *neighbor < 0 || *neighbor >= TacticalHex::COLUMNS * TacticalHex::ROWS {
            *neighbor = -1;
        }
    }
    neighbors
}

pub(super) fn position_outline(node: &mut Node, hex: TacticalHex) {
    let (x, y, _, _) = hex_cell_xywh(&land_viewport(TacticalHex::COLUMNS, 0), hex);
    node.left = px(x);
    node.top = px(y);
}

pub(super) fn spawn_hex_outline(
    commands: &mut Commands,
    field: Entity,
    color: Color,
    inset: i32,
    top: i32,
    blink_start: Option<u128>,
) -> Entity {
    let (width, height) = (TACTICAL_TILE_WIDTH_PX, TACTICAL_TILE_ROW_HEIGHT_PX);
    let root = commands
        .spawn((
            ChildOf(field),
            Node {
                position_type: PositionType::Absolute,
                top: px(top),
                width: px(width),
                height: px(height),
                ..default()
            },
            Pickable::IGNORE,
            ZIndex(4),
        ))
        .id();
    let left = inset;
    let top = inset;
    let right = width - inset - 1;
    let bottom = height - inset - 1;
    for (line_x, line_y, line_width, line_height) in [
        (left, top, 6, 1),
        (left, top, 1, 6),
        (right - 5, top, 6, 1),
        (right, top, 1, 6),
        (left, bottom, 6, 1),
        (left, bottom - 5, 1, 6),
        (right - 5, bottom, 6, 1),
        (right, bottom - 5, 1, 6),
    ] {
        let mut line = commands.spawn((
            ChildOf(root),
            Node {
                position_type: PositionType::Absolute,
                left: px(line_x),
                top: px(line_y),
                width: px(line_width),
                height: px(line_height),
                ..default()
            },
            BackgroundColor(color),
            Pickable::IGNORE,
            ZIndex(4),
        ));
        if let Some(start) = blink_start {
            line.insert(LandBattleSelection(start));
        }
    }
    root
}

pub(super) fn animate_land_battle_selection(
    time: Res<Time>,
    visuals: Query<&LandBattleVisuals>,
    mut lines: Query<(&LandBattleSelection, &mut BackgroundColor)>,
) {
    let Ok(visuals) = visuals.single() else {
        return;
    };
    let now = time.elapsed().as_millis();
    for (line, mut color) in &mut lines {
        let next = if ((now - line.0) / 160) & 1 == 0 {
            visuals.selection_color
        } else {
            visuals.inset_color
        };
        if color.0 != next {
            color.0 = next;
        }
    }
}

fn spawn_guide(
    commands: &mut Commands,
    field: Entity,
    map: &TacticalViewport,
    hex: TacticalHex,
    colors: [Color; 2],
) {
    let (x, y, width, height) = hex_cell_xywh(map, hex);
    let center_x = x + width / 2;
    let center_y = y + height / 2;
    for (left, top, width, color) in [
        (center_x - 2, center_y, 5, colors[0]),
        (center_x - 1, center_y + 1, 3, colors[0]),
        (center_x - 1, center_y - 1, 3, colors[1]),
        (center_x - 1, center_y, 3, colors[1]),
    ] {
        commands.spawn((
            ChildOf(field),
            Node {
                position_type: PositionType::Absolute,
                left: px(left),
                top: px(top),
                width: px(width),
                height: px(1),
                ..default()
            },
            BackgroundColor(color),
            Pickable::IGNORE,
            ZIndex(3),
        ));
    }
}

fn spawn_unit_stat_bars(
    commands: &mut Commands,
    field: Entity,
    unit: ArmyUnitView,
    colors: [Color; 3],
) {
    let y = UNIT_SPRITE_LIFT_PX;
    let left = TACTICAL_TILE_WIDTH_PX / 2 - 10;
    let bar = |commands: &mut Commands, width: i32, color: Color, z: i32| {
        commands.spawn((
            ChildOf(field),
            Node {
                position_type: PositionType::Absolute,
                left: px(left),
                top: px(y - 5),
                width: px(width.clamp(0, 20)),
                height: px(3),
                ..default()
            },
            BackgroundColor(color),
            Pickable::IGNORE,
            ZIndex(z),
        ));
    };
    bar(commands, 20, colors[0], 4);
    bar(commands, (unit.strength + 0x18) / 0x19, colors[1], 5);
    bar(commands, (unit.morale + 0x18) / 0x19, colors[2], 5);
}

fn spawn_unit_status_flag(
    commands: &mut Commands,
    field: Entity,
    unit: ArmyUnitView,
    visuals: &LandBattleVisuals,
) {
    let y = UNIT_SPRITE_LIFT_PX;
    let bar_left = TACTICAL_TILE_WIDTH_PX / 2 - 10;
    // 0x005aba77..0x005abb3f places the 9x6 destination left of the stat bar
    // and transposes the 6x9 tier-zero source cell.
    let left = bar_left - 12;
    let top = y - 8;
    commands.spawn((
        ChildOf(field),
        Node {
            position_type: PositionType::Absolute,
            left: px(left),
            top: px(top),
            width: px(9),
            height: px(6),
            ..default()
        },
        ImageNode {
            image: visuals.unit_status_atlas.clone(),
            rect: Some(Rect::new(0.0, 0.0, 6.0, 9.0)),
            ..default()
        },
        Pickable::IGNORE,
        ZIndex(6),
    ));
    let frame = |commands: &mut Commands, inset: i32, color: Color, z: i32| {
        commands.spawn((
            ChildOf(field),
            Node {
                position_type: PositionType::Absolute,
                left: px(left - inset),
                top: px(top - inset),
                width: px(9 + inset * 2),
                height: px(6 + inset * 2),
                border: UiRect::all(px(1)),
                ..default()
            },
            BorderColor::all(color),
            Pickable::IGNORE,
            ZIndex(z),
        ));
    };
    frame(
        commands,
        1,
        if unit.can_fire {
            Color::WHITE
        } else {
            Color::BLACK
        },
        7,
    );
    if unit.can_fire {
        frame(commands, 2, Color::BLACK, 8);
    }
}

fn project_tile_atlases(
    commands: &mut Commands,
    field: Entity,
    battle: &ArmyBattle,
    hex_map: &TacticalViewport,
    visuals: &LandBattleVisuals,
    tiles: &[ArmyTileView],
) {
    for tile in tiles {
        if tile.trench_mask != 0 {
            if tile.trench_mask & 0x80 != 0 {
                spawn_tile_atlas_cell(
                    commands,
                    field,
                    hex_map,
                    tile.hex,
                    &visuals.effect_atlas,
                    0,
                    0,
                );
            }
            if let Some(cell) = trench_sprite_cell(tile.trench_mask) {
                spawn_tile_atlas_cell(
                    commands,
                    field,
                    hex_map,
                    tile.hex,
                    &visuals.effect_atlas,
                    cell,
                    0,
                );
            }
        }

        if tile.unit_cover {
            let orientation = tactical_unit_orientation(tiles, tile.hex) as i32;
            for (cell, layer) in [
                (orientation * 3, 0),
                (orientation * 3 + 1, 1),
                (orientation * 3 + 2, 3),
            ] {
                spawn_tile_atlas_cell(
                    commands,
                    field,
                    hex_map,
                    tile.hex,
                    &visuals.fort_atlas,
                    cell,
                    layer,
                );
            }
        }

        let neighbors = tactical_neighbors(tile.hex.index());
        let covered = |slot: usize| {
            usize::try_from(neighbors[slot])
                .ok()
                .and_then(|index| tiles.get(index))
                .is_some_and(|neighbor| neighbor.unit_cover)
        };
        let links = if tile.hex.row() & 1 == 0 {
            [
                covered(4) && covered(3),
                false,
                covered(4) && covered(5),
                false,
            ]
        } else {
            [
                false,
                covered(1) && covered(2),
                false,
                covered(1) && covered(0),
            ]
        };
        for (link, present) in links.into_iter().enumerate() {
            if present {
                spawn_tile_atlas_cell(
                    commands,
                    field,
                    hex_map,
                    tile.hex,
                    &visuals.fort_atlas,
                    0x15 + link as i32,
                    1,
                );
            }
        }

        let index = tile.hex.index() as usize;
        let edge = if tile.hex.row() & 1 == 0 {
            if tile.fort_wall {
                1
            } else if index > 0 && tiles[index - 1].fort_wall {
                2
            } else {
                0
            }
        } else if tile.fort_wall {
            3
        } else {
            0
        };
        if edge == 0 {
            continue;
        }
        let wall_index = match edge {
            2 => index - 1,
            _ => index,
        };
        let breached = !tiles[wall_index].fort_wall_intact;
        if edge == 2 || breached {
            let cell = if breached { edge + 0xb } else { 1 };
            spawn_tile_atlas_cell(
                commands,
                field,
                hex_map,
                tile.hex,
                &visuals.fort_atlas,
                cell,
                0,
            );
        }
        if edge != 2 {
            let wall_neighbor = match edge {
                1 => tile.hex.index() + TacticalHex::COLUMNS,
                3 => tile.hex.index(),
                _ => unreachable!(),
            };
            let gun_slot = fort_gun_slot(battle.column_count(), wall_neighbor);
            let gun_occupied = usize::try_from(wall_neighbor)
                .ok()
                .and_then(|neighbor| tiles.get(neighbor))
                .is_some_and(|neighbor| gun_slot && neighbor.occupied);
            let cell = if breached {
                edge + 0xe
            } else if gun_slot && !gun_occupied {
                edge + 2
            } else if gun_occupied {
                edge + 8
            } else {
                edge - 1
            };
            spawn_tile_atlas_cell(
                commands,
                field,
                hex_map,
                tile.hex,
                &visuals.fort_atlas,
                cell,
                if gun_occupied { 3 } else { 1 },
            );
        }
    }
}

fn spawn_tile_atlas_cell(
    commands: &mut Commands,
    field: Entity,
    hex_map: &TacticalViewport,
    hex: TacticalHex,
    atlas: &Handle<Image>,
    cell: i32,
    layer: i32,
) {
    let (x, y, width, height) = hex_cell_xywh(hex_map, hex);
    let source = Vec2::new((cell * TACTICAL_TILE_WIDTH_PX) as f32, 0.0);
    commands.spawn((
        ChildOf(field),
        Node {
            position_type: PositionType::Absolute,
            left: px(x),
            top: px(y),
            width: px(width),
            height: px(height),
            ..default()
        },
        ImageNode {
            image: atlas.clone(),
            rect: Some(Rect::from_corners(
                source,
                source
                    + Vec2::new(
                        TACTICAL_TILE_WIDTH_PX as f32,
                        TACTICAL_TILE_ROW_HEIGHT_PX as f32,
                    ),
            )),
            ..default()
        },
        Pickable::IGNORE,
        ZIndex(layer),
    ));
}

pub(super) fn trench_sprite_cell(mask: u8) -> Option<i32> {
    const PAIRS: [i32; 36] = [
        0, 0x0e, 0x0a, 0x07, 0x14, 0x0d, 0x0e, 0, 0x13, 0x11, 0x09, 0x15, 0x0a, 0x13, 0, 0x0c,
        0x10, 0x08, 0x07, 0x11, 0x0c, 0, 0x12, 0x0b, 0x14, 0x09, 0x10, 0x12, 0, 0x0f, 0x0d, 0x15,
        0x08, 0x0b, 0x0f, 0,
    ];
    const SINGLES: [i32; 6] = [0x19, 0x1a, 0x1b, 0x16, 0x17, 0x18];
    let mut bits = (0..6).filter(|bit| mask & (1 << bit) != 0);
    let first = bits.next()?;
    if mask & 0x80 != 0 {
        Some(first + 1)
    } else if let Some(second) = bits.next() {
        Some(PAIRS[second as usize + first as usize * 6])
    } else {
        Some(SINGLES[first as usize])
    }
}

fn fort_gun_slot(column_count: i32, tile: i32) -> bool {
    let row = tile / TacticalHex::COLUMNS;
    let doubled = (row & 1) + (tile % TacticalHex::COLUMNS) * 2;
    (row == 5 || row == 7 || row == 9) && doubled / 2 == column_count - 6
}
