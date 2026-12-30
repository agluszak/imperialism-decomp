use super::*;

const TACTICAL_FIRE_SFX: [u16; 30] = [
    0x3a98, 0x3a98, 0x3a98, 0x3a98, 0x3a99, 0x3a99, 0x3a9b, 0x3a9b, 0x3a98, 0x3a98, 0x3a98, 0x3a98,
    0x3a99, 0x3a99, 0x3a9b, 0x3a9b, 0x3aa6, 0x3aa6, 0x3aa6, 0x3a9c, 0x3aa6, 0x3a9a, 0x3a9b, 0x3a9b,
    0x3a9d, 0x3a9d, 0x3a9d, 0x3a98, 0x3a98, 0x3aa6,
];

fn spawn_tactical_effect(
    commands: &mut Commands,
    assets: &mut RetailUiAssets,
    field: Entity,
    map: &TacticalViewport,
    target: TacticalHex,
    base_picture: PictureId,
    frame_count: u8,
    now: u128,
    unit_sized: bool,
) {
    let (x, y, width, height) = if unit_sized {
        hex_unit_xywh(map, target)
    } else {
        hex_cell_xywh(map, target)
    };
    let image = assets.keyed_picture(base_picture, TACTICAL_TRANSPARENT_INDEX);
    commands.spawn((
        LandBattleEffect {
            base_picture,
            frame_count,
            frame: 0,
            next_tick: now + 32,
        },
        ChildOf(field),
        Node {
            position_type: PositionType::Absolute,
            left: px(x),
            top: px(y),
            width: px(width),
            height: px(height),
            ..default()
        },
        ImageNode::new(image),
        Pickable::IGNORE,
        ZIndex(6),
    ));
}

fn spawn_tactical_glide(
    commands: &mut Commands,
    field: Entity,
    map: &TacticalViewport,
    atlas: Handle<Image>,
    unit: ArmyUnitId,
    from: TacticalHex,
    to: TacticalHex,
    unit_type: MilitaryUnitKind,
    now: u128,
) {
    let (x, y, width, height) = hex_unit_xywh(map, from);
    let moving_right = tactical_half_column(from) < tactical_half_column(to);
    let source = Vec2::new(
        f32::from(unit_type.retail()) * TACTICAL_UNIT_CELL_PX as f32,
        if moving_right {
            0.0
        } else {
            TACTICAL_UNIT_CELL_PX as f32
        },
    );
    commands.spawn((
        LandBattleGlide {
            unit,
            from,
            to,
            frame: 0,
            next_tick: now + 32,
        },
        ChildOf(field),
        Node {
            position_type: PositionType::Absolute,
            left: px(x),
            top: px(y - 4),
            width: px(width),
            height: px(height),
            ..default()
        },
        ImageNode {
            image: atlas,
            rect: Some(Rect::from_corners(
                source,
                source + Vec2::splat(TACTICAL_UNIT_CELL_PX as f32),
            )),
            ..default()
        },
        Pickable::IGNORE,
        ZIndex(6),
    ));
}

pub(super) fn hide_gliding_units(
    glides: Query<Ref<LandBattleGlide>>,
    mut removed: RemovedComponents<LandBattleGlide>,
    mut units: Query<(&LandBattleUnit, &mut Visibility)>,
) {
    if removed.read().next().is_none() && !glides.iter().any(|g| g.is_added()) {
        return;
    }
    for (unit, mut visibility) in &mut units {
        visibility.set_if_neq(if glides.iter().any(|g| g.unit == unit.id) {
            Visibility::Hidden
        } else {
            Visibility::Inherited
        });
    }
}

fn tactical_half_column(hex: TacticalHex) -> i32 {
    hex.column() * 2 + (hex.row() & 1)
}

pub(super) fn advance_tactical_effects(
    time: Res<Time>,
    mut commands: Commands,
    mut effects: Query<(Entity, &mut LandBattleEffect, &mut ImageNode)>,
    mut assets: RetailUiAssets,
) {
    let now = time.elapsed().as_millis();
    for (entity, mut effect, mut image) in &mut effects {
        if now < effect.next_tick {
            continue;
        }
        effect.frame += 1;
        effect.next_tick += 32;
        if effect.frame >= effect.frame_count {
            commands.entity(entity).despawn();
            continue;
        }
        image.image = assets.keyed_picture(
            effect.base_picture.offset(i16::from(effect.frame)),
            TACTICAL_TRANSPARENT_INDEX,
        );
    }
}

impl LandBattleGlide {
    fn finished(&self, now: u128) -> bool {
        self.frame == 3 && now >= self.next_tick
    }
}

pub(super) fn advance_tactical_glides(
    time: Res<Time>,
    mut commands: Commands,
    field: Single<&LandBattlefield>,
    mut glides: Query<(Entity, &mut LandBattleGlide, &mut Node)>,
) {
    let now = time.elapsed().as_millis();
    let map = land_viewport(TacticalHex::COLUMNS, 0);
    for (entity, mut glide, mut node) in &mut glides {
        if now < glide.next_tick {
            continue;
        }
        if glide.finished(now) {
            // The retained unit is already at its final destination. Keep the
            // last frame at this hex through reaction fire until the next step
            // takes over. The queue has already consumed any newly started step.
            let next_step = field.playback.as_ref().and_then(|queue| {
                queue
                    .events
                    .as_slice()
                    .iter()
                    .find_map(|event| match event {
                        ArmyBattleEvent::Move { unit, from, .. } => Some((*unit, *from)),
                        _ => None,
                    })
            });
            if next_step != Some((glide.unit, glide.to)) {
                commands.entity(entity).despawn();
            }
            continue;
        }
        glide.next_tick += 32;
        glide.frame += 1;
        let (from_x, from_y, _, _) = hex_unit_xywh(&map, glide.from);
        let (to_x, to_y, _, _) = hex_unit_xywh(&map, glide.to);
        let frame = f32::from(glide.frame) / 3.0;
        node.left = px(from_x as f32 + (to_x - from_x) as f32 * frame);
        node.top = px(from_y as f32 + (to_y - from_y) as f32 * frame - 4.0);
    }
}

type PlayingBattleEvent = Or<(With<LandBattleEffect>, With<LandBattleGlide>)>;

/// The last effect can still be on screen after its event has been consumed.
/// A result dialog also holds playback here until the player dismisses it.
pub(super) fn finish_land_battle_animations(
    mut field: Single<&mut LandBattlefield>,
    playing: Query<(), PlayingBattleEvent>,
    mut next_state: ResMut<NextState<AppState>>,
) {
    let Some(queue) = &field.playback else {
        return;
    };
    if !queue.events.as_slice().is_empty() || !playing.is_empty() {
        return;
    }
    if let Some(destination) = queue.destination {
        next_state.set(destination);
    }
    field.playback = None;
}

pub(super) fn play_next_battle_event(
    time: Res<Time>,
    mut commands: Commands,
    mut field: Single<&mut LandBattlefield>,
    playing: Query<Option<&LandBattleGlide>, PlayingBattleEvent>,
    mut assets: RetailUiAssets,
    preferences: Res<crate::ui::GamePreferences>,
    mut audio: crate::media::RetailAudioAssets,
) {
    let now = time.elapsed().as_millis();
    if field.playback.is_none()
        || playing
            .iter()
            .any(|glide| glide.is_none_or(|glide| !glide.finished(now)))
    {
        return;
    }
    let map = land_viewport(TacticalHex::COLUMNS, 0);
    let surface = field.surface;
    let queue = field.playback.as_mut().expect("active playback");
    for event in queue.events.by_ref() {
        match event {
            ArmyBattleEvent::Move {
                unit,
                unit_type,
                from,
                to,
            } => {
                if !preferences.tactical_movement_animations_enabled() {
                    continue;
                }
                let atlas =
                    assets.keyed_picture(TACTICAL_UNIT_ATLAS_PICTURE, TACTICAL_TRANSPARENT_INDEX);
                spawn_tactical_glide(
                    &mut commands,
                    surface,
                    &map,
                    atlas,
                    unit,
                    from,
                    to,
                    unit_type,
                    now,
                );
                return;
            }
            ArmyBattleEvent::Attack {
                unit_type,
                target,
                fort_target,
                ..
            } => {
                audio.play(
                    &mut commands,
                    SoundId::new(TACTICAL_FIRE_SFX[unit_type.retail() as usize]),
                );
                let (base, frames) = if fort_target {
                    (PictureId::new(0xf98), 6)
                } else if matches!(unit_type.retail(), 6 | 7 | 14 | 15 | 21 | 22 | 23) {
                    (PictureId::new(0xf6e), 6)
                } else {
                    (PictureId::new(0xf78), 3)
                };
                spawn_tactical_effect(
                    &mut commands,
                    &mut assets,
                    surface,
                    &map,
                    target,
                    base,
                    frames,
                    now,
                    true,
                );
                return;
            }
            ArmyBattleEvent::Mine { target } => {
                audio.play(&mut commands, SoundId::new(0x3a9d));
                spawn_tactical_effect(
                    &mut commands,
                    &mut assets,
                    surface,
                    &map,
                    target,
                    PictureId::new(0xf98),
                    6,
                    now,
                    false,
                );
                return;
            }
            ArmyBattleEvent::Rally => {
                audio.play(&mut commands, SoundId::new(0x3aae));
            }
            ArmyBattleEvent::Result(summary) => {
                let (modal, _) = spawn_modal_window(&mut commands, generated::tactical_3821());
                commands.entity(modal).insert((
                    LandBattleResult(summary),
                    DespawnOnExit(AppState::LandBattle),
                ));
                // Retain the queue until dismissal to block both the next
                // encounter and navigation to the post-combat report.
                return;
            }
        }
    }
}

pub(super) fn queue_land_battle_progress(
    field: &mut LandBattlefield,
    progress: ArmyBattleProgress,
    navigation: &mut TurnNavigation,
    game: &mut GameState,
    music: &mut ResMut<MusicDirector>,
) {
    let stop = progress.completion.map(|result| {
        music.cue_tactical_result(game.turn().active_nation, result.winner);
        result.stop
    });
    if progress.events.is_empty() {
        if let Some(stop) = stop {
            navigation.apply(game, stop);
        }
        return;
    }
    field.playback = Some(BattlePlayback {
        events: progress.events.into_iter(),
        destination: stop.and_then(|stop| navigation.destination(game, stop)),
    });
}
