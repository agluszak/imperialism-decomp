use super::*;
use crate::ui::satellite_preview::SatellitePreview;

/// TTacticalHolaPicture offers automatic placement before manual deployment.
pub(super) fn bind_deployment_choice(
    In(root): In<Entity>,
    mut commands: Commands,
    scenes: SceneParts<generated::Tactical3865>,
    mut assets: RetailUiAssets,
    turn: Res<TurnState>,
    map_state: Res<MapMgr>,
    provinces: Res<ProvinceEntities>,
    province_names: Query<&ProvinceName>,
    nations: Res<NationEntities>,
    names: Query<&CountryName>,
    continuation: Res<TurnContinuation>,
) {
    let pending = pending_land_battle(&continuation).expect("pending deployment");
    let scene = scenes.of(root);
    for (coat, nation) in [
        (scene.acoa, pending.attacker_nation),
        (scene.dcoa, pending.defender_nation),
    ] {
        commands.entity(coat).insert(ImageNode::new(
            assets.picture(tactical_coat_picture(nation)),
        ));
    }
    let name = province_names.get(provinces[pending.province]).unwrap();
    let (index, enemy) = if pending.attacker_nation == turn.active_nation {
        (0xc, pending.defender_nation)
    } else {
        (0xd, pending.attacker_nation)
    };
    let text = assets.fill_brackets(
        &assets.get_string(0x273d, index),
        &[
            &name.0,
            nations
                .nation(enemy)
                .and_then(|entity| names.get(entity).ok())
                .map(|name| name.0.as_str())
                .unwrap_or_default(),
        ],
    );
    let (font, layout, height, _) = assets.text_style(RetailTextStylePreset::built(12, 0));
    let frame = scene.info;
    commands
        .entity(frame)
        .entry::<Node>()
        .and_modify(|mut node| {
            node.align_items = AlignItems::Center;
        });
    commands.spawn((
        ChildOf(frame),
        Node {
            width: percent(100),
            ..default()
        },
        Text::new(text),
        font,
        layout,
        height,
        TextColor(assets.palette_color(0)),
        Pickable::IGNORE,
    ));

    let map = scene.pmap;
    let preview = SatellitePreview::compose(|tile| map_state[tile].owner_nation);
    let image = preview.to_image(assets.default_dib_palette());
    commands
        .entity(map)
        .insert(ImageNode::new(assets.add_image(image)))
        .entry::<Node>()
        .and_modify(|mut node| node.overflow = Overflow::clip());
    if let Some(tile) = map_state.provinces[pending.province].city_tile {
        // TMapPreviewView::Draw places the fifth marker in overlay strip 3
        // over the province's city on the staggered satellite raster.
        let (row, column) = map_state.geometry().row_column(tile);
        let x = 3 * i32::from(column) + i32::from(row & 1);
        commands.spawn((
            ChildOf(map),
            absolute_node(x - 9, 3 * i32::from(row) - 9, 18, 18),
            ImageNode {
                image: assets.keyed_picture(PictureId::new(803), TACTICAL_TRANSPARENT_INDEX),
                rect: Some(Rect::new(72.0, 0.0, 90.0, 18.0)),
                ..default()
            },
            Pickable::IGNORE,
        ));
    }

    let okay = scene.okay;
    let cancel = scene.cncl;
    for button in [okay, cancel] {
        bind_dialog_choice(&mut commands, button, root);
    }
    let deploy = |_: On<DialogChoice>, mut commands: Commands| {
        control_land_battle(&mut commands, ArmyBattleControl::Auto);
    };
    commands.entity(okay).observe(deploy.run_if(playback_idle));
    bind_modal_keys(&mut commands, root, Some(okay), Some(cancel));
}
