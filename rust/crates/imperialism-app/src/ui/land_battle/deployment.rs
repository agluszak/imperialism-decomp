use super::*;
use crate::ui::satellite_preview::SatellitePreview;
use crate::ui::window::bind_dialog_choice;

/// TTacticalHolaPicture offers automatic placement before manual deployment.
#[derive(Component)]
pub(super) struct DeploymentChoice;

pub(super) fn bind_deployment_choice(
    root: Single<Entity, Added<DeploymentChoice>>,
    mut commands: Commands,
    tree: RetailTree,
    mut assets: RetailUiAssets,
    session: Res<GameSession>,
) {
    let game = &session.game;
    let pending = game.pending_land_battle().expect("pending deployment");
    let view = tree.view(*root);
    for (tag, nation) in [
        (fourcc!("acoa"), pending.attacker_nation),
        (fourcc!("dcoa"), pending.defender_nation),
    ] {
        commands.entity(view.find(tag)).insert(ImageNode::new(
            assets.picture(tactical_coat_picture(nation)),
        ));
    }
    let province = &game.map().provinces[pending.province];
    let (index, enemy) = if pending.attacker_nation == game.turn().active_nation {
        (0xc, pending.defender_nation)
    } else {
        (0xd, pending.attacker_nation)
    };
    let text = assets.fill_brackets(
        &assets.get_string(0x273d, index),
        &[
            &province.name,
            game.nations().display_name(enemy).unwrap_or_default(),
        ],
    );
    let (font, layout, height, _) = assets.text_style(RetailTextStylePreset::built(12, 0));
    let frame = view.find(fourcc!("info"));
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

    let map = view.find(fourcc!("pmap"));
    let preview = SatellitePreview::compose(|tile| game.map()[tile].owner_nation);
    let image = preview.to_image(assets.default_dib_palette());
    commands
        .entity(map)
        .insert(ImageNode::new(assets.add_image(image)))
        .entry::<Node>()
        .and_modify(|mut node| node.overflow = Overflow::clip());
    if let Some(tile) = province.city_tile() {
        // TMapPreviewView::Draw places the fifth marker in overlay strip 3
        // over the province's city on the staggered satellite raster.
        let (row, column) = game.map().geometry().row_column(tile);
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

    let okay = view.find(fourcc!("okay"));
    let cancel = view.find(fourcc!("cncl"));
    for button in [okay, cancel] {
        bind_dialog_choice(&mut commands, button, *root);
    }
    let deploy = |_: On<DialogChoice>, mut input: LandBattleInput| {
        input.apply(ArmyBattleControl::Auto);
    };
    commands
        .entity(okay)
        .observe(deploy.run_if(no_pending_transition.and_then(playback_idle)));
    bind_modal_keys(&mut commands, *root, Some(okay), Some(cancel));
}
