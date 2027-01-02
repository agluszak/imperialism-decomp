use super::*;

const TREATY_LABEL_CENTERS: [(f32, f32); 7] = [
    (74.0, 63.0),
    (74.0, 114.0),
    (267.0, 63.0),
    (218.0, 114.0),
    (325.0, 114.0),
    (434.0, 114.0),
    (386.0, 63.0),
];

pub(super) fn bind_diplomacy_panel_text(
    commands: &mut Commands,
    assets: &RetailTextAssets,
    scene: &generated::Diplo2008,
    view: &DiplomacyView,
) -> DiplomacyPanelContent {
    let panel = |topic| view.panels[topic].entity;
    let title = RetailTextStylePreset::built(14, 0);
    let row = RetailTextStylePreset::built(12, 0);
    let small = RetailTextStylePreset::explicit(1, 0, 10, 0);
    let council = RetailTextStylePreset::built(18, 0);

    spawn_panel_text(
        commands,
        assets,
        panel(DiplomacyTopic::Information),
        assets.get_string(0x2733, 0),
        IVec2::new(15, 13),
        title,
        Justify::Left,
    );
    let information_name = spawn_panel_text(
        commands,
        assets,
        panel(DiplomacyTopic::Information),
        String::new(),
        IVec2::new(110, 13),
        title,
        Justify::Left,
    );
    // TMapKey::RenderMapHintOverlayMode2 continues past the reconstructed
    // drawing code at 0x4fdc59. Four 32x24 commodity icons start at (436,393).
    let export_icons = std::array::from_fn(|slot| {
        commands
            .spawn((
                Node {
                    position_type: PositionType::Absolute,
                    left: px(111 + slot as i32 * 32),
                    top: px(36),
                    width: px(32),
                    height: px(24),
                    ..default()
                },
                ImageNode::default(),
                Visibility::Hidden,
                Pickable::IGNORE,
                ChildOf(scene.info.mkey),
            ))
            .id()
    });
    let overlay_title = spawn_panel_text(
        commands,
        assets,
        scene.info.mkey,
        String::new(),
        IVec2::new(120, 13),
        row,
        Justify::Center,
    );
    let information_status = spawn_panel_text(
        commands,
        assets,
        panel(DiplomacyTopic::Information),
        String::new(),
        IVec2::new(15, 36),
        row,
        Justify::Left,
    );
    let information_labels = [54, 71, 88].map(|baseline| {
        spawn_panel_text(
            commands,
            assets,
            panel(DiplomacyTopic::Information),
            String::new(),
            IVec2::new(15, baseline),
            row,
            Justify::Left,
        )
    });
    let information_values = [54, 71, 88].map(|baseline| {
        spawn_panel_text(
            commands,
            assets,
            panel(DiplomacyTopic::Information),
            String::new(),
            IVec2::new(110, baseline),
            row,
            Justify::Left,
        )
    });

    spawn_panel_text(
        commands,
        assets,
        panel(DiplomacyTopic::Treaties),
        assets.get_string(0x2733, 0x20),
        IVec2::new(74, 15),
        title,
        Justify::Center,
    );
    for (index, (center, baseline)) in TREATY_LABEL_CENTERS.into_iter().enumerate() {
        spawn_panel_text(
            commands,
            assets,
            panel(DiplomacyTopic::Treaties),
            assets.get_string(0x2733, index as u16 + 6),
            IVec2::new(center as i32, baseline as i32),
            small,
            Justify::Center,
        );
    }

    for (index, origin, is_title) in [
        (0x21, IVec2::new(15, 13), true),
        (0x22, IVec2::new(174, 13), false),
        (0x23, IVec2::new(276, 30), false),
        (0x24, IVec2::new(440, 30), false),
        (0x26, IVec2::new(37, 115), false),
        (0x27, IVec2::new(175, 115), false),
        (0x28, IVec2::new(314, 115), false),
        (0x29, IVec2::new(446, 115), false),
    ] {
        spawn_panel_text(
            commands,
            assets,
            panel(DiplomacyTopic::Grants),
            assets.get_string(0x2733, index),
            origin,
            if is_title { title } else { row },
            Justify::Left,
        );
    }
    let grants_total = spawn_panel_text(
        commands,
        assets,
        panel(DiplomacyTopic::Grants),
        String::new(),
        IVec2::new(15, 37),
        row,
        Justify::Left,
    );

    spawn_panel_text(
        commands,
        assets,
        panel(DiplomacyTopic::Trade),
        assets.get_string(0x2733, 0x2a),
        IVec2::new(15, 13),
        title,
        Justify::Left,
    );
    for (index, origin) in [
        (0x2b, IVec2::new(25, 85)),
        (0x2c, IVec2::new(74, 34)),
        (0x2d, IVec2::new(125, 85)),
        (0x2e, IVec2::new(177, 34)),
        (0x2f, IVec2::new(228, 85)),
        (0x30, IVec2::new(275, 34)),
    ] {
        spawn_panel_text(
            commands,
            assets,
            panel(DiplomacyTopic::Trade),
            assets.get_string(0x2733, index),
            origin,
            row,
            Justify::Left,
        );
    }
    for (index, center) in [(0x31, 156), (0x32, 380), (0x33, 473)] {
        spawn_panel_text(
            commands,
            assets,
            panel(DiplomacyTopic::Trade),
            assets.get_string(0x2733, index),
            IVec2::new(center, 108),
            row,
            Justify::Center,
        );
    }

    let council_title = spawn_panel_text(
        commands,
        assets,
        panel(DiplomacyTopic::Council),
        String::new(),
        IVec2::new(259, 36),
        council,
        Justify::Center,
    );
    let council_labels = std::array::from_fn(|row| {
        spawn_panel_text(
            commands,
            assets,
            panel(DiplomacyTopic::Council),
            String::new(),
            IVec2::new(259, 60 + row as i32 * 16),
            title,
            Justify::Right,
        )
    });
    let council_values = std::array::from_fn(|row| {
        spawn_panel_text(
            commands,
            assets,
            panel(DiplomacyTopic::Council),
            String::new(),
            IVec2::new(263, 60 + row as i32 * 16),
            title,
            Justify::Left,
        )
    });

    DiplomacyPanelContent {
        export_icons,
        overlay_title,
        information_name,
        information_status,
        information_labels,
        information_values,
        grants_total,
        council_title,
        council_labels,
        council_values,
    }
}

/// Dynamic diplomacy panel text updated by [`sync_diplomacy_panel_text`].
#[derive(Component)]
pub(super) struct DiplomacyPanelContent {
    pub(super) export_icons: [Entity; 4],
    pub(super) overlay_title: Entity,
    information_name: Entity,
    information_status: Entity,
    information_labels: [Entity; 3],
    information_values: [Entity; 3],
    grants_total: Entity,
    council_title: Entity,
    council_labels: [Entity; 3],
    council_values: [Entity; 3],
}

/// Bevy text positioned at bind time. Centered/right-aligned labels keep
/// [`DiplomacyPanelText`] so [`layout_diplomacy_panel_text`] can adjust origin.
#[derive(Component)]
pub(super) struct DiplomacyPanelText {
    origin: IVec2,
    alignment: Justify,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_panel_text(
    commands: &mut Commands,
    assets: &RetailTextAssets,
    panel: Entity,
    text: String,
    origin: IVec2,
    preset: RetailTextStylePreset,
    alignment: Justify,
) -> Entity {
    let (font, _layout, line_height, _) = assets.text_style(preset);
    let logical_height = resolve_retail_text_style(preset)
        .map(|style| style.logical_pixel_height)
        .unwrap_or(14);
    let mut entity = commands.spawn((
        Node {
            position_type: PositionType::Absolute,
            left: px(origin.x),
            top: px((origin.y - logical_height) as f32),
            ..default()
        },
        Text::new(text),
        font,
        TextLayout::justify(alignment),
        line_height,
        TextColor(assets.palette_color(0xd2)),
        TextShadow {
            offset: Vec2::ONE,
            color: assets.palette_color(0x13),
        },
        Pickable::IGNORE,
        ChildOf(panel),
    ));
    if matches!(alignment, Justify::Center | Justify::Right) {
        entity.insert(DiplomacyPanelText { origin, alignment });
    }
    entity.id()
}

/// Retail draws a single intrinsic string at its measured origin.  Bevy needs
/// one layout pass before the corresponding centered/right-aligned origin is
/// known; no fabricated wrapping rectangle is involved.
pub(super) fn layout_diplomacy_panel_text(
    mut labels: Query<(&DiplomacyPanelText, &ComputedNode, &mut Node), Changed<ComputedNode>>,
) {
    for (label, computed, mut node) in &mut labels {
        let width = computed.size.x * computed.inverse_scale_factor();
        if width <= 0.0 {
            continue;
        }
        let left = match label.alignment {
            Justify::Center => label.origin.x as f32 - width / 2.0,
            Justify::Right => label.origin.x as f32 - width,
            _ => label.origin.x as f32,
        };
        if node.left != px(left) {
            node.left = px(left);
        }
    }
}

// TInfoPanelView shows political status separately. Colonies can still
// display a favorite trading nation underneath their owner's name.
pub(super) fn sync_country_information(
    In(arms): In<NationTable<i32>>,
    turn: Res<TurnState>,
    market: Res<TradeMarket>,
    technology: Res<TechnologyState>,
    diplomacy: Res<DiplomacyState>,
    nations: Res<NationEntities>,
    names: Query<&CountryName>,
    countries: Query<(&CountryStatus, &Holdings, Option<&MinorTradeState>)>,
    trade: Query<(&NationId, &CountryStatus, &TradePolicies)>,
    powers: Query<(&NationId, &CountryStatus, &Production)>,
    screen: Single<&DiplomacyScreen>,
    panels: Single<&DiplomacyPanelContent>,
    mut texts: Query<&mut Text>,
    mut visibilities: Query<&mut Visibility>,
    mut images: Query<&mut ImageNode>,
    mut assets: RetailUiAssets,
) {
    let get = |offset| assets.get_string(0x2733, offset);
    let country_name = |id: NationId| {
        nations
            .nation(id)
            .and_then(|entity| names.get(entity).ok())
            .map(|name| name.0.as_str())
    };
    let plain = |name| {
        assets
            .assets()
            .language()
            .plain_country_name(name)
            .to_owned()
    };
    let nation = screen.framed_nation;
    let name = country_name(nation).map(plain).unwrap_or_default();
    let country = nations
        .nation(nation)
        .and_then(|entity| countries.get(entity).ok());
    let status = country.map(|(&status, ..)| status);
    let status_text = match status {
        Some(CountryStatus::ColonyOf(master)) => {
            assets.fill_brackets(&get(0x16), &[country_name(master).unwrap_or_default()])
        }
        Some(CountryStatus::ProtectorateOf(_)) => get(0x17),
        _ => String::new(),
    };
    let mut labels = [get(1), String::new(), String::new()];
    let count = country.map_or(0, |(_, holdings, _)| holdings.0.len());
    let mut values = [count.to_string(), String::new(), String::new()];
    if let Some(status) = status {
        let anarchy = matches!(status, CountryStatus::ProtectorateOf(_));
        if let Some(major) = MajorNationId::from_nation(nation) {
            labels[1] = get(2);
            labels[2] = get(3);
            let (military, industry) = diplomacy_power_bands(
                major,
                &arms,
                powers.iter_many(nations.in_slot_order()).matched(),
            );
            values[1] = get(0x19 + u16::from(military));
            if !anarchy {
                values[2] = get(0x19 + u16::from(industry));
            }
        } else if !anarchy {
            labels[1] = get(0x61);
            labels[2] = get(0x62);
            values[2] = favorite_trade_partner(
                MinorNationId::new(nation.get()),
                &turn,
                &diplomacy,
                Some(status),
                trade.iter(),
            )
            .and_then(|partner| country_name(partner.nation()))
            .map_or_else(|| get(0x18), plain);
        }
    }
    let exports = match screen.mode {
        DiplomacyMode::Information {
            overlay: DiplomacyInformationOverlay::Trade,
        } => diplomacy_exports(
            nation,
            &market,
            &technology,
            status,
            country.and_then(|(_, _, trade)| trade),
        ),
        _ => [None; 4],
    };
    let mut write = |entity, value: String| {
        texts
            .get_mut(entity)
            .expect("bound diplomacy panel text")
            .set_if_neq(Text(value));
    };
    for (entity, resource) in panels.export_icons.into_iter().zip(exports) {
        let mut visible = visibilities.get_mut(entity).expect("bound export icon");
        if let Some(resource) = resource {
            images
                .get_mut(entity)
                .expect("bound export icon")
                .map_unchanged(|node| &mut node.image)
                .set_if_neq(assets.keyed_picture(resource.material_picture(), 0x10));
            visible.set_if_neq(Visibility::Inherited);
        } else {
            visible.set_if_neq(Visibility::Hidden);
        }
    }
    let caption = match screen.mode {
        DiplomacyMode::Information {
            overlay: DiplomacyInformationOverlay::RelationshipNotch,
        } => Some(0xd),
        DiplomacyMode::Information {
            overlay: DiplomacyInformationOverlay::Trade,
        } => Some(0x11),
        DiplomacyMode::Information {
            overlay: DiplomacyInformationOverlay::RelationshipType,
        } => Some(0x1f),
        _ => None,
    };
    write(
        panels.overlay_title,
        caption.map_or_else(String::new, |offset| {
            assets.fill_brackets(&assets.get_string(0x2733, offset), &[&name])
        }),
    );
    write(panels.information_name, name);
    write(panels.information_status, status_text);
    for (entity, label) in panels.information_labels.into_iter().zip(labels) {
        write(entity, label);
    }
    for (entity, value) in panels.information_values.into_iter().zip(values) {
        write(entity, value);
    }
}

pub(super) fn sync_diplomacy_panel_text(
    turn: Res<TurnState>,
    diplomacy: Res<DiplomacyState>,
    nations: Res<NationEntities>,
    names: Query<&CountryName>,
    foreign_policies: Query<&ForeignPolicies>,
    screen: Single<&DiplomacyScreen>,
    panels: Single<&DiplomacyPanelContent>,
    mut texts: Query<&mut Text>,
    mut visibilities: Query<&mut Visibility>,
    assets: Res<RetailAssetsResource>,
) {
    let mut write = |entity, value: String| {
        texts
            .get_mut(entity)
            .expect("bound diplomacy panel text")
            .set_if_neq(Text(value));
    };
    match screen.topic() {
        DiplomacyTopic::Grants => {
            write(
                panels.grants_total,
                format!(
                    "{} {}",
                    assets.get_string(0x2733, 0x25),
                    format_currency(
                        foreign_policies
                            .get(nations.nation(turn.active_nation).unwrap())
                            .unwrap()
                            .grant_total_cost
                    )
                ),
            );
        }
        DiplomacyTopic::Council => {
            let council = council_panel_text(&assets, &turn, &diplomacy, |id| {
                nations
                    .nation(id)
                    .and_then(|entity| names.get(entity).ok())
                    .map_or("", |name| name.0.as_str())
            });
            write(panels.council_title, council.title);
            let visible = if council.rows.is_some() {
                Visibility::Inherited
            } else {
                Visibility::Hidden
            };
            for entity in panels
                .council_labels
                .into_iter()
                .chain(panels.council_values)
            {
                visibilities
                    .get_mut(entity)
                    .expect("bound council row")
                    .set_if_neq(visible);
            }
            if let Some(rows) = council.rows {
                for (row, (label, value)) in rows.into_iter().enumerate() {
                    write(panels.council_labels[row], label);
                    write(panels.council_values[row], value);
                }
            }
        }
        _ => {}
    }
}

struct CouncilPanelText {
    title: String,
    rows: Option<[(String, String); 3]>,
}

fn council_panel_text<'a>(
    assets: &RetailAssetsResource,
    turn: &TurnState,
    diplomacy: &DiplomacyState,
    name: impl Fn(NationId) -> &'a str,
) -> CouncilPanelText {
    let congress = &diplomacy.congress;
    if let (Some(chairman), Some(counterpart)) = (congress.chairman, congress.counterpart) {
        let decade = (turn.economic_turn / 4) / 10 * 10 + 1815;
        CouncilPanelText {
            title: assets.fill_brackets(&assets.get_string(0x2733, 0x35), &[&decade.to_string()]),
            rows: Some([
                (
                    format!("{}:", name(chairman.nation())),
                    congress.chairman_support.to_string(),
                ),
                (
                    format!("{}:", name(counterpart.nation())),
                    congress.counterpart_support.to_string(),
                ),
                (
                    assets.get_string(0x2733, 0x36),
                    congress.neutral_support.to_string(),
                ),
            ]),
        }
    } else {
        CouncilPanelText {
            title: assets.get_string(0x2733, 0x34),
            rows: None,
        }
    }
}
