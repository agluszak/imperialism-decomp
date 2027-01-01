use super::*;

pub(super) const DIPLOMACY_IDLE_CURSOR: u16 = 0x41b;
const DIPLOMACY_CURSOR_BY_ACTION: EnumMap<DiplomacyMapAction, u16> = EnumMap::from_array([
    0x41b, 0x41b, 0x408, 0x407, 0x406, 0x404, 0x405, 0x411, 0x415, 0x409, 0x41b, 0x40f, 0x410,
    0x3f3, 0x419, 0x41a,
]);
const RELATIONSHIP_SELF_PALETTE: u8 = 0x22;

fn standing_palette(standing: i16) -> u8 {
    match standing {
        ..=0x14 => 0x20, // hostile
        0x15..=0x31 => 0x2d,
        0x32..=0x4f => 0x30,
        0x50..=0x64 => 0x2e,
        0x65..=0x87 => 0x27, // neutral
        0x88..=0xaa => 0x24,
        0xab..=0xcd => 0x26,
        0xce..=0xf0 => 0x18,
        0xf1.. => 0x14, // devoted
    }
}

/// Keep only the rendered geometry and the per-country palette. Picking
/// always reads live owners, even while the old image is still on screen.
#[derive(Component, Default)]
#[require(RequestedCursor)]
pub(super) struct DiplomacyMapPicture {
    bands: Vec<(NationId, IRect)>,
    paint: Option<MapPaint>,
}

#[derive(PartialEq, Eq)]
struct MapPaint {
    framed: NationId,
    fills: Option<NationTable<u8>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum DiplomacyNationIconKind {
    Compatibility,
    Order,
    Boycott,
}

#[derive(Component, Clone, Copy)]
pub(super) struct DiplomacyNationIcon {
    pub(super) nation: NationId,
    pub(super) kind: DiplomacyNationIconKind,
}

impl DiplomacyNationIcon {
    pub(super) fn anchor(
        self,
        nations: &NationEntities,
        homes: &Query<&HomeTile>,
        anchors: &Query<&OverlayAnchor>,
    ) -> Option<TileId> {
        match self.kind {
            DiplomacyNationIconKind::Compatibility => {
                nations.get(self.nation, homes).and_then(|home| home.0)
            }
            // CreateDrawGeometries places both policy icons at the same cached
            // geopolitical center as the label, even after territory changes.
            DiplomacyNationIconKind::Order | DiplomacyNationIconKind::Boycott => nations
                .get(self.nation, anchors)
                .and_then(|anchor| anchor.0),
        }
    }
}

pub(super) fn bind_diplomacy_map_key(
    commands: &mut Commands,
    info: &generated::InfoPanelView,
    assets: &RetailTextAssets,
    nations: &NationEntities,
    names: &Query<&CountryName>,
) -> Vec<(DiplomacyInformationOverlay, Entity)> {
    use DiplomacyInformationOverlay::{Owner, RelationshipNotch, RelationshipType, Trade};

    // TMapKey::RenderMapHintOverlayMode{0,1,2} and DrawTreatyPanel.
    // Baselines relative to mkey at (325, 357). Several x coordinates
    // alias unrelated locals in the reconstruction. Use the retail tables
    // at 0x4fd220, 0x4fd5c0 and 0x4fd910 for the swatch positions.
    let mut labels = Vec::new();
    for (overlay, offset, x, y) in [
        (Owner, 0x1e, 106, 12),
        (Owner, 5, 153, 108),
        (RelationshipType, 6, 36, 43),
        (RelationshipType, 7, 36, 62),
        (RelationshipType, 8, 36, 102),
        (RelationshipType, 9, 160, 34),
        (RelationshipType, 10, 160, 51),
        (RelationshipType, 11, 160, 68),
        (RelationshipType, 12, 160, 102),
        (RelationshipNotch, 0xe, 38, 68),
        (RelationshipNotch, 0xf, 173, 68),
        (RelationshipNotch, 0x10, 38, 102),
        (Trade, 0x12, 14, 51),
        (Trade, 0x13, 32, 76),
        (Trade, 0x14, 144, 76),
        (Trade, 0x15, 32, 104),
        (Trade, 0x60, 144, 104),
    ] {
        let style = if overlay == Owner {
            RetailTextStylePreset::explicit(3, 0, 10, 0)
        } else {
            RetailTextStylePreset::built(12, 0)
        };
        let entity = spawn_panel_text(
            commands,
            assets,
            info.mkey,
            assets.get_string(0x2733, offset),
            IVec2::new(x, y),
            style,
            Justify::Left,
        );
        labels.push((overlay, entity));
    }

    let labels_by_major = [
        info.nam0, info.nam1, info.nam2, info.nam3, info.nam4, info.nam5, info.nam6,
    ];
    for (index, entity) in labels_by_major.into_iter().enumerate() {
        let major = MajorNationId::new(index as u8);
        // TMapKey::DoPostCreate left-aligns each name beside its swatch.
        commands.entity(entity).insert((
            Visibility::Inherited,
            TextLayout::justify(Justify::Left),
            Text::new(
                nations
                    .get(major.nation(), names)
                    .map(|name| name.0.as_str())
                    .map_or_else(
                        || assets.get_string(0x275d, 2),
                        |name| {
                            assets
                                .assets()
                                .language()
                                .plain_country_name(name)
                                .to_owned()
                        },
                    ),
            ),
        ));
        labels.push((Owner, entity));
    }
    labels
}

pub(super) fn bind_diplomacy_map(
    commands: &mut Commands,
    main: Entity,
    assets: &mut RetailUiAssets,
    map_state: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    names: &Query<&CountryName>,
    statuses: &Query<&CountryStatus>,
    anchors: &Query<&OverlayAnchor>,
) -> Entity {
    let map = commands
        .spawn((
            absolute_node(MAP_LEFT, MAP_TOP, DIPLOMACY_MAP_WIDTH, DIPLOMACY_MAP_HEIGHT),
            BackgroundColor(Color::NONE),
            Pickable::default(),
            RelativeCursorPosition::default(),
            DiplomacyMapPicture::default(),
            ZIndex(1),
            ChildOf(main),
        ))
        .observe(on_diplomacy_map_click.run_if(screen_accepts_input()))
        .id();
    commands
        .entity(map)
        .observe(apply_diplomacy_target.run_if(screen_control_accepts_input(map)));
    crate::ui::diplomacy_map::spawn_diplomacy_nation_labels(
        commands,
        assets,
        map,
        NationId::all(),
        map_state,
        nations,
        names,
        statuses,
        anchors,
    );
    // Previous votes are a snapshot. Switching topics hides or reveals
    // the whole overlay without revisiting individual provinces.
    let votes = commands
        .spawn((
            absolute_node(0, 0, DIPLOMACY_MAP_WIDTH, DIPLOMACY_MAP_HEIGHT),
            Pickable::IGNORE,
            ChildOf(map),
        ))
        .id();
    spawn_vote_flags(
        commands, assets, votes, None, map_state, provinces, owners, diplomacy,
    );
    let icon_atlas = assets.keyed_picture(PictureId::new(802), 0x10);
    spawn_diplomacy_map_icons(commands, map, icon_atlas, nations);
    votes
}

fn spawn_diplomacy_map_icons(
    commands: &mut Commands,
    map: Entity,
    icon_atlas: Handle<Image>,
    nations: &NationEntities,
) {
    for nation in nations.ids() {
        for kind in [
            DiplomacyNationIconKind::Compatibility,
            DiplomacyNationIconKind::Order,
            DiplomacyNationIconKind::Boycott,
        ] {
            commands.spawn((
                Node {
                    position_type: PositionType::Absolute,
                    width: Val::Px(16.0),
                    height: Val::Px(16.0),
                    ..default()
                },
                ImageNode::new(icon_atlas.clone()),
                Visibility::Hidden,
                Pickable::IGNORE,
                ChildOf(map),
                DiplomacyNationIcon { nation, kind },
            ));
        }
    }
}

pub(super) fn sync_diplomacy_map_cursor(
    map: Single<(&RelativeCursorPosition, &mut RequestedCursor), With<DiplomacyMapPicture>>,
    screen: Single<&DiplomacyScreen>,
    turn: Res<TurnState>,
    map_state: Res<MapMgr>,
    diplomacy: Res<DiplomacyState>,
    nations: Res<NationEntities>,
    statuses: Query<&CountryStatus>,
    treasuries: Query<&Treasury>,
    foreign_policies: Query<&ForeignPolicies>,
    credits: Query<&Credit>,
) {
    let (cursor, mut requested) = map.into_inner();
    if !cursor.cursor_over() {
        requested.set_if_neq(RequestedCursor::Arrow);
        return;
    }
    let target = cursor
        .normalized
        .and_then(|point| nation_at_normalized(point, &map_state, &nations));
    let action = screen.map_action();
    let valid = target.is_some_and(|target| {
        player_diplomacy_map_action_is_valid(
            turn.active_major_nation(),
            target,
            action,
            &turn,
            &diplomacy,
            &nations,
            &statuses,
            &treasuries,
            &foreign_policies,
            &credits,
        )
    });
    let id = diplomacy_map_cursor_resource_id(action, screen.mode.cursor_offset(), valid);
    requested.set_if_neq(RequestedCursor::TurnEvent(id));
}

/// `TDiplomacyMapView::HandleCursorHoverSelectionByChildHitTestAndFallback` cursor id.
pub(super) fn diplomacy_map_cursor_resource_id(
    action: DiplomacyMapAction,
    row_offset: usize,
    valid: bool,
) -> u16 {
    if !valid {
        return DIPLOMACY_IDLE_CURSOR;
    }
    let mut resource_id = DIPLOMACY_CURSOR_BY_ACTION[action];
    if matches!(
        action,
        DiplomacyMapAction::TradeSubsidy
            | DiplomacyMapAction::OneTimeGrant
            | DiplomacyMapAction::RecurringGrant
    ) {
        resource_id += u16::try_from(row_offset).expect("diplomacy grant row fits u16");
    }
    resource_id
}

pub(super) fn sync_diplomacy_information(
    map: Res<MapMgr>,
    diplomacy: Res<DiplomacyState>,
    nations: Res<NationEntities>,
    homes: Query<&HomeTile>,
    anchors: Query<&OverlayAnchor>,
    trade_policies: Query<&TradePolicies>,
    foreign_policies: Query<&ForeignPolicies>,
    boycotts: Query<&ColonyBoycotts>,
    screen: Single<&DiplomacyScreen>,
    mut icons: Query<(
        &DiplomacyNationIcon,
        &mut ImageNode,
        &mut Node,
        &mut Visibility,
    )>,
) {
    if !nations.contains(screen.framed_nation) {
        for (_, _, _, mut visibility) in &mut icons {
            visibility.set_if_neq(Visibility::Hidden);
        }
        return;
    }
    let framed_policies = nations.get(screen.framed_nation, &foreign_policies);
    let framed_boycotts = nations.get(screen.framed_nation, &boycotts);
    let overlay = screen.mode.overlay();
    for (icon, image, mut node, mut visibility) in &mut icons {
        let trade_policy = nations.read(screen.framed_nation, &trade_policies).0[icon.nation];
        let colony_boycott = overlay == DiplomacyInformationOverlay::Trade
            && framed_boycotts.is_some_and(|boycotts| boycotts.0[icon.nation] != 0);
        let (atlas_offset, left_offset, top_offset) = match icon.kind {
            DiplomacyNationIconKind::Compatibility => {
                let level = diplomacy.mission_levels[screen.framed_nation][icon.nation];
                let atlas_offset = if overlay == DiplomacyInformationOverlay::Owner {
                    None
                } else {
                    match level {
                        DiplomaticMissionLevel::None => None,
                        DiplomaticMissionLevel::TradeConsulate => Some(0x170),
                        DiplomaticMissionLevel::Embassy => Some(0x180),
                    }
                };
                (atlas_offset, 0.0, -8.0)
            }
            DiplomacyNationIconKind::Order => {
                let atlas_offset = match overlay {
                    DiplomacyInformationOverlay::RelationshipType => {
                        framed_policies.and_then(|policies| {
                            policies.diplomacy_policy_by_nation[icon.nation]
                                .map(diplomacy_policy_icon_offset)
                        })
                    }
                    DiplomacyInformationOverlay::Trade
                        if trade_policy == TradePolicyScore::BOYCOTT && colony_boycott =>
                    {
                        Some(0x190)
                    }
                    DiplomacyInformationOverlay::Trade => trade_policy_icon_offset(trade_policy),
                    DiplomacyInformationOverlay::RelationshipNotch => {
                        framed_policies.and_then(|policies| {
                            policies.diplomacy_grants_by_nation[icon.nation]
                                .and_then(diplomacy_grant_icon_offset)
                        })
                    }
                    DiplomacyInformationOverlay::Owner => None,
                };
                (atlas_offset, 0.0, 8.0)
            }
            DiplomacyNationIconKind::Boycott => (
                (colony_boycott && trade_policy != TradePolicyScore::BOYCOTT).then_some(0xc0),
                if trade_policy == TradePolicyScore::NEUTRAL {
                    0.0
                } else {
                    16.0
                },
                8.0,
            ),
        };
        let Some(atlas_offset) = atlas_offset else {
            visibility.set_if_neq(Visibility::Hidden);
            continue;
        };
        let Some(anchor) = icon.anchor(&nations, &homes, &anchors) else {
            visibility.set_if_neq(Visibility::Hidden);
            continue;
        };
        let (row, column) = map.geometry().row_column(anchor);
        let scale = crate::ui::diplomacy_map::DIPLOMACY_TILE_SCALE as f32;
        let left = px(f32::from(column) * scale - 8.0 + left_offset);
        let top = px(f32::from(row) * scale + top_offset);
        if (node.left, node.top) != (left, top) {
            node.left = left;
            node.top = top;
        }
        image
            .map_unchanged(|image| &mut image.rect)
            .set_if_neq(Some(Rect::new(
                atlas_offset as f32,
                0.0,
                (atlas_offset + 16) as f32,
                16.0,
            )));
        visibility.set_if_neq(Visibility::Inherited);
    }
}

pub(super) fn render_diplomacy_map(
    mut commands: Commands,
    map_state: Res<MapMgr>,
    diplomacy: Res<DiplomacyState>,
    nations: Res<NationEntities>,
    assets: Res<RetailAssetsResource>,
    mut images: ResMut<Assets<Image>>,
    screen: Single<&DiplomacyScreen>,
    map: Single<(Entity, &mut DiplomacyMapPicture, Option<&ImageNode>)>,
) {
    let (entity, mut map, image_node) = map.into_inner();

    let framed = screen.framed_nation;
    let fills = match screen.mode.overlay() {
        DiplomacyInformationOverlay::RelationshipNotch => Some(NationTable::from_fn(|nation| {
            standing_palette(diplomacy_standing(framed, nation, &diplomacy))
        })),
        DiplomacyInformationOverlay::RelationshipType => Some(NationTable::from_fn(|nation| {
            diplomacy_relationship_fill(framed, nation, &diplomacy)
        })),
        DiplomacyInformationOverlay::Owner | DiplomacyInformationOverlay::Trade => None,
    };
    let paint = MapPaint { framed, fills };
    let owner = diplomacy_map_owners(&map_state, &nations);
    // Radio changes do not affect borders. A session change can affect them,
    // but submitting a grant or changing a subsidy usually leaves them alone.
    if map.paint.is_none()
        || ((map_state.is_changed() || diplomacy.is_changed() || nations.is_changed())
            && !map.bands.iter().copied().eq(map_bands(&owner)))
    {
        map.bands.clear();
        map.bands.extend(map_bands(&owner));
    } else if map.paint.as_ref() == Some(&paint) {
        return;
    }
    let picture = if let Some(fills) = &paint.fills {
        let colors = map.bands.iter().map(|&(id, bounds)| {
            let ink = if id == framed {
                TileInk::Framed(fills[id])
            } else {
                TileInk::Fill(fills[id])
            };
            (ink, bounds)
        });
        paint_bands(colors, |tile| owner(tile) == Some(framed))
    } else {
        country_picture(&map.bands, owner, framed, |id| assets.indexed_picture(id)).0
    };
    map.paint = Some(paint);
    crate::ui::retail::raster::draw_map_image(
        &mut commands,
        &mut images,
        entity,
        image_node,
        &picture,
        assets.default_dib_palette(),
        Some(0x10),
    );
}

// TInfoPanelView::Draw reports political status on its own line. Colonies
// still display their favorite trading nation underneath the owner's name.
pub(super) fn diplomacy_information(
    nation: NationId,
    assets: &RetailAssetsResource,
    turn: &TurnState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    names: &Query<&CountryName>,
    statuses: &Query<&CountryStatus>,
    holdings: &Query<&Holdings>,
    trade_policies: &Query<&TradePolicies>,
    production: &Query<&Production>,
    units: &FightingUnits,
    navy: &FightingShips,
) -> (String, String, [String; 3], [String; 3]) {
    let get = |offset| assets.get_string(0x2733, offset);
    let plain = |name| {
        assets
            .assets()
            .language()
            .plain_country_name(name)
            .to_owned()
    };
    let name = nations
        .get(nation, names)
        .map(|name| name.0.as_str())
        .map(plain)
        .unwrap_or_default();
    let mut labels = [get(1), String::new(), String::new()];
    let mut values = [
        nations
            .get(nation, holdings)
            .map(|holdings| holdings.0.len())
            .unwrap_or_default()
            .to_string(),
        String::new(),
        String::new(),
    ];
    let Some(status) = nations.get(nation, statuses).copied() else {
        return (name, String::new(), labels, values);
    };
    let status_text = match status {
        CountryStatus::ColonyOf(master) => {
            let master = nations
                .get(master, names)
                .map(|name| name.0.as_str())
                .unwrap_or_default();
            assets.fill_brackets(&get(0x16), &[master])
        }
        CountryStatus::ProtectorateOf(_) => get(0x17),
        CountryStatus::Independent => String::new(),
    };
    let anarchy = matches!(status, CountryStatus::ProtectorateOf(_));
    if let Some(major) = MajorNationId::from_nation(nation) {
        labels[1] = get(2);
        labels[2] = get(3);
        values[1] = get(0x19
            + u16::from(diplomacy_military_power_band(
                major, nations, statuses, units, navy,
            )));
        if !anarchy {
            values[2] = get(0x19
                + u16::from(diplomacy_industry_band(
                    major, nations, statuses, production,
                )));
        }
    } else if !anarchy {
        labels[1] = get(0x61);
        labels[2] = get(0x62);
        values[2] = favorite_trade_partner(
            MinorNationId::new(nation.get()),
            turn,
            diplomacy,
            nations,
            statuses,
            trade_policies,
        )
        .and_then(|partner| {
            nations
                .get(partner.nation(), names)
                .map(|name| name.0.as_str())
        })
        .map_or_else(|| get(0x18), plain);
    }
    (name, status_text, labels, values)
}

pub(super) fn diplomacy_grant_icon_offset(grant: DiplomacyGrant) -> Option<usize> {
    let row = DiplomacyGrant::PLAYER_AMOUNTS
        .iter()
        .position(|amount| *amount == grant.amount)?;
    Some((if grant.recurring { 17 + row } else { 13 + row }) * 16)
}

fn diplomacy_policy_icon_offset(policy: DiplomacyPolicy) -> usize {
    match policy {
        DiplomacyPolicy::JoinEmpire | DiplomacyPolicy::JoinEmpireWithWarEntanglements => 0x40,
        DiplomacyPolicy::Alliance => 0x30,
        DiplomacyPolicy::NonAggressionPact => 0x20,
        DiplomacyPolicy::PeaceTreaty => 0x00,
        DiplomacyPolicy::DeclareWar => 0x10,
        DiplomacyPolicy::BuildConsulate => 0x150,
        DiplomacyPolicy::BuildEmbassy => 0x160,
    }
}

pub(super) fn trade_policy_icon_offset(policy: TradePolicyScore) -> Option<usize> {
    TradePolicyScore::PLAYER_CHOICES
        .iter()
        .position(|candidate| *candidate == policy)
        .map(|row| (row + 5) * 16)
}

fn diplomacy_relationship_fill(
    framed: NationId,
    nation: NationId,
    diplomacy: &DiplomacyState,
) -> u8 {
    if nation == framed {
        return RELATIONSHIP_SELF_PALETTE;
    }
    relationship_type_palette(diplomacy.relationships[framed][nation])
}

pub(super) fn relationship_type_palette(relationship: DiplomaticRelationship) -> u8 {
    // Mode-4 fills use `g_aDiplomacyRelationPaletteColorCodes` through `TViewMgr::GetColor`.
    match relationship {
        DiplomaticRelationship::Alliance => 0x1b,
        DiplomaticRelationship::NonAggressionPact => 0x21,
        DiplomaticRelationship::Peace => 0x29,
        DiplomaticRelationship::JoinedEmpire => 0x22,
        DiplomaticRelationship::War => 0x17,
    }
}
