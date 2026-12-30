use super::*;

#[derive(Component, Clone, Copy)]
pub(in crate::ui::city) enum BuildingChangeDialog {
    PowerPlant,
    Construction(ExpandableFacility),
    Expansion(ExpandableFacility),
}

pub(in crate::ui::city) fn open_city_construction_dialog(
    commands: &mut Commands,
    session: &mut GameSession,
    slot: CityFacilitySlot,
) {
    let dialog = if slot == CityFacilitySlot::PowerPlant {
        // Reopening first refunds a pending upgrade, even if the player cancels.
        let nation = session.active_major_nation();
        session.game.set_power_plant_upgrade(nation, false);
        BuildingChangeDialog::PowerPlant
    } else {
        BuildingChangeDialog::Construction(
            ExpandableFacility::try_from_slot(slot)
                .expect("industry construction requires a capacity center"),
        )
    };
    dialog.open(commands);
}

impl BuildingChangeDialog {
    pub(in crate::ui::city) fn open(self, commands: &mut Commands) {
        let (modal, root) = match self {
            Self::PowerPlant | Self::Construction(_) => {
                spawn_modal_window(commands, generated::citydlog_9220())
            }
            Self::Expansion(_) => spawn_modal_window(commands, generated::citydlog_9221()),
        };
        commands.entity(modal).insert(DespawnOnExit(AppState::City));
        commands.entity(root).insert(self);
    }

    fn apply(self, session: &mut GameSession, accept: bool) {
        let nation = session.active_major_nation();
        match self {
            Self::PowerPlant => {
                if accept {
                    session.game.set_power_plant_upgrade(nation, true);
                }
            }
            Self::Construction(facility) | Self::Expansion(facility) => {
                session
                    .game
                    .set_facility_expansion(nation, facility, accept);
            }
        }
    }
}

pub(in crate::ui::city) fn bind_building_change_dialogs(
    mut commands: Commands,
    dialogs: Query<(Entity, &BuildingChangeDialog), Added<BuildingChangeDialog>>,
    child_of: Query<&ChildOf>,
    tree: RetailTree,
    mut assets: RetailUiAssets,
    session: Res<GameSession>,
) {
    for (root, &dialog) in &dialogs {
        let modal = child_of
            .get(root)
            .expect("construction dialog scene is owned by a modal")
            .parent();
        let nation = session.active_major_nation();
        let expanding = matches!(dialog, BuildingChangeDialog::Expansion(_));
        let (slot, level, capacity, can_reserve) = match dialog {
            BuildingChangeDialog::PowerPlant => (
                CityFacilitySlot::PowerPlant,
                0,
                city_text(&assets, 0x15),
                session.game.can_afford_power_plant_upgrade(nation),
            ),
            BuildingChangeDialog::Construction(facility)
            | BuildingChangeDialog::Expansion(facility) => {
                let expansion = session.game.facility_expansion(nation, facility);
                let level = if expanding { expansion.next_level } else { 0 };
                (
                    facility.slot(),
                    level,
                    expansion.next_capacity.to_string(),
                    expansion.can_reserve,
                )
            }
        };

        if !expanding {
            bind_construction_details(&mut commands, &assets, root, &tree, slot);
        }
        commands
            .entity(tree.find(root, fourcc!("DLOG")))
            .insert(ImageNode::new(
                assets.picture(slot.construction_picture(level)),
            ));
        for (tag, text) in [
            (fourcc!("name"), assets.string(slot.name_string())),
            (
                fourcc!("capT"),
                assets.fill_brackets(&city_text(&assets, 0x10), &[&capacity]),
            ),
            (fourcc!("cost"), city_text(&assets, 0x14)),
        ] {
            commands
                .entity(tree.find(root, tag))
                .insert(Text::new(text));
        }

        let warning = if slot == CityFacilitySlot::PowerPlant {
            0x16
        } else {
            0x17
        };
        commands.entity(tree.find(root, fourcc!("warn"))).insert((
            Text::new(city_text(&assets, warning)),
            TextColor(assets.palette_color(0xcb)),
            if can_reserve {
                Visibility::Hidden
            } else {
                Visibility::Visible
            },
        ));
        let okay = tree.find(root, fourcc!("okay"));
        let cancel = tree.find(root, fourcc!("cncl"));
        for (button, accept) in [(okay, true), (cancel, false)] {
            commands.entity(button).observe(
                move |_: On<Activate>, mut session: ResMut<GameSession>| {
                    dialog.apply(&mut session, accept);
                },
            );
            dismiss_on_activate(&mut commands, button, modal);
        }
        if !can_reserve {
            commands
                .entity(okay)
                .insert((InteractionDisabled, Visibility::Hidden));
        }
        bind_modal_keys(&mut commands, modal, Some(okay), Some(cancel));
        commands.entity(root).remove::<BuildingChangeDialog>();
    }
}

fn bind_construction_details(
    commands: &mut Commands,
    assets: &RetailUiAssets,
    tree_root: Entity,
    tree: &RetailTree,
    slot: CityFacilitySlot,
) {
    let headline = assets.string(slot.construction_headline_string());
    commands
        .entity(tree.find(tree_root, fourcc!("tex1")))
        .insert(Text::new(headline));

    if slot == CityFacilitySlot::PowerPlant {
        commands
            .entity(tree.find(tree_root, fourcc!("tex2")))
            .entry::<Node>()
            .and_modify(|mut node| {
                let Val::Px(top) = node.top else {
                    panic!("fixed construction coords");
                };
                node.top = px(top + 5.0);
            });
    }

    let connective = tree.find(tree_root, fourcc!("or  "));
    let connective_left = match slot {
        CityFacilitySlot::TextileMill => Some(0x98),
        CityFacilitySlot::Metalworks => Some(0xcd),
        CityFacilitySlot::LumberMill => Some(0xd0),
        _ => None,
    };
    if let Some(left) = connective_left {
        let connective_text = city_text(assets, 0x11);
        let mut connective_commands = commands.entity(connective);
        connective_commands.insert((Text::new(connective_text), Visibility::Visible));
        connective_commands
            .entry::<Node>()
            .and_modify(move |mut node| node.left = px(left as f32));
    } else {
        commands.entity(connective).insert(Visibility::Hidden);
    }

    let buck = tree.find(tree_root, fourcc!("buck"));
    commands.entity(buck).insert((
        Text::new(if slot == CityFacilitySlot::PowerPlant {
            format_currency(CityState::POWER_PLANT_UPGRADE_COST)
        } else {
            String::new()
        }),
        if slot == CityFacilitySlot::PowerPlant {
            Visibility::Visible
        } else {
            Visibility::Hidden
        },
    ));
}

#[cfg(test)]
#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn reopening_power_plant_refunds_before_confirm_or_cancel() -> anyhow::Result<()> {
    use crate::ui::{retail::RetailTag, test_support};

    let mut parts = test_support::beginning_of_game_parts();
    let nation = MajorNationId::from_nation(parts.turn.active_nation).unwrap();
    let mut major = parts.nations.major(nation).clone();
    major.city.power_plant_upgrade_queued = true;
    major.common.treasury = 0;
    major.economy.diplomacy_budget_base = 0;
    parts.nations = Nations::new([(nation, major)], indexmap::IndexMap::new());
    let mut app = test_support::retail_app(AppState::City)?;
    app.insert_resource(GameSession::new(GameState::from_parts(parts)))
        .add_systems(Update, bind_building_change_dialogs);
    let mut controls = app.world_mut().query::<(Entity, &RetailTag)>();
    for (button, expected_treasury) in [(fourcc!("okay"), 0), (fourcc!("cncl"), 5_000)] {
        app.world_mut()
            .resource_scope(|world, mut session: Mut<GameSession>| {
                open_city_construction_dialog(
                    &mut world.commands(),
                    &mut session,
                    CityFacilitySlot::PowerPlant,
                );
                assert_eq!(session.game.nations().major(nation).common.treasury, 5_000);
            });
        app.world_mut().flush();
        app.update();
        let mut control = |tag| {
            controls
                .iter(app.world())
                .find(|(_, id)| id.0 == tag)
                .unwrap()
                .0
        };
        let cost = control(fourcc!("buck"));
        let okay = control(fourcc!("okay"));
        let entity = control(button);
        assert_eq!(app.world().get::<Text>(cost).unwrap().0, "$5,000");
        assert!(app.world().get::<InteractionDisabled>(okay).is_none());
        app.world_mut().trigger(Activate { entity });
        app.update();
        let major = app
            .world()
            .resource::<GameSession>()
            .game
            .nations()
            .major(nation);
        assert_eq!(major.common.treasury, expected_treasury);
        assert_eq!(
            major.city.power_plant_upgrade_queued,
            button == fourcc!("okay")
        );
    }
    Ok(())
}
