use super::*;
use crate::ui::session::no_pending_transition;
use crate::ui::window::{DialogChoice, bind_dialog_choice};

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
        let (modal, _) = match self {
            Self::PowerPlant | Self::Construction(_) => {
                spawn_modal_window(commands, generated::citydlog_9220())
            }
            Self::Expansion(_) => spawn_modal_window(commands, generated::citydlog_9221()),
        };
        commands
            .entity(modal)
            .insert((self, DespawnOnExit(AppState::City)));
    }

    fn apply(self, mut session: ResMut<GameSession>, accept: bool) {
        let nation = session.active_major_nation();
        match self {
            Self::PowerPlant => {
                if accept && session.game.can_afford_power_plant_upgrade(nation) {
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
    tree: RetailTree,
    mut assets: RetailUiAssets,
    session: Res<GameSession>,
) {
    for (root, &dialog) in &dialogs {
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
        let warning_label = tree.find(root, fourcc!("warn"));
        commands.entity(warning_label).insert((
            Text::new(city_text(&assets, warning)),
            TextColor(assets.palette_color(0xcb)),
        ));
        set_child_visible(&mut commands, warning_label, !can_reserve);
        let okay = tree.find(root, fourcc!("okay"));
        let cancel = tree.find(root, fourcc!("cncl"));
        for (button, accept) in [(okay, true), (cancel, false)] {
            bind_dialog_choice(&mut commands, button, root);
            let answer = move |_: On<DialogChoice>,
                               dialogs: Query<&BuildingChangeDialog>,
                               session: ResMut<GameSession>| {
                dialogs
                    .get(root)
                    .expect("bound construction dialog")
                    .apply(session, accept);
            };
            commands
                .entity(button)
                .observe(answer.run_if(no_pending_transition));
        }
        if !can_reserve {
            commands
                .entity(okay)
                .insert((InteractionDisabled, Visibility::Hidden));
        }
        bind_modal_keys(&mut commands, root, Some(okay), Some(cancel));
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
    set_child_visible(commands, connective, connective_left.is_some());
    if let Some(left) = connective_left {
        let connective_text = city_text(assets, 0x11);
        let mut connective_commands = commands.entity(connective);
        connective_commands.insert(Text::new(connective_text));
        connective_commands
            .entry::<Node>()
            .and_modify(move |mut node| node.left = px(left as f32));
    }

    let buck = tree.find(tree_root, fourcc!("buck"));
    let needs_cash = slot == CityFacilitySlot::PowerPlant;
    set_child_visible(commands, buck, needs_cash);
    commands.entity(buck).insert(Text::new(if needs_cash {
        format_currency(CityState::POWER_PLANT_UPGRADE_COST)
    } else {
        String::new()
    }));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::test_support;
    use bevy::ecs::system::RunSystemOnce;

    fn construction_app(configure: impl FnOnce(&mut MajorNation)) -> anyhow::Result<App> {
        let mut parts = test_support::beginning_of_game_parts();
        let nation = MajorNationId::from_nation(parts.turn.active_nation).unwrap();
        let mut major = parts.nations.major(nation).clone();
        configure(&mut major);
        parts.nations = Nations::new([(nation, major)], indexmap::IndexMap::new());
        let mut app = test_support::retail_app(AppState::City)?;
        app.insert_resource(GameSession::new(GameState::from_parts(parts)))
            .add_systems(Update, bind_building_change_dialogs);
        Ok(app)
    }

    fn major(app: &App) -> &MajorNation {
        let session = app.world().resource::<GameSession>();
        session.game.nations().major(session.active_major_nation())
    }

    fn dialog_controls<const N: usize>(app: &mut App, tags: [FourCc; N]) -> [Entity; N] {
        app.world_mut().flush();
        app.update();
        app.world_mut()
            .run_system_once(
                move |root: Single<Entity, With<BuildingChangeDialog>>, tree: RetailTree| {
                    tags.map(|tag| tree.find(*root, tag))
                },
            )
            .unwrap()
    }

    fn open_power_plant(app: &mut App) -> [Entity; 3] {
        app.world_mut()
            .resource_scope(|world, mut session: Mut<GameSession>| {
                open_city_construction_dialog(
                    &mut world.commands(),
                    &mut session,
                    CityFacilitySlot::PowerPlant,
                );
            });
        dialog_controls(app, [fourcc!("buck"), fourcc!("okay"), fourcc!("cncl")])
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn reopening_power_plant_refunds_before_confirm_or_cancel() -> anyhow::Result<()> {
        let mut app = construction_app(|major| {
            major.city.power_plant_upgrade_queued = true;
            major.common.treasury = 0;
            major.economy.diplomacy_budget_base = 0;
        })?;
        for (confirm, expected_treasury) in [(true, 0), (false, 5_000)] {
            let [cost, okay, cancel] = open_power_plant(&mut app);
            assert_eq!(major(&app).common.treasury, 5_000);
            assert_eq!(app.world().get::<Text>(cost).unwrap().0, "$5,000");
            assert!(app.world().get::<InteractionDisabled>(okay).is_none());
            let entity = if confirm { okay } else { cancel };
            app.world_mut().trigger(Activate { entity });
            app.world_mut().flush();
            assert!(app.world().get_entity(okay).is_err());
            assert_eq!(major(&app).common.treasury, expected_treasury);
            assert_eq!(major(&app).city.power_plant_upgrade_queued, confirm);
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn power_plant_rejects_disabled_or_stale_confirmation() -> anyhow::Result<()> {
        let mut app = construction_app(|major| {
            major.city.power_plant_upgrade_queued = false;
            major.common.treasury = 0;
            major.economy.diplomacy_budget_base = 0;
        })?;
        let [_, okay, _] = open_power_plant(&mut app);
        assert!(app.world().get::<InteractionDisabled>(okay).is_some());
        app.world_mut().trigger(Activate { entity: okay });
        app.world_mut().flush();
        assert!(app.world().get_entity(okay).is_ok());
        assert_eq!(major(&app).common.treasury, 0);
        assert!(!major(&app).city.power_plant_upgrade_queued);

        // A stale enabled widget must not authorize an unaffordable purchase.
        app.world_mut()
            .entity_mut(okay)
            .remove::<InteractionDisabled>()
            .insert(Visibility::Inherited);
        app.update();
        app.world_mut().trigger(Activate { entity: okay });
        app.world_mut().flush();
        assert!(app.world().get_entity(okay).is_err());
        assert_eq!(major(&app).common.treasury, 0);
        assert!(!major(&app).city.power_plant_upgrade_queued);
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn leaving_city_invalidates_a_queued_power_plant_purchase() -> anyhow::Result<()> {
        let mut app = construction_app(|major| {
            major.city.power_plant_upgrade_queued = false;
            major.common.treasury = 5_000;
            major.economy.diplomacy_budget_base = 0;
        })?;
        let [_, okay, _] = open_power_plant(&mut app);
        assert!(app.world().get::<InteractionDisabled>(okay).is_none());
        let world = app.world_mut();
        world.trigger(Activate { entity: okay });
        world
            .resource_mut::<NextState<AppState>>()
            .set(AppState::StrategicMap);
        world.flush();
        assert_eq!(major(&app).common.treasury, 5_000);
        assert!(!major(&app).city.power_plant_upgrade_queued);
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn expansion_opens_once_and_only_first_answer_reserves_or_refunds_stock() -> anyhow::Result<()>
    {
        let facility = ExpandableFacility::SteelMill;
        let mut app = construction_app(|major| {
            major.city.production_orders[facility.slot()] = 4;
            major.city.orders.expansions[facility] = default();
            major.city.stockpile[ResourceKind::Lumber] = 4;
            major.city.stockpile[ResourceKind::Steel] = 4;
        })?;
        app.add_systems(Update, bind_city_dialogs);
        let mill = open_city_dialog(&mut app.world_mut().commands(), facility.slot());
        app.world_mut().flush();
        app.update();
        let expand = app
            .world_mut()
            .run_system_once(move |tree: RetailTree| tree.find(mill, fourcc!("expa")))
            .unwrap();

        for (accept, reserved) in [(true, 4), (false, 0)] {
            for _ in 0..2 {
                app.world_mut().trigger(Activate { entity: expand });
            }
            let [okay, cancel] = dialog_controls(&mut app, [fourcc!("okay"), fourcc!("cncl")]);
            let choices = if accept {
                [okay, cancel]
            } else {
                [cancel, okay]
            };
            for entity in choices {
                app.world_mut().trigger(Activate { entity });
            }
            app.world_mut().flush();
            assert!(app.world().get_entity(okay).is_err());
            let session = app.world().resource::<GameSession>();
            assert_eq!(
                session.game.city_order_quantity(
                    session.active_major_nation(),
                    CityOrderId::Expansion(facility)
                ),
                reserved
            );
            for resource in [ResourceKind::Lumber, ResourceKind::Steel] {
                assert_eq!(major(&app).city.stockpile[resource], 4 - reserved);
            }
        }
        Ok(())
    }
}
