use super::*;
use crate::ui::generated;
use crate::ui::window::{DialogChoice, bind_dialog_choice};

#[derive(Clone, Copy)]
pub(in crate::ui::city) enum BuildingChangeDialog {
    PowerPlant,
    Construction(ExpandableFacility),
    Expansion(ExpandableFacility),
}

pub(in crate::ui::city) fn open_city_construction_dialog(
    commands: &mut Commands,
    slot: CityFacilitySlot,
) {
    let dialog = if slot == CityFacilitySlot::PowerPlant {
        // Reopening first refunds a pending upgrade, even if the player cancels.
        commands.trigger(UpgradePowerPlant { upgrade: false });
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
        match self {
            Self::PowerPlant | Self::Construction(_) => {
                open_dialog(
                    commands,
                    AppState::City,
                    generated::citydlog_9220(),
                    bind_construction_dialog,
                    |root| (root, self),
                );
            }
            Self::Expansion(_) => {
                open_dialog(
                    commands,
                    AppState::City,
                    generated::citydlog_9221(),
                    bind_expansion_dialog,
                    |root| (root, self),
                );
            }
        }
    }

    fn slot(self) -> CityFacilitySlot {
        match self {
            Self::PowerPlant => CityFacilitySlot::PowerPlant,
            Self::Construction(facility) | Self::Expansion(facility) => facility.slot(),
        }
    }

    fn apply_change(self, accept: bool, commands: &mut Commands) {
        match self {
            Self::PowerPlant => {
                if accept {
                    commands.trigger(UpgradePowerPlant { upgrade: true });
                }
            }
            Self::Construction(facility) | Self::Expansion(facility) => {
                commands.trigger(ExpandFacility {
                    facility,
                    expand: accept,
                });
            }
        }
    }
}

struct BuildingChangeControls {
    dialog: Entity,
    name: Entity,
    capacity: Entity,
    cost: Entity,
    warning: Entity,
    okay: Entity,
    cancel: Entity,
}

fn bind_construction_dialog(
    In((root, dialog)): In<(Entity, BuildingChangeDialog)>,
    mut commands: Commands,
    scenes: SceneParts<generated::Citydlog9220>,
    mut assets: RetailUiAssets,
    turn: Res<TurnState>,
    nations: Res<NationEntities>,
    treasuries: Query<&Treasury>,
    eligible: Query<&DiplomacyEligible>,
    credits: Query<&Credit>,
    city_orders: Query<&CityOrders>,
    production: Query<&Production>,
    stockpiles: Query<&Stockpile>,
    workforces: Query<&Workforce>,
) {
    let scene = scenes.of(root);
    let controls = BuildingChangeControls {
        dialog: scene.dlog,
        name: scene.name,
        capacity: scene.capt,
        cost: scene.cost,
        warning: scene.warn,
        okay: scene.okay,
        cancel: scene.cncl,
    };
    bind_construction_details(&mut commands, &assets, scene, dialog.slot());
    bind_building_change(
        &mut commands,
        &mut assets,
        root,
        dialog,
        controls,
        &turn,
        &nations,
        &treasuries,
        &eligible,
        &credits,
        &city_orders,
        &production,
        &stockpiles,
        &workforces,
    );
}

fn bind_expansion_dialog(
    In((root, dialog)): In<(Entity, BuildingChangeDialog)>,
    mut commands: Commands,
    scenes: SceneParts<generated::Citydlog9221>,
    mut assets: RetailUiAssets,
    turn: Res<TurnState>,
    nations: Res<NationEntities>,
    treasuries: Query<&Treasury>,
    eligible: Query<&DiplomacyEligible>,
    credits: Query<&Credit>,
    city_orders: Query<&CityOrders>,
    production: Query<&Production>,
    stockpiles: Query<&Stockpile>,
    workforces: Query<&Workforce>,
) {
    let scene = scenes.of(root);
    let controls = BuildingChangeControls {
        dialog: scene.dlog,
        name: scene.name,
        capacity: scene.capt,
        cost: scene.cost,
        warning: scene.warn,
        okay: scene.okay,
        cancel: scene.cncl,
    };
    bind_building_change(
        &mut commands,
        &mut assets,
        root,
        dialog,
        controls,
        &turn,
        &nations,
        &treasuries,
        &eligible,
        &credits,
        &city_orders,
        &production,
        &stockpiles,
        &workforces,
    );
}

fn bind_building_change(
    commands: &mut Commands,
    assets: &mut RetailUiAssets,
    root: Entity,
    dialog: BuildingChangeDialog,
    controls: BuildingChangeControls,
    turn: &TurnState,
    nations: &NationEntities,
    treasuries: &Query<&Treasury>,
    eligible: &Query<&DiplomacyEligible>,
    credits: &Query<&Credit>,
    city_orders: &Query<&CityOrders>,
    production: &Query<&Production>,
    stockpiles: &Query<&Stockpile>,
    workforces: &Query<&Workforce>,
) {
    let nation = MajorNationId::from_nation(turn.active_nation).expect("major nation");
    let slot = dialog.slot();
    let (level, capacity, can_reserve) = match dialog {
        BuildingChangeDialog::PowerPlant => (
            0,
            city_text(assets, 0x15),
            can_afford_power_plant_upgrade(nation, nations, treasuries, credits),
        ),
        BuildingChangeDialog::Construction(facility)
        | BuildingChangeDialog::Expansion(facility) => {
            let expansion = facility_expansion(
                nation,
                facility,
                nations,
                treasuries,
                eligible,
                credits,
                city_orders,
                production,
                stockpiles,
                workforces,
            );
            let expanding = matches!(dialog, BuildingChangeDialog::Expansion(_));
            (
                if expanding { expansion.next_level } else { 0 },
                expansion.next_capacity.to_string(),
                expansion.can_reserve,
            )
        }
    };
    commands.entity(controls.dialog).insert(ImageNode::new(
        assets.picture(slot.construction_picture(level)),
    ));
    for (label, text) in [
        (controls.name, assets.string(slot.name_string())),
        (
            controls.capacity,
            assets.fill_brackets(&city_text(assets, 0x10), &[&capacity]),
        ),
        (controls.cost, city_text(assets, 0x14)),
    ] {
        commands.entity(label).insert(Text::new(text));
    }

    let warning = if slot == CityFacilitySlot::PowerPlant {
        0x16
    } else {
        0x17
    };
    commands.entity(controls.warning).insert((
        Text::new(city_text(assets, warning)),
        TextColor(assets.palette_color(0xcb)),
    ));
    set_child_visible(commands, controls.warning, !can_reserve);
    let BuildingChangeControls { okay, cancel, .. } = controls;
    for (button, accept) in [(okay, true), (cancel, false)] {
        bind_dialog_choice(commands, button, root);
        commands
            .entity(button)
            .observe(move |_: On<DialogChoice>, mut commands: Commands| {
                dialog.apply_change(accept, &mut commands)
            });
    }
    if !can_reserve {
        commands
            .entity(okay)
            .insert((InteractionDisabled, Visibility::Hidden));
    }
    bind_modal_keys(commands, root, Some(okay), Some(cancel));
}

fn bind_construction_details(
    commands: &mut Commands,
    assets: &RetailUiAssets,
    scene: &generated::Citydlog9220,
    slot: CityFacilitySlot,
) {
    let headline = assets.string(slot.construction_headline_string());
    commands.entity(scene.tex1).insert(Text::new(headline));

    if slot == CityFacilitySlot::PowerPlant {
        commands
            .entity(scene.tex2)
            .entry::<Node>()
            .and_modify(|mut node| {
                let Val::Px(top) = node.top else {
                    panic!("fixed construction coords");
                };
                node.top = px(top + 5.0);
            });
    }

    let connective = scene.or;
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

    let buck = scene.buck;
    let needs_cash = slot == CityFacilitySlot::PowerPlant;
    set_child_visible(commands, buck, needs_cash);
    commands.entity(buck).insert(Text::new(if needs_cash {
        format_currency(POWER_PLANT_UPGRADE_COST)
    } else {
        String::new()
    }));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::test_support;

    fn construction_app(configure: impl FnOnce(&mut MajorNation)) -> anyhow::Result<App> {
        let mut parts = test_support::beginning_of_game_parts();
        let nation = MajorNationId::from_nation(parts.turn.active_nation).unwrap();
        let mut major = parts.nations.major(nation).clone();
        configure(&mut major);
        parts.nations = NationRecords::new([(nation, major)], indexmap::IndexMap::new());
        let mut app = test_support::retail_app(AppState::City)?;
        parts.install(app.world_mut());
        Ok(app)
    }

    fn treasury(app: &App) -> i32 {
        let nation = app.world().resource::<TurnState>().active_major_nation();
        app.world().nation::<Treasury>(nation).0
    }

    fn upgrading(app: &App) -> bool {
        let nation = app.world().resource::<TurnState>().active_major_nation();
        app.world()
            .city::<Production>(nation)
            .power_plant_upgrade_queued
    }

    /// A single modal has fully bound controls in the spawning flush.
    fn open_dialog<T: Component + Copy>(app: &mut App, capacity: impl Fn(&T) -> Entity) -> T {
        let world = app.world_mut();
        world.flush();
        let controls = test_support::scene::<T>(world);
        let capacity = capacity(&controls);
        assert!(!world.get::<Text>(capacity).unwrap().0.is_empty());
        app.update();
        controls
    }

    fn open_power_plant(app: &mut App) -> generated::Citydlog9220 {
        open_city_construction_dialog(
            &mut app.world_mut().commands(),
            CityFacilitySlot::PowerPlant,
        );
        open_dialog(app, |scene: &generated::Citydlog9220| scene.capt)
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn reopening_power_plant_refunds_before_confirm_or_cancel() -> anyhow::Result<()> {
        let mut app = construction_app(|major| {
            major.city.production.power_plant_upgrade_queued = true;
            major.common.treasury.0 = 0;
            major.economy.credit.diplomacy_budget_base = 0;
        })?;
        for (confirm, expected_treasury) in [(true, 0), (false, 5_000)] {
            let generated::Citydlog9220 {
                buck: cost,
                okay,
                cncl: cancel,
                ..
            } = open_power_plant(&mut app);
            assert_eq!(treasury(&app), 5_000);
            assert_eq!(app.world().get::<Text>(cost).unwrap().0, "$5,000");
            assert!(app.world().get::<InteractionDisabled>(okay).is_none());
            let entity = if confirm { okay } else { cancel };
            app.world_mut().trigger(Activate { entity });
            app.world_mut().flush();
            assert!(app.world().get_entity(okay).is_err());
            assert_eq!(treasury(&app), expected_treasury);
            assert_eq!(upgrading(&app), confirm);
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn power_plant_rejects_disabled_or_stale_confirmation() -> anyhow::Result<()> {
        let mut app = construction_app(|major| {
            major.city.production.power_plant_upgrade_queued = false;
            major.common.treasury.0 = 0;
            major.economy.credit.diplomacy_budget_base = 0;
        })?;
        let okay = open_power_plant(&mut app).okay;
        assert!(app.world().get::<InteractionDisabled>(okay).is_some());
        app.world_mut().trigger(Activate { entity: okay });
        app.world_mut().flush();
        assert!(app.world().get_entity(okay).is_ok());
        assert_eq!(treasury(&app), 0);
        assert!(!upgrading(&app));

        // A stale enabled widget must not authorize an unaffordable purchase.
        app.world_mut()
            .entity_mut(okay)
            .remove::<InteractionDisabled>()
            .insert(Visibility::Inherited);
        app.update();
        app.world_mut().trigger(Activate { entity: okay });
        app.world_mut().flush();
        assert!(app.world().get_entity(okay).is_err());
        assert_eq!(treasury(&app), 0);
        assert!(!upgrading(&app));
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn leaving_city_invalidates_a_queued_power_plant_purchase() -> anyhow::Result<()> {
        let mut app = construction_app(|major| {
            major.city.production.power_plant_upgrade_queued = false;
            major.common.treasury.0 = 5_000;
            major.economy.credit.diplomacy_budget_base = 0;
        })?;
        let okay = open_power_plant(&mut app).okay;
        assert!(app.world().get::<InteractionDisabled>(okay).is_none());
        let world = app.world_mut();
        world.trigger(Activate { entity: okay });
        world
            .resource_mut::<NextState<AppState>>()
            .set(AppState::StrategicMap);
        world.flush();
        assert_eq!(treasury(&app), 5_000);
        assert!(!upgrading(&app));
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn expansion_opens_once_and_only_first_answer_reserves_or_refunds_stock() -> anyhow::Result<()>
    {
        let facility = ExpandableFacility::SteelMill;
        let mut app = construction_app(|major| {
            major.city.production.production_orders[facility.slot()] = 4;
            major.city.orders.expansions[facility] = default();
            major.city.stockpile[ResourceKind::Lumber] = 4;
            major.city.stockpile[ResourceKind::Steel] = 4;
        })?;
        let mill = open_city_dialog(&mut app.world_mut().commands(), facility.slot());
        app.world_mut().flush();
        assert!(app.world().get::<IndustryControls>(mill).is_some());
        app.update();
        let expand = test_support::scene::<generated::Citydlog9202>(app.world_mut()).expa;

        for (accept, reserved) in [(true, 4), (false, 0)] {
            for _ in 0..2 {
                app.world_mut().trigger(Activate { entity: expand });
            }
            let scene = open_dialog(&mut app, |scene: &generated::Citydlog9221| scene.capt);
            let (okay, cancel) = (scene.okay, scene.cncl);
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
            let nation = app.world().resource::<TurnState>().active_major_nation();
            let orders = app.world().city::<CityOrders>(nation);
            assert_eq!(orders.expansions[facility].progress.quantity, reserved);
            for resource in [ResourceKind::Lumber, ResourceKind::Steel] {
                assert_eq!(
                    app.world().city::<Stockpile>(nation)[resource],
                    4 - reserved
                );
            }
        }
        Ok(())
    }
}
