use super::format_currency;
use super::game_shell::{bind_game_status_display, bind_management_nav};
use super::generated::{self, TransportMetalRow, TransportRow};
use super::hover_help::HoverHelpText;
use super::input::ScreenAction;
use super::retail::RetailTextAssets;
use super::retail::resources::ResourceKindRetailResources;
use super::widgets::transport_gauge::{
    TRANSPORT_GAUGE_FULL_PALETTE, TRANSPORT_GAUGE_PARTIAL_PALETTE,
};
use super::widgets::{TransportGaugeParts, bind_step_pair, transport_gauge_width};
use crate::AppState;
use crate::media::RetailAudioAssets;
use crate::ui::game_shell::ManagementNav;
use bevy::prelude::*;
use bevy::ui::InteractionDisabled;
use imperialism_formats::*;
use imperialism_model::*;
use imperialism_simulation::*;

/// One allocation row. Only the precious metals show the value they earn.
#[derive(Clone, Copy)]
struct AllocationRow {
    allocation: TransportAllocation,
    row: TransportRow,
    money: Option<Entity>,
}

fn allocation_rows(scene: &generated::Transport2014) -> [AllocationRow; 18] {
    let plain = |allocation, row| AllocationRow {
        allocation,
        row,
        money: None,
    };
    let metal = |allocation, row: TransportMetalRow| AllocationRow {
        allocation,
        row: TransportRow {
            node: row.node,
            left: row.left,
            rght: row.rght,
            text: row.text,
        },
        money: Some(row.valu),
    };
    [
        plain(TransportAllocation::FishAndLivestock, scene.fish),
        plain(TransportAllocation::Fruit, scene.prod),
        plain(TransportAllocation::Grain, scene.grai),
        plain(TransportAllocation::Timber, scene.timb),
        plain(TransportAllocation::Lumber, scene.lumb),
        plain(TransportAllocation::Furniture, scene.furn),
        plain(TransportAllocation::Coal, scene.coal),
        plain(TransportAllocation::Iron, scene.iron),
        plain(TransportAllocation::Steel, scene.stee),
        plain(TransportAllocation::Hardware, scene.hard),
        plain(TransportAllocation::CottonAndWool, scene.cott),
        plain(TransportAllocation::Fabric, scene.fabr),
        plain(TransportAllocation::Clothing, scene.clot),
        plain(TransportAllocation::Oil, scene.oil),
        plain(TransportAllocation::Fuel, scene.fuel),
        plain(TransportAllocation::Horses, scene.hors),
        metal(TransportAllocation::Gold, scene.gold),
        metal(TransportAllocation::Gems, scene.gems),
    ]
}

pub(crate) struct TransportPlugin;

impl Plugin for TransportPlugin {
    fn build(&self, app: &mut App) {
        app.add_systems(
            OnEnter(AppState::Transport),
            (
                prepare_transport,
                enter_transport_screen,
                bind_transport_screen,
            )
                .chain(),
        )
        .add_systems(
            Update,
            render_transport
                .run_if(in_state(AppState::Transport))
                .run_if(resource_exists_and_changed::<TurnState>.or_eager(
                    any_match_filter::<
                        Or<(
                            Changed<Holdings>,
                            Changed<NationCapacities>,
                            Changed<TransportNeeds>,
                            Changed<PendingActions>,
                            Changed<CityOrders>,
                            Changed<Production>,
                            Changed<Stockpile>,
                            Changed<Workforce>,
                            Changed<CityPhase>,
                            Added<generated::Transport2014>,
                        )>,
                    >,
                )),
        )
        .add_observer(play_step);
    }
}

fn play_step(_: On<TransportStepped>, mut audio: RetailAudioAssets, mut commands: Commands) {
    audio.play(&mut commands, SoundId::UI_CLICK);
}

fn enter_transport_screen(mut commands: Commands) {
    let root = commands.spawn_scene(generated::transport_2014()).id();
    commands
        .entity(root)
        .insert(DespawnOnExit(AppState::Transport));
}

fn bind_transport_screen(
    mut commands: Commands,
    scene: Single<(Entity, &generated::Transport2014), Added<generated::Transport2014>>,
    assets: RetailTextAssets,
    _nations: Res<NationEntities>,
    _statuses: Query<&CountryStatus>,
) {
    let (root, scene) = *scene;
    bind_management_nav(
        &mut commands,
        root,
        &ManagementNav {
            toolbar: scene.topb,
            query: scene.quer,
            end: scene.end,
        },
        ManagementScreen::Transport,
        |i| assets.get_string(0x2730, i),
    );

    bind_game_status_display(&mut commands, &assets, root, [scene.seas, scene.trea]);
    // HoverHelpBar + curs style come from codegen (same as other management screens).
    for AllocationRow {
        allocation, row, ..
    } in allocation_rows(scene)
    {
        bind_step_pair(&mut commands, [row.left, row.rght], move |delta| {
            move |_: On<ScreenAction>, mut commands: Commands| {
                commands.trigger(StepTransport {
                    allocation,
                    direction: delta,
                });
            }
        });
    }
}

fn prepare_transport(mut commands: Commands) {
    commands.trigger(OpenTransportBoard);
}

fn render_transport(
    turn: Res<TurnState>,
    nations: Res<NationEntities>,
    (holdings, capacities, needs, pending_actions): (
        Query<&Holdings>,
        Query<&NationCapacities>,
        Query<&TransportNeeds>,
        Query<&PendingActions>,
    ),
    (city_orders, production, stockpiles): (
        Query<&CityOrders>,
        Query<&Production>,
        Query<&Stockpile>,
    ),
    (workforces, city_phases): (Query<&Workforce>, Query<&CityPhase>),
    scene: Single<Ref<generated::Transport2014>>,
    gauges: Query<&TransportGaugeParts>,
    mut commands: Commands,
    disabled: Query<Has<InteractionDisabled>>,
    mut texts: Query<&mut Text>,
    mut nodes: Query<&mut Node>,
    mut backgrounds: Query<&mut BackgroundColor>,
    assets: Res<crate::RetailAssetsResource>,
) {
    let nation = turn.active_major_nation();
    let partial = assets.palette_color(TRANSPORT_GAUGE_PARTIAL_PALETTE);
    let full = assets.palette_color(TRANSPORT_GAUGE_FULL_PALETTE);
    let mut color = |entity, complete| {
        backgrounds
            .get_mut(entity)
            .expect("transport gauge color")
            .set_if_neq(BackgroundColor(if complete { full } else { partial }));
    };
    for AllocationRow {
        allocation,
        row,
        money,
    } in allocation_rows(&scene)
    {
        let status = transport_row_status(
            nation,
            allocation,
            &nations,
            &holdings,
            &capacities,
            &needs,
            &pending_actions,
            &city_orders,
            &production,
            &stockpiles,
            &workforces,
            &city_phases,
        );
        let gauge = gauges.get(row.node).expect("transport row gauge");
        let limit = gauge.limit.zip(status.limit());
        // A step only reallocates current yields. Supply, requirements and
        // stock (and therefore the help and gauge chrome) stay fixed here.
        if scene.is_added() {
            let help = transport_hover_text(&assets, allocation, status);
            commands.entity(row.node).insert(HoverHelpText(help));
            bind_allocation_visibility(
                &mut commands,
                row.node,
                status.available,
                limit.map(|(entity, _)| entity),
            );
        }
        // Filling or freeing the last transport slot can change other rows.
        for (entity, enabled) in [
            (row.left, status.can_decrease()),
            (row.rght, status.can_increase()),
        ] {
            let was_enabled = !disabled.get(entity).expect("bound transport arrow");
            if was_enabled == enabled {
                continue;
            }
            if enabled {
                commands.entity(entity).remove::<InteractionDisabled>();
            } else {
                commands.entity(entity).insert(InteractionDisabled);
            }
        }
        if let Some((entity, unit_value)) = money.zip(precious_metal_value(allocation)) {
            texts
                .get_mut(entity)
                .expect("transport money caption")
                .set_if_neq(Text::new(format_currency(
                    i32::from(status.allocated) * unit_value,
                )));
        }
        write_gauge(
            gauge,
            row.text,
            status.allocated,
            status.available,
            &mut nodes,
            &mut texts,
        );
        if let Some((entity, limit)) = limit {
            color(entity, status.allocated >= limit);
        }
    }
    let capacities = nations.read(nation, &capacities);
    let current = capacities.reserved_transport;
    let total = capacities.transport;
    let gauge = gauges
        .get(scene.tota.node)
        .expect("transport capacity gauge");
    write_gauge(
        gauge,
        scene.tota.text,
        current,
        total,
        &mut nodes,
        &mut texts,
    );
    color(gauge.fill, total > 0 && current == total);
}

fn write_gauge(
    gauge: &TransportGaugeParts,
    caption: Entity,
    current: i16,
    total: i16,
    nodes: &mut Query<&mut Node>,
    texts: &mut Query<&mut Text>,
) {
    nodes
        .get_mut(gauge.fill)
        .expect("transport gauge fill")
        .map_unchanged(|node| &mut node.width)
        .set_if_neq(Val::Px(transport_gauge_width(current, total)));
    texts
        .get_mut(caption)
        .expect("transport gauge caption")
        .set_if_neq(Text::new(format!("{current}  /  {total}")));
}

// The track and fill inherit the row. The optional marker starts hidden.
fn bind_allocation_visibility(
    commands: &mut Commands,
    row: Entity,
    available: i16,
    limit: Option<Entity>,
) {
    if available == 0 {
        commands.entity(row).insert(Visibility::Hidden);
    } else if let Some(limit) = limit {
        commands.entity(limit).insert(Visibility::Inherited);
    }
}

fn transport_hover_text(
    assets: &crate::RetailAssetsResource,
    allocation: TransportAllocation,
    status: TransportRowStatus,
) -> String {
    let (resource, _) = allocation.resources();
    let name = if allocation == TransportAllocation::CottonAndWool {
        transport_string(assets, 2)
    } else if allocation == TransportAllocation::FishAndLivestock {
        transport_string(assets, 3)
    } else {
        assets.string(resource.name_string())
    };

    if let Some(unit_value) = precious_metal_value(allocation) {
        return assets.fill_brackets(
            &transport_string(assets, 9),
            &[&name, &format_currency(unit_value)],
        );
    }

    if let Some(needed) = status.requirement {
        let template = if allocation == TransportAllocation::FishAndLivestock {
            10
        } else {
            7
        };
        assets.fill_brackets(
            &transport_string(assets, template),
            &[&name, &status.stock.to_string(), &needed.to_string()],
        )
    } else {
        assets.fill_brackets(
            &transport_string(assets, 8),
            &[&name, &status.available.to_string()],
        )
    }
}

fn precious_metal_value(allocation: TransportAllocation) -> Option<i32> {
    allocation.resources().0.precious_metal_value()
}

fn transport_string(assets: &crate::RetailAssetsResource, offset: i16) -> String {
    assets.get_string(0x2735, offset as u16)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::widgets::step_arrow::Step;

    #[test]
    fn allocation_gauge_inherits_its_row_and_only_shows_applicable_limits() {
        let mut app = App::new();
        app.add_plugins(MinimalPlugins);
        crate::ui::test_support::enable_visibility(&mut app);
        let world = app.world_mut();
        let parent = world.spawn(Visibility::Hidden).id();
        let rows = [(0, true), (5, false), (5, true)].map(|(available, has_limit)| {
            let row = world.spawn((Node::default(), ChildOf(parent))).id();
            let children = [(); 3].map(|_| world.spawn((Node::default(), ChildOf(row))).id());
            let limit = children[2];
            world.entity_mut(limit).insert(Visibility::Hidden);
            bind_allocation_visibility(
                &mut world.commands(),
                row,
                available,
                has_limit.then_some(limit),
            );
            children
        });
        let visible = |app: &App| {
            rows.map(|children| {
                children.map(|id| app.world().get::<InheritedVisibility>(id).unwrap().get())
            })
        };
        app.update();
        assert_eq!(visible(&app), [[false; 3]; 3]);
        app.world_mut()
            .entity_mut(parent)
            .insert(Visibility::Inherited);
        app.update();
        assert_eq!(visible(&app), [[false; 3], [true, true, false], [true; 3]]);
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn reallocating_cargo_updates_totals_without_rewriting_idle_gauges() -> anyhow::Result<()> {
        let mut app = crate::ui::test_support::retail_app(AppState::Transport)?;
        crate::ui::insert_game_session_world(
            app.world_mut(),
            crate::ui::test_support::beginning_of_game(),
        );
        app.add_plugins(TransportPlugin);
        app.update();
        let scene = crate::ui::test_support::scene::<generated::Transport2014>(app.world_mut());
        let rows = allocation_rows(&scene);
        let session = GameSnapshot::capture(app.world());
        let nation = session.turn.active_major_nation();
        let (
            AllocationRow {
                allocation, row, ..
            },
            old,
        ) = rows
            .into_iter()
            .map(|row| {
                (
                    row,
                    crate::ui::test_support::transport_row_status(
                        nation,
                        row.allocation,
                        app.world_mut(),
                    ),
                )
            })
            .find(|(_, status)| status.can_decrease() || status.can_increase())
            .expect("fixture has an adjustable allocation");
        let idle = rows
            .into_iter()
            .find(|other| other.allocation != allocation)
            .unwrap()
            .row;
        let fill = |world: &World, node| world.get::<TransportGaugeParts>(node).unwrap().fill;
        let last_changed = |world: &World| {
            (
                world
                    .entity(row.node)
                    .get_ref::<HoverHelpText>()
                    .unwrap()
                    .last_changed(),
                world
                    .entity(idle.text)
                    .get_ref::<Text>()
                    .unwrap()
                    .last_changed(),
                world
                    .entity(fill(world, idle.node))
                    .get_ref::<Node>()
                    .unwrap()
                    .last_changed(),
            )
        };
        let before = last_changed(app.world());
        let entity = if old.can_decrease() {
            row.left
        } else {
            row.rght
        };
        app.world_mut().trigger(Step { entity });
        app.update();

        let session = GameSnapshot::capture(app.world());
        let status =
            crate::ui::test_support::transport_row_status(nation, allocation, app.world_mut());
        assert_ne!(status.allocated, old.allocated);
        let caps = session.nations.major(nation).economy.capacities;
        for (node, caption, current, total) in [
            (row.node, row.text, status.allocated, status.available),
            (
                scene.tota.node,
                scene.tota.text,
                caps.reserved_transport,
                caps.transport,
            ),
        ] {
            assert_eq!(
                app.world().get::<Text>(caption).unwrap().0,
                format!("{current}  /  {total}")
            );
            assert_eq!(
                app.world()
                    .get::<Node>(fill(app.world(), node))
                    .unwrap()
                    .width,
                px(transport_gauge_width(current, total))
            );
        }
        assert_eq!(before, last_changed(app.world()));
        let mut sounds = app.world_mut().query::<&PlaybackSettings>();
        assert_eq!(sounds.iter(app.world()).count(), 1);
        Ok(())
    }
}
