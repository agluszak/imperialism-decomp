use super::GameSession;
use super::format_currency;
use super::game_shell::{bind_game_status_display, bind_native_game_screen_nav};
use super::generated;
use super::hover_help::HoverHelpText;
use super::retail::resources::ResourceKindRetailResources;
use super::retail::{RetailTextAssets, RetailTree};
use super::set_child_visible;
use super::widgets::transport_gauge::{
    TRANSPORT_GAUGE_FULL_PALETTE, TRANSPORT_GAUGE_PARTIAL_PALETTE,
};
use super::widgets::{Step, TransportGaugeParts, bind_step_pair, transport_gauge_width};
use crate::AppState;
use crate::media::RetailAudioAssets;
use bevy::prelude::*;
use bevy::ui::InteractionDisabled;
use imperialism_core::*;
use imperialism_formats::*;

const TRANSPORT_ROWS: [(FourCc, TransportAllocation); 18] = [
    (fourcc!("fish"), TransportAllocation::FishAndLivestock),
    (fourcc!("prod"), TransportAllocation::Fruit),
    (fourcc!("grai"), TransportAllocation::Grain),
    (fourcc!("timb"), TransportAllocation::Timber),
    (fourcc!("lumb"), TransportAllocation::Lumber),
    (fourcc!("furn"), TransportAllocation::Furniture),
    (fourcc!("coal"), TransportAllocation::Coal),
    (fourcc!("iron"), TransportAllocation::Iron),
    (fourcc!("stee"), TransportAllocation::Steel),
    (fourcc!("hard"), TransportAllocation::Hardware),
    (fourcc!("cott"), TransportAllocation::CottonAndWool),
    (fourcc!("fabr"), TransportAllocation::Fabric),
    (fourcc!("clot"), TransportAllocation::Clothing),
    (fourcc!("oil "), TransportAllocation::Oil),
    (fourcc!("fuel"), TransportAllocation::Fuel),
    (fourcc!("hors"), TransportAllocation::Horses),
    (fourcc!("gold"), TransportAllocation::Gold),
    (fourcc!("gems"), TransportAllocation::Gems),
];

#[derive(Component)]
struct TransportScreen;

#[derive(Clone, Copy)]
struct TransportGaugeView {
    parts: TransportGaugeParts,
    caption: Entity,
}

#[derive(Clone, Copy)]
struct TransportRowView {
    row: Entity,
    allocation: TransportAllocation,
    decrease: Entity,
    increase: Entity,
    gauge: TransportGaugeView,
    money: Option<(Entity, i32)>,
}

#[derive(Component)]
struct TransportView {
    capacity: TransportGaugeView,
    rows: [TransportRowView; TRANSPORT_ROWS.len()],
}

pub(crate) struct TransportPlugin;

impl Plugin for TransportPlugin {
    fn build(&self, app: &mut App) {
        app.add_systems(
            OnEnter(AppState::Transport),
            (enter_transport_screen, bind_transport_screen).chain(),
        )
        .add_systems(
            Update,
            render_transport.run_if(in_state(AppState::Transport)),
        );
    }
}

fn enter_transport_screen(mut commands: Commands) {
    let root = commands.spawn_scene(generated::transport_2014()).id();
    commands
        .entity(root)
        .insert((TransportScreen, DespawnOnExit(AppState::Transport)));
}

fn bind_transport_screen(
    mut commands: Commands,
    root: Single<Entity, Added<TransportScreen>>,
    tree: RetailTree,
    gauges: Query<&TransportGaugeParts>,
    assets: RetailTextAssets,
    mut session: ResMut<GameSession>,
) {
    bind_native_game_screen_nav(
        &mut commands,
        *root,
        &tree,
        fourcc!("topB"),
        Some(fourcc!("tool")),
        true,
        AppState::Transport,
    );

    let nation = session.active_major_nation();
    session.game.rebuild_nation_resource_yields(nation);
    bind_game_status_display(&mut commands, &assets, *root, &tree);
    // HoverHelpBar + curs style come from codegen (same as other management screens).
    let gauge = |entity| TransportGaugeView {
        parts: *gauges.get(entity).expect("bound transport gauge"),
        caption: tree.find(entity, fourcc!("text")),
    };
    let capacity = gauge(tree.find(*root, fourcc!("tota")));
    let rows = TRANSPORT_ROWS.map(|(tag, allocation)| {
        let row = tree.find(*root, tag);
        let [decrease, increase] = bind_step_pair(&mut commands, &tree, row, move |delta| {
            move |_: On<Step>,
                  mut session: ResMut<GameSession>,
                  mut audio: RetailAudioAssets,
                  mut commands: Commands| {
                let nation = session.active_major_nation();
                if session
                    .bypass_change_detection()
                    .game
                    .step_transport_allocation(nation, allocation, delta)
                {
                    session.set_changed();
                    audio.play(&mut commands, SoundId::UI_CLICK);
                }
            }
        });
        let (resource, _) = allocation.resources();
        let unit_value = resource.precious_metal_value();
        TransportRowView {
            row,
            allocation,
            decrease,
            increase,
            gauge: gauge(row),
            money: unit_value.map(|value| (tree.find(row, fourcc!("valu")), value)),
        }
    });
    commands
        .entity(*root)
        .insert(TransportView { capacity, rows });
}

fn render_transport(
    session: Res<GameSession>,
    view: Single<Ref<TransportView>>,
    mut commands: Commands,
    disabled: Query<Has<InteractionDisabled>>,
    mut texts: Query<&mut Text>,
    mut nodes: Query<&mut Node>,
    mut backgrounds: Query<&mut BackgroundColor>,
    assets: Res<crate::RetailAssetsResource>,
) {
    if !session.is_changed() && !view.is_added() {
        return;
    }
    let nation = session.active_major_nation();
    let partial = assets.palette_color(TRANSPORT_GAUGE_PARTIAL_PALETTE);
    let full = assets.palette_color(TRANSPORT_GAUGE_FULL_PALETTE);
    let mut color = |entity, complete| {
        backgrounds
            .get_mut(entity)
            .expect("transport gauge color")
            .set_if_neq(BackgroundColor(if complete { full } else { partial }));
    };
    for row in &view.rows {
        let status = session.game.transport_row_status(nation, row.allocation);
        // A step only reallocates current yields. Supply, requirements and
        // stock (and therefore the help and gauge chrome) stay fixed here.
        if view.is_added() {
            let help = transport_hover_text(&assets, row, status);
            commands.entity(row.row).insert(HoverHelpText(help));
            if status.available == 0 {
                commands.entity(row.row).insert(Visibility::Hidden);
            }
            set_allocation_gauge_visibility(
                &mut commands,
                row.gauge.parts,
                status.available,
                status.limit().is_some(),
            );
        }
        // Filling or freeing the last transport slot can change other rows.
        for (entity, enabled) in [
            (row.decrease, status.can_decrease()),
            (row.increase, status.can_increase()),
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
        if let Some((entity, unit_value)) = row.money {
            texts
                .get_mut(entity)
                .expect("transport money caption")
                .set_if_neq(Text::new(format_currency(
                    i32::from(status.allocated) * unit_value,
                )));
        }
        write_gauge(
            &row.gauge,
            status.allocated,
            status.available,
            &mut nodes,
            &mut texts,
        );
        if let Some((entity, limit)) = row.gauge.parts.limit.zip(status.limit()) {
            color(entity, status.allocated >= limit);
        }
    }
    let capacities = session.game.nations().major(nation).economy.capacities;
    let current = capacities.reserved_transport;
    let total = capacities.transport;
    write_gauge(&view.capacity, current, total, &mut nodes, &mut texts);
    color(view.capacity.parts.fill, total > 0 && current == total);
}

fn write_gauge(
    gauge: &TransportGaugeView,
    current: i16,
    total: i16,
    nodes: &mut Query<&mut Node>,
    texts: &mut Query<&mut Text>,
) {
    nodes
        .get_mut(gauge.parts.fill)
        .expect("transport gauge fill")
        .map_unchanged(|node| &mut node.width)
        .set_if_neq(Val::Px(transport_gauge_width(current, total)));
    texts
        .get_mut(gauge.caption)
        .expect("transport gauge caption")
        .set_if_neq(Text::new(format!("{current}  /  {total}")));
}

fn set_allocation_gauge_visibility(
    commands: &mut Commands,
    parts: TransportGaugeParts,
    total: i16,
    has_limit: bool,
) {
    let (visible, limit_visible) = allocation_gauge_visibility(total, has_limit);
    set_child_visible(commands, parts.track, visible);
    set_child_visible(commands, parts.fill, visible);
    if let Some(limit) = parts.limit {
        set_child_visible(commands, limit, limit_visible);
    }
}

const fn allocation_gauge_visibility(total: i16, has_limit: bool) -> (bool, bool) {
    let chrome = total > 0;
    (chrome, chrome && has_limit)
}

fn transport_hover_text(
    assets: &crate::RetailAssetsResource,
    row: &TransportRowView,
    status: TransportRowStatus,
) -> String {
    let allocation = row.allocation;
    let (resource, _) = allocation.resources();
    let name = if allocation == TransportAllocation::CottonAndWool {
        transport_string(assets, 2)
    } else if allocation == TransportAllocation::FishAndLivestock {
        transport_string(assets, 3)
    } else {
        assets.string(resource.name_string())
    };

    if let Some((_, unit_value)) = row.money {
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

fn transport_string(assets: &crate::RetailAssetsResource, offset: i16) -> String {
    assets.get_string(0x2735, offset as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_nonempty_gauge_stays_hidden_until_its_row_is_shown() {
        let mut app = App::new();
        app.add_plugins(MinimalPlugins);
        crate::ui::test_support::enable_visibility(&mut app);
        let world = app.world_mut();
        let row = world.spawn(Visibility::Hidden).id();
        let children = [(); 3].map(|_| world.spawn((Node::default(), ChildOf(row))).id());
        let [track, fill, limit] = children;
        let parts = TransportGaugeParts {
            track,
            fill,
            limit: Some(limit),
        };
        set_allocation_gauge_visibility(&mut world.commands(), parts, 5, true);
        app.update();
        let visible = |app: &App| {
            children.map(|id| app.world().get::<InheritedVisibility>(id).unwrap().get())
        };
        assert_eq!(visible(&app), [false; 3]);
        app.world_mut()
            .entity_mut(row)
            .insert(Visibility::Inherited);
        app.update();
        assert_eq!(visible(&app), [true; 3]);
    }

    #[test]
    fn zero_total_allocation_gauge_hides_all_chrome() {
        assert_eq!(allocation_gauge_visibility(0, true), (false, false));
        assert_eq!(allocation_gauge_visibility(10, true), (true, true));
        assert_eq!(allocation_gauge_visibility(10, false), (true, false));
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
        let view = app
            .world_mut()
            .query::<&TransportView>()
            .single(app.world())?;
        let capacity = view.capacity;
        let session = app.world().resource::<GameSession>();
        let nation = session.active_major_nation();
        let (row, old) = view
            .rows
            .iter()
            .map(|&row| {
                (
                    row,
                    session.game.transport_row_status(nation, row.allocation),
                )
            })
            .find(|(_, status)| status.can_decrease() || status.can_increase())
            .expect("fixture has an adjustable allocation");
        let idle = view
            .rows
            .iter()
            .find(|other| other.row != row.row)
            .unwrap()
            .gauge;
        let last_changed = |world: &World| {
            (
                world
                    .entity(row.row)
                    .get_ref::<HoverHelpText>()
                    .unwrap()
                    .last_changed(),
                world
                    .entity(idle.caption)
                    .get_ref::<Text>()
                    .unwrap()
                    .last_changed(),
                world
                    .entity(idle.parts.fill)
                    .get_ref::<Node>()
                    .unwrap()
                    .last_changed(),
            )
        };
        let before = last_changed(app.world());
        let entity = if old.can_decrease() {
            row.decrease
        } else {
            row.increase
        };
        app.world_mut().trigger(Step { entity });
        app.update();

        let session = app.world().resource::<GameSession>();
        let status = session.game.transport_row_status(nation, row.allocation);
        assert_ne!(status.allocated, old.allocated);
        let caps = session.game.nations().major(nation).economy.capacities;
        for (gauge, current, total) in [
            (row.gauge, status.allocated, status.available),
            (capacity, caps.reserved_transport, caps.transport),
        ] {
            assert_eq!(
                app.world().get::<Text>(gauge.caption).unwrap().0,
                format!("{current}  /  {total}")
            );
            assert_eq!(
                app.world().get::<Node>(gauge.parts.fill).unwrap().width,
                px(transport_gauge_width(current, total))
            );
        }
        assert_eq!(before, last_changed(app.world()));
        let mut sounds = app.world_mut().query::<&PlaybackSettings>();
        assert_eq!(sounds.iter(app.world()).count(), 1);
        Ok(())
    }
}
