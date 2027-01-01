use super::*;

pub(super) enum DiplomacyNotice {
    Rejected(PlayerDiplomacyRejection),
    ConfirmEntanglement {
        target: NationId,
        policy: DiplomacyPolicy,
    },
}

/// A country click. A queued tab or radio press before it decides the order.
#[derive(EntityEvent)]
pub(super) struct DiplomacyTarget {
    entity: Entity,
    nation: NationId,
    ctrl: bool,
}

pub(super) fn on_diplomacy_map_click(
    click: On<PointerClick>,
    keys: Res<ButtonInput<KeyCode>>,
    map: Res<MapMgr>,
    nations: Res<NationEntities>,
    mut commands: Commands,
) {
    if click.original_event_target() == click.entity
        && let Some(nation) = click
            .hit
            .position
            .and_then(|position| nation_at_normalized(position.truncate(), &map, &nations))
    {
        commands.trigger(DiplomacyTarget {
            entity: click.entity,
            nation,
            ctrl: ctrl_held(&keys),
        });
    }
}

pub(super) fn apply_diplomacy_target(
    click: On<DiplomacyTarget>,
    mut audio: RetailAudioAssets,
    screen: Single<&mut DiplomacyScreen>,
    mut commands: Commands,
) {
    let target = click.nation;
    let request = match screen.mode {
        DiplomacyMode::Information { .. } | DiplomacyMode::Offers => {
            let next = screen.inspecting(target);
            screen.into_inner().set_if_neq(next);
            audio.play(&mut commands, SoundId::new(4000));
            return;
        }
        DiplomacyMode::Council => return,
        DiplomacyMode::Treaty(policy) => DiplomacyRequest::Policy {
            policy,
            confirmed: false,
        },
        DiplomacyMode::Grant(grant) => DiplomacyRequest::Grant(grant),
        DiplomacyMode::Trade(TradePolicyChoice::ColonyBoycott) => DiplomacyRequest::ColonyBoycott,
        DiplomacyMode::Trade(TradePolicyChoice::Policy(score)) => DiplomacyRequest::Trade {
            score,
            seek_favorite: click.ctrl,
        },
    };
    commands.trigger(OrderDiplomacy { target, request });
}

pub(super) fn answer_order(
    ordered: On<DiplomacyOrdered>,
    mut audio: RetailAudioAssets,
    mut commands: Commands,
) {
    let OrderDiplomacy { target, request } = ordered.order;
    let notice = match (ordered.result, request) {
        (Ok(()) | Err(PlayerDiplomacyRefusal::SelectedNation), _) => {
            audio.play(&mut commands, SoundId::new(4000));
            return;
        }
        (
            Err(PlayerDiplomacyRefusal::NeedsEntanglementConfirmation),
            DiplomacyRequest::Policy { policy, .. },
        ) => DiplomacyNotice::ConfirmEntanglement { target, policy },
        (Err(PlayerDiplomacyRefusal::NeedsEntanglementConfirmation), _) => {
            unreachable!("only treaties entangle the player")
        }
        (
            Err(
                PlayerDiplomacyRefusal::Rejected(rejection)
                | PlayerDiplomacyRefusal::NotApplied(rejection),
            ),
            _,
        ) => DiplomacyNotice::Rejected(rejection),
    };
    spawn_diplomacy_notice(&mut commands, notice);
}

pub(super) fn spawn_diplomacy_notice(commands: &mut Commands, notice: DiplomacyNotice) -> Entity {
    open_linger_dialog(
        commands,
        AppState::Diplomacy,
        bind_diplomacy_notice,
        |root| (root, notice),
    )
}

fn bind_diplomacy_notice(
    In((root, notice)): In<(Entity, DiplomacyNotice)>,
    mut commands: Commands,
    scenes: SceneParts<generated::Linger2020>,
    mut assets: RetailUiAssets,
    turn: Res<TurnState>,
    diplomacy: Res<DiplomacyState>,
    nations: Res<NationEntities>,
    names: Query<&CountryName>,
) {
    let linger = bind_linger_dialog(&mut commands, root, scenes.of(root));
    let player = turn.active_major_nation().nation();
    match notice {
        DiplomacyNotice::Rejected(rejection) => {
            linger.set_minister(&mut commands, &mut assets, player, Minister::Foreign);
            linger.set_notice_body(
                &mut commands,
                &assets,
                assets.get_string(0x2754, (rejection.proposal_mode() - 1) as u16),
            );
        }
        DiplomacyNotice::ConfirmEntanglement { target, policy } => {
            let title = assets.get_string(0x275d, 5);
            linger.set_minister_heading(
                &mut commands,
                &mut assets,
                player,
                Minister::Foreign,
                MinisterHeading::Report(title),
            );
            let body = diplomacy_entanglement_body(&assets, target, policy, &diplomacy, |id| {
                nations
                    .nation(id)
                    .and_then(|entity| names.get(entity).ok())
                    .map(|name| name.0.as_str())
            });
            linger.set_confirmation_body(&mut commands, &assets, body);
            let accept = move |_: On<DialogChoice>, mut commands: Commands| {
                commands.trigger(OrderDiplomacy {
                    target,
                    request: DiplomacyRequest::Policy {
                        policy,
                        confirmed: true,
                    },
                });
            };
            commands.entity(linger.okay).observe(accept);
        }
    }
}

fn diplomacy_entanglement_body<'a>(
    assets: &RetailAssetsResource,
    target: NationId,
    policy: DiplomacyPolicy,
    diplomacy: &DiplomacyState,
    name: impl Fn(NationId) -> Option<&'a str>,
) -> String {
    let target_name = name(target).unwrap_or("");
    let intro_index = if policy == DiplomacyPolicy::Alliance {
        0
    } else {
        4
    };
    let intro = assets.fill_brackets(&assets.get_string(0x275d, intro_index), &[target_name]);
    let mut enemies = String::new();
    for major in MajorNationId::all() {
        if diplomacy.relationships[target][major.nation()] != DiplomaticRelationship::War {
            continue;
        }
        let Some(name) = name(major.nation()) else {
            continue;
        };
        enemies.push_str("   ");
        enemies.push_str(assets.assets().language().plain_country_name(name));
        enemies.push('\n');
    }
    format!(
        "{intro}
{enemies}"
    )
}
