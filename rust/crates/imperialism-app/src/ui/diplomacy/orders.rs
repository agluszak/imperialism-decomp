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
    nations: Res<Nations>,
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
    turn: Res<TurnState>,
    mut map: ResMut<MapMgr>,
    provinces: Provinces,
    ocean: Res<Ocean>,
    mut rng: ResMut<RngState>,
    mut diplomacy: ResMut<DiplomacyState>,
    mut nations: ResMut<Nations>,
    mut military_units: MilitaryUnitsMut,
    mut civilian_units: ResMut<CivilianUnits>,
    mut pending: ResMut<PendingWorkState>,
    mut commands: Commands,
) {
    let target = click.nation;
    let source = turn.active_major_nation();
    let mode = screen.mode;
    let posted = match mode {
        DiplomacyMode::Information { .. } | DiplomacyMode::Offers => {
            let next = screen.inspecting(target);
            screen.into_inner().set_if_neq(next);
            Ok(())
        }
        DiplomacyMode::Council => return,
        DiplomacyMode::Treaty(policy) => toggle_player_diplomacy_policy(
            source,
            target,
            policy,
            false,
            &turn,
            &mut map,
            &provinces,
            &ocean,
            &mut rng,
            &mut diplomacy,
            &mut nations,
            &mut military_units,
            &mut civilian_units,
            &mut pending,
        ),
        DiplomacyMode::Grant(grant) => {
            toggle_player_diplomacy_grant(source, target, grant, &turn, &diplomacy, &mut nations)
        }
        DiplomacyMode::Trade(TradePolicyChoice::ColonyBoycott) => {
            toggle_player_colony_boycott(source, target, &mut nations)
        }
        DiplomacyMode::Trade(TradePolicyChoice::Policy(score)) => apply_player_trade_policy(
            source,
            target,
            score,
            click.ctrl,
            &turn,
            &diplomacy,
            &mut nations,
        ),
    };
    answer_order(&mut commands, &mut audio, posted, target, mode);
}

fn answer_order(
    commands: &mut Commands,
    audio: &mut RetailAudioAssets,
    posted: Result<(), PlayerDiplomacyRefusal>,
    target: NationId,
    mode: DiplomacyMode,
) {
    let notice = match (posted, mode) {
        (Ok(()) | Err(PlayerDiplomacyRefusal::SelectedNation), _) => {
            audio.play(commands, SoundId::new(4000));
            return;
        }
        (
            Err(PlayerDiplomacyRefusal::NeedsEntanglementConfirmation),
            DiplomacyMode::Treaty(policy),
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
    spawn_diplomacy_notice(commands, notice);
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
    nations: Res<Nations>,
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
            let body = diplomacy_entanglement_body(&assets, target, policy, &diplomacy, &nations);
            linger.set_confirmation_body(&mut commands, &assets, body);
            let accept = move |_: On<DialogChoice>,
                               turn: Res<TurnState>,
                               mut map: ResMut<MapMgr>,
                               provinces: Provinces,
                               ocean: Res<Ocean>,
                               mut rng: ResMut<RngState>,
                               mut diplomacy: ResMut<DiplomacyState>,
                               mut nations: ResMut<Nations>,
                               mut military_units: MilitaryUnitsMut,
                               mut civilian_units: ResMut<CivilianUnits>,
                               mut pending: ResMut<PendingWorkState>,
                               mut commands: Commands,
                               mut audio: RetailAudioAssets| {
                let source = turn.active_major_nation();
                let posted = toggle_player_diplomacy_policy(
                    source,
                    target,
                    policy,
                    true,
                    &turn,
                    &mut map,
                    &provinces,
                    &ocean,
                    &mut rng,
                    &mut diplomacy,
                    &mut nations,
                    &mut military_units,
                    &mut civilian_units,
                    &mut pending,
                );
                let mode = DiplomacyMode::Treaty(policy);
                answer_order(&mut commands, &mut audio, posted, target, mode);
            };
            commands.entity(linger.okay).observe(accept);
        }
    }
}

fn diplomacy_entanglement_body(
    assets: &RetailAssetsResource,
    target: NationId,
    policy: DiplomacyPolicy,
    diplomacy: &DiplomacyState,
    nations: &Nations,
) -> String {
    let target_name = nations.display_name(target).unwrap_or("");
    let intro_index = if policy == DiplomacyPolicy::Alliance {
        0
    } else {
        4
    };
    let intro = assets.fill_brackets(&assets.get_string(0x275d, intro_index), &[target_name]);
    let mut names = String::new();
    for major in MajorNationId::all() {
        if diplomacy.relationships[target][major.nation()] != DiplomaticRelationship::War {
            continue;
        }
        let Some(name) = nations.display_name(major.nation()) else {
            continue;
        };
        names.push_str("   ");
        names.push_str(assets.assets().language().plain_country_name(name));
        names.push('\n');
    }
    format!("{intro}\n{names}")
}
