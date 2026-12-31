use super::*;

pub(super) enum DiplomacyNotice {
    Rejected(PlayerDiplomacyRejection),
    ConfirmEntanglement {
        target: NationId,
        policy: DiplomacyPolicy,
    },
}

#[derive(EntityEvent)]
pub(super) struct DiplomacyTarget {
    entity: Entity,
    mode: DiplomacyMode,
    nation: NationId,
    control: bool,
}

pub(super) fn on_diplomacy_map_click(
    click: On<PointerClick>,
    screen: Single<&DiplomacyScreen>,
    keys: Res<ButtonInput<KeyCode>>,
    session: Res<GameSession>,
    mut commands: Commands,
) {
    if click.original_event_target() == click.entity
        && let Some(nation) = click
            .hit
            .position
            .and_then(|position| nation_at_normalized(session.game(), position.truncate()))
    {
        // A later radio press can change the selected order before the
        // foreground check runs. Keep the order, hit and modifier together.
        commands.trigger(DiplomacyTarget {
            entity: click.entity,
            mode: screen.mode,
            nation,
            control: keys.any_pressed([KeyCode::ControlLeft, KeyCode::ControlRight]),
        });
    }
}

pub(super) fn apply_diplomacy_target(
    click: On<DiplomacyTarget>,
    mut audio: RetailAudioAssets,
    screen: Single<&mut DiplomacyScreen>,
    mut session: ResMut<GameSession>,
    mut commands: Commands,
) {
    let target = click.nation;
    let source = session.active_major_nation();
    let rejection = match click.mode {
        DiplomacyMode::Information { .. } | DiplomacyMode::Offers => {
            if screen.mode != click.mode {
                return;
            }
            let next = screen.inspecting(target);
            screen.into_inner().set_if_neq(next);
            None
        }
        DiplomacyMode::Council => return,
        DiplomacyMode::Treaty(policy) => {
            match session
                .edit(|game| game.toggle_player_diplomacy_policy(source, target, policy, false))
            {
                PlayerDiplomacyOrderResult::NeedsEntanglementConfirmation => {
                    spawn_diplomacy_notice(
                        &mut commands,
                        DiplomacyNotice::ConfirmEntanglement { target, policy },
                    );
                    return;
                }
                other => player_diplomacy_rejection(other),
            }
        }
        DiplomacyMode::Grant(grant) => player_diplomacy_rejection(
            session.edit(|game| game.toggle_player_diplomacy_grant(source, target, grant)),
        ),
        DiplomacyMode::Trade(TradePolicyChoice::ColonyBoycott) => player_diplomacy_rejection(
            session.edit(|game| game.toggle_player_colony_boycott(source, target)),
        ),
        DiplomacyMode::Trade(TradePolicyChoice::Policy(score)) => player_diplomacy_rejection(
            session
                .edit(|game| game.apply_player_trade_policy(source, target, score, click.control)),
        ),
    };
    if let Some(rejection) = rejection {
        spawn_diplomacy_notice(&mut commands, DiplomacyNotice::Rejected(rejection));
    } else {
        audio.play(&mut commands, SoundId::new(4000));
    }
}

fn player_diplomacy_rejection(
    result: PlayerDiplomacyOrderResult,
) -> Option<PlayerDiplomacyRejection> {
    match result {
        PlayerDiplomacyOrderResult::Rejected(rejection)
        | PlayerDiplomacyOrderResult::NotApplied(rejection) => Some(rejection),
        PlayerDiplomacyOrderResult::Applied
        | PlayerDiplomacyOrderResult::SelectedNation
        | PlayerDiplomacyOrderResult::NeedsEntanglementConfirmation => None,
    }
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
    session: Res<GameSession>,
) {
    let linger = bind_linger_dialog(&mut commands, root, scenes.of(root));
    let player = session.active_major_nation().nation();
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
            let body = diplomacy_entanglement_body(session.game(), &assets, target, policy);
            linger.set_confirmation_body(&mut commands, &assets, body);
            let accept = move |_: On<DialogChoice>,
                               mut session: ResMut<GameSession>,
                               mut commands: Commands,
                               mut audio: RetailAudioAssets| {
                let source = session.active_major_nation();
                let result = session
                    .edit(|game| game.toggle_player_diplomacy_policy(source, target, policy, true));
                if let Some(rejection) = player_diplomacy_rejection(result) {
                    spawn_diplomacy_notice(&mut commands, DiplomacyNotice::Rejected(rejection));
                } else {
                    audio.play(&mut commands, SoundId::new(4000));
                }
            };
            commands.entity(linger.okay).observe(accept);
        }
    }
}

fn diplomacy_entanglement_body(
    state: &GameState,
    assets: &RetailAssetsResource,
    target: NationId,
    policy: DiplomacyPolicy,
) -> String {
    let target_name = state.nations().display_name(target).unwrap_or("");
    let intro_index = if policy == DiplomacyPolicy::Alliance {
        0
    } else {
        4
    };
    let intro = assets.fill_brackets(&assets.get_string(0x275d, intro_index), &[target_name]);
    let mut names = String::new();
    for major in MajorNationId::all() {
        if state.diplomacy().relationships[target][major.nation()] != DiplomaticRelationship::War {
            continue;
        }
        let Some(name) = state.nations().display_name(major.nation()) else {
            continue;
        };
        names.push_str("   ");
        names.push_str(assets.assets().language().plain_country_name(name));
        names.push('\n');
    }
    format!("{intro}\n{names}")
}
