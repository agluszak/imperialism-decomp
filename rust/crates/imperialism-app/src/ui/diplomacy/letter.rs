use super::*;

/// Bound to the proposal text only when the turn is paused for a letter.
#[derive(Component)]
pub(super) struct DiplomacyLetter {
    pub(super) accept: Entity,
    pub(super) reject: Entity,
}

pub(super) fn bind_offer_text(
    commands: &mut Commands,
    assets: &RetailTextAssets,
    prop: Entity,
) -> Entity {
    // TOffersPanelView centers the wrapped proposal within the generated prop rectangle.
    commands
        .entity(prop)
        .entry::<Node>()
        .and_modify(|mut node| node.align_items = AlignItems::Center);
    let (font, _, line_height, _) = assets.text_style(RetailTextStylePreset::built(0, 1));
    commands
        .spawn((
            Node {
                width: percent(100),
                ..default()
            },
            Text::default(),
            font,
            line_height,
            TextLayout::justify(Justify::Center),
            TextColor(assets.palette_color(0xd2)),
            TextShadow {
                offset: Vec2::ONE,
                color: assets.palette_color(0x13),
            },
            Pickable::IGNORE,
            ChildOf(prop),
        ))
        .id()
}

pub(super) fn diplomacy_offer_key(
    input: On<FocusedInput<KeyboardInput>>,
    windows: Query<(), With<PrimaryWindow>>,
    screen: Single<&DiplomacyScreen>,
    letter: Single<&DiplomacyLetter>,
    enabled: crate::ui::widgets::EnabledControls,
    mut commands: Commands,
) {
    if screen.mode != DiplomacyMode::Offers
        || !windows.contains(input.focused_entity)
        || input.input.state != ButtonState::Pressed
        || input.input.repeat
    {
        return;
    }
    let entity = match input.input.key_code {
        KeyCode::Enter | KeyCode::NumpadEnter => letter.accept,
        KeyCode::Escape => letter.reject,
        _ => return,
    };
    if enabled.contains(entity) {
        commands.trigger(Activate { entity });
    }
}

pub(super) fn answer_diplomacy_offer<const ACCEPT: bool>(
    _: On<ScreenAction>,
    screen: Single<&DiplomacyScreen>,
    turn: TurnResponse,
) {
    if screen.mode == DiplomacyMode::Offers {
        turn.answer(TurnAnswer::Diplomacy { accept: ACCEPT });
    }
}

pub(super) fn pose_next_letter(
    mut screen: Single<&mut DiplomacyScreen>,
    pending: Res<PendingWorkState>,
    continuation: Res<TurnContinuation>,
) {
    screen.pose_pending(&pending, &continuation);
}

fn diplomacy_offer_message(
    assets: &RetailAssetsResource,
    prompt: DiplomacyOfferPrompt,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    names: &Query<&CountryName>,
) -> String {
    let target = nation_label(prompt.source, nations, names);
    let (group, index) = match prompt.policy {
        DiplomacyPolicy::JoinEmpire => (0x274a, 0),
        DiplomacyPolicy::Alliance if prompt.warns_of_entanglements(diplomacy) => (0x274a, 8),
        DiplomacyPolicy::Alliance => (0x274a, 1),
        DiplomacyPolicy::NonAggressionPact => (0x274a, 2),
        DiplomacyPolicy::PeaceTreaty if prompt.warns_of_entanglements(diplomacy) => (0x274a, 9),
        DiplomacyPolicy::PeaceTreaty => (0x274a, 3),
        DiplomacyPolicy::JoinEmpireWithWarEntanglements => (0x274a, 4),
        // A saved proposal queue can also contain unilateral orders.
        // TOffersPanelView::PoseOffer opens the sheet with no template for these.
        DiplomacyPolicy::DeclareWar
        | DiplomacyPolicy::BuildConsulate
        | DiplomacyPolicy::BuildEmbassy => return String::new(),
    };
    assets.fill_brackets(&assets.get_string(group, index), &[&target, &target])
}

fn diplomacy_war_join_message(
    assets: &RetailAssetsResource,
    prompt: DiplomacyWarJoinPrompt,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    names: &Query<&CountryName>,
) -> String {
    let minor = nation_label(prompt.target, nations, names);
    let enemy = nation_label(prompt.source, nations, names);
    let entangled = prompt.warns_of_entanglements(diplomacy);
    let (index, args): (u16, [&str; 4]) = match prompt.kind {
        DiplomacyWarJoinKind::DefendMinor => {
            (if entangled { 4 } else { 0 }, [&enemy, &minor, &enemy, ""])
        }
        DiplomacyWarJoinKind::JoinTargetAlly => (
            if entangled { 5 } else { 1 },
            [&enemy, &minor, &minor, &enemy],
        ),
        DiplomacyWarJoinKind::JoinSourceAlly => (2, [&enemy, &minor, &enemy, &minor]),
        DiplomacyWarJoinKind::AnnexMinor => (
            if entangled { 8 } else { 3 },
            [&minor, &enemy, &minor, &minor],
        ),
    };
    assets.fill_brackets(&assets.get_string(0x2729, index), &args)
}

pub(super) fn render_diplomacy_letter(
    mut text: Single<&mut Text, With<DiplomacyLetter>>,
    diplomacy: Res<DiplomacyState>,
    nations: Res<NationEntities>,
    names: Query<&CountryName>,
    pending: Res<PendingWorkState>,
    continuation: Res<TurnContinuation>,
    assets: Res<RetailAssetsResource>,
) {
    text.0 = match diplomacy_phase_result(&pending, &continuation) {
        DiplomacyPhaseResult::Offer(prompt) => {
            diplomacy_offer_message(&assets, prompt, &diplomacy, &nations, &names)
        }
        DiplomacyPhaseResult::WarJoin(prompt) => {
            diplomacy_war_join_message(&assets, prompt, &diplomacy, &nations, &names)
        }
        DiplomacyPhaseResult::Resolved => unreachable!("bound letter requires a diplomacy prompt"),
    };
}

pub(super) fn enable_letter_controls(
    mut commands: Commands,
    screen: Single<&DiplomacyScreen>,
    letter: Single<&DiplomacyLetter>,
    disabled: Query<(), With<InteractionDisabled>>,
) {
    let enabled = screen.mode == DiplomacyMode::Offers;
    for entity in [letter.accept, letter.reject] {
        if enabled && disabled.contains(entity) {
            commands.entity(entity).remove::<InteractionDisabled>();
        } else if !enabled && !disabled.contains(entity) {
            commands.entity(entity).insert(InteractionDisabled);
        }
    }
}
