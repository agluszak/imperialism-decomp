//! TViewMgr::BuildAndShowTurnOverlayByMode, Minister.rsrc:9480.

use super::generated;
use super::linger::{Minister, insert_linger_text};
use super::retail::{RetailTree, RetailUiAssets};
use super::session::GameSession;
use super::window::{bind_modal_keys, dismiss_on_activate, spawn_modal_window};
use crate::{AppState, media::RetailAudioAssets};
use bevy::prelude::*;
use imperialism_core::{GameState, MilitaryUnitKind, ShipType, TurnReward};
use imperialism_formats::{PictureId, SoundId, fourcc};

pub(super) fn spawn(commands: &mut Commands, reward: TurnReward) {
    let root = spawn_modal_window(
        commands,
        generated::minister_9480(),
        (),
        AppState::Newspaper,
    );
    commands.run_system_cached_with(bind, (root, reward));
}

fn bind(
    In((root, reward)): In<(Entity, TurnReward)>,
    mut commands: Commands,
    tree: RetailTree,
    mut assets: RetailUiAssets,
    mut audio: RetailAudioAssets,
    session: Res<GameSession>,
) {
    let view = tree.view(root);
    let okay = view.find(fourcc!("okay"));
    dismiss_on_activate(&mut commands, okay, root);
    bind_modal_keys(&mut commands, root, Some(okay), None);

    let (minister, illustration, sound) = presentation(reward);
    let player = session.active_major_nation();
    for (tag, id) in [
        (fourcc!("DLOG"), 9514 + minister.context()),
        (fourcc!("coat"), 9500 + i16::from(player.get())),
        (fourcc!("rewa"), illustration),
    ] {
        commands
            .entity(view.find(tag))
            .insert(ImageNode::new(assets.picture(PictureId::new(id))));
    }
    let body = reward_text(reward, &assets, &session.game);
    insert_linger_text(&mut commands, &assets, view.find(fourcc!("info")), &body, 0);
    audio.play(&mut commands, sound);
}

fn reward_text(reward: TurnReward, assets: &RetailUiAssets, game: &GameState) -> String {
    use TurnReward::*;
    let template = assets.get_string(0x273a, reward.kind().retail().into());
    let insert = match reward {
        NavyGrowthReward(ship) => assets.get_string(0x2716, ship.retail().into()),
        VillageDevelopment(id) | TownDevelopment(id) => game.map().provinces[id].name.clone(),
        ConqueredCapitalArmoryUpgrade(id) | ColonyMonumentMerchantCapacity(id) => game
            .nations()
            .display_name(id)
            .unwrap_or_default()
            .to_owned(),
        _ => return template,
    };
    assets.fill_brackets(&template, &[&insert])
}

fn presentation(reward: TurnReward) -> (Minister, i16, SoundId) {
    use Minister::*;
    use TurnReward::*;
    let (minister, picture, sound) = match reward {
        NavyGrowthReward(ship) => {
            let picture = match ship {
                ShipType::Ironclad => 9493,
                ShipType::AdvancedIronclad => 9494,
                ShipType::Dreadnought => 9495,
                _ => 9480,
            };
            (Military, picture, 3020)
        }
        ArmyGrowthReward(general) => {
            let picture = match general {
                MilitaryUnitKind::GeneralEra2 => 9496,
                MilitaryUnitKind::GeneralEra3 => 9497,
                _ => 9481,
            };
            (Military, picture, 3021)
        }
        OverseasDeveloperReward => (Foreign, 9482, 3022),
        VillageDevelopment(_) => (Interior, 9483, 3023),
        TownDevelopment(_) => (Interior, 9484, 3024),
        ShipyardIronworkingUpgrade => (Military, 9485, 3010),
        ConqueredCapitalArmoryUpgrade(_) => (Military, 9486, 3026),
        UniversityExpansion { second } => (Interior, if second { 9498 } else { 9487 }, 3027),
        RailyardExpansion => (Interior, 9488, 3029),
        AnnexedGreatPowerCapitalExpansion => (Foreign, 9489, 3030),
        ColonyMonumentMerchantCapacity(_) => (Military, 9490, 3031),
        CouncilLeadMonument => (Foreign, 9491, 3031),
        ConquestMonumentArmory => (Military, 9492, 3033),
    };
    (minister, picture, SoundId::new(sound))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::{self, retail::RetailTag, test_support};
    use bevy::ecs::system::RunSystemOnce;
    use bevy::ui_widgets::Activate;
    use imperialism_core::{PhaseCode, ProvinceId, TurnState};

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn awards_use_their_own_art_and_wait_for_each_dismissal() -> anyhow::Result<()> {
        use TurnReward::*;
        let mut parts = test_support::beginning_of_game_parts();
        let t = parts.turn;
        parts.turn = TurnState::new(
            t.scenario_map,
            5,
            t.diplomacy_year_term_raw,
            t.selected_asset_set,
            PhaseCode::RETURN_TO_MAP,
            0,
            t.phase_state_by_decade,
            t.difficulty,
            t.active_nation,
        );
        let province = ProvinceId::all()
            .find(|&id| !parts.map.provinces[id].name.is_empty())
            .unwrap();
        let rewards = [
            ShipyardIronworkingUpgrade,
            ConqueredCapitalArmoryUpgrade(t.active_nation),
            UniversityExpansion { second: false },
            UniversityExpansion { second: true },
            RailyardExpansion,
            AnnexedGreatPowerCapitalExpansion,
            ColonyMonumentMerchantCapacity(t.active_nation),
            CouncilLeadMonument,
            ConquestMonumentArmory,
            NavyGrowthReward(ShipType::Frigate),
            NavyGrowthReward(ShipType::Ironclad),
            NavyGrowthReward(ShipType::AdvancedIronclad),
            NavyGrowthReward(ShipType::Dreadnought),
            ArmyGrowthReward(MilitaryUnitKind::GeneralEra1),
            ArmyGrowthReward(MilitaryUnitKind::GeneralEra2),
            ArmyGrowthReward(MilitaryUnitKind::GeneralEra3),
            OverseasDeveloperReward,
            VillageDevelopment(province),
            TownDevelopment(province),
        ];
        parts.continuation = imperialism_core::TurnContinuation::Newspaper;
        parts.news.rewards.extend(rewards);
        let game = GameState::from_parts(parts);
        let mut app = test_support::retail_app(AppState::Newspaper)?;
        ui::insert_game_session_world(app.world_mut(), game.clone());
        app.add_plugins((ui::NewspaperPlugin, ui::TurnMessagesPlugin));
        let mut notices = app.world_mut().query::<&ui::window::ModalWindow>();
        let mut controls = app.world_mut().query::<(Entity, &RetailTag)>();
        let mut pictures = std::collections::HashSet::new();
        for reward in rewards {
            app.update();
            assert_eq!(notices.iter(app.world()).count(), 1);
            let art = presentation(reward).1;
            let expected = app
                .world_mut()
                .run_system_once(move |mut assets: RetailUiAssets| {
                    assets.picture(PictureId::new(art))
                })
                .unwrap();
            let mut control = |tag| {
                controls
                    .iter(app.world())
                    .find(|(_, id)| id.0 == tag)
                    .unwrap()
                    .0
            };
            let info = control(fourcc!("info"));
            let award = control(fourcc!("rewa"));
            let okay = control(fourcc!("okay"));
            let body = &app.world().get::<Text>(info).unwrap().0;
            assert!(!body.is_empty() && !body.contains('['));
            let picture = &app.world().get::<ImageNode>(award).unwrap().image;
            assert_eq!(picture, &expected);
            assert!(pictures.insert(picture.id()));
            app.world_mut().trigger(Activate { entity: okay });
        }
        app.update();
        assert_eq!(notices.iter(app.world()).count(), 0);
        assert_eq!(app.world().resource::<GameSession>().game, game);
        Ok(())
    }
}
