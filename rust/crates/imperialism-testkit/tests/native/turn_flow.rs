//! Native interruption boundaries for the outer turn state machine.

use super::{NewspaperCase, turn_options};
use bevy_ecs::prelude::World;
use imperialism_model::{GameData, NationId, PhaseCode, SimulationRng, TurnState, TurnStop};
use imperialism_simulation::{
    TurnAnswer, advance_turn, differential, pending_trade_offer, pending_trade_offer_cursor,
};
use serde::{Deserialize, Serialize};

native!(
    [turn_stop_deal_book, turn_stop_technology],
    |world, (): ()| {
        let options = turn_options(world);
        stop_name(advance_turn(options, world))
    }
);

native!(turn_stop_city_and_transport, |world, (): ()| {
    assert_eq!(
        world.resource::<TurnState>().phase(),
        PhaseCode::CITY_AND_TRANSPORT
    );
    differential::city_and_transport_case(world);
});

native!(turn_stop_newspaper, |world, case: NewspaperCase| {
    *world.resource_mut::<GameData>() = GameData::from_news_story_ids(case.story_ids);
    let options = turn_options(world);
    stop_name(advance_turn(options, world))
});

fn stop_name(stop: TurnStop) -> String {
    match stop {
        TurnStop::Newspaper => "newspaper",
        TurnStop::DealBook => "deal_book",
        TurnStop::TechnologyAdvance => "technology_advance",
        TurnStop::PlayerOrders => "player_orders",
        TurnStop::TradeOffer => "trade_offer",
        _ => panic!("unexpected turn stop {stop:?}"),
    }
    .to_owned()
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct SecondTurnSequenceResult {
    stops: Vec<String>,
    rng_states: Vec<u32>,
    economic_turn: i32,
}

#[derive(Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ConsecutiveTurnSequenceResult {
    stops: Vec<String>,
    rng_states: Vec<u32>,
    economic_turns: Vec<i32>,
}

native!(second_turn_sequence, |world, case: NewspaperCase| {
    let sequence = play_turns(world, case, 1);
    SecondTurnSequenceResult {
        stops: sequence.stops,
        rng_states: sequence.rng_states,
        economic_turn: sequence.economic_turns[0],
    }
});

native!(consecutive_turn_sequence, |world, case: NewspaperCase| {
    play_turns(world, case, 12)
});

fn play_turns(
    world: &mut World,
    case: NewspaperCase,
    count: usize,
) -> ConsecutiveTurnSequenceResult {
    *world.resource_mut::<GameData>() = GameData::from_news_story_ids(case.story_ids);
    let mut result = ConsecutiveTurnSequenceResult::default();
    let mut options = turn_options(world);
    for _ in 0..count {
        let mut stop =
            imperialism_simulation::answer(TurnAnswer::EndOrders, options, world).unwrap();
        loop {
            stop = match stop {
                TurnStop::DiplomacyOffer | TurnStop::DiplomacyWarJoin => {
                    imperialism_simulation::answer(
                        TurnAnswer::Diplomacy { accept: false },
                        options,
                        world,
                    )
                    .unwrap()
                }
                _ => break,
            };
        }
        while stop == TurnStop::TradeOffer {
            let answer = TurnAnswer::Trade {
                quantity: 0,
                stop_buying: false,
            };
            stop = imperialism_simulation::answer(answer, options, world).unwrap();
        }
        // The native runner dismisses synchronous minister dialogs inline.
        while stop == TurnStop::DebtNotice {
            stop = imperialism_simulation::answer(TurnAnswer::AcknowledgeDebt, options, world)
                .unwrap();
        }
        assert_eq!(stop, TurnStop::DealBook);
        result.stops.push(stop_name(stop));
        result
            .rng_states
            .push(world.resource::<SimulationRng>().crt_rand.state());

        stop = imperialism_simulation::answer(TurnAnswer::CloseDealBook, options, world).unwrap();
        while stop == TurnStop::TechnologyAdvance {
            stop =
                imperialism_simulation::answer(TurnAnswer::AcknowledgeTechnology, options, world)
                    .unwrap();
        }
        assert_eq!(stop, TurnStop::Newspaper);
        result.stops.push(stop_name(stop));
        result
            .rng_states
            .push(world.resource::<SimulationRng>().crt_rand.state());

        options.music = true;
        stop = imperialism_simulation::answer(TurnAnswer::CloseNewspaper, options, world).unwrap();
        assert_eq!(stop, TurnStop::PlayerOrders);
        result.stops.push(stop_name(stop));
        result
            .rng_states
            .push(world.resource::<SimulationRng>().crt_rand.state());
        result
            .economic_turns
            .push(world.resource::<TurnState>().economic_turn);
    }
    result
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct TradeBoundaryResult {
    stop: String,
    phase: i32,
    category_index: usize,
    entry_ordinal: usize,
    buyer: NationId,
    seller: NationId,
    amount: i16,
    price: i16,
    commodity: i16,
    deals: Vec<DealRow>,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct DealRow {
    source: NationId,
    target: NationId,
    delta: i16,
    standing: i16,
    score: i32,
}

native!(turn_stop_trade, |world, (): ()| {
    let options = turn_options(world);
    let stop = advance_turn(options, world);
    assert_eq!(stop, TurnStop::TradeOffer);
    let pending =
        pending_trade_offer(world.resource()).expect("trade stop requires a pending offer");
    let (category_index, entry_ordinal) = pending_trade_offer_cursor(world.resource())
        .expect("trade stop requires an active deal cursor");
    TradeBoundaryResult {
        stop: stop_name(stop),
        phase: world.resource::<TurnState>().phase().retail(),
        category_index,
        entry_ordinal,
        buyer: pending.buyer,
        seller: pending.seller,
        amount: pending.amount,
        price: pending.price,
        commodity: pending.commodity.resource() as i16,
        deals: differential::take_first_category_deals(&mut world.resource_mut())
            .into_iter()
            .map(|deal| DealRow {
                source: deal.buyer,
                target: deal.seller,
                delta: deal.offer_amount,
                standing: deal.standing,
                score: deal.price,
            })
            .collect(),
    }
});
