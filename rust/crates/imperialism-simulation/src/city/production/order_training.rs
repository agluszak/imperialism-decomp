//! Trade-school training order helpers.

use imperialism_model::*;

pub(crate) fn training_limit(
    level: TrainingLevel,
    progress: &ProductionProgress,
    treasury: &Treasury,
    eligible: &DiplomacyEligible,
    credit: &Credit,
    stockpile: &Stockpile,
    workforce: &Workforce,
) -> OrderLimit {
    let workforce_limit = workforce.available_workers(level.input_band());

    let cash_limit = if !eligible.0 {
        workforce_limit
    } else {
        let affordable = credit.available_diplomacy_budget(treasury.0) / level.cash_cost();
        if affordable < i32::from(workforce_limit) {
            affordable as i16
        } else {
            workforce_limit
        }
    };
    let paper_limit = stockpile[ResourceKind::Paper] / level.paper_cost();

    let mut limit = OrderLimit {
        maximum: workforce_limit,
        constraint: ProductionConstraint::Workforce,
    };
    limit.min_with(cash_limit, ProductionConstraint::Treasury);
    limit.min_with(paper_limit, ProductionConstraint::Resources);
    if i32::from(progress.quantity) + i32::from(limit.maximum) > 99 {
        limit.maximum = 99 - progress.quantity;
    }
    OrderLimit {
        maximum: progress.quantity + limit.maximum,
        constraint: limit.constraint,
    }
}

pub(crate) fn set_training_quantity(
    level: TrainingLevel,
    progress: &mut ProductionProgress,
    stockpile: &mut Stockpile,
    workforce: &mut Workforce,
    treasury: &mut Treasury,
    limit: OrderLimit,
    quantity: i16,
) -> bool {
    let Some(delta) = progress.try_set(limit, quantity) else {
        return false;
    };

    let paper_change = delta * level.paper_cost();
    let cash_change = i32::from(delta) * level.cash_cost();
    stockpile.wrapping_add_and_verify(ResourceKind::Paper, paper_change.wrapping_neg());
    treasury.0 -= cash_change;
    workforce.make_unavailable(level.input_band(), delta);
    true
}

pub(crate) fn produce_training(
    level: TrainingLevel,
    progress: &mut ProductionProgress,
    workforce: &mut Workforce,
    pending_actions: &mut PendingActions,
) {
    if progress.quantity == 0 {
        return;
    }
    let baseline = &mut workforce.baseline_labor;

    match level {
        TrainingLevel::Medium => {
            baseline.low -= progress.quantity;
            baseline.medium += progress.quantity;
        }
        TrainingLevel::High => {
            let new_level = i32::from(baseline.high) + i32::from(progress.quantity);
            if new_level >= 10 {
                let payload = if pending_actions.0[PendingActionKind::UniversityExpansion].status()
                    < imperialism_model::PendingActionStatus::QUEUED
                {
                    Some(2)
                } else if new_level >= 30
                    && pending_actions.0[PendingActionKind::UniversityExpansion].status()
                        <= imperialism_model::PendingActionStatus::HANDLED
                {
                    Some(3)
                } else {
                    None
                };
                if let Some(payload) = payload {
                    pending_actions.0[PendingActionKind::UniversityExpansion]
                        .queue_with_payload(payload);
                }
            }
            baseline.medium -= progress.quantity;
            baseline.high += progress.quantity;
        }
    }
    progress.quantity = 0;
}
