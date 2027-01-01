//! Civilian and military recruitment order helpers.

use super::*;
use crate::*;

pub(crate) fn recruit_limit(
    progress: &ProductionProgress,
    spec: RecruitmentOrderSpec,
    treasury: &Treasury,
    eligible: &DiplomacyEligible,
    credit: &Credit,
    stockpile: &Stockpile,
    workforce: &Workforce,
) -> OrderLimit {
    let workforce_limit = workforce.available_workers(spec.workforce);
    let primary_limit = stockpile[spec.primary.resource] / spec.primary.per_unit();
    let secondary_limit = if let Some(secondary) = spec.secondary {
        stockpile[secondary.resource] / secondary.per_unit()
    } else {
        primary_limit
    };
    let mut limit = OrderLimit {
        maximum: workforce_limit,
        constraint: ProductionConstraint::Workforce,
    };
    limit.min_with(primary_limit, ProductionConstraint::Resources);
    limit.min_with(secondary_limit, ProductionConstraint::Resources);
    if spec.cash_per_unit != 0 && eligible.0 {
        let affordable =
            (credit.available_diplomacy_budget(treasury.0) / i32::from(spec.cash_per_unit)).max(0);
        if affordable < i32::from(limit.maximum) {
            limit.min_with(affordable as i16, ProductionConstraint::Treasury);
        }
    }
    OrderLimit {
        maximum: progress.quantity + limit.maximum,
        constraint: limit.constraint,
    }
}

pub(crate) fn set_recruit_quantity(
    progress: &mut ProductionProgress,
    spec: RecruitmentOrderSpec,
    stockpile: &mut Stockpile,
    workforce: &mut Workforce,
    treasury: &mut Treasury,
    limit: OrderLimit,
    quantity: i16,
) -> bool {
    let Some(delta) = progress.try_set(limit, quantity) else {
        return false;
    };

    stockpile.wrapping_add_and_verify(
        spec.primary.resource,
        (spec.primary.per_unit() * delta).wrapping_neg(),
    );
    if let Some(secondary) = spec.secondary {
        stockpile.wrapping_add_and_verify(
            secondary.resource,
            (secondary.per_unit() * delta).wrapping_neg(),
        );
    }
    workforce.remove_population(spec.workforce, delta);
    let cash_change = i32::from(spec.cash_per_unit) * i32::from(delta);
    treasury.0 -= cash_change;
    true
}
