/// A player order that the game declines without a reason to show, such as one
/// for a unit that is already gone.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OrderRefused;
