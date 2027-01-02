pub(crate) mod interior;
use imperialism_model::*;

#[derive(Clone, Copy)]
pub(crate) struct AiMinisterProfile {
    pub foreign: ForeignMinisterPersonality,
    pub defense: DefenseMinisterPersonality,
}
