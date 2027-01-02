/// Twelve rows written to `gameScoreRows930` and shown by `TGameScorePicture`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GameScore {
    pub labor: i32,
    pub transport: i32,
    pub industry: i32,
    pub provinces: i32,
    pub military: i32,
    pub navy: i32,
    pub diplomacy: i32,
    pub merchant_marine: i32,
    pub year: i32,
    pub subtotal: i32,
    pub difficulty_percent: i32,
    pub total: i32,
}

impl GameScore {
    pub fn rows(self) -> [i32; 12] {
        [
            self.labor,
            self.transport,
            self.industry,
            self.provinces,
            self.military,
            self.navy,
            self.diplomacy,
            self.merchant_marine,
            self.year,
            self.subtotal,
            self.difficulty_percent,
            self.total,
        ]
    }
}
