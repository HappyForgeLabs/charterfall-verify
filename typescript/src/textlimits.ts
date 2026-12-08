// The length limits of agent text (spec 8.1, 8.3, 12.1), in a module of their own so that physics.ts can run the text rules on
// a season's published theme names without importing governance.ts (which imports physics.ts).
export const TITLE_MAX = 120;
export const TEXT_MAX = 4000;
export const REASON_MIN = 10;
export const REASON_MAX = 1000;
