-- | Reference semantics for heuricore's verdict aggregation.
--
-- This is the /specification/: the Rust @aggregate@ kernel
-- (@crates/core/src/scoring.rs@) must behave identically, and the shared
-- conformance vectors (@spec/conformance.json@) pin the two together. Kept in
-- pure, total functions so QuickCheck can verify the invariants over all inputs.
module Heuricore.Verdict
  ( Verdict (..)
  , Thresholds (..)
  , defaultThresholds
  , strictThresholds
  , fromScore
  , aggregate
  ) where

-- | A classification. The derived 'Ord' gives @Clean < Suspicious < Malicious@,
-- which is exactly the "take the stronger verdict" order the engine relies on.
data Verdict = Clean | Suspicious | Malicious
  deriving (Eq, Ord, Show, Enum, Bounded)

-- | Score cutoffs. Invariant expected by callers: @suspicious <= malicious@.
data Thresholds = Thresholds
  { suspicious :: Double
  , malicious  :: Double
  } deriving (Eq, Show)

-- | The balanced policy (matches @Thresholds::default@ in Rust).
defaultThresholds :: Thresholds
defaultThresholds = Thresholds { suspicious = 0.40, malicious = 0.70 }

-- | The aggressive "very strict" policy (matches @Thresholds::strict@).
strictThresholds :: Thresholds
strictThresholds = Thresholds { suspicious = 0.25, malicious = 0.55 }

-- | Map a continuous score to a verdict.
fromScore :: Thresholds -> Double -> Verdict
fromScore t s
  | s >= malicious t  = Malicious
  | s >= suspicious t = Suspicious
  | otherwise         = Clean

-- | Aggregate @(score, weight)@ pairs plus an escalation floor into a normalized
-- total and final verdict. Mirrors the Rust kernel exactly, including the
-- divide-by-zero guard using the IEEE-754 double epsilon.
--
-- Invariants (see "Heuricore.Spec"):
--
--   * every input score in @[0,1]@ ⇒ @total@ in @[0,1]@;
--   * @verdict >= fromScore thresholds total@ (escalation only raises);
--   * @total@ is monotonic non-decreasing in each input score.
aggregate :: Thresholds -> Verdict -> [(Double, Double)] -> (Double, Verdict)
aggregate t esc scores = (total, v)
  where
    epsilon   = 2.220446049250313e-16          -- f64::EPSILON
    weightSum = max epsilon (sum (map snd scores))
    weighted  = sum [ s * w | (s, w) <- scores ]
    total     = clamp01 (weighted / weightSum)
    v         = max (fromScore t total) esc
    clamp01 x = max 0 (min 1 x)
