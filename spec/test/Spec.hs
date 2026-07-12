{-# LANGUAGE OverloadedStrings #-}

-- | Verification suite for the heuricore specification.
--
-- Two layers:
--
--   1. QuickCheck properties — the invariants hold over /all/ inputs, not just
--      examples (score range, escalation monotonicity, aggregation monotonicity,
--      condition-DSL semantics).
--   2. A conformance check against @conformance.json@ — the exact same vectors the
--      Rust engine is tested against (@crates/core/tests/conformance.rs@), so both
--      implementations are provably pinned to one agreed semantics.
module Main (main) where

import Control.Monad (forM, unless)
import Data.Aeson (FromJSON (..), eitherDecodeFileStrict', withObject, (.:))
import Data.List (nub)
import System.Exit (exitFailure, exitSuccess)
import Test.QuickCheck

import Heuricore.Condition
import Heuricore.Verdict

-- Generators -----------------------------------------------------------------

newtype Score = Score (Double, Double) deriving Show

instance Arbitrary Score where
  arbitrary = do
    s <- choose (0, 1)
    w <- choose (0, 5)
    pure (Score (s, w))

instance Arbitrary Verdict where
  arbitrary = elements [Clean, Suspicious, Malicious]

toPairs :: [Score] -> [(Double, Double)]
toPairs = map (\(Score p) -> p)

-- Properties -----------------------------------------------------------------

-- Normalized total is always within [0,1] when inputs are.
prop_totalInRange :: [Score] -> Verdict -> Bool
prop_totalInRange ss esc =
  let (total, _) = aggregate defaultThresholds esc (toPairs ss)
  in total >= 0 && total <= 1

-- The final verdict is never weaker than the score-derived verdict.
prop_escalationOnlyRaises :: [Score] -> Verdict -> Bool
prop_escalationOnlyRaises ss esc =
  let (total, v) = aggregate defaultThresholds esc (toPairs ss)
  in v >= fromScore defaultThresholds total && v >= esc

-- Raising one score never lowers the total.
prop_monotonicInScore :: [Score] -> Property
prop_monotonicInScore ss =
  not (null ss) ==>
  let ps          = toPairs ss
      (total0, _) = aggregate defaultThresholds Clean ps
      bumped      = case ps of
                      ((s, w) : rest) -> (min 1 (s + 0.1), w) : rest
                      []              -> []
      (total1, _) = aggregate defaultThresholds Clean bumped
  in total1 + 1e-12 >= total0

-- "all of them" is true iff every id matched (and there is at least one id).
prop_allOfThem :: [String] -> [String] -> Property
prop_allOfThem rawIds rawMatched =
  let ids     = nub (filter (not . null) rawIds)
      matched = filter (`elem` ids) rawMatched
  in not (null ids) ==>
     case parseCond ids "all of them" of
       Right c  -> evalCond ids matched c == all (`elem` matched) ids
       Left err -> error err

-- "N of them" is true iff at least N ids matched.
prop_nOfThem :: [String] -> [String] -> Int -> Property
prop_nOfThem rawIds rawMatched k =
  let ids     = nub (filter (not . null) rawIds)
      matched = nub (filter (`elem` ids) rawMatched)
      n       = 1 + (abs k `mod` 5)
  in not (null ids) ==>
     case parseCond ids (show n ++ " of them") of
       Right c  -> evalCond ids matched c == (length matched >= n)
       Left err -> error err

-- Conformance ----------------------------------------------------------------

data AggVec = AggVec
  { aName     :: String
  , aScores   :: [(Double, Double)]
  , aEsc      :: Verdict
  , aThresh   :: Thresholds
  , aExpScore :: Double
  , aExpVer   :: Verdict
  }

data CondVec = CondVec
  { cName    :: String
  , cCond    :: String
  , cIds     :: [String]
  , cMatched :: [String]
  , cExp     :: Bool
  }

data Vectors = Vectors [AggVec] [CondVec]

parseVerdict :: String -> Verdict
parseVerdict "clean"      = Clean
parseVerdict "suspicious" = Suspicious
parseVerdict "malicious"  = Malicious
parseVerdict other        = error ("bad verdict: " ++ other)

instance FromJSON Thresholds where
  parseJSON = withObject "Thresholds" $ \o ->
    Thresholds <$> o .: "suspicious" <*> o .: "malicious"

instance FromJSON AggVec where
  parseJSON = withObject "AggVec" $ \o ->
    AggVec <$> o .: "name"
           <*> o .: "scores"
           <*> (parseVerdict <$> o .: "escalation")
           <*> o .: "thresholds"
           <*> o .: "expected_score"
           <*> (parseVerdict <$> o .: "expected_verdict")

instance FromJSON CondVec where
  parseJSON = withObject "CondVec" $ \o ->
    CondVec <$> o .: "name"
            <*> o .: "condition"
            <*> o .: "ids"
            <*> o .: "matched"
            <*> o .: "expected"

instance FromJSON Vectors where
  parseJSON = withObject "Vectors" $ \o ->
    Vectors <$> o .: "aggregation" <*> o .: "condition"

runConformance :: IO Bool
runConformance = do
  parsed <- eitherDecodeFileStrict' "conformance.json"
  case parsed of
    Left err -> putStrLn ("conformance: cannot read conformance.json: " ++ err) >> pure False
    Right (Vectors aggs conds) -> do
      aggOk <- forM aggs $ \v -> do
        let (score, verdict) = aggregate (aThresh v) (aEsc v) (aScores v)
            ok = abs (score - aExpScore v) < 1e-9 && verdict == aExpVer v
        unless ok $ putStrLn ("  AGG FAIL [" ++ aName v ++ "]: got "
                              ++ show (score, verdict) ++ " expected "
                              ++ show (aExpScore v, aExpVer v))
        pure ok
      condOk <- forM conds $ \v ->
        case parseCond (cIds v) (cCond v) of
          Left err -> putStrLn ("  COND PARSE FAIL [" ++ cName v ++ "]: " ++ err) >> pure False
          Right c  -> do
            let got = evalCond (cIds v) (cMatched v) c
                ok  = got == cExp v
            unless ok $ putStrLn ("  COND FAIL [" ++ cName v ++ "]: got "
                                  ++ show got ++ " expected " ++ show (cExp v))
            pure ok
      let allOk = and (aggOk ++ condOk)
      putStrLn ("conformance: " ++ show (length aggs) ++ " aggregation + "
                ++ show (length conds) ++ " condition vectors "
                ++ if allOk then "OK" else "FAILED")
      pure allOk

-- Driver ---------------------------------------------------------------------

main :: IO ()
main = do
  results <- sequence
    [ check "totalInRange"        (quickCheckResult prop_totalInRange)
    , check "escalationOnlyRaises"(quickCheckResult prop_escalationOnlyRaises)
    , check "monotonicInScore"    (quickCheckResult prop_monotonicInScore)
    , check "allOfThem"           (quickCheckResult prop_allOfThem)
    , check "nOfThem"             (quickCheckResult prop_nOfThem)
    ]
  conf <- runConformance
  if and results && conf then exitSuccess else exitFailure
  where
    check name act = do
      putStrLn ("property: " ++ name)
      isSuccess <$> act
