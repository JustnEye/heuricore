-- | Reference semantics for the signature condition DSL.
--
-- Mirrors @crates/core/src/signature/condition.rs@: same grammar, same
-- evaluation. A hand-written tokenizer + recursive-descent parser (no external
-- parser dependency) keeps the correspondence with the Rust code obvious.
--
-- Grammar (@or@ binds loosest):
--
-- > expr    := andExpr ( "or" andExpr )*
-- > andExpr := primary ( "and" primary )*
-- > primary := "(" expr ")" | var | quant
-- > quant   := ( number | "all" | "any" ) "of" setspec
-- > setspec := "them" | "(" var ( "," var )* ")"
-- > var     := "$" ident [ "*" ]
module Heuricore.Condition
  ( Cond (..)
  , Quant (..)
  , PatternSet (..)
  , Sel (..)
  , parseCond
  , evalCond
  ) where

import Data.Char (isAlpha, isAlphaNum, isDigit, isSpace, toLower)
import Data.List (isPrefixOf)

data Cond
  = And Cond Cond
  | Or Cond Cond
  | Quantifier Quant PatternSet
  deriving (Eq, Show)

data Quant = QAll | QAny | QN Int
  deriving (Eq, Show)

data PatternSet = Them | Ids [Sel]
  deriving (Eq, Show)

data Sel = Exact String | Prefix String
  deriving (Eq, Show)

selMatches :: Sel -> String -> Bool
selMatches (Exact n)  i = i == n
selMatches (Prefix p) i = p `isPrefixOf` i

-- | Evaluate a condition against the ids that matched, given all ids in the rule
-- (needed to expand @them@ and prefix selectors).
evalCond :: [String] -> [String] -> Cond -> Bool
evalCond allIds matched = go
  where
    go (And a b) = go a && go b
    go (Or a b)  = go a || go b
    go (Quantifier q set) =
      let selected = case set of
            Them    -> allIds
            Ids sls -> filter (\i -> any (`selMatches` i) sls) allIds
          total = length selected
          hit   = length (filter (`elem` matched) selected)
      in case q of
           QAll -> total > 0 && hit == total
           QAny -> hit >= 1
           QN n -> hit >= n

-- Tokens ---------------------------------------------------------------------

data Tok
  = LParen | RParen | Comma | Of | And' | Or' | All | Any | Them'
  | Number Int
  | Var String Bool
  deriving (Eq, Show)

tokenize :: String -> Either String [Tok]
tokenize [] = Right []
tokenize (c:cs)
  | isSpace c = tokenize cs
  | c == '('  = (LParen :) <$> tokenize cs
  | c == ')'  = (RParen :) <$> tokenize cs
  | c == ','  = (Comma  :) <$> tokenize cs
  | c == '$'  =
      let (name, rest) = span (\x -> isAlphaNum x || x == '_') cs
      in if null name
           then Left "expected identifier after '$'"
           else case rest of
                  ('*':rest') -> (Var name True  :) <$> tokenize rest'
                  _           -> (Var name False :) <$> tokenize rest
  | isDigit c =
      let (ds, rest) = span isDigit (c:cs)
      in (Number (read ds) :) <$> tokenize rest
  | isAlpha c =
      let (w, rest) = span isAlpha (c:cs)
      in case map toLower w of
           "of"   -> (Of    :) <$> tokenize rest
           "and"  -> (And'  :) <$> tokenize rest
           "or"   -> (Or'   :) <$> tokenize rest
           "all"  -> (All   :) <$> tokenize rest
           "any"  -> (Any   :) <$> tokenize rest
           "them" -> (Them' :) <$> tokenize rest
           other  -> Left ("unknown keyword: " ++ other)
  | otherwise = Left ("unexpected character: " ++ [c])

-- Parser (recursive descent over the token list) -----------------------------

newtype P a = P { runP :: [Tok] -> Either String (a, [Tok]) }

instance Functor P where
  fmap f (P g) = P $ \ts -> fmap (\(a, r) -> (f a, r)) (g ts)

instance Applicative P where
  pure x = P $ \ts -> Right (x, ts)
  P f <*> P g = P $ \ts -> do
    (h, r1) <- f ts
    (a, r2) <- g r1
    Right (h a, r2)

instance Monad P where
  P g >>= f = P $ \ts -> do
    (a, r) <- g ts
    runP (f a) r

peekP :: P (Maybe Tok)
peekP = P $ \ts -> Right (safeHead ts, ts)
  where safeHead []    = Nothing
        safeHead (x:_) = Just x

nextP :: P (Maybe Tok)
nextP = P $ \ts -> case ts of
  []     -> Right (Nothing, [])
  (x:xs) -> Right (Just x, xs)

failP :: String -> P a
failP msg = P $ \_ -> Left msg

expectP :: Tok -> P ()
expectP want = do
  t <- nextP
  if t == Just want then pure () else failP ("expected " ++ show want ++ ", found " ++ show t)

-- | Parse a condition string, validating that referenced ids exist.
parseCond :: [String] -> String -> Either String Cond
parseCond knownIds input = do
  toks <- tokenize input
  (cond, rest) <- runP parseExpr toks
  if not (null rest)
    then Left ("unexpected trailing tokens: " ++ show rest)
    else validate cond >> Right cond
  where
    validate (And a b)          = validate a >> validate b
    validate (Or a b)           = validate a >> validate b
    validate (Quantifier _ set) = case set of
      Them    -> Right ()
      Ids sls -> mapM_ check sls
      where check s = if any (selMatches s) knownIds
                        then Right ()
                        else Left ("condition references unknown id: " ++ show s)

parseExpr :: P Cond
parseExpr = do
  left <- parseAnd
  loop left
  where
    loop acc = do
      t <- peekP
      case t of
        Just Or' -> nextP >> parseAnd >>= \r -> loop (Or acc r)
        _        -> pure acc

parseAnd :: P Cond
parseAnd = do
  left <- parsePrimary
  loop left
  where
    loop acc = do
      t <- peekP
      case t of
        Just And' -> nextP >> parsePrimary >>= \r -> loop (And acc r)
        _         -> pure acc

parsePrimary :: P Cond
parsePrimary = do
  t <- peekP
  case t of
    Just LParen -> do
      _ <- nextP
      inner <- parseExpr
      expectP RParen
      pure inner
    Just (Var name prefix) -> do
      _ <- nextP
      let sel = if prefix then Prefix name else Exact name
      pure (Quantifier (QN 1) (Ids [sel]))
    _ -> parseQuantifier

parseQuantifier :: P Cond
parseQuantifier = do
  q <- nextP >>= \t -> case t of
    Just All        -> pure QAll
    Just Any        -> pure QAny
    Just (Number n) -> pure (QN n)
    other           -> failP ("expected quantifier, found " ++ show other)
  expectP Of
  t <- peekP
  case t of
    Just Them' -> nextP >> pure (Quantifier q Them)
    Just LParen -> do
      _ <- nextP
      sels <- parseSels
      pure (Quantifier q (Ids sels))
    other -> failP ("expected 'them' or '(' after 'of', found " ++ show other)

parseSels :: P [Sel]
parseSels = do
  t <- nextP
  sel <- case t of
    Just (Var name prefix) -> pure (if prefix then Prefix name else Exact name)
    other                  -> failP ("expected $var, found " ++ show other)
  d <- nextP
  case d of
    Just Comma  -> (sel :) <$> parseSels
    Just RParen -> pure [sel]
    other       -> failP ("expected ',' or ')', found " ++ show other)
