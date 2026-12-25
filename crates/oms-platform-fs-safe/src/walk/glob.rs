//! Pure-Rust linear-time glob matcher using Thompson NFA simulation.
//!
//! Supports `*`, `**` (including `**/` and `/**/`), `?`, character classes (`[abc]`, `[a-z]`,
//! `[!abc]`, `[^abc]`), brace alternation (`{a,b,c}` with bounded nesting), backslash escapes,
//! and leading `!` negation.
//!
//! Matching executes in strict `O(M * N)` worst-case time and `O(M)` memory without backtracking,
//! preventing `ReDoS` and exponential wildcard blowups (`CS-37`).

mod prefilter;

use self::prefilter::LiteralFilter;
use crate::path::MAX_PATH_BYTES;

/// Maximum UTF-8 byte length accepted for a glob pattern.
pub(crate) const MAX_GLOB_PATTERN_BYTES: usize = 4096;

/// Maximum brace nesting depth `{a,{b,c}}` allowed in a glob pattern.
const MAX_BRACE_DEPTH: usize = 16;

/// Maximum number of NFA states permitted for a compiled glob pattern.
const MAX_NFA_STATES: usize = 8192;

/// Deterministic step budget for glob rule evaluations and NFA transitions across a single
/// confined walk (`CS-37`).
///
/// Plain literals and simple single-wildcard prefix/suffix rules (`bin`, `*.suo`, `~$*`, etc.)
/// execute via direct string comparisons costing 1 step each, and NFA rules (`**/ios/**/*.mode1v3`,
/// `*.[Cc]ache`, etc.) first check extracted top-level literal prefix/infix/suffix constraints in
/// 1 step before invoking Thompson NFA simulation, so large real-world repositories with 200+
/// `.gitignore` rules complete well within this budget while pathological multi-wildcard NFA
/// patterns still terminate deterministically.
pub const MAX_GLOB_MATCH_STEPS: usize = 50_000_000;

/// Returned when a glob match exhausts the walk's deterministic [`MatchBudget`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MatchBudgetExceeded;

/// Deterministic remaining transition-step budget shared across all glob matches in a walk.
#[derive(Debug)]
pub(crate) struct MatchBudget {
    remaining: usize,
}

impl MatchBudget {
    pub(crate) const fn new(limit: usize) -> Self {
        Self { remaining: limit }
    }

    #[inline]
    pub(crate) fn consume(&mut self, steps: usize) -> Result<(), MatchBudgetExceeded> {
        if steps > self.remaining {
            self.remaining = 0;
            return Err(MatchBudgetExceeded);
        }
        self.remaining = self.remaining.saturating_sub(steps);
        Ok(())
    }
}

/// Reusable scratch buffers for Thompson NFA glob matching, allocated once per walk.
#[derive(Debug, Default)]
pub(crate) struct GlobScratch {
    visited: Vec<u32>,
    generation: u32,
    current: Vec<usize>,
    next: Vec<usize>,
    work_stack: Vec<usize>,
}

impl GlobScratch {
    fn prepare(&mut self, num_states: usize) -> u32 {
        if self.visited.len() < num_states {
            self.visited.resize(num_states, 0);
        }
        self.current.clear();
        self.next.clear();
        self.work_stack.clear();
        self.next_generation()
    }

    fn next_generation(&mut self) -> u32 {
        self.generation = self.generation.wrapping_add(1);
        if self.generation == 0 {
            self.visited.fill(0);
            self.generation = 1;
        }
        self.generation
    }
}

/// Matches `rel_path` against a glob `pattern` in guaranteed `O(|pattern| * |rel_path|)` time.
///
/// Supported syntax:
/// - `*`: zero or more characters except `/`
/// - `**`: zero or more characters including `/` (`**/` and `/**/` match zero or more directories)
/// - `?`: any single character except `/`
/// - `[abc]`, `[a-z]`, `[!a-z]`, `[^a-z]`: single non-`/` character class
/// - `{a,b}`: comma-separated alternation (nested up to 16 levels)
/// - `\x`: literal escape of special character `x`
/// - `!pattern`: leading negation (returns `true` iff `rel_path` does NOT match `pattern`)
///
/// Fails closed (returns `false`) on malformed syntax (unclosed `[` or `{`, stray `}`, trailing
/// `\`, empty `"!"`) or inputs exceeding safety bounds (`4096` bytes).
#[must_use]
pub fn glob_match(pattern: &str, rel_path: &str) -> bool {
    let Some(compiled) = CompiledGlob::parse(pattern) else {
        return false;
    };
    compiled.is_match(rel_path)
}

/// Precompiled Thompson NFA glob matcher.
#[derive(Debug, Clone)]
pub(crate) struct CompiledGlob {
    negated: bool,
    nfa: GlobNfa,
}

impl CompiledGlob {
    /// Parses and compiles `pattern`, returning `None` if malformed or over resource bounds.
    pub(crate) fn parse(pattern: &str) -> Option<Self> {
        if pattern.len() > MAX_GLOB_PATTERN_BYTES {
            return None;
        }
        let (negated, positive) = if let Some(rest) = pattern.strip_prefix('!') {
            if rest.is_empty() {
                return None;
            }
            (true, rest)
        } else {
            (false, pattern)
        };
        let nfa = GlobNfa::compile(positive)?;
        Some(Self { negated, nfa })
    }

    /// Evaluates the compiled glob (including any leading `!` negation) against `rel_path`.
    pub(crate) fn is_match(&self, rel_path: &str) -> bool {
        if rel_path.len() > MAX_PATH_BYTES {
            return false;
        }
        let positive_match = self.nfa.is_match(rel_path);
        if self.negated {
            !positive_match
        } else {
            positive_match
        }
    }
}

/// Precomputed literal path prefix of a negated, non-basename rule used to decide whether an
/// excluded directory can possibly contain a re-included descendant without descending into
/// unrelated excluded trees (such as `node_modules/` or `build/`).
#[derive(Debug, Clone)]
struct DescendantScope {
    leading_literals: Vec<String>,
    total_segments: usize,
    has_globstar_tail: bool,
}

impl DescendantScope {
    fn parse(core_pattern: &str) -> Option<Self> {
        let mut leading_literals = Vec::new();
        let mut seen_wildcard = false;
        let mut has_globstar_tail = false;
        let mut total_segments: usize = 0;

        let mut chars = core_pattern.chars().peekable();
        let mut seg_literal = String::new();
        let mut seg_has_wildcard = false;
        let mut seg_has_globstar = false;

        let finish_segment = |literal: &mut String,
                              has_wildcard: &mut bool,
                              has_globstar: &mut bool,
                              leading: &mut Vec<String>,
                              seen_wild: &mut bool,
                              globstar_tail: &mut bool,
                              count: &mut usize| {
            *count = count.saturating_add(1);
            if *has_wildcard {
                *seen_wild = true;
                if *has_globstar {
                    *globstar_tail = true;
                }
            } else if !*seen_wild {
                leading.push(std::mem::take(literal));
            }
            literal.clear();
            *has_wildcard = false;
            *has_globstar = false;
        };

        while let Some(ch) = chars.next() {
            match ch {
                '\\' => {
                    if let Some(escaped) = chars.next()
                        && !seen_wildcard
                        && !seg_has_wildcard
                    {
                        seg_literal.push(escaped);
                    }
                }
                '/' => {
                    finish_segment(
                        &mut seg_literal,
                        &mut seg_has_wildcard,
                        &mut seg_has_globstar,
                        &mut leading_literals,
                        &mut seen_wildcard,
                        &mut has_globstar_tail,
                        &mut total_segments,
                    );
                }
                '*' => {
                    seg_has_wildcard = true;
                    if chars.peek() == Some(&'*') {
                        seg_has_globstar = true;
                    }
                }
                '?' | '[' | '{' | '}' => {
                    seg_has_wildcard = true;
                }
                literal => {
                    if !seen_wildcard && !seg_has_wildcard {
                        seg_literal.push(literal);
                    }
                }
            }
        }

        finish_segment(
            &mut seg_literal,
            &mut seg_has_wildcard,
            &mut seg_has_globstar,
            &mut leading_literals,
            &mut seen_wildcard,
            &mut has_globstar_tail,
            &mut total_segments,
        );

        if leading_literals.is_empty() {
            return None;
        }
        Some(Self {
            leading_literals,
            total_segments,
            has_globstar_tail,
        })
    }

    fn may_match_descendant_of(&self, dir_rel_path: &str) -> bool {
        if dir_rel_path.is_empty() {
            return false;
        }
        let mut dir_depth: usize = 0;
        for (index, dir_segment) in dir_rel_path.split('/').enumerate() {
            dir_depth = dir_depth.saturating_add(1);
            if let Some(expected_literal) = self.leading_literals.get(index)
                && dir_segment != expected_literal
            {
                return false;
            }
        }
        if dir_depth < self.leading_literals.len() {
            return true;
        }
        if self.has_globstar_tail {
            return true;
        }
        dir_depth < self.total_segments
    }
}

/// Fast-path matcher for common `.gitignore` / exclude rules (`bin`, `*.suo`, `~$*`, etc.) that
/// executes in 1 budget step via direct string checks, falling back to [`GlobNfa`] only for
/// character classes, brace alternations, `?`, `**`, or multi-wildcard patterns.
#[derive(Debug, Clone)]
enum RuleMatcher {
    Exact(String),
    AnyNonSlash,
    Suffix(String),
    Prefix(String),
    PrefixSuffix { prefix: String, suffix: String },
    Contains(String),
    Nfa(GlobNfa),
}

enum FastCompile {
    Fast(RuleMatcher),
    NeedsNfa,
    Invalid,
}

impl RuleMatcher {
    fn compile(core_pattern: &str) -> Option<Self> {
        if core_pattern.len() > MAX_GLOB_PATTERN_BYTES {
            return None;
        }
        match Self::try_compile_fast(core_pattern) {
            FastCompile::Fast(matcher) => Some(matcher),
            FastCompile::NeedsNfa => GlobNfa::compile(core_pattern).map(Self::Nfa),
            FastCompile::Invalid => None,
        }
    }

    fn try_compile_fast(pattern: &str) -> FastCompile {
        let mut chars = pattern.chars().peekable();
        let mut segments: Vec<String> = vec![String::new()];
        let mut has_slash = false;

        while let Some(ch) = chars.next() {
            match ch {
                '\\' => {
                    let Some(escaped) = chars.next() else {
                        return FastCompile::Invalid;
                    };
                    if escaped == '/' {
                        has_slash = true;
                    }
                    if let Some(current) = segments.last_mut() {
                        current.push(escaped);
                    }
                }
                '*' => {
                    if chars.peek() == Some(&'*') {
                        return FastCompile::NeedsNfa;
                    }
                    segments.push(String::new());
                }
                '?' | '[' | '{' => return FastCompile::NeedsNfa,
                '}' => return FastCompile::Invalid,
                '/' => {
                    has_slash = true;
                    if let Some(current) = segments.last_mut() {
                        current.push('/');
                    }
                }
                literal => {
                    if let Some(current) = segments.last_mut() {
                        current.push(literal);
                    }
                }
            }
        }

        let star_count = segments.len().saturating_sub(1);
        if star_count == 0 {
            return segments
                .into_iter()
                .next()
                .map_or(FastCompile::Invalid, |lit| {
                    FastCompile::Fast(Self::Exact(lit))
                });
        }
        // Single `*` never crosses `/`, so multi-segment wildcard patterns fall back to NFA.
        if has_slash {
            return FastCompile::NeedsNfa;
        }

        match segments.as_slice() {
            [prefix, suffix] => FastCompile::Fast(match (prefix.is_empty(), suffix.is_empty()) {
                (true, true) => Self::AnyNonSlash,
                (true, false) => Self::Suffix(suffix.clone()),
                (false, true) => Self::Prefix(prefix.clone()),
                (false, false) => Self::PrefixSuffix {
                    prefix: prefix.clone(),
                    suffix: suffix.clone(),
                },
            }),
            [before, middle, after]
                if before.is_empty() && !middle.is_empty() && after.is_empty() =>
            {
                FastCompile::Fast(Self::Contains(middle.clone()))
            }
            _ => FastCompile::NeedsNfa,
        }
    }

    fn is_match_with_budget(
        &self,
        target: &str,
        target_is_single_segment: bool,
        scratch: &mut GlobScratch,
        budget: &mut MatchBudget,
    ) -> Result<bool, MatchBudgetExceeded> {
        match self {
            Self::Exact(literal) => Ok(target == literal),
            Self::AnyNonSlash => Ok(target_is_single_segment || !target.contains('/')),
            Self::Suffix(suffix) => Ok((target_is_single_segment || !target.contains('/'))
                && target.ends_with(suffix.as_str())),
            Self::Prefix(prefix) => Ok((target_is_single_segment || !target.contains('/'))
                && target.starts_with(prefix.as_str())),
            Self::PrefixSuffix { prefix, suffix } => Ok((target_is_single_segment
                || !target.contains('/'))
                && target.len() >= prefix.len().saturating_add(suffix.len())
                && target.starts_with(prefix.as_str())
                && target.ends_with(suffix.as_str())),
            Self::Contains(needle) => Ok((target_is_single_segment || !target.contains('/'))
                && target.contains(needle.as_str())),
            Self::Nfa(nfa) => nfa.is_match_with_budget(target, scratch, budget),
        }
    }
}

/// Compiled rule for exclude lists and `.gitignore` matching.
#[derive(Debug, Clone)]
pub(crate) struct ExcludeRule {
    pub(crate) negated: bool,
    pub(crate) dir_only: bool,
    pub(crate) match_basename_only: bool,
    /// Literal directory prefix for nested `.gitignore` rules (never interpolated into glob syntax,
    /// so directory names containing `[id]`, `{a}`, `*`, or `?` cannot inject glob metacharacters).
    base_prefix: Option<String>,
    negated_descendant_scope: Option<DescendantScope>,
    matcher: RuleMatcher,
}

impl ExcludeRule {
    /// Parses an exclude or `.gitignore` rule, optionally scoped beneath literal directory
    /// `base_prefix` (`""` / `None` for workspace root, `"sub/dir"` for a nested `.gitignore`).
    pub(crate) fn parse(raw_pattern: &str, base_prefix: Option<&str>) -> Option<Self> {
        if raw_pattern.is_empty() || raw_pattern.len() > MAX_GLOB_PATTERN_BYTES {
            return None;
        }
        let (negated, without_bang) = match raw_pattern.strip_prefix('!') {
            Some(rest) if !rest.is_empty() => (true, rest),
            Some(_) => return None,
            None => (false, raw_pattern),
        };

        let (dir_only, without_trailing_slash) = match without_bang.strip_suffix('/') {
            Some(rest) if !rest.is_empty() => (true, rest),
            Some(_) => return None,
            None => (false, without_bang),
        };

        let (anchored, core_pattern) = match without_trailing_slash.strip_prefix('/') {
            Some(rest) if !rest.is_empty() => (true, rest),
            Some(_) => return None,
            None => (false, without_trailing_slash),
        };

        let has_slash = core_pattern.contains('/');
        let match_basename_only = !anchored && !has_slash;
        let normalized_prefix = base_prefix
            .filter(|prefix| !prefix.is_empty())
            .map(str::to_owned);

        let matcher = RuleMatcher::compile(core_pattern)?;
        let negated_descendant_scope =
            if negated && !match_basename_only && normalized_prefix.is_none() {
                DescendantScope::parse(core_pattern)
            } else {
                None
            };

        Some(Self {
            negated,
            dir_only,
            match_basename_only,
            base_prefix: normalized_prefix,
            negated_descendant_scope,
            matcher,
        })
    }

    /// Returns `true` if this negated rule explicitly targets a descendant beneath `dir_rel_path`.
    pub(crate) fn may_unexclude_descendant_of(&self, dir_rel_path: &str) -> bool {
        self.negated_descendant_scope
            .as_ref()
            .is_some_and(|scope| scope.may_match_descendant_of(dir_rel_path))
    }

    /// Returns `true` if this rule's positive pattern matches `(rel_path, basename, is_dir)`,
    /// reusing `scratch` buffers and debiting steps against `budget`.
    pub(crate) fn matches_with_budget(
        &self,
        rel_path: &str,
        basename: &str,
        is_dir: bool,
        scratch: &mut GlobScratch,
        budget: &mut MatchBudget,
    ) -> Result<bool, MatchBudgetExceeded> {
        budget.consume(1)?;
        if self.dir_only && !is_dir {
            return Ok(false);
        }
        if rel_path.len() > MAX_PATH_BYTES {
            return Ok(false);
        }
        let scoped_path = match self.base_prefix.as_deref() {
            Some(prefix) => {
                let Some(rest) = rel_path.strip_prefix(prefix) else {
                    return Ok(false);
                };
                let Some(relative) = rest.strip_prefix('/') else {
                    return Ok(false);
                };
                relative
            }
            None => rel_path,
        };
        if self.match_basename_only {
            self.matcher
                .is_match_with_budget(basename, true, scratch, budget)
        } else {
            self.matcher
                .is_match_with_budget(scoped_path, false, scratch, budget)
        }
    }
}

#[derive(Debug, Clone)]
enum State {
    Char {
        expected: char,
        next: usize,
    },
    AnyNonSlash {
        next: usize,
    },
    AnyChar {
        next: usize,
    },
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
        next: usize,
    },
    Split {
        first: usize,
        second: usize,
    },
    Jump {
        target: usize,
    },
    Match,
}

#[derive(Debug, Clone)]
struct GlobNfa {
    start: usize,
    states: Vec<State>,
    prefilter: LiteralFilter,
}

impl GlobNfa {
    fn compile(pattern: &str) -> Option<Self> {
        if pattern.len() > MAX_GLOB_PATTERN_BYTES {
            return None;
        }
        let chars: Vec<char> = pattern.chars().collect();
        let mut states = Vec::with_capacity(chars.len().saturating_mul(2).clamp(8, 256));
        let mut cursor = 0_usize;
        let (start, exit) = parse_sequence(&chars, &mut cursor, false, 0, &mut states)?;
        if cursor != chars.len() {
            return None;
        }
        let accept = push_state(&mut states, State::Match)?;
        patch_jump(&mut states, exit, accept)?;
        let prefilter = LiteralFilter::extract(pattern);
        Some(Self {
            start,
            states,
            prefilter,
        })
    }

    fn is_match(&self, text: &str) -> bool {
        let mut scratch = GlobScratch::default();
        let mut budget = MatchBudget::new(MAX_GLOB_MATCH_STEPS);
        self.is_match_with_budget(text, &mut scratch, &mut budget)
            .unwrap_or(false)
    }

    fn is_match_with_budget(
        &self,
        text: &str,
        scratch: &mut GlobScratch,
        budget: &mut MatchBudget,
    ) -> Result<bool, MatchBudgetExceeded> {
        if !self.prefilter.may_match(text) {
            return Ok(false);
        }
        let num_states = self.states.len();
        let mut generation = scratch.prepare(num_states);

        add_epsilon_closure(
            &self.states,
            self.start,
            &mut scratch.current,
            &mut scratch.visited,
            generation,
            &mut scratch.work_stack,
            budget,
        )?;

        for ch in text.chars() {
            if scratch.current.is_empty() {
                return Ok(false);
            }
            generation = scratch.next_generation();
            scratch.next.clear();

            for index in 0..scratch.current.len() {
                let Some(&state_id) = scratch.current.get(index) else {
                    break;
                };
                budget.consume(1)?;
                let target = match self.states.get(state_id) {
                    Some(State::Char { expected, next }) => (*expected == ch).then_some(*next),
                    Some(State::AnyNonSlash { next }) => (ch != '/').then_some(*next),
                    Some(State::AnyChar { next }) => Some(*next),
                    Some(State::Class {
                        negated,
                        ranges,
                        next,
                    }) => {
                        if ch == '/' {
                            None
                        } else {
                            budget.consume(ranges.len().saturating_sub(1))?;
                            class_matches(*negated, ranges, ch).then_some(*next)
                        }
                    }
                    Some(State::Split { .. } | State::Jump { .. } | State::Match) | None => None,
                };
                if let Some(target_id) = target {
                    add_epsilon_closure(
                        &self.states,
                        target_id,
                        &mut scratch.next,
                        &mut scratch.visited,
                        generation,
                        &mut scratch.work_stack,
                        budget,
                    )?;
                }
            }
            std::mem::swap(&mut scratch.current, &mut scratch.next);
        }

        Ok(scratch
            .current
            .iter()
            .any(|&state_id| matches!(self.states.get(state_id), Some(State::Match))))
    }
}

fn class_matches(negated: bool, ranges: &[(char, char)], ch: char) -> bool {
    let in_class = ranges.iter().any(|&(low, high)| ch >= low && ch <= high);
    if negated { !in_class } else { in_class }
}

fn add_epsilon_closure(
    states: &[State],
    start: usize,
    output: &mut Vec<usize>,
    visited: &mut [u32],
    generation: u32,
    work_stack: &mut Vec<usize>,
    budget: &mut MatchBudget,
) -> Result<(), MatchBudgetExceeded> {
    work_stack.clear();
    work_stack.push(start);

    while let Some(state_id) = work_stack.pop() {
        budget.consume(1)?;
        let Some(mark) = visited.get_mut(state_id) else {
            continue;
        };
        if *mark == generation {
            continue;
        }
        *mark = generation;

        match states.get(state_id) {
            Some(State::Jump { target }) => work_stack.push(*target),
            Some(State::Split { first, second }) => {
                work_stack.push(*second);
                work_stack.push(*first);
            }
            Some(_) => output.push(state_id),
            None => {}
        }
    }
    Ok(())
}

fn push_state(states: &mut Vec<State>, state: State) -> Option<usize> {
    if states.len() >= MAX_NFA_STATES {
        return None;
    }
    let id = states.len();
    states.push(state);
    Some(id)
}

fn patch_jump(states: &mut [State], state_id: usize, target: usize) -> Option<()> {
    let slot = states.get_mut(state_id)?;
    *slot = State::Jump { target };
    Some(())
}

fn parse_sequence(
    chars: &[char],
    cursor: &mut usize,
    stop_at_brace_delim: bool,
    brace_depth: usize,
    states: &mut Vec<State>,
) -> Option<(usize, usize)> {
    let mut head_entry: Option<usize> = None;
    let mut tail_exit: Option<usize> = None;
    let mut at_segment_boundary = true;

    while let Some(&ch) = chars.get(*cursor) {
        if stop_at_brace_delim && matches!(ch, ',' | '}') {
            break;
        }
        if !stop_at_brace_delim && ch == '}' {
            return None;
        }

        let (frag_entry, frag_exit, next_boundary) = match ch {
            '\\' => {
                *cursor = cursor.checked_add(1)?;
                let escaped = *chars.get(*cursor)?;
                *cursor = cursor.checked_add(1)?;
                let (entry, exit) = emit_literal(states, escaped)?;
                (entry, exit, escaped == '/')
            }
            '?' => {
                *cursor = cursor.checked_add(1)?;
                let exit = push_state(states, State::Jump { target: 0 })?;
                let entry = push_state(states, State::AnyNonSlash { next: exit })?;
                (entry, exit, false)
            }
            '*' => {
                let (entry, exit, boundary) =
                    parse_star(chars, cursor, at_segment_boundary, states)?;
                (entry, exit, boundary)
            }
            '[' => {
                let (entry, exit) = parse_class(chars, cursor, states)?;
                (entry, exit, false)
            }
            '{' => {
                let (entry, exit) = parse_brace(chars, cursor, brace_depth, states)?;
                (entry, exit, false)
            }
            literal => {
                *cursor = cursor.checked_add(1)?;
                let (entry, exit) = emit_literal(states, literal)?;
                (entry, exit, literal == '/')
            }
        };

        if let Some(prev_exit) = tail_exit {
            patch_jump(states, prev_exit, frag_entry)?;
        } else {
            head_entry = Some(frag_entry);
        }
        tail_exit = Some(frag_exit);
        at_segment_boundary = next_boundary;
    }

    if let (Some(entry), Some(exit)) = (head_entry, tail_exit) {
        Some((entry, exit))
    } else {
        let empty = push_state(states, State::Jump { target: 0 })?;
        Some((empty, empty))
    }
}

fn emit_literal(states: &mut Vec<State>, expected: char) -> Option<(usize, usize)> {
    let exit = push_state(states, State::Jump { target: 0 })?;
    let entry = push_state(
        states,
        State::Char {
            expected,
            next: exit,
        },
    )?;
    Some((entry, exit))
}

fn parse_star(
    chars: &[char],
    cursor: &mut usize,
    at_segment_boundary: bool,
    states: &mut Vec<State>,
) -> Option<(usize, usize, bool)> {
    let mut star_count: usize = 0;
    while chars.get(*cursor) == Some(&'*') {
        star_count = star_count.saturating_add(1);
        *cursor = cursor.checked_add(1)?;
    }

    if star_count == 1 {
        let exit = push_state(states, State::Jump { target: 0 })?;
        let split = push_state(
            states,
            State::Split {
                first: 0,
                second: exit,
            },
        )?;
        let step = push_state(states, State::AnyNonSlash { next: split })?;
        if let Some(slot) = states.get_mut(split) {
            *slot = State::Split {
                first: step,
                second: exit,
            };
        }
        return Some((split, exit, false));
    }

    // `**/` at a path segment boundary (start of pattern/alternative or immediately after `/`)
    // matches zero or more complete directory segments (e.g., `**/*.rs` matches `lib.rs` and
    // `a/b/lib.rs`, and `a/**/b` matches `a/b` and `a/x/y/b`).
    if at_segment_boundary && chars.get(*cursor) == Some(&'/') {
        *cursor = cursor.checked_add(1)?;
        let exit = push_state(states, State::Jump { target: 0 })?;
        let slash_after = push_state(
            states,
            State::Char {
                expected: '/',
                next: exit,
            },
        )?;
        let any_split = push_state(
            states,
            State::Split {
                first: 0,
                second: slash_after,
            },
        )?;
        let any_step = push_state(states, State::AnyChar { next: any_split })?;
        if let Some(slot) = states.get_mut(any_split) {
            *slot = State::Split {
                first: any_step,
                second: slash_after,
            };
        }
        // Require at least one non-slash char when taking the non-empty directory branch so
        // `a/**/b` does not accidentally match `a//b`.
        let first_char = push_state(states, State::AnyNonSlash { next: any_split })?;
        let entry = push_state(
            states,
            State::Split {
                first: exit,
                second: first_char,
            },
        )?;
        return Some((entry, exit, true));
    }

    let exit = push_state(states, State::Jump { target: 0 })?;
    let split = push_state(
        states,
        State::Split {
            first: 0,
            second: exit,
        },
    )?;
    let step = push_state(states, State::AnyChar { next: split })?;
    if let Some(slot) = states.get_mut(split) {
        *slot = State::Split {
            first: step,
            second: exit,
        };
    }
    Some((split, exit, false))
}

fn parse_class(
    chars: &[char],
    cursor: &mut usize,
    states: &mut Vec<State>,
) -> Option<(usize, usize)> {
    // Consume '['.
    *cursor = cursor.checked_add(1)?;
    let negated = match chars.get(*cursor) {
        Some('!' | '^') => {
            *cursor = cursor.checked_add(1)?;
            true
        }
        _ => false,
    };

    let mut ranges = Vec::new();
    let mut first = true;
    loop {
        let ch = *chars.get(*cursor)?;
        if ch == ']' && !first {
            *cursor = cursor.checked_add(1)?;
            break;
        }
        first = false;
        let low = if ch == '\\' {
            *cursor = cursor.checked_add(1)?;
            let escaped = *chars.get(*cursor)?;
            *cursor = cursor.checked_add(1)?;
            escaped
        } else {
            *cursor = cursor.checked_add(1)?;
            ch
        };

        // Check for range `low-high` (not when `-` is immediately before closing `]`).
        let is_range = chars.get(*cursor) == Some(&'-')
            && chars
                .get(cursor.checked_add(1)?)
                .is_some_and(|next_ch| *next_ch != ']');
        if is_range {
            *cursor = cursor.checked_add(1)?;
            let high_raw = *chars.get(*cursor)?;
            let high = if high_raw == '\\' {
                *cursor = cursor.checked_add(1)?;
                let escaped = *chars.get(*cursor)?;
                *cursor = cursor.checked_add(1)?;
                escaped
            } else {
                *cursor = cursor.checked_add(1)?;
                high_raw
            };
            if low > high {
                return None;
            }
            ranges.push((low, high));
        } else {
            ranges.push((low, low));
        }
    }

    if ranges.is_empty() {
        return None;
    }
    let exit = push_state(states, State::Jump { target: 0 })?;
    let entry = push_state(
        states,
        State::Class {
            negated,
            ranges,
            next: exit,
        },
    )?;
    Some((entry, exit))
}

fn parse_brace(
    chars: &[char],
    cursor: &mut usize,
    brace_depth: usize,
    states: &mut Vec<State>,
) -> Option<(usize, usize)> {
    if brace_depth >= MAX_BRACE_DEPTH {
        return None;
    }
    let next_depth = brace_depth.checked_add(1)?;
    // Consume '{'.
    *cursor = cursor.checked_add(1)?;

    let mut alternatives = Vec::new();
    loop {
        let alt = parse_sequence(chars, cursor, true, next_depth, states)?;
        alternatives.push(alt);
        match chars.get(*cursor) {
            Some(',') => {
                *cursor = cursor.checked_add(1)?;
            }
            Some('}') => {
                *cursor = cursor.checked_add(1)?;
                break;
            }
            _ => return None,
        }
    }

    let exit = push_state(states, State::Jump { target: 0 })?;
    let mut entry: Option<usize> = None;
    for (alt_entry, alt_exit) in alternatives {
        patch_jump(states, alt_exit, exit)?;
        entry = match entry {
            None => Some(alt_entry),
            Some(prev_entry) => Some(push_state(
                states,
                State::Split {
                    first: prev_entry,
                    second: alt_entry,
                },
            )?),
        };
    }

    Some((entry?, exit))
}
