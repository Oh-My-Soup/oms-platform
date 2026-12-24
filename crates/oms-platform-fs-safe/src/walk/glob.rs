//! Pure-Rust linear-time glob matcher using Thompson NFA simulation.
//!
//! Supports `*`, `**` (including `**/` and `/**/`), `?`, character classes (`[abc]`, `[a-z]`,
//! `[!abc]`, `[^abc]`), brace alternation (`{a,b,c}` with bounded nesting), backslash escapes,
//! and leading `!` negation.
//!
//! Matching executes in strict `O(M * N)` worst-case time and `O(M)` memory without backtracking,
//! preventing `ReDoS` and exponential wildcard blowups (`CS-37`).

use crate::path::MAX_PATH_BYTES;

/// Maximum UTF-8 byte length accepted for a glob pattern.
pub(crate) const MAX_GLOB_PATTERN_BYTES: usize = 4096;

/// Maximum brace nesting depth `{a,{b,c}}` allowed in a glob pattern.
const MAX_BRACE_DEPTH: usize = 16;

/// Maximum number of NFA states permitted for a compiled glob pattern.
const MAX_NFA_STATES: usize = 8192;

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

/// Compiled rule for exclude lists and `.gitignore` matching.
#[derive(Debug, Clone)]
pub(crate) struct ExcludeRule {
    pub(crate) negated: bool,
    pub(crate) dir_only: bool,
    pub(crate) match_basename_only: bool,
    nfa: GlobNfa,
}

impl ExcludeRule {
    /// Parses an exclude or `.gitignore` rule, optionally scoped beneath `base_prefix`
    /// (`""` for workspace root, `"sub/dir"` for a nested `.gitignore`).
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

        let effective_pattern = match base_prefix {
            Some(prefix) if !prefix.is_empty() => {
                if match_basename_only {
                    // Basename rule inside a subdirectory applies only to descendants of `prefix`.
                    format!("{prefix}/**/{core_pattern}")
                } else {
                    format!("{prefix}/{core_pattern}")
                }
            }
            _ => core_pattern.to_owned(),
        };

        let effective_basename_only = match_basename_only && base_prefix.is_none_or(str::is_empty);
        let nfa = GlobNfa::compile(&effective_pattern)?;
        Some(Self {
            negated,
            dir_only,
            match_basename_only: effective_basename_only,
            nfa,
        })
    }

    /// Returns `true` if this rule's positive pattern matches `(rel_path, basename, is_dir)`.
    pub(crate) fn matches(&self, rel_path: &str, basename: &str, is_dir: bool) -> bool {
        if self.dir_only && !is_dir {
            return false;
        }
        if rel_path.len() > MAX_PATH_BYTES {
            return false;
        }
        if self.match_basename_only {
            self.nfa.is_match(basename)
        } else {
            self.nfa.is_match(rel_path)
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
        Some(Self { start, states })
    }

    fn is_match(&self, text: &str) -> bool {
        let num_states = self.states.len();
        let mut visited = vec![0_u32; num_states];
        let mut generation: u32 = 1;
        let mut current = Vec::new();
        let mut next = Vec::new();
        let mut work_stack = Vec::new();

        add_epsilon_closure(
            &self.states,
            self.start,
            &mut current,
            &mut visited,
            generation,
            &mut work_stack,
        );

        for ch in text.chars() {
            if current.is_empty() {
                return false;
            }
            generation = generation.wrapping_add(1);
            if generation == 0 {
                visited.fill(0);
                generation = 1;
            }
            next.clear();

            for &state_id in &current {
                let target = match self.states.get(state_id) {
                    Some(State::Char { expected, next }) if *expected == ch => Some(*next),
                    Some(State::AnyNonSlash { next }) if ch != '/' => Some(*next),
                    Some(State::AnyChar { next }) => Some(*next),
                    Some(State::Class {
                        negated,
                        ranges,
                        next,
                    }) if ch != '/' && class_matches(*negated, ranges, ch) => Some(*next),
                    _ => None,
                };
                if let Some(target_id) = target {
                    add_epsilon_closure(
                        &self.states,
                        target_id,
                        &mut next,
                        &mut visited,
                        generation,
                        &mut work_stack,
                    );
                }
            }
            std::mem::swap(&mut current, &mut next);
        }

        current
            .iter()
            .any(|&state_id| matches!(self.states.get(state_id), Some(State::Match)))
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
) {
    work_stack.clear();
    work_stack.push(start);

    while let Some(state_id) = work_stack.pop() {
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
