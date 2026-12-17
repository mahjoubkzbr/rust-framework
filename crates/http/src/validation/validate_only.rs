//! The fields a `Precognition-Validate-Only` header selects.

use std::collections::HashMap;

/// The longest `Precognition-Validate-Only` header Laravel reads. Inertia sends the names of the
/// fields a user has touched, so a real form stays far below it.
const MAX_BYTES: usize = 64 * 1024;

/// The most nodes a header's tree may have: one for each distinct path the header names, counting
/// the parents of each, as `items.*.price` names `items`, `items.*` and itself. This bounds the
/// tree's memory, which a header of short segments, such as `a.a.a` or `...`, could otherwise
/// make hundreds of times larger than the header.
const MAX_NODES: usize = 4_096;

/// The most segments that mix `*` with text, such as `a*b`, a header may list. Unlike a name or a
/// whole `*` segment, each of them is tried against every segment it could match.
const MAX_GLOBS: usize = 32;

/// The fields a `Precognition-Validate-Only` header selects, parsed once per request.
///
/// The header lists comma-separated dotted paths, where `*` matches one or more characters other
/// than `.`. The paths share a tree of segments, so checking a path costs about its length however
/// many paths the header lists, and the untrusted header is never compiled into an automaton.
///
/// A node holds no allocation of its own: the edges of every node share one map, so the tree's
/// memory grows with its node count, which [`MAX_NODES`] bounds.
pub(crate) struct ValidateOnly {
    /// The tree's nodes, with the root first.
    nodes: Vec<Node>,
    /// A number for each distinct segment without `*` that the header lists.
    segments: HashMap<Box<str>, u32>,
    /// The child a segment without `*` leads to, by its parent and the segment's number.
    named: HashMap<(u32, u32), u32>,
    /// The edges by segments that mix `*` with text, at most [`MAX_GLOBS`] of them.
    globs: Vec<GlobEdge>,
}

#[derive(Clone, Copy, Default)]
struct Node {
    /// Whether a listed path ends here.
    end: bool,
    /// Whether a listed path continues below this node.
    has_children: bool,
    /// The child reached by a `*` segment, which matches any segment that isn't empty.
    any: Option<u32>,
}

struct GlobEdge {
    parent: u32,
    glob: Glob,
    child: u32,
}

impl ValidateOnly {
    /// Parses a header's value, or returns `None` when it's longer than 64 KB, names more than
    /// 4,096 paths counting the parents of each, or has more than 32 segments that mix `*` with
    /// text.
    pub(crate) fn parse(value: &str) -> Option<Self> {
        if value.len() > MAX_BYTES {
            return None;
        }
        let mut only = Self {
            nodes: vec![Node::default()],
            segments: HashMap::new(),
            named: HashMap::new(),
            globs: Vec::new(),
        };
        for path in value.split(',') {
            let mut node = 0;
            for segment in path.split('.') {
                node = match only.child(node, segment) {
                    Some(child) => child,
                    None => only.add_child(node, segment)?,
                };
            }
            only.node_mut(node).end = true;
        }
        Some(only)
    }

    /// Whether the header lists `path`.
    pub(crate) fn matches(&self, path: &str) -> bool {
        self.reaches(path, |node| node.end)
    }

    /// Whether the header lists a path below `path`, as `items.*.name` is below `items` and
    /// `items.0`.
    pub(crate) fn selects_under(&self, path: &str) -> bool {
        self.reaches(path, |node| node.has_children)
    }

    fn node(&self, id: u32) -> &Node {
        &self.nodes[id as usize]
    }

    fn node_mut(&mut self, id: u32) -> &mut Node {
        &mut self.nodes[id as usize]
    }

    /// The child that `segment` itself already leads to from `node`, while parsing.
    fn child(&self, node: u32, segment: &str) -> Option<u32> {
        if segment == "*" {
            self.node(node).any
        } else if segment.contains('*') {
            self.globs
                .iter()
                .find(|edge| edge.parent == node && &*edge.glob.source == segment)
                .map(|edge| edge.child)
        } else {
            self.named_child(node, segment)
        }
    }

    /// The child a segment without `*` leads to from `node`.
    fn named_child(&self, node: u32, segment: &str) -> Option<u32> {
        let segment = *self.segments.get(segment)?;
        self.named.get(&(node, segment)).copied()
    }

    /// Adds a child that `segment` leads to from `parent`, or returns `None` when the header has
    /// reached a limit.
    fn add_child(&mut self, parent: u32, segment: &str) -> Option<u32> {
        if self.nodes.len() == MAX_NODES {
            return None;
        }
        // Every number here is below `MAX_NODES`, since each segment and edge comes with a node.
        let child = self.nodes.len() as u32;
        self.nodes.push(Node::default());
        if segment == "*" {
            self.node_mut(parent).any = Some(child);
        } else if segment.contains('*') {
            if self.globs.len() == MAX_GLOBS {
                return None;
            }
            self.globs.push(GlobEdge {
                parent,
                glob: Glob::new(segment),
                child,
            });
        } else {
            let number = match self.segments.get(segment) {
                Some(&number) => number,
                None => {
                    let number = self.segments.len() as u32;
                    self.segments.insert(segment.into(), number);
                    number
                }
            };
            self.named.insert((parent, number), child);
        }
        self.node_mut(parent).has_children = true;
        Some(child)
    }

    /// Whether `path` leads from the root to a node that `accept` accepts.
    ///
    /// The tree has one route to each node, so a search visits each node at most once. It keeps
    /// the routes it hasn't tried in a list rather than recursing, because a path's segment count
    /// comes from the request: an object key may hold any number of dots.
    fn reaches(&self, path: &str, accept: fn(&Node) -> bool) -> bool {
        let mut untried: Vec<(u32, &str)> = Vec::new();
        let (mut node, mut rest) = (0, path);
        loop {
            let (segment, after) = match rest.split_once('.') {
                Some((segment, after)) => (segment, Some(after)),
                None => (rest, None),
            };
            let current = self.node(node);
            let children = self
                .named_child(node, segment)
                .into_iter()
                .chain(current.any.filter(|_| !segment.is_empty()))
                .chain(
                    self.globs
                        .iter()
                        .filter(|edge| edge.parent == node && edge.glob.matches(segment))
                        .map(|edge| edge.child),
                );
            let mut next = None;
            for child in children {
                match after {
                    None if accept(self.node(child)) => return true,
                    None => {}
                    Some(after) if next.is_none() => next = Some((child, after)),
                    Some(after) => untried.push((child, after)),
                }
            }
            match next.or_else(|| untried.pop()) {
                Some((child, after)) => (node, rest) = (child, after),
                None => return false,
            }
        }
    }
}

/// A segment that mixes `*` with text, such as `a*b`, where each `*` takes at least one character
/// other than `.`.
struct Glob {
    /// The segment as the header lists it.
    source: Box<str>,
    /// The text before the first `*`, between each pair of them, and after the last.
    pieces: Box<[Box<str>]>,
    /// The fewest bytes a matching segment has: the pieces and one character for each `*`.
    min_len: usize,
}

impl Glob {
    fn new(segment: &str) -> Self {
        let pieces: Box<[Box<str>]> = segment.split('*').map(Into::into).collect();
        let min_len = pieces.iter().map(|piece| piece.len()).sum::<usize>() + pieces.len() - 1;
        Self {
            source: segment.into(),
            pieces,
            min_len,
        }
    }

    /// Whether `segment` matches.
    ///
    /// Placing each piece between two `*`s at its leftmost spot leaves the most room for the pieces
    /// after it, so one pass decides the match without backtracking, in time linear in the
    /// segment. A segment shorter than the pieces is rejected before any of them is searched for.
    fn matches(&self, segment: &str) -> bool {
        if segment.len() < self.min_len {
            return false;
        }
        let [first, middle @ .., last] = &*self.pieces else {
            return &*self.source == segment;
        };
        let Some(mut rest) = segment.strip_prefix(&**first) else {
            return false;
        };
        for piece in middle {
            let Some(after_star) = skip_char(rest) else {
                return false;
            };
            if piece.len() > after_star.len() {
                return false;
            }
            let Some(at) = after_star.find(&**piece) else {
                return false;
            };
            rest = &after_star[at + piece.len()..];
        }
        skip_char(rest).is_some_and(|rest| rest.ends_with(&**last))
    }
}

/// `text` after its first character, which a `*` takes, or `None` when `text` is empty.
fn skip_char(text: &str) -> Option<&str> {
    let mut chars = text.chars();
    chars.next()?;
    Some(chars.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn only(header: &str) -> ValidateOnly {
        ValidateOnly::parse(header).expect("the header parses")
    }

    #[test]
    fn matches_names_and_segment_wildcards() {
        let only = only("email,items.*.name,a*b,*.end,tags.**");
        assert!(only.matches("email"));
        assert!(!only.matches("email.extra"));
        assert!(only.matches("items.0.name"));
        assert!(only.matches("items.foo.name"));
        assert!(!only.matches("items..name"));
        assert!(!only.matches("items.0.1.name"));
        assert!(only.matches("axb"));
        assert!(only.matches("aééb"));
        assert!(!only.matches("ab"));
        assert!(only.matches("first.end"));
        assert!(!only.matches(".end"));
        assert!(only.matches("tags.ab"));
        assert!(!only.matches("tags.a"));
        assert!(!only.matches("items"));
        assert!(!only.matches("other"));
    }

    #[test]
    fn matches_every_path_that_shares_a_prefix() {
        let only = only("items.*.name,items.0.price,items.*");
        assert!(only.matches("items.0.price"));
        assert!(only.matches("items.0.name"));
        assert!(only.matches("items.7"));
        assert!(!only.matches("items.7.price"));
    }

    #[test]
    fn matches_a_segment_with_several_wildcards_by_its_leftmost_pieces() {
        let only = only("a*b*c,x*y*,*z");
        assert!(only.matches("aXbYc"));
        assert!(only.matches("abbbbc"));
        assert!(only.matches("aXbbc"));
        assert!(!only.matches("abc"));
        assert!(!only.matches("aXbc"));
        assert!(only.matches("xAyB"));
        assert!(!only.matches("xAy"));
        assert!(only.matches("éz"));
        assert!(!only.matches("z"));
    }

    #[test]
    fn an_empty_entry_matches_only_an_empty_path() {
        let only = only("name,,");
        assert!(only.matches(""));
        assert!(only.matches("name"));
        assert!(!only.matches("other"));
    }

    #[test]
    fn selects_paths_below_a_listed_prefix() {
        let only = only("name,items.*.name,meta.*,a*.b");
        assert!(only.selects_under("items"));
        assert!(only.selects_under("items.4"));
        assert!(!only.selects_under("items.4.name"));
        assert!(only.selects_under("meta"));
        assert!(!only.selects_under("meta.key"));
        assert!(only.selects_under("ab"));
        assert!(!only.selects_under("name"));
        assert!(!only.selects_under("tags"));
        assert!(!only.selects_under("tags.0"));
    }

    #[test]
    fn checks_a_path_in_one_route_however_many_paths_share_its_wildcard() {
        let header = (0..2_000)
            .map(|i| format!("items.*.field_{i}"))
            .collect::<Vec<_>>()
            .join(",");
        let only = only(&header);
        // The root, `items`, its `*`, and one node per field name.
        assert_eq!(only.nodes.len(), 2_003);
        assert!(only.matches("items.9.field_1999"));
        assert!(!only.matches("items.9.field_2000"));
        assert!(only.selects_under("items.9"));
    }

    #[test]
    fn merges_repeated_paths() {
        let only = only(&vec!["a"; 4_000].join(","));
        assert_eq!(only.nodes.len(), 2);
        assert!(only.matches("a"));
    }

    #[test]
    fn follows_a_path_with_more_segments_than_a_stack_could_recurse_through() {
        let header = vec!["a"; MAX_NODES - 1].join(".");
        let only = only(&header);
        assert!(only.matches(&header));
        assert!(!only.matches(&vec!["a"; 30_000].join(".")));
        assert!(only.selects_under(&vec!["a"; MAX_NODES - 2].join(".")));
        assert!(!only.selects_under(&header));
    }

    #[test]
    fn matches_a_long_segment_without_backtracking() {
        let glob = format!("{}b", "*a".repeat(1_000));
        let only = only(&glob);
        let segment = "a".repeat(30_000);
        assert!(!only.matches(&segment));
        assert!(only.matches(&format!("{segment}b")));
        assert!(!only.matches(&format!("{segment}xb")));
    }

    #[test]
    fn refuses_headers_that_are_too_long_or_name_too_many_paths_or_mixed_wildcards() {
        assert!(ValidateOnly::parse(&"a".repeat(MAX_BYTES)).is_some());
        assert!(ValidateOnly::parse(&"a".repeat(MAX_BYTES + 1)).is_none());

        // With the root, a path of `MAX_NODES - 1` segments fills the tree.
        assert!(ValidateOnly::parse(&vec!["a"; MAX_NODES - 1].join(".")).is_some());
        assert!(ValidateOnly::parse(&vec!["a"; MAX_NODES].join(".")).is_none());
        assert!(ValidateOnly::parse(&".".repeat(MAX_BYTES)).is_none());
        let names = |count: usize| (0..count).map(|i| format!("f{i}")).collect::<Vec<_>>().join(",");
        assert!(ValidateOnly::parse(&names(MAX_NODES - 1)).is_some());
        assert!(ValidateOnly::parse(&names(MAX_NODES)).is_none());

        let globs = |count: usize| (0..count).map(|i| format!("f{i}*")).collect::<Vec<_>>().join(",");
        assert!(ValidateOnly::parse(&globs(MAX_GLOBS)).is_some());
        assert!(ValidateOnly::parse(&globs(MAX_GLOBS + 1)).is_none());
        // A repeated segment counts once, and whole `*` segments don't count.
        assert!(ValidateOnly::parse(&vec!["f*"; 1_000].join(",")).is_some());
        assert!(ValidateOnly::parse(&(0..1_000).map(|i| format!("{i}.*")).collect::<Vec<_>>().join(",")).is_some());
    }
}
