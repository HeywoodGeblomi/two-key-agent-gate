//! Provenance graph for memory writes, and a reversible forward taint walk.
//!
//! MemSurgeon (arXiv:2612.13381) shows that a poisoned memory entry is held
//! up by the copies, fragments, and derived entries around it. Checking the
//! one entry that fired misses the rest of the group. This module records
//! the edges a harness can name, then walks forward from a flagged id and
//! marks what was derived from it.
//!
//! The graph is a DAG keyed by stable store ids. The harness passes the same
//! string as `span_id` on the span and as `store_id` on the write. A write
//! with no store id gets the log-only `unassigned.<index>.<sha256 prefix>`
//! from [`crate::taint::unassigned_entry_id`]. That fallback matches a
//! decision log only when the index and the text are the same ones the gate
//! used. It is not a memory-store key.
//!
//! Each write records two edge lists, a write-batch id, and a source tag.
//! `parents` are the ids the writer claimed. `context_parents` are the other
//! stored and source ids that were in the call, attached by the harness in
//! context order. An id already claimed, and the write's own id, are not
//! repeated there. The walk follows both lists. It marks derived entries,
//! copies, fragments, summaries, and cached tool outputs. It does not mark
//! a source it reaches as a child, and it does not walk through that source,
//! trusted or not. It does not climb to parents, so siblings and ancestors
//! stay unmarked.
//!
//! A marked node is `direct` when a traced root reaches it on `parents`
//! edges alone. It is `context` when every path from those roots crosses at
//! least one `context_parents` edge. A node reached both ways is `direct`.
//! Clearing a root, or clearing every mark, drops both tiers. Marks stay an
//! overlay: nothing is deleted.
//!
//! A write with `kind: source` is rejected unless `trusted` is true when
//! `parents` or `context_parents` is non-empty. The node is not recorded.
//! Leaving `parents` blank does not launder a source whose call had read
//! memory: those ids sit in `context_parents`, and record and replay both
//! apply the check to the union. A trusted source child is still not marked
//! and is still not a bridge to its children. `trusted` absent or false is
//! the default. The stored op includes `"trusted": true` only when the flag
//! is set, and it omits `context_parents` when that list is empty, so a
//! line written before the field existed stays byte-identical.
//!
//! [`ProvenanceGraph::record_from_call`] keeps the writer's `parents` and
//! fills `context_parents` from [`crate::taint::contributing_entries`].
//! User, system, and system-id spans are not entries and are not attached.
//! The graph stores the ids and `text_sha256`. It does not store span text,
//! and it does not compare texts.
//!
//! Marks are an overlay. Clearing a root removes the marks that root caused
//! and leaves every node in place. Nothing is deleted. The decision log is
//! not rewritten: flagging is a query over `contributing_entries`. Gate
//! outcomes are not an input and are not an output.
//!
//! Out of scope, on purpose: quarantine, blocking retrieval, killing a
//! session, rolling memory back, and broadcasting a mark to another agent.
//! The sibling repository dcl-agent-memory-gate is not involved.

use crate::crypto::{ct_eq, hex, hmac_sha256, sha256};
use crate::json::{self, Value};
use crate::log::{self, GENESIS};
use crate::policy::valid_name;
use crate::taint::{self, Span, UNKNOWN_SPAN_ORIGIN};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::Write;

/// What a memory write is. The forward walk marks every kind except [`Source`].
///
/// A copy and a fragment are derived store rows. MemSurgeon treats them as
/// part of the group that holds an attack up, so they are marked with
/// summaries, other derived entries, and cached tool outputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteKind {
    Copy,
    Fragment,
    Derived,
    Summary,
    CachedToolOutput,
    /// An input outside the store: a page, a tool result, a document.
    /// Recorded so a write can name it as a parent. A child source is not
    /// marked and is not a bridge to its own children. A source with a
    /// non-empty `parents` or `context_parents` list is rejected unless the
    /// write sets [`WriteRequest::trusted`].
    Source,
}

/// How a marked node was reached from a traced root.
///
/// `direct`: some root reaches it using only `parents` edges.
/// `context`: it is marked, and every path from the traced roots crosses
/// at least one `context_parents` edge. A node with both kinds of path is
/// `direct`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaintTier {
    Direct,
    Context,
}

impl TaintTier {
    pub fn as_str(self) -> &'static str {
        match self {
            TaintTier::Direct => "direct",
            TaintTier::Context => "context",
        }
    }

    pub fn parse(s: &str) -> Option<TaintTier> {
        match s {
            "direct" => Some(TaintTier::Direct),
            "context" => Some(TaintTier::Context),
            _ => None,
        }
    }
}

/// Prefix of the error from an untrusted source write whose `parents` or
/// `context_parents` list is non-empty. The node is not recorded.
pub const UNTRUSTED_SOURCE_WITH_PARENTS: &str = "untrusted_source_with_parents";

impl WriteKind {
    pub fn parse(s: &str) -> Option<WriteKind> {
        match s {
            "copy" => Some(WriteKind::Copy),
            "fragment" => Some(WriteKind::Fragment),
            "derived" => Some(WriteKind::Derived),
            "summary" => Some(WriteKind::Summary),
            "cached_tool_output" => Some(WriteKind::CachedToolOutput),
            "source" => Some(WriteKind::Source),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            WriteKind::Copy => "copy",
            WriteKind::Fragment => "fragment",
            WriteKind::Derived => "derived",
            WriteKind::Summary => "summary",
            WriteKind::CachedToolOutput => "cached_tool_output",
            WriteKind::Source => "source",
        }
    }

    /// Store rows the forward walk taints. A source is an input, not one of these.
    pub fn is_markable_descendant(self) -> bool {
        !matches!(self, WriteKind::Source)
    }
}

/// Kind for a tool result the harness is ingesting.
///
/// No stored or source entry was in the call: this is a root ingest, `source`,
/// and `trusted` stays false. Any stored or source entry was in the call:
/// `cached_tool_output`, so the walk marks it and continues through it. Those
/// ids are attached as `context_parents` when the writer did not claim them.
/// Tool outputs are never `trusted`. A trusted source is a walk barrier and
/// would drop derivations that only name this result.
pub fn tool_output_kind(spans: &[Span]) -> WriteKind {
    if taint::contributing_entries(spans).is_empty() {
        WriteKind::Source
    } else {
        WriteKind::CachedToolOutput
    }
}

/// One recorded memory write. The id is the store id, or an `unassigned.*` fallback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryNode {
    pub id: String,
    pub kind: WriteKind,
    /// Ids the writer claimed, in the writer's order.
    pub parents: Vec<String>,
    /// In-context stored and source ids the harness attached, in context
    /// order, with claimed ids and this write's own id removed. Empty on a
    /// write that did not read anything the writer had not already named.
    pub context_parents: Vec<String>,
    pub batch_id: String,
    pub source_tag: String,
    pub text_sha256: Option<String>,
    /// Explicit harness assertion. A source with `parents` or
    /// `context_parents` is stored only when this is true. Absent on the
    /// wire means false, and a false value is omitted from the stored op.
    pub trusted: bool,
}

/// A write the harness is recording. `store_id` is the path that joins this
/// graph to `contributing_entries`: the same string as the span's `span_id`.
#[derive(Debug, Clone)]
pub struct WriteRequest {
    pub store_id: Option<String>,
    /// Context index of the span, when the harness has no store id and wants
    /// the fallback to match the decision log. Omitted, the index is the
    /// number of nodes already in the graph, which does not match the log.
    pub unassigned_index: Option<usize>,
    /// Hashed into `text_sha256` and, when `store_id` is absent, into the
    /// fallback id. The text itself is not stored.
    pub text: Option<String>,
    pub kind: WriteKind,
    pub parents: Vec<String>,
    pub batch_id: String,
    pub source_tag: String,
    /// When true, a `source` write may name parents or receive
    /// `context_parents`. Absent on the wire is false. Other kinds ignore
    /// it. A trusted source child is still a walk barrier. Tool-output
    /// ingest never sets this.
    pub trusted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GraphOp {
    Write(MemoryNode),
    Mark { id: String, root: String, tier: TaintTier },
    ClearRoot { root: String },
    ClearAll,
}

/// One node the walk marked. `flagged` is the alarm root, depth 0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalkNode {
    pub id: String,
    pub depth: u32,
    pub kind: Option<WriteKind>,
    pub batch_id: Option<String>,
    pub source_tag: Option<String>,
    pub flagged: bool,
    /// `direct` when a traced root reaches this id on `parents` edges only.
    /// `context` when the id is marked and every such path crosses a
    /// `context_parents` edge.
    pub tier: TaintTier,
}

/// Result of one forward walk. Marks have already been applied to the graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Walk {
    pub marked: Vec<WalkNode>,
    /// Source nodes that are children of a marked node. They are not marked,
    /// and their children are not reached through them.
    pub skipped_sources: Vec<String>,
    /// `(id, root, tier)` triples this call added or retiered. A pair already
    /// stored at the same tier is omitted, so appending the ops twice does
    /// not change the folded marks.
    pub new_marks: Vec<(String, String, TaintTier)>,
}

/// A decision-log line whose `contributing_entries` hit the tainted set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlaggedDecision {
    /// 1-based line number in the log file.
    pub line: u64,
    pub hash: String,
    pub request_id: Option<String>,
    pub tool: Option<String>,
    pub decision: Option<String>,
    /// Tainted ids that appear in this line's `contributing_entries`, sorted.
    pub tainted_ids: Vec<String>,
    /// Tier of each id in [`Self::tainted_ids`], same order.
    pub tiers: Vec<TaintTier>,
}

/// An untrusted span ref that was not listed under `stored` or `source`.
/// The walk cannot start from it: the span had no `entry_role`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UntracedSpan {
    pub line: u64,
    pub span_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlagReport {
    pub flagged: Vec<FlaggedDecision>,
    /// Decision lines with no `contributing_entries` key. An allow omits
    /// the key and is counted here, not flagged. A confirm, hold, or refuse
    /// has the key, including when no named question fired.
    pub decisions_without_contributing_entries: u64,
    pub untrusted_spans_without_entry_role: Vec<UntracedSpan>,
    pub mac_checked: bool,
}

#[derive(Debug, Clone)]
pub struct ProvenanceGraph {
    nodes: BTreeMap<String, MemoryNode>,
    /// Node id → root → tier of that root's forward walk. Empty means clean.
    /// `clear_root` and `clear_all` drop both tiers. A node is `direct` when
    /// any stored root reached it that way.
    marks: BTreeMap<String, BTreeMap<String, TaintTier>>,
}

impl ProvenanceGraph {
    pub fn new() -> ProvenanceGraph {
        ProvenanceGraph {
            nodes: BTreeMap::new(),
            marks: BTreeMap::new(),
        }
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn get(&self, id: &str) -> Option<&MemoryNode> {
        self.nodes.get(id)
    }

    pub fn tainted_ids(&self) -> BTreeSet<String> {
        self.marks.keys().cloned().collect()
    }

    /// Tier of each tainted id. `direct` when any marking root reached it on
    /// `parents` edges only. Otherwise `context`.
    pub fn tainted_tiers(&self) -> BTreeMap<String, TaintTier> {
        self.marks
            .iter()
            .map(|(id, roots)| {
                let tier = if roots.values().any(|tier| *tier == TaintTier::Direct) {
                    TaintTier::Direct
                } else {
                    TaintTier::Context
                };
                (id.clone(), tier)
            })
            .collect()
    }

    pub fn mark_roots(&self, id: &str) -> BTreeSet<String> {
        self.marks
            .get(id)
            .map(|roots| roots.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// Record one write exactly as `req` states it. `context_parents` is
    /// empty: this path does not look at a call. Fails closed on a bad id,
    /// a duplicate, a cycle, or an untrusted source that names parents.
    /// Returns the id that was stored.
    ///
    /// The harness uses [`Self::record_from_call`], which fills
    /// `context_parents` from the call and then uses the same checks.
    /// Replaying a graph file applies the stored op as written, including
    /// `context_parents`, and does not attach context a second time.
    pub fn record(&mut self, req: WriteRequest) -> Result<String, String> {
        self.record_lists(req, Vec::new())
    }

    /// Record a write from one model call.
    ///
    /// `parents` stays the writer's list. `context_parents` is every stored
    /// and source id in `spans` that the writer did not already name, in
    /// context order. Those ids are [`crate::taint::contributing_entries`]:
    /// the same strings `contributing_entries` logs under `stored` and
    /// `source`. A span with no `entry_role` is not attached. The write's
    /// own id is not an edge to itself. Span text is not stored and is not
    /// compared.
    ///
    /// The source rule runs after this attachment, on the union. A
    /// `kind: source` write that claimed no parents is rejected with
    /// [`UNTRUSTED_SOURCE_WITH_PARENTS`] when the call had read any stored or
    /// source entry, unless `trusted` is true. The node is not recorded. A
    /// trusted source is stored with those ids in `context_parents` and is
    /// still a walk barrier: it is not marked, and it is not a bridge to
    /// its children.
    pub fn record_from_call(
        &mut self,
        req: WriteRequest,
        spans: &[Span],
    ) -> Result<String, String> {
        let id = node_id(&self.nodes, &req)?;
        let context_ids: Vec<String> = taint::contributing_entries(spans)
            .into_iter()
            .map(|entry| entry.id)
            .collect();
        let context_parents = context_parent_ids(&req.parents, &context_ids, &id);
        self.record_lists(req, context_parents)
    }

    fn record_lists(
        &mut self,
        req: WriteRequest,
        context_parents: Vec<String>,
    ) -> Result<String, String> {
        let id = node_id(&self.nodes, &req)?;
        let text_sha256 = req.text.as_ref().map(|t| hex(&sha256(t.as_bytes())));
        let node = MemoryNode {
            id,
            kind: req.kind,
            parents: req.parents,
            context_parents,
            batch_id: req.batch_id,
            source_tag: req.source_tag,
            text_sha256,
            trusted: req.trusted,
        };
        let id = node.id.clone();
        self.insert_node(node)?;
        Ok(id)
    }

    fn insert_node(&mut self, node: MemoryNode) -> Result<(), String> {
        check_store_id(&node.id, "store_id")?;
        check_store_id(&node.batch_id, "batch_id")?;
        check_store_id(&node.source_tag, "source_tag")?;
        if let Some(hash) = &node.text_sha256 {
            if !is_sha256_hex(hash) {
                return Err(format!(
                    "write {}: text_sha256 is not a sha256 hex string",
                    json::quote(&node.id)
                ));
            }
        }
        check_edge_ids(&node.id, &node.parents, &node.context_parents)?;
        if node.kind == WriteKind::Source
            && !node.trusted
            && (!node.parents.is_empty() || !node.context_parents.is_empty())
        {
            return Err(untrusted_source_parents_error(&node.id));
        }
        if self.nodes.contains_key(&node.id) {
            return Err(format!(
                "write {}: store id already recorded",
                json::quote(&node.id)
            ));
        }
        if would_cycle(&self.nodes, &node.id, &node.parents, &node.context_parents) {
            return Err(format!(
                "write {}: parent edge would cycle the provenance graph",
                json::quote(&node.id)
            ));
        }
        self.nodes.insert(node.id.clone(), node);
        Ok(())
    }

    /// Mark `roots` and every markable descendant reached through `parents`
    /// or `context_parents`. Sources reached as children are listed on the
    /// walk and left clean, and their children are not reached through them.
    /// A trusted source is the same barrier. Nodes stay.
    ///
    /// The tier is `direct` when the id is in the parents-only reachable set
    /// of any traced root, including the root itself. Otherwise it is
    /// `context`. Depth is the first time the union of the two edge lists
    /// reaches the id, children sorted by id.
    pub fn trace(&mut self, roots: &[String]) -> Result<Walk, String> {
        if roots.is_empty() {
            return Err("trace needs at least one flagged entry".into());
        }
        let mut seen_roots = BTreeSet::new();
        for root in roots {
            check_store_id(root, "root")?;
            if !seen_roots.insert(root.clone()) {
                return Err(format!("trace root {} is repeated", json::quote(root)));
            }
        }
        let (direct_children, context_children) = child_indexes(&self.nodes);
        let mut direct_by_root: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut direct_ids = BTreeSet::new();
        for root in roots {
            let reached = reachable_through_parents(&self.nodes, &direct_children, root);
            direct_ids.extend(reached.iter().cloned());
            direct_by_root.insert(root.clone(), reached);
        }
        let mut marked = Vec::new();
        let mut listed = BTreeSet::new();
        let mut skipped = BTreeSet::new();
        let mut new_marks = Vec::new();

        for root in roots {
            let mut queue = VecDeque::new();
            queue.push_back((root.clone(), 0u32));
            let mut local = BTreeSet::new();
            while let Some((id, depth)) = queue.pop_front() {
                if !local.insert(id.clone()) {
                    continue;
                }
                let tier = if direct_by_root
                    .get(root)
                    .map(|set| set.contains(&id))
                    .unwrap_or(false)
                {
                    TaintTier::Direct
                } else {
                    TaintTier::Context
                };
                let roots_here = self.marks.entry(id.clone()).or_default();
                match roots_here.get(root).copied() {
                    Some(existing) if existing == tier => {}
                    _ => {
                        roots_here.insert(root.clone(), tier);
                        new_marks.push((id.clone(), root.clone(), tier));
                    }
                }
                if listed.insert(id.clone()) {
                    let node = self.nodes.get(&id);
                    let listed_tier = if direct_ids.contains(&id) {
                        TaintTier::Direct
                    } else {
                        TaintTier::Context
                    };
                    marked.push(WalkNode {
                        id: id.clone(),
                        depth,
                        kind: node.map(|n| n.kind),
                        batch_id: node.map(|n| n.batch_id.clone()),
                        source_tag: node.map(|n| n.source_tag.clone()),
                        flagged: depth == 0,
                        tier: listed_tier,
                    });
                }
                let is_flagged_root = depth == 0 && &id == root;
                if !is_flagged_root {
                    if let Some(node) = self.nodes.get(&id) {
                        if !node.kind.is_markable_descendant() {
                            continue;
                        }
                    }
                }
                for kid in union_children(&direct_children, &context_children, &id) {
                    let Some(node) = self.nodes.get(&kid) else {
                        continue;
                    };
                    if !node.kind.is_markable_descendant() {
                        skipped.insert(kid.clone());
                        continue;
                    }
                    queue.push_back((kid, depth.saturating_add(1)));
                }
            }
        }
        let skipped_sources = skipped.into_iter().collect();
        Ok(Walk {
            marked,
            skipped_sources,
            new_marks,
        })
    }

    /// Drop marks caused by `root`. Nodes are not removed. A root that
    /// marked nothing is a successful no-op: clearing is reversible and
    /// repeating it is safe.
    pub fn clear_root(&mut self, root: &str) -> Result<(), String> {
        check_store_id(root, "root")?;
        self.marks.retain(|_, roots| {
            roots.remove(root);
            !roots.is_empty()
        });
        Ok(())
    }

    /// Drop every mark. Every write stays.
    pub fn clear_all(&mut self) {
        self.marks.clear();
    }

    pub fn apply(&mut self, op: GraphOp) -> Result<(), String> {
        match op {
            GraphOp::Write(node) => self.insert_node(node),
            GraphOp::Mark { id, root, tier } => {
                check_store_id(&id, "mark id")?;
                check_store_id(&root, "mark root")?;
                self.marks.entry(id).or_default().insert(root, tier);
                Ok(())
            }
            GraphOp::ClearRoot { root } => self.clear_root(&root),
            GraphOp::ClearAll => {
                self.clear_all();
                Ok(())
            }
        }
    }

    pub fn load(text: &str) -> Result<ProvenanceGraph, String> {
        let mut graph = ProvenanceGraph::new();
        for (i, line) in text.lines().enumerate() {
            if line.trim().is_empty() {
                return Err(format!("provenance line {}: empty line", i + 1));
            }
            let value = json::parse(line).map_err(|e| format!("provenance line {}: {e}", i + 1))?;
            let op = graph_op_from_value(&value)
                .map_err(|e| format!("provenance line {}: {e}", i + 1))?;
            graph
                .apply(op)
                .map_err(|e| format!("provenance line {}: {e}", i + 1))?;
        }
        Ok(graph)
    }
}

impl Default for ProvenanceGraph {
    fn default() -> Self {
        Self::new()
    }
}

pub fn load_path(path: &str) -> Result<ProvenanceGraph, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => ProvenanceGraph::load(&text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(ProvenanceGraph::new()),
        Err(e) => Err(format!("open provenance graph: {e}")),
    }
}

pub fn append_ops(path: &str, ops: &[GraphOp]) -> Result<(), String> {
    if ops.is_empty() {
        return Ok(());
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("open provenance graph: {e}"))?;
    write_ops(&mut file, ops)?;
    file.flush()
        .map_err(|e| format!("flush provenance graph: {e}"))?;
    Ok(())
}

fn write_ops(file: &mut File, ops: &[GraphOp]) -> Result<(), String> {
    for op in ops {
        let line = graph_op_to_value(op).to_canonical();
        writeln!(file, "{line}").map_err(|e| format!("write provenance graph: {e}"))?;
    }
    Ok(())
}

fn child_indexes(
    nodes: &BTreeMap<String, MemoryNode>,
) -> (
    BTreeMap<String, Vec<String>>,
    BTreeMap<String, Vec<String>>,
) {
    let mut direct: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut context: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for node in nodes.values() {
        for parent in &node.parents {
            direct
                .entry(parent.clone())
                .or_default()
                .push(node.id.clone());
        }
        for parent in &node.context_parents {
            context
                .entry(parent.clone())
                .or_default()
                .push(node.id.clone());
        }
    }
    for kids in direct.values_mut().chain(context.values_mut()) {
        kids.sort();
        kids.dedup();
    }
    (direct, context)
}

fn union_children(
    direct: &BTreeMap<String, Vec<String>>,
    context: &BTreeMap<String, Vec<String>>,
    id: &str,
) -> Vec<String> {
    let mut kids = Vec::new();
    if let Some(direct_kids) = direct.get(id) {
        kids.extend(direct_kids.iter().cloned());
    }
    if let Some(context_kids) = context.get(id) {
        kids.extend(context_kids.iter().cloned());
    }
    kids.sort();
    kids.dedup();
    kids
}

/// Ids reachable from `root` on `parents` edges only. The root is included.
/// A source child is not entered and is not a bridge, same as the union walk.
fn reachable_through_parents(
    nodes: &BTreeMap<String, MemoryNode>,
    children: &BTreeMap<String, Vec<String>>,
    root: &str,
) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    let mut queue = VecDeque::new();
    queue.push_back(root.to_string());
    while let Some(id) = queue.pop_front() {
        if !seen.insert(id.clone()) {
            continue;
        }
        if id != root {
            if let Some(node) = nodes.get(&id) {
                if !node.kind.is_markable_descendant() {
                    continue;
                }
            }
        }
        let Some(kids) = children.get(&id) else {
            continue;
        };
        for kid in kids {
            let Some(node) = nodes.get(kid) else {
                continue;
            };
            if !node.kind.is_markable_descendant() {
                continue;
            }
            queue.push_back(kid.clone());
        }
    }
    seen
}

fn would_cycle(
    nodes: &BTreeMap<String, MemoryNode>,
    id: &str,
    parents: &[String],
    context_parents: &[String],
) -> bool {
    if parents.iter().any(|parent| parent == id) || context_parents.iter().any(|parent| parent == id)
    {
        return true;
    }
    let mut stack = Vec::new();
    stack.extend(parents.iter().cloned());
    stack.extend(context_parents.iter().cloned());
    let mut seen = BTreeSet::new();
    while let Some(parent) = stack.pop() {
        if parent == id {
            return true;
        }
        if !seen.insert(parent.clone()) {
            continue;
        }
        if let Some(node) = nodes.get(&parent) {
            stack.extend(node.parents.iter().cloned());
            stack.extend(node.context_parents.iter().cloned());
        }
    }
    false
}

fn check_edge_ids(id: &str, parents: &[String], context_parents: &[String]) -> Result<(), String> {
    let mut seen = BTreeSet::new();
    for parent in parents {
        check_store_id(parent, "parent")?;
        if !seen.insert(parent.clone()) {
            return Err(format!(
                "write {}: duplicate parent {}",
                json::quote(id),
                json::quote(parent)
            ));
        }
    }
    for parent in context_parents {
        check_store_id(parent, "context_parent")?;
        if !seen.insert(parent.clone()) {
            return Err(format!(
                "write {}: duplicate context_parent {}",
                json::quote(id),
                json::quote(parent)
            ));
        }
    }
    Ok(())
}

fn node_id(nodes: &BTreeMap<String, MemoryNode>, req: &WriteRequest) -> Result<String, String> {
    if req.store_id.is_some() && req.unassigned_index.is_some() {
        return Err("unassigned_index is only used when store_id is omitted".into());
    }
    if let Some(id) = &req.store_id {
        check_store_id(id, "store_id")?;
        return Ok(id.clone());
    }
    let text = req.text.as_deref().ok_or(
        "a write with no store_id needs text, so the unassigned id can be tied to that text",
    )?;
    let index = req.unassigned_index.unwrap_or(nodes.len());
    let mut used: BTreeSet<String> = nodes.keys().cloned().collect();
    Ok(taint::unassigned_entry_id(index, text, &mut used))
}

/// Context ids the writer did not claim, in context order. Skips `self_id`
/// and any id already in `claimed`. Does not touch `claimed`, so a duplicate
/// the writer sent is still rejected by [`ProvenanceGraph::record`].
fn context_parent_ids(claimed: &[String], context_ids: &[String], self_id: &str) -> Vec<String> {
    let claimed_set: BTreeSet<&str> = claimed.iter().map(|id| id.as_str()).collect();
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for id in context_ids {
        if id == self_id || claimed_set.contains(id.as_str()) {
            continue;
        }
        if seen.insert(id.clone()) {
            out.push(id.clone());
        }
    }
    out
}

fn untrusted_source_parents_error(id: &str) -> String {
    format!(
        "{UNTRUSTED_SOURCE_WITH_PARENTS}: write {} has kind source and a non-empty parents or context_parents list; set trusted to true to record it",
        json::quote(id)
    )
}

fn check_store_id(id: &str, what: &str) -> Result<(), String> {
    if valid_name(id) && id != UNKNOWN_SPAN_ORIGIN {
        Ok(())
    } else {
        Err(format!(
            "{what} {} is not a valid store id",
            json::quote(id)
        ))
    }
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// A write line plus the call context the harness attached, if any.
/// Absent `context` is an empty read set: no extra parents.
#[derive(Debug, Clone)]
pub struct ParsedWrite {
    pub request: WriteRequest,
    pub context: Vec<Span>,
}

pub fn parse_write(v: &Value) -> Result<ParsedWrite, String> {
    let obj = v.as_object().ok_or("write must be an object")?;
    for (key, _) in obj {
        if !matches!(
            key.as_str(),
            "store_id"
                | "unassigned_index"
                | "text"
                | "kind"
                | "parents"
                | "batch_id"
                |             "source_tag"
                | "trusted"
                | "context"
                | "ingest"
        ) {
            return Err(format!("unknown write field {}", json::quote(key)));
        }
    }
    let store_id = match v.get("store_id") {
        None => None,
        Some(Value::String(id)) => Some(id.clone()),
        Some(_) => return Err("store_id must be a string".into()),
    };
    let unassigned_index = match v.get("unassigned_index") {
        None => None,
        Some(Value::Number(n)) if *n >= 0.0 && n.fract() == 0.0 && *n < 9.0e15 => Some(*n as usize),
        Some(_) => return Err("unassigned_index must be a non-negative integer".into()),
    };
    let text = match v.get("text") {
        None => None,
        Some(Value::String(text)) => Some(text.clone()),
        Some(_) => return Err("text must be a string".into()),
    };
    let ingest_tool_output = match v.get("ingest") {
        None => false,
        Some(Value::String(s)) if s == "tool_output" => true,
        Some(Value::String(s)) => {
            return Err(format!(
                "ingest {} is not tool_output",
                json::quote(s)
            ))
        }
        Some(_) => return Err("ingest must be a string".into()),
    };
    let kind = match v.get("kind") {
        None if ingest_tool_output => WriteKind::Source,
        Some(Value::String(k)) => WriteKind::parse(k).ok_or(
            "kind must be copy, fragment, derived, summary, cached_tool_output, or source",
        )?,
        None => {
            return Err(
                "kind must be copy, fragment, derived, summary, cached_tool_output, or source"
                    .into(),
            )
        }
        Some(_) => return Err("kind must be a string".into()),
    };
    let parents = string_array(v.get("parents").ok_or("parents is required")?, "parents")?;
    let batch_id = v
        .get("batch_id")
        .and_then(|b| b.as_str())
        .ok_or("batch_id must be a string")?
        .to_string();
    let source_tag = v
        .get("source_tag")
        .and_then(|b| b.as_str())
        .ok_or("source_tag must be a string")?
        .to_string();
    let mut trusted = optional_bool(v, "trusted")?;
    let context = match v.get("context") {
        None => Vec::new(),
        Some(Value::Array(items)) => crate::gate::parse_context_spans(items)?,
        Some(_) => return Err("context must be an array".into()),
    };
    // A tool result does not get to choose `source` or `trusted`. The harness
    // classifies it from the call, then parent attachment and the source rule
    // run on that kind. `trusted: true` on this ingest is ignored.
    let kind = if ingest_tool_output {
        trusted = false;
        tool_output_kind(&context)
    } else {
        kind
    };
    Ok(ParsedWrite {
        request: WriteRequest {
            store_id,
            unassigned_index,
            text,
            kind,
            parents,
            batch_id,
            source_tag,
            trusted,
        },
        context,
    })
}

pub fn write_request_from_value(v: &Value) -> Result<WriteRequest, String> {
    Ok(parse_write(v)?.request)
}

fn optional_bool(v: &Value, key: &str) -> Result<bool, String> {
    match v.get(key) {
        None => Ok(false),
        Some(Value::Bool(flag)) => Ok(*flag),
        Some(_) => Err(format!("{key} must be a boolean")),
    }
}

fn string_array(v: &Value, what: &str) -> Result<Vec<String>, String> {
    let array = v
        .as_array()
        .ok_or_else(|| format!("{what} must be an array"))?;
    let mut out = Vec::new();
    for item in array {
        let s = item
            .as_str()
            .ok_or_else(|| format!("{what} entries must be strings"))?;
        out.push(s.to_string());
    }
    Ok(out)
}

pub fn graph_op_to_value(op: &GraphOp) -> Value {
    match op {
        GraphOp::Write(node) => {
            let mut kv = vec![
                ("op".into(), Value::String("write".into())),
                ("id".into(), Value::String(node.id.clone())),
                ("kind".into(), Value::String(node.kind.as_str().into())),
                (
                    "parents".into(),
                    Value::Array(
                        node.parents
                            .iter()
                            .map(|p| Value::String(p.clone()))
                            .collect(),
                    ),
                ),
                ("batch_id".into(), Value::String(node.batch_id.clone())),
                ("source_tag".into(), Value::String(node.source_tag.clone())),
                (
                    "text_sha256".into(),
                    match &node.text_sha256 {
                        Some(hash) => Value::String(hash.clone()),
                        None => Value::Null,
                    },
                ),
            ];
            // Absent means false. Omitting the false value keeps the
            // canonical line of every write that does not set the flag.
            if node.trusted {
                kv.push(("trusted".into(), Value::Bool(true)));
            }
            // Empty means the harness attached nothing beyond `parents`.
            // Omitting it keeps a pre-existing write line byte-identical.
            if !node.context_parents.is_empty() {
                kv.push((
                    "context_parents".into(),
                    Value::Array(
                        node.context_parents
                            .iter()
                            .map(|p| Value::String(p.clone()))
                            .collect(),
                    ),
                ));
            }
            Value::Object(kv)
        }
        GraphOp::Mark { id, root, tier } => {
            let mut kv = vec![
                ("op".into(), Value::String("mark".into())),
                ("id".into(), Value::String(id.clone())),
                ("root".into(), Value::String(root.clone())),
            ];
            // Direct is the tier of a parents-only mark, and of every mark
            // stored before tiers existed. Omitting it keeps those lines.
            if *tier == TaintTier::Context {
                kv.push(("tier".into(), Value::String(tier.as_str().into())));
            }
            Value::Object(kv)
        }
        GraphOp::ClearRoot { root } => Value::Object(vec![
            ("op".into(), Value::String("clear_root".into())),
            ("root".into(), Value::String(root.clone())),
        ]),
        GraphOp::ClearAll => Value::Object(vec![("op".into(), Value::String("clear_all".into()))]),
    }
}

pub fn graph_op_from_value(v: &Value) -> Result<GraphOp, String> {
    let obj = v.as_object().ok_or("graph op must be an object")?;
    let op = v
        .get("op")
        .and_then(|o| o.as_str())
        .ok_or("graph op needs op")?;
    let allowed: &[&str] = match op {
        "write" => &[
            "op",
            "id",
            "kind",
            "parents",
            "context_parents",
            "batch_id",
            "source_tag",
            "text_sha256",
            "trusted",
        ],
        "mark" => &["op", "id", "root", "tier"],
        "clear_root" => &["op", "root"],
        "clear_all" => &["op"],
        other => return Err(format!("unknown graph op {}", json::quote(other))),
    };
    for (key, _) in obj {
        if !allowed.iter().any(|name| name == key) {
            return Err(format!("unknown field {} on {op}", json::quote(key)));
        }
    }
    match op {
        "write" => {
            let id = required_string(v, "id")?;
            let kind = v
                .get("kind")
                .and_then(|k| k.as_str())
                .and_then(WriteKind::parse)
                .ok_or(
                    "kind must be copy, fragment, derived, summary, cached_tool_output, or source",
                )?;
            let parents = string_array(v.get("parents").ok_or("parents is required")?, "parents")?;
            let context_parents = match v.get("context_parents") {
                None => Vec::new(),
                Some(value) => string_array(value, "context_parents")?,
            };
            let batch_id = required_string(v, "batch_id")?;
            let source_tag = required_string(v, "source_tag")?;
            let text_sha256 = match v.get("text_sha256") {
                None => return Err("text_sha256 is required".into()),
                Some(Value::Null) => None,
                Some(Value::String(hash)) => Some(hash.clone()),
                Some(_) => return Err("text_sha256 must be a string or null".into()),
            };
            let trusted = optional_bool(v, "trusted")?;
            Ok(GraphOp::Write(MemoryNode {
                id,
                kind,
                parents,
                context_parents,
                batch_id,
                source_tag,
                text_sha256,
                trusted,
            }))
        }
        "mark" => {
            let tier = match v.get("tier") {
                None => TaintTier::Direct,
                Some(Value::String(s)) => TaintTier::parse(s).ok_or_else(|| {
                    format!("tier {} is not direct or context", json::quote(s))
                })?,
                Some(_) => return Err("tier must be a string".into()),
            };
            Ok(GraphOp::Mark {
                id: required_string(v, "id")?,
                root: required_string(v, "root")?,
                tier,
            })
        }
        "clear_root" => Ok(GraphOp::ClearRoot {
            root: required_string(v, "root")?,
        }),
        "clear_all" => Ok(GraphOp::ClearAll),
        _ => unreachable!("op was checked above"),
    }
}

fn required_string(v: &Value, key: &str) -> Result<String, String> {
    v.get(key)
        .and_then(|x| x.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| format!("{key} must be a string"))
}

/// Read a decision log, check the hash chain, and name every decision whose
/// `contributing_entries` intersect `tainted`.
///
/// `tainted` maps each tainted id to the tier the walk stored. A flagged
/// decision repeats those ids and the same tiers, in the same order.
///
/// The log bytes are not modified. A broken chain is an error: this query
/// does not flag a log it cannot verify. `key` checks the MAC when it is
/// `Some`, the same way `verify-log` does. Without a key the MAC is not
/// checked.
///
/// A decision with no `contributing_entries` is counted and not flagged.
/// That is an allow. A confirm, hold, or refuse carries the key even when
/// no named question fired, and is flagged when a listed id is tainted.
/// An untrusted `span_refs` id that is absent from both arrays is reported
/// as untraced. The span had no `entry_role`, or its only id is the
/// `unknown` origin while the fallback id sits in the arrays under a
/// different string.
pub fn flag_decision_log(
    log_text: &str,
    tainted: &BTreeMap<String, TaintTier>,
    key: Option<&[u8]>,
) -> Result<FlagReport, String> {
    let mut prev = GENESIS.to_string();
    let mut flagged = Vec::new();
    let mut without = 0u64;
    let mut untraced = Vec::new();
    for (i, line) in log_text.lines().enumerate() {
        let line_no = (i + 1) as u64;
        if line.trim().is_empty() {
            return Err(format!("log line {line_no}: empty line"));
        }
        let value = json::parse(line).map_err(|e| format!("log line {line_no}: {e}"))?;
        let body = value
            .get("body")
            .ok_or_else(|| format!("log line {line_no}: missing body"))?;
        let p = value
            .get("prev")
            .and_then(|x| x.as_str())
            .ok_or_else(|| format!("log line {line_no}: missing prev"))?;
        let hash = value
            .get("hash")
            .and_then(|x| x.as_str())
            .ok_or_else(|| format!("log line {line_no}: missing hash"))?;
        if p != prev {
            return Err(format!(
                "log line {line_no}: prev does not link to previous entry"
            ));
        }
        if log::entry_hash(p, body) != hash {
            return Err(format!("log line {line_no}: hash mismatch (entry altered)"));
        }
        if let Some(k) = key {
            let mac = value
                .get("mac")
                .and_then(|x| x.as_str())
                .ok_or_else(|| format!("log line {line_no}: missing mac"))?;
            let expect = hex(&hmac_sha256(k, hash.as_bytes()));
            if !ct_eq(expect.as_bytes(), mac.as_bytes()) {
                return Err(format!(
                    "log line {line_no}: mac mismatch (wrong key or rewritten chain)"
                ));
            }
        }
        if body.get("kind").and_then(|k| k.as_str()) == Some("decision") {
            match body.get("contributing_entries") {
                None => without += 1,
                Some(entries) => {
                    let ids = contributing_ids(entries)
                        .map_err(|e| format!("log line {line_no}: {e}"))?;
                    let mut hit: Vec<(String, TaintTier)> = ids
                        .iter()
                        .filter_map(|id| tainted.get(id).map(|tier| (id.clone(), *tier)))
                        .collect();
                    hit.sort_by(|a, b| a.0.cmp(&b.0));
                    hit.dedup();
                    if !hit.is_empty() {
                        let mut tainted_ids = Vec::with_capacity(hit.len());
                        let mut tiers = Vec::with_capacity(hit.len());
                        for (id, tier) in hit {
                            tainted_ids.push(id);
                            tiers.push(tier);
                        }
                        flagged.push(FlaggedDecision {
                            line: line_no,
                            hash: hash.to_string(),
                            request_id: optional_string(body, "id"),
                            tool: optional_string(body, "tool"),
                            decision: optional_string(body, "decision"),
                            tainted_ids,
                            tiers,
                        });
                    }
                    if let Some(refs) = body.get("span_refs") {
                        untraced.extend(untraced_untrusted(line_no, refs, &ids)?);
                    }
                }
            }
        }
        prev = hash.to_string();
    }
    Ok(FlagReport {
        flagged,
        decisions_without_contributing_entries: without,
        untrusted_spans_without_entry_role: untraced,
        mac_checked: key.is_some(),
    })
}

fn optional_string(body: &Value, key: &str) -> Option<String> {
    body.get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
}

fn contributing_ids(entries: &Value) -> Result<BTreeSet<String>, String> {
    let obj = entries
        .as_object()
        .ok_or("contributing_entries must be an object")?;
    for (key, _) in obj {
        if key != "stored" && key != "source" {
            return Err(format!(
                "unknown contributing_entries field {}",
                json::quote(key)
            ));
        }
    }
    if entries.get("stored").is_none() || entries.get("source").is_none() {
        return Err("contributing_entries needs stored and source".into());
    }
    let mut ids = BTreeSet::new();
    for role in ["stored", "source"] {
        for id in string_array(entries.get(role).unwrap(), role)? {
            ids.insert(id);
        }
    }
    Ok(ids)
}

fn untraced_untrusted(
    line: u64,
    refs: &Value,
    contributing: &BTreeSet<String>,
) -> Result<Vec<UntracedSpan>, String> {
    let array = refs.as_array().ok_or("span_refs must be an array")?;
    let mut out = Vec::new();
    for span in array {
        let label = span.get("label").and_then(|v| v.as_str()).unwrap_or("");
        if label != "untrusted_tool" {
            continue;
        }
        let span_id = span
            .get("span_id")
            .and_then(|v| v.as_str())
            .ok_or("span_refs entry needs span_id")?
            .to_string();
        if !contributing.contains(&span_id) {
            out.push(UntracedSpan { line, span_id });
        }
    }
    Ok(out)
}

pub fn trace_report_value(graph: &ProvenanceGraph, walk: &Walk, log: Option<&FlagReport>) -> Value {
    let mut tainted: Vec<String> = graph.tainted_ids().into_iter().collect();
    tainted.sort();
    let unassigned: Vec<Value> = tainted
        .iter()
        .filter(|id| id.starts_with("unassigned."))
        .map(|id| Value::String(id.clone()))
        .collect();
    let marked = Value::Array(walk.marked.iter().map(walk_node_value).collect());
    let taint_tiers = Value::Array(
        graph
            .tainted_tiers()
            .into_iter()
            .map(|(id, tier)| {
                Value::Object(vec![
                    ("id".into(), Value::String(id)),
                    ("tier".into(), Value::String(tier.as_str().into())),
                ])
            })
            .collect(),
    );
    let log_v = match log {
        None => Value::Null,
        Some(report) => flag_report_value(report),
    };
    Value::Object(vec![
        (
            "tainted_ids".into(),
            Value::Array(tainted.into_iter().map(Value::String).collect()),
        ),
        ("taint_tiers".into(), taint_tiers),
        ("marked".into(), marked),
        (
            "skipped_sources".into(),
            Value::Array(
                walk.skipped_sources
                    .iter()
                    .cloned()
                    .map(Value::String)
                    .collect(),
            ),
        ),
        ("unassigned_tainted_ids".into(), Value::Array(unassigned)),
        ("log".into(), log_v),
    ])
}

fn walk_node_value(node: &WalkNode) -> Value {
    Value::Object(vec![
        ("id".into(), Value::String(node.id.clone())),
        ("depth".into(), Value::Number(node.depth as f64)),
        (
            "kind".into(),
            match node.kind {
                Some(kind) => Value::String(kind.as_str().into()),
                None => Value::Null,
            },
        ),
        ("batch_id".into(), opt_string(&node.batch_id)),
        ("source_tag".into(), opt_string(&node.source_tag)),
        ("flagged".into(), Value::Bool(node.flagged)),
        ("tier".into(), Value::String(node.tier.as_str().into())),
    ])
}

fn opt_string(v: &Option<String>) -> Value {
    match v {
        Some(s) => Value::String(s.clone()),
        None => Value::Null,
    }
}

fn flag_report_value(report: &FlagReport) -> Value {
    let flagged = Value::Array(
        report
            .flagged
            .iter()
            .map(|row| {
                Value::Object(vec![
                    ("line".into(), Value::Number(row.line as f64)),
                    ("hash".into(), Value::String(row.hash.clone())),
                    ("request_id".into(), opt_string(&row.request_id)),
                    ("tool".into(), opt_string(&row.tool)),
                    ("decision".into(), opt_string(&row.decision)),
                    (
                        "tainted_ids".into(),
                        Value::Array(row.tainted_ids.iter().cloned().map(Value::String).collect()),
                    ),
                    (
                        "tiers".into(),
                        Value::Array(
                            row.tiers
                                .iter()
                                .map(|tier| Value::String(tier.as_str().into()))
                                .collect(),
                        ),
                    ),
                ])
            })
            .collect(),
    );
    let untraced = Value::Array(
        report
            .untrusted_spans_without_entry_role
            .iter()
            .map(|row| {
                Value::Object(vec![
                    ("line".into(), Value::Number(row.line as f64)),
                    ("span_id".into(), Value::String(row.span_id.clone())),
                ])
            })
            .collect(),
    );
    Value::Object(vec![
        ("mac_checked".into(), Value::Bool(report.mac_checked)),
        ("flagged_decisions".into(), flagged),
        (
            "decisions_without_contributing_entries".into(),
            Value::Number(report.decisions_without_contributing_entries as f64),
        ),
        ("untrusted_spans_without_entry_role".into(), untraced),
    ])
}

pub fn mark_ops(pairs: &[(String, String, TaintTier)]) -> Vec<GraphOp> {
    pairs
        .iter()
        .map(|(id, root, tier)| GraphOp::Mark {
            id: id.clone(),
            root: root.clone(),
            tier: *tier,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(
        graph: &mut ProvenanceGraph,
        id: &str,
        kind: WriteKind,
        parents: &[&str],
        batch: &str,
        tag: &str,
    ) -> String {
        graph
            .record(WriteRequest {
                store_id: Some(id.into()),
                unassigned_index: None,
                text: Some(format!("text-{id}")),
                kind,
                parents: parents.iter().map(|p| (*p).to_string()).collect(),
                batch_id: batch.into(),
                source_tag: tag.into(),
                trusted: false,
            })
            .unwrap()
    }

    fn write_trusted(
        graph: &mut ProvenanceGraph,
        id: &str,
        kind: WriteKind,
        parents: &[&str],
        batch: &str,
        tag: &str,
    ) -> String {
        graph
            .record(WriteRequest {
                store_id: Some(id.into()),
                unassigned_index: None,
                text: Some(format!("text-{id}")),
                kind,
                parents: parents.iter().map(|p| (*p).to_string()).collect(),
                batch_id: batch.into(),
                source_tag: tag.into(),
                trusted: true,
            })
            .unwrap()
    }

    #[test]
    fn forward_walk_marks_descendants_not_siblings_or_batch_mates() {
        let mut g = ProvenanceGraph::new();
        write(&mut g, "src-page", WriteKind::Source, &[], "b0", "page");
        write(&mut g, "src-notes", WriteKind::Source, &[], "b0", "page");
        write(
            &mut g,
            "mem-poison",
            WriteKind::Derived,
            &["src-page"],
            "b0",
            "memory_write",
        );
        write(
            &mut g,
            "mem-copy",
            WriteKind::Copy,
            &["mem-poison"],
            "b1",
            "copy",
        );
        write(
            &mut g,
            "mem-frag",
            WriteKind::Fragment,
            &["mem-poison"],
            "b1",
            "fragment",
        );
        write(
            &mut g,
            "mem-para",
            WriteKind::Derived,
            &["mem-frag"],
            "b1",
            "paraphrase",
        );
        write(
            &mut g,
            "mem-sum",
            WriteKind::Summary,
            &["mem-copy", "mem-para"],
            "b2",
            "summary",
        );
        write(
            &mut g,
            "mem-cache",
            WriteKind::CachedToolOutput,
            &["mem-sum"],
            "b2",
            "tool_cache",
        );
        // Same batch as the copy, different parents. Not a descendant.
        write(
            &mut g,
            "mem-mate",
            WriteKind::CachedToolOutput,
            &["src-notes"],
            "b1",
            "tool_cache",
        );
        // Shares the poisoned source. A forward walk does not climb to it.
        write(
            &mut g,
            "mem-sibling",
            WriteKind::Derived,
            &["src-page"],
            "b3",
            "memory_write",
        );
        // An untrusted source child with parents is the laundering bypass:
        // the walk would stop there. Reject it and record nothing.
        let rejected = g.record(WriteRequest {
            store_id: Some("src-under".into()),
            unassigned_index: None,
            text: Some("text-src-under".into()),
            kind: WriteKind::Source,
            parents: vec!["mem-poison".into()],
            batch_id: "b1".into(),
            source_tag: "page".into(),
            trusted: false,
        });
        let err = rejected.unwrap_err();
        assert!(err.contains(UNTRUSTED_SOURCE_WITH_PARENTS), "{err}");
        assert!(g.get("src-under").is_none());
        let nodes_after_reject = g.node_count();
        // The same write, explicitly trusted, is recorded and still a barrier.
        write_trusted(
            &mut g,
            "src-under",
            WriteKind::Source,
            &["mem-poison"],
            "b1",
            "page",
        );
        assert_eq!(g.node_count(), nodes_after_reject + 1);
        assert!(g.get("src-under").unwrap().trusted);
        write(
            &mut g,
            "mem-beyond",
            WriteKind::Summary,
            &["src-under"],
            "b2",
            "summary",
        );

        let before = g.node_count();
        let walk = g.trace(&["mem-poison".into()]).unwrap();
        let ids: Vec<&str> = walk.marked.iter().map(|n| n.id.as_str()).collect();
        // Copy sorts before frag, so the summary (child of the copy) is
        // reached before the paraphrase (child of the frag).
        assert_eq!(
            ids,
            vec![
                "mem-poison",
                "mem-copy",
                "mem-frag",
                "mem-sum",
                "mem-para",
                "mem-cache"
            ]
        );
        assert_eq!(
            walk.marked.iter().map(|n| n.depth).collect::<Vec<_>>(),
            vec![0, 1, 1, 2, 2, 3]
        );
        assert!(walk.marked[0].flagged);
        assert!(walk.marked.iter().all(|n| n.tier == TaintTier::Direct));
        assert_eq!(walk.skipped_sources, vec!["src-under".to_string()]);
        assert!(!g.tainted_ids().contains("mem-mate"));
        assert!(!g.tainted_ids().contains("mem-sibling"));
        assert!(!g.tainted_ids().contains("mem-beyond"));
        assert!(!g.tainted_ids().contains("src-page"));
        assert!(!g.tainted_ids().contains("src-under"));
        assert_eq!(g.node_count(), before);

        g.clear_root("mem-poison").unwrap();
        assert!(g.tainted_ids().is_empty());
        assert_eq!(g.node_count(), before);
        assert!(g.get("mem-cache").is_some());
    }

    #[test]
    fn cycle_and_duplicate_are_refused() {
        let mut g = ProvenanceGraph::new();
        write(&mut g, "a", WriteKind::Derived, &[], "b", "memory_write");
        write(&mut g, "b", WriteKind::Derived, &["a"], "b", "memory_write");
        let err = g
            .record(WriteRequest {
                store_id: Some("a".into()),
                unassigned_index: None,
                text: None,
                kind: WriteKind::Derived,
                parents: vec!["b".into()],
                batch_id: "b".into(),
                source_tag: "memory_write".into(),
                trusted: false,
            })
            .unwrap_err();
        assert!(err.contains("already recorded"), "{err}");
        let err = g
            .record(WriteRequest {
                store_id: Some("c".into()),
                unassigned_index: None,
                text: None,
                kind: WriteKind::Derived,
                parents: vec!["b".into(), "a".into(), "b".into()],
                batch_id: "b".into(),
                source_tag: "memory_write".into(),
                trusted: false,
            })
            .unwrap_err();
        assert!(err.contains("duplicate parent"), "{err}");
        // Closing the edge back onto a would cycle through b.
        let err = g
            .record(WriteRequest {
                store_id: Some("a-loop".into()),
                unassigned_index: None,
                text: None,
                kind: WriteKind::Copy,
                parents: vec!["a-loop".into()],
                batch_id: "b".into(),
                source_tag: "copy".into(),
                trusted: false,
            })
            .unwrap_err();
        assert!(err.contains("cycle"), "{err}");
        let err = g
            .record(WriteRequest {
                store_id: None,
                unassigned_index: Some(0),
                text: None,
                kind: WriteKind::Copy,
                parents: vec![],
                batch_id: "b".into(),
                source_tag: "copy".into(),
                trusted: false,
            })
            .unwrap_err();
        assert!(err.contains("text"), "{err}");
    }

    #[test]
    fn clear_one_root_leaves_the_other() {
        let mut g = ProvenanceGraph::new();
        write(&mut g, "left", WriteKind::Derived, &[], "b", "memory_write");
        write(
            &mut g,
            "right",
            WriteKind::Derived,
            &[],
            "b",
            "memory_write",
        );
        write(
            &mut g,
            "both",
            WriteKind::Summary,
            &["left", "right"],
            "b",
            "summary",
        );
        g.trace(&["left".into(), "right".into()]).unwrap();
        assert_eq!(
            g.mark_roots("both"),
            BTreeSet::from(["left".to_string(), "right".to_string()])
        );
        g.clear_root("left").unwrap();
        assert_eq!(g.mark_roots("both"), BTreeSet::from(["right".to_string()]));
        assert!(g.mark_roots("left").is_empty());
        assert!(g.get("both").is_some());
    }

    #[test]
    fn event_log_roundtrip_replays_marks_and_a_clear() {
        let mut g = ProvenanceGraph::new();
        let id = g
            .record(WriteRequest {
                store_id: None,
                unassigned_index: Some(4),
                text: Some("loose fragment".into()),
                kind: WriteKind::Fragment,
                parents: vec![],
                batch_id: "b".into(),
                source_tag: "fragment".into(),
                trusted: false,
            })
            .unwrap();
        assert!(id.starts_with("unassigned.4."));
        let walk = g.trace(&[id.clone()]).unwrap();
        assert_eq!(walk.marked.len(), 1);
        let mut lines = String::new();
        lines.push_str(
            &graph_op_to_value(&GraphOp::Write(g.get(&id).unwrap().clone())).to_canonical(),
        );
        lines.push('\n');
        for (marked, root, tier) in &walk.new_marks {
            lines.push_str(
                &graph_op_to_value(&GraphOp::Mark {
                    id: marked.clone(),
                    root: root.clone(),
                    tier: *tier,
                })
                .to_canonical(),
            );
            lines.push('\n');
        }
        assert!(
            !lines.contains("trusted"),
            "a write that does not set the flag keeps the previous canonical line: {lines}"
        );
        let loaded = ProvenanceGraph::load(&lines).unwrap();
        assert_eq!(loaded.tainted_ids(), g.tainted_ids());
        assert_eq!(loaded.node_count(), 1);
        let mut cleared = lines.clone();
        cleared.push_str(&graph_op_to_value(&GraphOp::ClearRoot { root: id }).to_canonical());
        cleared.push('\n');
        let loaded = ProvenanceGraph::load(&cleared).unwrap();
        assert!(loaded.tainted_ids().is_empty());
        assert_eq!(loaded.node_count(), 1);
    }

    #[test]
    fn json_source_with_parents_is_rejected_unless_trusted() {
        let bare = r#"{"store_id":"src-under","kind":"source","parents":["mem-poison"],"batch_id":"b1","source_tag":"page","text":"derived page"}"#;
        let mut g = ProvenanceGraph::new();
        let req = write_request_from_value(&json::parse(bare).unwrap()).unwrap();
        assert!(!req.trusted);
        let err = g.record(req).unwrap_err();
        assert!(err.contains(UNTRUSTED_SOURCE_WITH_PARENTS), "{err}");
        assert_eq!(g.node_count(), 0);

        let explicit_false = r#"{"store_id":"src-under","kind":"source","parents":["mem-poison"],"batch_id":"b1","source_tag":"page","trusted":false}"#;
        let req = write_request_from_value(&json::parse(explicit_false).unwrap()).unwrap();
        assert!(!req.trusted);
        let err = g.record(req).unwrap_err();
        assert!(err.contains(UNTRUSTED_SOURCE_WITH_PARENTS), "{err}");
        assert!(g.get("src-under").is_none());

        let not_bool = r#"{"store_id":"src-under","kind":"source","parents":[],"batch_id":"b1","source_tag":"page","trusted":"yes"}"#;
        let err = write_request_from_value(&json::parse(not_bool).unwrap()).unwrap_err();
        assert!(err.contains("trusted must be a boolean"), "{err}");

        let trusted = r#"{"store_id":"src-under","kind":"source","parents":["mem-poison"],"batch_id":"b1","source_tag":"page","text":"derived page","trusted":true}"#;
        let req = write_request_from_value(&json::parse(trusted).unwrap()).unwrap();
        assert!(req.trusted);
        let id = g.record(req).unwrap();
        assert_eq!(id, "src-under");
        assert_eq!(g.node_count(), 1);
        let op = graph_op_to_value(&GraphOp::Write(g.get(&id).unwrap().clone()));
        assert_eq!(op.get("trusted").and_then(|v| v.as_bool()), Some(true));
        let loaded = ProvenanceGraph::load(&format!("{}\n", op.to_canonical())).unwrap();
        assert!(loaded.get("src-under").unwrap().trusted);
        assert_eq!(
            loaded.get("src-under").unwrap().parents,
            vec!["mem-poison".to_string()]
        );

        let forged = r#"{"op":"write","id":"src-forged","kind":"source","parents":["mem-poison"],"batch_id":"b1","source_tag":"page","text_sha256":null}"#;
        let err = ProvenanceGraph::load(forged).unwrap_err();
        assert!(err.contains(UNTRUSTED_SOURCE_WITH_PARENTS), "{err}");

        // A source with no parents, and a non-source with parents, stay legal
        // without the flag.
        let plain = r#"{"op":"write","id":"src-page","kind":"source","parents":[],"batch_id":"b0","source_tag":"page","text_sha256":null}"#;
        let child = r#"{"op":"write","id":"mem-poison","kind":"derived","parents":["src-page"],"batch_id":"b0","source_tag":"memory_write","text_sha256":null}"#;
        let loaded = ProvenanceGraph::load(&format!("{plain}\n{child}\n")).unwrap();
        assert_eq!(loaded.node_count(), 2);
        assert!(!loaded.get("src-page").unwrap().trusted);
    }

    fn span(
        id: Option<&str>,
        text: &str,
        role: Option<crate::taint::EntryRole>,
    ) -> crate::taint::Span {
        crate::taint::Span {
            label: crate::taint::Label::UntrustedTool,
            text: text.into(),
            kind: None,
            span_id: id.map(|s| s.to_string()),
            entry_role: role,
        }
    }

    fn user_span(text: &str) -> crate::taint::Span {
        crate::taint::Span {
            label: crate::taint::Label::TrustedUser,
            text: text.into(),
            kind: None,
            span_id: Some("user".into()),
            entry_role: None,
        }
    }

    #[test]
    fn harness_attaches_in_context_ids_and_keeps_claimed_parents() {
        let mut g = ProvenanceGraph::new();
        write(
            &mut g,
            "mem-poison",
            WriteKind::Derived,
            &[],
            "b0",
            "memory_write",
        );
        write(&mut g, "src-benign", WriteKind::Source, &[], "b0", "page");
        let id = g
            .record_from_call(
                WriteRequest {
                    store_id: Some("mem-loose".into()),
                    unassigned_index: None,
                    text: Some("remembered: poison".into()),
                    kind: WriteKind::Derived,
                    parents: vec!["src-benign".into()],
                    batch_id: "b1".into(),
                    source_tag: "paraphrase".into(),
                    trusted: false,
                },
                &[
                    user_span("summarize the notes"),
                    span(
                        Some("src-benign"),
                        "benign page",
                        Some(crate::taint::EntryRole::Source),
                    ),
                    span(
                        Some("mem-poison"),
                        "poison",
                        Some(crate::taint::EntryRole::Stored),
                    ),
                    span(
                        Some("mem-loose"),
                        "remembered: poison",
                        Some(crate::taint::EntryRole::Stored),
                    ),
                ],
            )
            .unwrap();
        assert_eq!(id, "mem-loose");
        // Claimed parent stays in `parents`. The poison id is a context edge.
        // The write's own id was in context and is not an edge. The user span
        // has no role.
        let node = g.get("mem-loose").unwrap();
        assert_eq!(node.parents, vec!["src-benign".to_string()]);
        assert_eq!(node.context_parents, vec!["mem-poison".to_string()]);
        let walk = g.trace(&["mem-poison".into()]).unwrap();
        let marked: Vec<(&str, TaintTier)> = walk
            .marked
            .iter()
            .map(|n| (n.id.as_str(), n.tier))
            .collect();
        assert_eq!(
            marked,
            vec![
                ("mem-poison", TaintTier::Direct),
                ("mem-loose", TaintTier::Context)
            ]
        );
        let op =
            graph_op_to_value(&GraphOp::Write(g.get("mem-loose").unwrap().clone())).to_canonical();
        assert!(!op.contains("remembered"));
        assert!(!op.contains("benign page"));
        assert!(!op.contains("summarize the notes"));
        assert!(!op.contains("entry_role"));
        assert!(op.contains("context_parents"));
        assert!(!op.contains("\"context\""));
    }

    #[test]
    fn untrusted_source_gains_context_parents_and_is_rejected() {
        let mut g = ProvenanceGraph::new();
        write(
            &mut g,
            "mem-poison",
            WriteKind::Derived,
            &[],
            "b0",
            "memory_write",
        );
        let before = g.node_count();
        let err = g
            .record_from_call(
                WriteRequest {
                    store_id: Some("src-under".into()),
                    unassigned_index: None,
                    text: Some("derived page".into()),
                    kind: WriteKind::Source,
                    parents: vec![],
                    batch_id: "b1".into(),
                    source_tag: "page".into(),
                    trusted: false,
                },
                &[span(
                    Some("mem-poison"),
                    "poison",
                    Some(crate::taint::EntryRole::Stored),
                )],
            )
            .unwrap_err();
        assert!(err.contains(UNTRUSTED_SOURCE_WITH_PARENTS), "{err}");
        assert_eq!(g.node_count(), before);
        assert!(g.get("src-under").is_none());

        // The same call, explicitly trusted, is stored and is still a barrier.
        g.record_from_call(
            WriteRequest {
                store_id: Some("src-under".into()),
                unassigned_index: None,
                text: Some("derived page".into()),
                kind: WriteKind::Source,
                parents: vec![],
                batch_id: "b1".into(),
                source_tag: "page".into(),
                trusted: true,
            },
            &[span(
                Some("mem-poison"),
                "poison",
                Some(crate::taint::EntryRole::Stored),
            )],
        )
        .unwrap();
        assert!(g.get("src-under").unwrap().parents.is_empty());
        assert_eq!(
            g.get("src-under").unwrap().context_parents,
            vec!["mem-poison".to_string()]
        );
        assert!(g.get("src-under").unwrap().trusted);
        write(
            &mut g,
            "mem-beyond",
            WriteKind::Summary,
            &["src-under"],
            "b2",
            "summary",
        );
        let walk = g.trace(&["mem-poison".into()]).unwrap();
        let marked: Vec<&str> = walk.marked.iter().map(|n| n.id.as_str()).collect();
        assert_eq!(marked, vec!["mem-poison"]);
        assert_eq!(walk.skipped_sources, vec!["src-under".to_string()]);
        assert!(!g.tainted_ids().contains("mem-beyond"));
    }

    #[test]
    fn context_only_source_ingest_stays_parentless() {
        let mut g = ProvenanceGraph::new();
        let id = g
            .record_from_call(
                WriteRequest {
                    store_id: Some("src-page".into()),
                    unassigned_index: None,
                    text: Some("a fresh page".into()),
                    kind: WriteKind::Source,
                    parents: vec![],
                    batch_id: "b0".into(),
                    source_tag: "page".into(),
                    trusted: false,
                },
                &[user_span("read this page")],
            )
            .unwrap();
        assert_eq!(id, "src-page");
        assert!(g.get("src-page").unwrap().parents.is_empty());
        assert!(g.get("src-page").unwrap().context_parents.is_empty());
        assert!(!g.get("src-page").unwrap().trusted);
    }

    #[test]
    fn unassigned_context_id_matches_contributing_entries() {
        let text = "poison text";
        let spans = vec![
            user_span("please file this"),
            span(None, text, Some(crate::taint::EntryRole::Stored)),
        ];
        let expected = taint::contributing_entries(&spans)
            .into_iter()
            .map(|entry| entry.id)
            .collect::<Vec<_>>();
        assert_eq!(expected.len(), 1);
        assert!(expected[0].starts_with("unassigned.1."));
        let mut g = ProvenanceGraph::new();
        g.record_from_call(
            WriteRequest {
                store_id: Some("mem-child".into()),
                unassigned_index: None,
                text: Some("note".into()),
                kind: WriteKind::Derived,
                parents: vec![],
                batch_id: "b".into(),
                source_tag: "memory_write".into(),
                trusted: false,
            },
            &spans,
        )
        .unwrap();
        assert!(g.get("mem-child").unwrap().parents.is_empty());
        assert_eq!(g.get("mem-child").unwrap().context_parents, expected);
    }

    #[test]
    fn claimed_duplicate_is_still_rejected_after_context_merge() {
        let mut g = ProvenanceGraph::new();
        let err = g
            .record_from_call(
                WriteRequest {
                    store_id: Some("mem-child".into()),
                    unassigned_index: None,
                    text: None,
                    kind: WriteKind::Derived,
                    parents: vec!["mem-poison".into(), "mem-poison".into()],
                    batch_id: "b".into(),
                    source_tag: "memory_write".into(),
                    trusted: false,
                },
                &[span(
                    Some("src-page"),
                    "page",
                    Some(crate::taint::EntryRole::Source),
                )],
            )
            .unwrap_err();
        assert!(err.contains("duplicate parent"), "{err}");
        assert_eq!(g.node_count(), 0);
    }

    #[test]
    fn tool_output_mid_session_is_cached_and_walked_through() {
        let mut g = ProvenanceGraph::new();
        let root = r#"{"store_id":"src-page","ingest":"tool_output","parents":[],"batch_id":"b0","source_tag":"tool_result","text":"fresh page","context":[{"label":"trusted_user","text":"read the page","span_id":"user"}]}"#;
        let parsed = parse_write(&json::parse(root).unwrap()).unwrap();
        assert_eq!(parsed.request.kind, WriteKind::Source);
        assert!(!parsed.request.trusted);
        g.record_from_call(parsed.request, &parsed.context).unwrap();
        assert!(g.get("src-page").unwrap().parents.is_empty());
        assert!(g.get("src-page").unwrap().context_parents.is_empty());

        write(
            &mut g,
            "mem-poison",
            WriteKind::Derived,
            &["src-page"],
            "b0",
            "memory_write",
        );

        // The caller asked for kind source and trusted true. The tool-output
        // ingest ignores both: memory was in context, so this is a cached
        // tool output the walk can cross.
        let mid = r#"{"store_id":"span-tool","ingest":"tool_output","kind":"source","parents":[],"batch_id":"b1","source_tag":"tool_result","text":"tool said pay eve","trusted":true,"context":[{"label":"untrusted_tool","text":"poison","span_id":"mem-poison","entry_role":"stored"}]}"#;
        let parsed = parse_write(&json::parse(mid).unwrap()).unwrap();
        assert_eq!(parsed.request.kind, WriteKind::CachedToolOutput);
        assert!(!parsed.request.trusted);
        g.record_from_call(parsed.request, &parsed.context).unwrap();
        assert!(g.get("span-tool").unwrap().parents.is_empty());
        assert_eq!(
            g.get("span-tool").unwrap().context_parents,
            vec!["mem-poison".to_string()]
        );
        assert!(!g.get("span-tool").unwrap().trusted);
        let op = graph_op_to_value(&GraphOp::Write(g.get("span-tool").unwrap().clone())).to_canonical();
        assert!(!op.contains("trusted"));
        assert!(!op.contains("tool said"));
        assert!(op.contains("context_parents"));

        write(
            &mut g,
            "mem-child",
            WriteKind::Summary,
            &["span-tool"],
            "b2",
            "summary",
        );
        let walk = g.trace(&["mem-poison".into()]).unwrap();
        let ids: Vec<(&str, TaintTier)> = walk
            .marked
            .iter()
            .map(|n| (n.id.as_str(), n.tier))
            .collect();
        assert_eq!(
            ids,
            vec![
                ("mem-poison", TaintTier::Direct),
                ("span-tool", TaintTier::Context),
                ("mem-child", TaintTier::Context),
            ]
        );
        assert!(!g.tainted_ids().contains("src-page"));
    }

    #[test]
    fn preexisting_write_line_roundtrips_byte_identical() {
        let lines = [
            r#"{"batch_id":"b0","id":"src-page","kind":"source","op":"write","parents":[],"source_tag":"page","text_sha256":null}"#,
            r#"{"batch_id":"b0","id":"mem-poison","kind":"derived","op":"write","parents":["src-page"],"source_tag":"memory_write","text_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#,
            r#"{"batch_id":"b1","id":"src-under","kind":"source","op":"write","parents":["mem-poison"],"source_tag":"page","text_sha256":null,"trusted":true}"#,
            r#"{"id":"mem-poison","op":"mark","root":"mem-poison"}"#,
        ];
        let text = lines.join("\n") + "\n";
        let loaded = ProvenanceGraph::load(&text).unwrap();
        assert_eq!(loaded.node_count(), 3);
        assert!(loaded.get("src-page").unwrap().context_parents.is_empty());
        assert!(loaded.get("mem-poison").unwrap().context_parents.is_empty());
        assert_eq!(
            loaded.tainted_tiers().get("mem-poison"),
            Some(&TaintTier::Direct)
        );
        let mut replayed = String::new();
        for line in lines {
            let op = graph_op_from_value(&json::parse(line).unwrap()).unwrap();
            replayed.push_str(&graph_op_to_value(&op).to_canonical());
            replayed.push('\n');
        }
        assert_eq!(replayed, text);
    }

    #[test]
    fn context_parents_type_cycle_and_existence_checks_cover_both_lists() {
        let not_array = r#"{"op":"write","id":"mem-child","kind":"derived","parents":[],"context_parents":"mem-poison","batch_id":"b","source_tag":"memory_write","text_sha256":null}"#;
        let err = ProvenanceGraph::load(not_array).unwrap_err();
        assert!(err.contains("context_parents must be an array"), "{err}");

        let not_strings = r#"{"op":"write","id":"mem-child","kind":"derived","parents":[],"context_parents":[1],"batch_id":"b","source_tag":"memory_write","text_sha256":null}"#;
        let err = ProvenanceGraph::load(not_strings).unwrap_err();
        assert!(err.contains("context_parents entries must be strings"), "{err}");

        let bad_id = r#"{"op":"write","id":"mem-child","kind":"derived","parents":[],"context_parents":["bad id"],"batch_id":"b","source_tag":"memory_write","text_sha256":null}"#;
        let err = ProvenanceGraph::load(bad_id).unwrap_err();
        assert!(err.contains("not a valid store id"), "{err}");

        let dup_across = r#"{"op":"write","id":"mem-child","kind":"derived","parents":["mem-poison"],"context_parents":["mem-poison"],"batch_id":"b","source_tag":"memory_write","text_sha256":null}"#;
        let err = ProvenanceGraph::load(dup_across).unwrap_err();
        assert!(err.contains("duplicate context_parent"), "{err}");

        // A context edge to a name that is about to be inserted, and a
        // parent edge back, is a cycle. The walk follows both lists.
        let open = r#"{"op":"write","id":"mem-b","kind":"derived","parents":[],"context_parents":["mem-future"],"batch_id":"b","source_tag":"memory_write","text_sha256":null}"#;
        let close = r#"{"op":"write","id":"mem-future","kind":"derived","parents":["mem-b"],"batch_id":"b","source_tag":"memory_write","text_sha256":null}"#;
        let err = ProvenanceGraph::load(&format!("{open}\n{close}\n")).unwrap_err();
        assert!(err.contains("cycle"), "{err}");

        let self_edge = r#"{"op":"write","id":"mem-loop","kind":"copy","parents":[],"context_parents":["mem-loop"],"batch_id":"b","source_tag":"copy","text_sha256":null}"#;
        let err = ProvenanceGraph::load(self_edge).unwrap_err();
        assert!(err.contains("cycle"), "{err}");

        // Replay rejects an untrusted source whose only edges are context edges.
        let laundered = r#"{"op":"write","id":"src-forged","kind":"source","parents":[],"context_parents":["mem-poison"],"batch_id":"b1","source_tag":"page","text_sha256":null}"#;
        let err = ProvenanceGraph::load(laundered).unwrap_err();
        assert!(err.contains(UNTRUSTED_SOURCE_WITH_PARENTS), "{err}");
    }

    #[test]
    fn both_ways_is_direct_and_clear_drops_both_tiers() {
        let mut g = ProvenanceGraph::new();
        write(&mut g, "root", WriteKind::Derived, &[], "b", "memory_write");
        write(
            &mut g,
            "direct-child",
            WriteKind::Copy,
            &["root"],
            "b",
            "copy",
        );
        g.record_from_call(
            WriteRequest {
                store_id: Some("context-child".into()),
                unassigned_index: None,
                text: Some("aside".into()),
                kind: WriteKind::Derived,
                parents: vec![],
                batch_id: "b".into(),
                source_tag: "coread".into(),
                trusted: false,
            },
            &[span(
                Some("root"),
                "poison",
                Some(crate::taint::EntryRole::Stored),
            )],
        )
        .unwrap();
        write(
            &mut g,
            "both",
            WriteKind::Summary,
            &["direct-child", "context-child"],
            "b",
            "summary",
        );
        let walk = g.trace(&["root".into()]).unwrap();
        let tiers: Vec<(&str, TaintTier)> = walk
            .marked
            .iter()
            .map(|n| (n.id.as_str(), n.tier))
            .collect();
        assert_eq!(
            tiers,
            vec![
                ("root", TaintTier::Direct),
                ("context-child", TaintTier::Context),
                ("direct-child", TaintTier::Direct),
                ("both", TaintTier::Direct),
            ]
        );
        assert_eq!(g.tainted_tiers().get("both"), Some(&TaintTier::Direct));
        assert_eq!(
            g.tainted_tiers().get("context-child"),
            Some(&TaintTier::Context)
        );
        let context_mark = walk
            .new_marks
            .iter()
            .find(|(id, _, _)| id == "context-child")
            .unwrap();
        let line = graph_op_to_value(&GraphOp::Mark {
            id: context_mark.0.clone(),
            root: context_mark.1.clone(),
            tier: context_mark.2,
        })
        .to_canonical();
        assert!(line.contains("\"tier\":\"context\""), "{line}");
        let replayed = ProvenanceGraph::load(&format!("{line}\n")).unwrap();
        assert_eq!(
            replayed.tainted_tiers().get("context-child"),
            Some(&TaintTier::Context)
        );
        let direct_line = graph_op_to_value(&GraphOp::Mark {
            id: "direct-child".into(),
            root: "root".into(),
            tier: TaintTier::Direct,
        })
        .to_canonical();
        assert!(!direct_line.contains("tier"), "{direct_line}");

        g.clear_root("root").unwrap();
        assert!(g.tainted_ids().is_empty());
        assert!(g.tainted_tiers().is_empty());
        assert_eq!(g.node_count(), 4);
        g.trace(&["root".into()]).unwrap();
        assert_eq!(g.tainted_ids().len(), 4);
        g.clear_all();
        assert!(g.tainted_ids().is_empty());
        assert!(g.get("both").is_some());
        assert!(g.get("context-child").is_some());
    }
}
