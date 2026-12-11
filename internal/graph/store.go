package graph

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"regexp"
	"sort"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
)

var validNodeTypes = map[NodeType]bool{
	NodeTypeFinding:  true,
	NodeTypeConcept:  true,
	NodeTypeBlocker:  true,
	NodeTypeQuestion: true,
	NodeTypeDecision: true,
	NodeTypeArtifact: true,
	NodeTypeEntity:   true,
	NodeTypeEvent:    true,
	NodeTypeMessage:  true,
}

var validEdgeTypes = map[EdgeType]bool{
	EdgeTypeResolves:    true,
	EdgeTypeProduces:    true,
	EdgeTypeBlocks:      true,
	EdgeTypeCauses:      true,
	EdgeTypeSupports:    true,
	EdgeTypeContradicts: true,
	EdgeTypeDependsOn:   true,
	EdgeTypePartOf:      true,
	EdgeTypeReferences:  true,
	EdgeTypeRepliesTo:   true,
	EdgeTypeDeprecates:  true,
}

const MaxTagsPerNode = 16
const MaxTagLength = 32

var tagRE = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

func ValidateTags(tags []string) error {
	if len(tags) > MaxTagsPerNode {
		return fmt.Errorf("too many tags: maximum is %d", MaxTagsPerNode)
	}
	seen := make(map[string]struct{}, len(tags))
	for _, tag := range tags {
		if len(tag) == 0 || len(tag) > MaxTagLength || !tagRE.MatchString(tag) {
			return fmt.Errorf("invalid tag %q: must be 1-%d characters and match [a-z0-9]+(-[a-z0-9]+)*", tag, MaxTagLength)
		}
		if _, exists := seen[tag]; exists {
			return fmt.Errorf("duplicate tag %q", tag)
		}
		seen[tag] = struct{}{}
	}
	return nil
}

type nodeLogEntry struct {
	seq    int64
	ts     time.Time
	nodeID string
}

// maxEdgesPerNodeHop bounds how many of a single node's edges (per direction)
// Neighbors() will consider at any one hop. Internal only, not exposed as a
// tool param: it exists so one degenerate hub node can't blow up traversal
// cost before the caller's own limit kicks in. Most-recent-N (tail of the
// adjacency slice, which is append-ordered by seq).
const maxEdgesPerNodeHop = 100

type TopicGraph struct {
	mu     sync.RWMutex
	fileMu sync.Mutex
	wg     sync.WaitGroup

	instance string

	path    string
	nodes   map[string]*Node
	edges   map[string]*Edge
	adjOut  map[string][]*Edge
	adjIn   map[string][]*Edge
	nodeLog []nodeLogEntry
	// typeLog partitions nodeLog by NodeType so type-filtered reads (the common
	// case for read_nodes_since, which defaults to finding, decision, question
	// and blocker) don't need to linear-scan past every other type to find
	// matches.
	typeLog map[NodeType][]nodeLogEntry
	tagLog  map[string][]nodeLogEntry
	// nodeSeq is a reverse index of indexNode's nodeLog, letting Neighbors
	// look up a node's seq in O(1) without scanning the log.
	nodeSeq map[string]int64
	headSeq int64
	// readOffset is the byte offset up to which the WAL file has been fully
	// parsed into memory. It lets reloadNewLines resume from where it left off
	// instead of rescanning the entire file on every change notification.
	readOffset  int64
	walFile     *os.File
	watcher     *fsnotify.Watcher
	watcherDone chan struct{}
}

func newTopicGraph(path string) (*TopicGraph, error) {
	g := &TopicGraph{
		instance: rand.Text(),

		path:    path,
		nodes:   make(map[string]*Node),
		edges:   make(map[string]*Edge),
		adjOut:  make(map[string][]*Edge),
		adjIn:   make(map[string][]*Edge),
		typeLog: make(map[NodeType][]nodeLogEntry),
		tagLog:  make(map[string][]nodeLogEntry),
		nodeSeq: make(map[string]int64),
	}
	if err := g.load(); err != nil {
		return nil, err
	}

	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0644)
	if err != nil {
		return nil, fmt.Errorf("open WAL for append: %w", err)
	}
	g.walFile = f

	if err := g.startWatcher(); err != nil {
		log.Printf("oh-my-graph: file watcher unavailable for %s: %v", path, err)
	} else {
		log.Printf("oh-my-graph: watching %s for external changes", path)
	}
	return g, nil
}

func (g *TopicGraph) Instance() string { return g.instance }

// indexNode records n under both the seq-ordered log and its type's log. ts
// must be monotonic non-decreasing with seq across calls (true today since
// Write captures time.Now() inside the same g.mu critical section as the seq
// allocation) -- read_nodes_since_date's date-to-cursor translation relies on
// nodeLog staying ts-ordered exactly like it's seq-ordered. Callers must hold
// g.mu (write lock).
func (g *TopicGraph) indexNode(seq int64, ts time.Time, n *Node) {
	entry := nodeLogEntry{seq: seq, ts: ts, nodeID: n.NodeID}
	g.nodeLog = append(g.nodeLog, entry)
	g.typeLog[n.Type] = append(g.typeLog[n.Type], entry)
	for _, tag := range n.Tags {
		g.tagLog[tag] = append(g.tagLog[tag], entry)
	}
	g.nodeSeq[n.NodeID] = seq
}

// applyRecord applies a single WAL record to in-memory state. It is idempotent:
// a record whose node/edge ID already exists is skipped, so callers can safely
// re-apply records without first checking whether they've been seen. Callers
// must hold g.mu (write lock).
func (g *TopicGraph) applyRecord(rec WALRecord) {
	switch rec.Type {
	case "node":
		n := new(Node)
		if err := json.Unmarshal(rec.Data, n); err != nil {
			return
		}
		if _, exists := g.nodes[n.NodeID]; !exists {
			g.nodes[n.NodeID] = n
			g.indexNode(rec.Seq, rec.TS, n)
		}
	case "edge":
		e := new(Edge)
		if err := json.Unmarshal(rec.Data, e); err != nil {
			return
		}
		if _, exists := g.edges[e.EdgeID]; !exists {
			g.edges[e.EdgeID] = e
			g.adjOut[e.FromNodeID] = append(g.adjOut[e.FromNodeID], e)
			g.adjIn[e.ToNodeID] = append(g.adjIn[e.ToNodeID], e)
		}
	}
	if rec.Seq > g.headSeq {
		g.headSeq = rec.Seq
	}
}

// scanFrom reads the WAL file starting at byte offset `from`, applying every
// fully newline-terminated record it finds. It returns the offset up to which
// it successfully consumed complete lines. A trailing line with no terminating
// '\n' (e.g. a concurrent writer caught mid-flush) is left unconsumed so it is
// safely re-read, complete, on the next call — this keeps incremental reads
// correct even when scanFrom races an in-progress append.
func (g *TopicGraph) scanFrom(from int64) (int64, error) {
	f, err := os.Open(g.path)
	if os.IsNotExist(err) {
		return from, nil
	}
	if err != nil {
		return from, err
	}
	defer f.Close()

	if from > 0 {
		if _, err := f.Seek(from, io.SeekStart); err != nil {
			return from, err
		}
	}

	r := bufio.NewReaderSize(f, 1024*1024)
	pos := from
	for {
		line, readErr := r.ReadBytes('\n')
		if len(line) > 0 && readErr == nil {
			pos += int64(len(line))
			trimmed := bytes.TrimRight(line, "\n")
			if len(trimmed) > 0 {
				var rec WALRecord
				if err := json.Unmarshal(trimmed, &rec); err != nil {
					return pos, fmt.Errorf("parse WAL record: %w", err)
				}
				g.applyRecord(rec)
			}
		}
		if readErr != nil {
			break
		}
	}
	return pos, nil
}

func (g *TopicGraph) load() error {
	pos, err := g.scanFrom(0)
	if err != nil {
		return err
	}
	g.readOffset = pos
	return nil
}

func (g *TopicGraph) Write(nodes []*Node, edges []*Edge) (int64, error) {
	if len(nodes) == 0 && len(edges) == 0 {
		g.mu.RLock()
		h := g.headSeq
		g.mu.RUnlock()
		return h, nil
	}

	g.mu.Lock()

	// build set of node IDs available after this write (existing + batch)
	batchNodeIDs := make(map[string]bool, len(nodes))
	for _, n := range nodes {
		if batchNodeIDs[n.NodeID] {
			g.mu.Unlock()
			return 0, fmt.Errorf("node %s appears more than once in batch", n.NodeID)
		}
		batchNodeIDs[n.NodeID] = true
	}

	storedNodes := make([]*Node, len(nodes))
	for i, n := range nodes {
		if n.NodeID == "" {
			g.mu.Unlock()
			return 0, fmt.Errorf("node missing node_id")
		}
		if !validNodeTypes[n.Type] {
			g.mu.Unlock()
			return 0, fmt.Errorf("invalid node type: %q", n.Type)
		}
		if n.Confidence != nil && (*n.Confidence < 0 || *n.Confidence > 1) {
			g.mu.Unlock()
			return 0, fmt.Errorf("node %s: confidence must be between 0 and 1", n.NodeID)
		}
		if err := ValidateTags(n.Tags); err != nil {
			g.mu.Unlock()
			return 0, fmt.Errorf("node %s: %w", n.NodeID, err)
		}
		// Store an owned copy so callers cannot mutate indexed tags after Write.
		nodeCopy := *n
		nodeCopy.Tags = append([]string(nil), n.Tags...)
		storedNodes[i] = &nodeCopy
		if _, exists := g.nodes[n.NodeID]; exists {
			g.mu.Unlock()
			return 0, fmt.Errorf("node %s already exists", n.NodeID)
		}
	}

	for _, e := range edges {
		if e.EdgeID == "" {
			g.mu.Unlock()
			return 0, fmt.Errorf("edge missing edge_id")
		}
		if !validEdgeTypes[e.Type] {
			g.mu.Unlock()
			return 0, fmt.Errorf("invalid edge type: %q", e.Type)
		}
		if _, ok := g.nodes[e.FromNodeID]; !ok {
			if !batchNodeIDs[e.FromNodeID] {
				g.mu.Unlock()
				return 0, fmt.Errorf("edge %s: from_node_id %s not found", e.EdgeID, e.FromNodeID)
			}
		}
		if _, ok := g.nodes[e.ToNodeID]; !ok {
			if !batchNodeIDs[e.ToNodeID] {
				g.mu.Unlock()
				return 0, fmt.Errorf("edge %s: to_node_id %s not found", e.EdgeID, e.ToNodeID)
			}
		}
		if _, exists := g.edges[e.EdgeID]; exists {
			g.mu.Unlock()
			return 0, fmt.Errorf("edge %s already exists", e.EdgeID)
		}
	}

	now := time.Now().UTC()
	records := make([]WALRecord, 0, len(nodes)+len(edges))

	for _, n := range storedNodes {
		g.headSeq++
		data, _ := json.Marshal(n)
		records = append(records, WALRecord{
			Seq:  g.headSeq,
			Type: "node",
			TS:   now,
			Data: json.RawMessage(data),
		})
		g.nodes[n.NodeID] = n
		g.indexNode(g.headSeq, now, n)
	}

	for _, e := range edges {
		g.headSeq++
		data, _ := json.Marshal(e)
		records = append(records, WALRecord{
			Seq:  g.headSeq,
			Type: "edge",
			TS:   now,
			Data: json.RawMessage(data),
		})
		g.edges[e.EdgeID] = e
		g.adjOut[e.FromNodeID] = append(g.adjOut[e.FromNodeID], e)
		g.adjIn[e.ToNodeID] = append(g.adjIn[e.ToNodeID], e)
	}

	newHead := g.headSeq
	g.mu.Unlock()

	g.wg.Add(1)
	go func() {
		defer g.wg.Done()
		// fileMu is held across both the write and the readOffset bump below
		// (not released in between) so a concurrent reload can never observe
		// these bytes and advance readOffset for them independently — that
		// would double-count the same bytes once here and once there,
		// desyncing readOffset from the actual file layout. See startWatcher,
		// which acquires fileMu before mu for the same reason.
		g.fileMu.Lock()
		defer g.fileMu.Unlock()
		n, err := g.appendToFile(records)
		if err != nil {
			log.Printf("oh-my-graph: failed to append to %s: %v", g.path, err)
			return
		}
		// Advance readOffset by exactly what we just wrote, so the fsnotify
		// watcher's reload sees nothing new to do for our own writes instead
		// of re-scanning and re-parsing bytes we already hold in memory.
		g.mu.Lock()
		g.readOffset += n
		g.mu.Unlock()
	}()

	return newHead, nil
}

// appendToFile writes records to the topic's persistent WAL file handle in a
// single write call and returns the number of bytes written.
func (g *TopicGraph) appendToFile(records []WALRecord) (int64, error) {
	var buf bytes.Buffer
	for _, rec := range records {
		data, err := json.Marshal(rec)
		if err != nil {
			return 0, err
		}
		buf.Write(data)
		buf.WriteByte('\n')
	}
	n, err := g.walFile.Write(buf.Bytes())
	return int64(n), err
}

// NodesSince returns node summaries with seq > cursor, optionally filtered by
// type, capped at limit -- ascending seq order by default, or descending
// when descending is true. An empty types list matches every type. A single
// type is served directly from that type's own log (O(log N) to the cursor,
// O(k) to collect); multiple types are merged across their individual logs
// in seq order.
func (g *TopicGraph) NodesSince(cursor int64, limit int, types []NodeType, descending bool) []NodeSummary {
	g.mu.RLock()
	defer g.mu.RUnlock()

	switch len(types) {
	case 0:
		return g.sliceFrom(g.nodeLog, cursor, limit, descending)
	case 1:
		return g.sliceFrom(g.typeLog[types[0]], cursor, limit, descending)
	default:
		return g.mergeTypeLogs(types, cursor, limit, descending)
	}
}

func summaryFor(g *TopicGraph, entry nodeLogEntry) NodeSummary {
	n := g.nodes[entry.nodeID]
	return NodeSummary{
		NodeID:  n.NodeID,
		Type:    n.Type,
		Summary: n.Summary,
		Seq:     entry.seq,
	}
}

func (g *TopicGraph) sliceFrom(log []nodeLogEntry, cursor int64, limit int, descending bool) []NodeSummary {
	i := sort.Search(len(log), func(i int) bool { return log[i].seq > cursor })
	remaining := log[i:]

	capHint := len(remaining)
	if limit > 0 && limit < capHint {
		capHint = limit
	}
	result := make([]NodeSummary, 0, capHint)

	if descending {
		for j := len(remaining) - 1; j >= 0; j-- {
			result = append(result, summaryFor(g, remaining[j]))
			if limit > 0 && len(result) >= limit {
				break
			}
		}
		return result
	}

	for _, entry := range remaining {
		result = append(result, summaryFor(g, entry))
		if limit > 0 && len(result) >= limit {
			break
		}
	}
	return result
}

// mergeTypeLogs k-way merges the per-type logs for the requested types,
// starting each from its own cursor position, in seq order -- ascending by
// default, or descending (largest-seq-first) when descending is true.
func (g *TopicGraph) mergeTypeLogs(types []NodeType, cursor int64, limit int, descending bool) []NodeSummary {
	logs := make([][]nodeLogEntry, len(types))
	lo := make([]int, len(types)) // insertion point: first index with seq > cursor
	idx := make([]int, len(types))
	for i, t := range types {
		l := g.typeLog[t]
		logs[i] = l
		lo[i] = sort.Search(len(l), func(j int) bool { return l[j].seq > cursor })
		if descending {
			idx[i] = len(l) - 1
		} else {
			idx[i] = lo[i]
		}
	}

	result := make([]NodeSummary, 0)
	for {
		best := -1
		for i := range logs {
			if descending {
				if idx[i] < lo[i] {
					continue
				}
			} else if idx[i] >= len(logs[i]) {
				continue
			}
			switch {
			case best == -1:
				best = i
			case !descending && logs[i][idx[i]].seq < logs[best][idx[best]].seq:
				best = i
			case descending && logs[i][idx[i]].seq > logs[best][idx[best]].seq:
				best = i
			}
		}
		if best == -1 {
			break
		}
		entry := logs[best][idx[best]]
		if descending {
			idx[best]--
		} else {
			idx[best]++
		}

		result = append(result, summaryFor(g, entry))
		if limit > 0 && len(result) >= limit {
			break
		}
	}
	return result
}

// NodesSinceDate returns node summaries added on or after date, otherwise
// identical to NodesSince -- it translates date into an equivalent cursor via
// one binary search over the seq/ts-monotonic nodeLog, then delegates to the
// same slice/merge machinery.
func (g *TopicGraph) NodesSinceDate(date time.Time, limit int, types []NodeType, descending bool) []NodeSummary {
	g.mu.RLock()
	cursor := g.seqForDateLocked(date)
	g.mu.RUnlock()
	return g.NodesSince(cursor, limit, types, descending)
}

// seqForDateLocked returns the cursor such that "seq > cursor" matches
// exactly the nodes with ts >= date. Callers must hold g.mu (read or write
// lock); it does not itself acquire the lock so NodesSinceDate can release
// it before calling back into NodesSince, which re-acquires it.
func (g *TopicGraph) seqForDateLocked(date time.Time) int64 {
	log := g.nodeLog
	i := sort.Search(len(log), func(i int) bool { return !log[i].ts.Before(date) })
	if i == 0 {
		return 0
	}
	return log[i-1].seq
}

func (g *TopicGraph) GetNode(nodeID string) (*NodeWithEdges, bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()

	n, ok := g.nodes[nodeID]
	if !ok {
		return nil, false
	}

	edges := make([]*Edge, 0, len(g.adjOut[nodeID])+len(g.adjIn[nodeID]))
	edges = append(edges, g.adjOut[nodeID]...)
	edges = append(edges, g.adjIn[nodeID]...)

	nodeCopy := *n
	nodeCopy.Tags = append([]string(nil), n.Tags...)
	return &NodeWithEdges{Node: &nodeCopy, Edges: edges}, true
}

type neighborCandidate struct {
	edge       *Edge
	neighborID string
	direction  string
}

// candidateEdges returns the (capped) outgoing/incoming edges of nodeID
// relevant to direction ("outgoing", "incoming", or "both"). Callers must
// hold g.mu (read or write lock).
func (g *TopicGraph) candidateEdges(nodeID, direction string) []neighborCandidate {
	var out []neighborCandidate
	if direction == "outgoing" || direction == "both" {
		for _, e := range capEdges(g.adjOut[nodeID]) {
			out = append(out, neighborCandidate{edge: e, neighborID: e.ToNodeID, direction: "outgoing"})
		}
	}
	if direction == "incoming" || direction == "both" {
		for _, e := range capEdges(g.adjIn[nodeID]) {
			out = append(out, neighborCandidate{edge: e, neighborID: e.FromNodeID, direction: "incoming"})
		}
	}
	return out
}

// capEdges bounds edges to the most recent maxEdgesPerNodeHop (edges are
// append-ordered by seq, so the tail is the most recent).
func capEdges(edges []*Edge) []*Edge {
	if len(edges) <= maxEdgesPerNodeHop {
		return edges
	}
	return edges[len(edges)-maxEdgesPerNodeHop:]
}

// Neighbors performs a bounded BFS traversal from nodeID out to depth hops,
// filtered by direction and edgeTypes (empty edgeTypes matches every type),
// capped at limit results. It stops enqueueing new candidates the moment
// limit is reached rather than collecting everything and truncating after,
// so cost stays bounded to O(limit * avg_degree) even against a hub node.
// Visited-set dedup means the shortest path to any neighbor always wins.
func (g *TopicGraph) Neighbors(nodeID string, depth int, direction string, edgeTypes []EdgeType, limit int) (*NeighborsResult, bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()

	anchor, ok := g.nodes[nodeID]
	if !ok {
		return nil, false
	}

	typeFilter := make(map[EdgeType]bool, len(edgeTypes))
	for _, t := range edgeTypes {
		typeFilter[t] = true
	}
	filterEdges := len(typeFilter) > 0

	type queueItem struct {
		nodeID string
		hop    int
	}

	visited := map[string]bool{nodeID: true}
	queue := []queueItem{{nodeID: nodeID, hop: 0}}
	neighbors := make([]Neighbor, 0, limit)
	truncated := false

outer:
	for len(queue) > 0 {
		item := queue[0]
		queue = queue[1:]

		if item.hop >= depth {
			continue
		}

		for _, c := range g.candidateEdges(item.nodeID, direction) {
			if filterEdges && !typeFilter[c.edge.Type] {
				continue
			}
			if visited[c.neighborID] {
				continue
			}
			if len(neighbors) >= limit {
				truncated = true
				break outer
			}
			n, ok := g.nodes[c.neighborID]
			if !ok {
				continue
			}
			visited[c.neighborID] = true
			neighbors = append(neighbors, Neighbor{
				NodeID:  n.NodeID,
				Type:    n.Type,
				Summary: n.Summary,
				Seq:     g.nodeSeq[n.NodeID],
				Hop:     item.hop + 1,
				ViaEdge: NeighborEdgeRef{EdgeID: c.edge.EdgeID, Type: c.edge.Type, Direction: c.direction},
			})
			queue = append(queue, queueItem{nodeID: c.neighborID, hop: item.hop + 1})
		}
	}

	return &NeighborsResult{
		Anchor:    NodeRef{NodeID: anchor.NodeID, Type: anchor.Type, Summary: anchor.Summary},
		Neighbors: neighbors,
		Truncated: truncated,
	}, true
}

func (g *TopicGraph) Stats() (headSeq int64, nodeCount, edgeCount int) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.headSeq, len(g.nodes), len(g.edges)
}

// Snapshot returns an independent copy of every node and edge. Mutating the
// returned values, including a node's Tags elements, its Confidence value or an
// edge's fields, never changes the stored graph, and appending to one node's
// Tags never overwrites another node's.
//
// The copy costs a small constant number of allocations however large the
// graph is: all nodes share one backing array, all tags share one string
// slice, all confidence values share one float slice, and all edges share one
// backing array. Each node's Tags slice has its capacity capped to its own
// length so an append reallocates instead of writing into a neighbour. The
// trade-off is that a single returned pointer keeps the whole backing arrays
// alive, which is fine for the short-lived snapshots callers take.
//
// A node with no tags comes back with nil Tags, and a node with no confidence
// comes back with nil Confidence, as in the stored graph.
func (g *TopicGraph) Snapshot() ([]*Node, []*Edge) {
	g.mu.RLock()
	defer g.mu.RUnlock()

	var tagCount, confCount int
	for _, n := range g.nodes {
		tagCount += len(n.Tags)
		if n.Confidence != nil {
			confCount++
		}
	}

	backing := make([]Node, len(g.nodes))
	nodes := make([]*Node, len(g.nodes))
	tags := make([]string, 0, tagCount)
	confs := make([]float64, 0, confCount)

	i := 0
	for _, n := range g.nodes {
		backing[i] = *n
		if len(n.Tags) > 0 {
			start := len(tags)
			tags = append(tags, n.Tags...)
			end := len(tags)
			backing[i].Tags = tags[start:end:end]
		} else {
			backing[i].Tags = nil
		}
		if n.Confidence != nil {
			confs = append(confs, *n.Confidence)
			backing[i].Confidence = &confs[len(confs)-1]
		}
		nodes[i] = &backing[i]
		i++
	}

	edgeBacking := make([]Edge, len(g.edges))
	edges := make([]*Edge, len(g.edges))
	j := 0
	for _, e := range g.edges {
		edgeBacking[j] = *e
		edges[j] = &edgeBacking[j]
		j++
	}

	return nodes, edges
}

func (g *TopicGraph) startWatcher() error {
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	// Ensure the file exists before watching — fsnotify requires the path to exist.
	if _, err := os.Stat(g.path); os.IsNotExist(err) {
		if f, err := os.Create(g.path); err == nil {
			f.Close()
		}
	}
	if err := w.Add(g.path); err != nil {
		w.Close()
		return err
	}
	g.watcher = w
	g.watcherDone = make(chan struct{})
	go func() {
		defer close(g.watcherDone)
		for {
			select {
			case event, ok := <-w.Events:
				if !ok {
					return
				}
				if event.Has(fsnotify.Write) || event.Has(fsnotify.Create) {
					// Acquire fileMu before mu, matching Write()'s goroutine,
					// so a reload and an in-flight write's readOffset bump
					// can never interleave and double-count the same bytes.
					g.fileMu.Lock()
					g.mu.Lock()
					g.reloadNewLines()
					g.mu.Unlock()
					g.fileMu.Unlock()
				}
			case _, ok := <-w.Errors:
				if !ok {
					return
				}
			}
		}
	}()
	return nil
}

// reloadNewLines must be called under both g.fileMu.Lock() and g.mu.Lock()
// (fileMu acquired first — see startWatcher and Write). Holding fileMu is
// what prevents it from racing a concurrent write's own readOffset bump. It
// resumes scanning from g.readOffset rather than the start of the file, so
// both genuine external changes and this process's own writes (which
// self-trigger the watcher) cost O(bytes since last scan) instead of
// O(entire file history).
func (g *TopicGraph) reloadNewLines() {
	fi, err := os.Stat(g.path)
	if err != nil {
		return
	}
	if fi.Size() < g.readOffset {
		// File shrank out from under us (truncated/rotated externally) — the
		// offset we were tracking is no longer valid, so rebuild from scratch.
		log.Printf("oh-my-graph: %s shrank unexpectedly, reloading from scratch", g.path)
		g.nodes = make(map[string]*Node)
		g.edges = make(map[string]*Edge)
		g.adjOut = make(map[string][]*Edge)
		g.adjIn = make(map[string][]*Edge)
		g.nodeLog = nil
		g.typeLog = make(map[NodeType][]nodeLogEntry)
		g.tagLog = make(map[string][]nodeLogEntry)
		g.nodeSeq = make(map[string]int64)
		g.headSeq = 0
		g.readOffset = 0
	}

	pos, err := g.scanFrom(g.readOffset)
	if err != nil {
		log.Printf("oh-my-graph: failed to reload %s: %v", g.path, err)
		return
	}
	if pos == g.readOffset {
		return
	}
	g.readOffset = pos
	log.Printf("oh-my-graph: reloaded %s, head seq now %d", g.path, g.headSeq)
}

func (g *TopicGraph) Close() {
	if g.watcher != nil {
		g.watcher.Close()
		<-g.watcherDone
	}
	g.wg.Wait()
	if g.walFile != nil {
		g.walFile.Close()
	}
}
