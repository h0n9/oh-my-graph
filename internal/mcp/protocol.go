package mcp

import "encoding/json"

// JSON-RPC 2.0

type Request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type Response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// MCP protocol types

type ServerInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type ToolsCapability struct{}

type Capabilities struct {
	Tools *ToolsCapability `json:"tools,omitempty"`
}

type InitializeResult struct {
	ProtocolVersion string       `json:"protocolVersion"`
	ServerInfo      ServerInfo   `json:"serverInfo"`
	Capabilities    Capabilities `json:"capabilities"`
}

type Tool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
}

type ToolsListResult struct {
	Tools []Tool `json:"tools"`
}

type Content struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type CallToolResult struct {
	Content []Content `json:"content"`
}

// Tool input schemas (JSON Schema)

const listTopicsSchema = `{
  "type": "object",
  "properties": {}
}`

const getTopicSchema = `{
  "type": "object",
  "properties": {
    "topic": { "type": "string", "description": "Topic name" }
  },
  "required": ["topic"]
}`

const readNodesSinceCursorSchema = `{
  "type": "object",
  "properties": {
    "topic":  { "type": "string", "description": "Topic name" },
    "cursor": { "type": "integer", "description": "Sequence number to read after. 0 = beginning. -1 = return newest nodes first.", "default": 0 },
    "limit":  { "type": "integer", "description": "Maximum number of nodes to return (default: 100; must be between 1 and 250). To read more with the default ascending sort, call read_nodes_since_cursor with cursor set to the last returned seq and the same types.", "default": 100, "minimum": 1, "maximum": 250 },
    "types":  {
      "type": "array",
      "items": { "type": "string", "enum": ["*","finding","concept","blocker","question","decision","artifact","entity","event","message"] },
      "default": ["finding","decision","question","blocker"],
      "description": "Node types to include. Defaults to [\"finding\",\"decision\",\"question\",\"blocker\"] when omitted. Pass [\"*\"] to disable filtering and return every type, or list types explicitly to include concept, artifact, entity, event or message."
    },
    "sort": { "type": "string", "enum": ["ascending", "descending"], "default": "ascending", "description": "ascending (default) or descending." }
  },
  "required": ["topic"]
}`

const readNodesSinceDateSchema = `{
  "type": "object",
  "properties": {
    "topic": { "type": "string", "description": "Topic name" },
    "date":  { "type": "string", "description": "Return nodes added on or after this date. RFC3339 timestamp or YYYY-MM-DD." },
    "limit": { "type": "integer", "description": "Maximum number of nodes to return (default: 100; must be between 1 and 250). To read more with the default ascending sort, call read_nodes_since_cursor with cursor set to the last returned seq and the same types.", "default": 100, "minimum": 1, "maximum": 250 },
    "types": {
      "type": "array",
      "items": { "type": "string", "enum": ["*","finding","concept","blocker","question","decision","artifact","entity","event","message"] },
      "default": ["finding","decision","question","blocker"],
      "description": "Node types to include. Defaults to [\"finding\",\"decision\",\"question\",\"blocker\"] when omitted. Pass [\"*\"] to disable filtering and return every type, or list types explicitly to include concept, artifact, entity, event or message."
    },
    "sort": { "type": "string", "enum": ["ascending", "descending"], "default": "ascending", "description": "ascending (default) or descending." }
  },
  "required": ["topic", "date"]
}`

const readHubNodesSchema = `{
  "type": "object",
  "properties": {
    "topic": { "type": "string", "description": "Topic name" },
    "limit": { "type": "integer", "description": "Maximum number of hub nodes to return (default: 10; must be between 1 and 50)", "default": 10, "minimum": 1, "maximum": 50 },
    "types": {
      "type": "array",
      "items": { "type": "string", "enum": ["*","finding","concept","blocker","question","decision","artifact","entity","event","message"] },
      "default": ["*"],
      "minItems": 1,
      "uniqueItems": true,
      "description": "Candidate node types to include. Defaults to [\"*\"] (all types). Connectivity is measured against all node types."
    }
  },
  "required": ["topic"]
}`

const readNodeSchema = `{
  "type": "object",
  "properties": {
    "topic":   { "type": "string", "description": "Topic name" },
    "node_id": { "type": "string", "description": "Node ID" }
  },
  "required": ["topic", "node_id"]
}`

const searchByTagsSchema = `{
  "type": "object",
  "properties": {
    "topic": { "type": "string", "description": "Topic name" },
    "tags": {
      "type": "array", "minItems": 1, "maxItems": 16, "uniqueItems": true,
      "items": { "type": "string", "minLength": 1, "maxLength": 32, "pattern": "^[a-z0-9]+(?:-[a-z0-9]+)*$" },
      "description": "Exact flat tags to match"
    },
    "match": { "type": "string", "enum": ["all", "any"], "default": "all", "description": "all = AND; any = OR" },
    "types": {
      "type": "array", "minItems": 1, "uniqueItems": true,
      "items": { "type": "string", "enum": ["*","finding","concept","blocker","question","decision","artifact","entity","event","message"] },
      "default": ["*"], "description": "Node types to include"
    },
    "limit": { "type": "integer", "default": 50, "minimum": 1, "maximum": 200, "description": "Maximum matching nodes to return" }
  },
  "required": ["topic", "tags"]
}`

const listTagsSchema = `{
  "type": "object",
  "properties": {
    "topic": { "type": "string", "description": "Topic name" },
    "limit": { "type": "integer", "default": 100, "minimum": 1, "maximum": 1000, "description": "Maximum tags to return" }
  },
  "required": ["topic"]
}`

const neighborsSchema = `{
  "type": "object",
  "properties": {
    "topic":       { "type": "string", "description": "Topic name" },
    "node_id":     { "type": "string", "description": "Anchor node ID to traverse from" },
    "depth":       { "type": "integer", "description": "Max hops to traverse (default: 1)", "default": 1, "minimum": 1, "maximum": 3 },
    "direction":   { "type": "string", "description": "Edge direction to follow (default: both)", "enum": ["outgoing", "incoming", "both"], "default": "both" },
    "edge_types":  {
      "type": "array",
      "items": { "type": "string", "enum": ["*","resolves","produces","blocks","causes","supports","contradicts","depends_on","part_of","references","replies_to","deprecates"] },
      "default": ["*"],
      "description": "Edge types to include. Defaults to [\"*\"] (all types). Distinct from read_nodes_since_cursor's node-type filter."
    },
    "limit": { "type": "integer", "description": "Maximum number of neighbors to return (default: 50; must be between 1 and 200)", "default": 50, "minimum": 1, "maximum": 200 }
  },
  "required": ["topic", "node_id"]
}`

const writeSchema = `{
  "type": "object",
  "properties": {
    "topic": { "type": "string", "description": "Topic name" },
    "nodes": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "node_id":     { "type": "string" },
          "type":        { "type": "string", "enum": ["finding","concept","blocker","question","decision","artifact","entity","event","message"] },
          "summary":     { "type": "string" },
          "description": { "type": "string" },
          "confidence":  { "type": "number", "minimum": 0, "maximum": 1 },
          "tags": {
            "type": "array", "maxItems": 16, "uniqueItems": true,
            "items": { "type": "string", "minLength": 1, "maxLength": 32, "pattern": "^[a-z0-9]+(?:-[a-z0-9]+)*$" }
          }
        },
        "required": ["node_id", "type", "summary"]
      }
    },
    "edges": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "edge_id":      { "type": "string" },
          "type":         { "type": "string", "enum": ["resolves","produces","blocks","causes","supports","contradicts","depends_on","part_of","references","replies_to","deprecates"] },
          "from_node_id": { "type": "string" },
          "to_node_id":   { "type": "string" }
        },
        "required": ["edge_id", "type", "from_node_id", "to_node_id"]
      }
    }
  },
  "required": ["topic"]
}`
