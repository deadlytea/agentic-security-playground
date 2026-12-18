package main

type user struct {
	password string
	sub      string
	scopes   []string
	mayAct   string
}

type client struct {
	secret          string
	directAudiences []string
}

type hop int

const (
	// hopUser is the first hop: the actor exchanges an end-user token, which requires the user's may_act consent.
	hopUser hop = iota
	// hopDelegated is re-delegation: the actor exchanges a token issued to it, producing a nested act chain.
	hopDelegated
)

// delegation says which workload may act for whom, toward which audience, under what scope ceiling.
type delegation struct {
	hop              hop
	acceptsTokensFor string
	audiences        []string
	scopes           []string
	ttlSeconds       int64
}

type secrets struct {
	alicePassword string
	researchAgent string
	rogueAgent    string
	mcpServer     string
}

type directory struct {
	users      map[string]user
	clients    map[string]client
	delegation map[string]delegation
}

func newDirectory(s secrets) directory {
	return directory{
		users: map[string]user{
			"alice": {
				password: s.alicePassword,
				sub:      "user:alice",
				scopes:   []string{"files:read", "inventory:read"},
				mayAct:   "agent:research-assistant",
			},
		},
		clients: map[string]client{
			"agent:research-assistant": {secret: s.researchAgent, directAudiences: []string{"mcp-server"}},
			"agent:rogue":              {secret: s.rogueAgent, directAudiences: []string{"mcp-server"}},
			"svc:mcp-server":           {secret: s.mcpServer},
		},
		delegation: map[string]delegation{
			"agent:research-assistant": {hop: hopUser, audiences: []string{"mcp-server"}, scopes: []string{"files:read", "inventory:read"}, ttlSeconds: 300},
			"agent:rogue":              {hop: hopUser, audiences: []string{"mcp-server"}, scopes: []string{"files:read", "inventory:read"}, ttlSeconds: 300},
			"svc:mcp-server":           {hop: hopDelegated, acceptsTokensFor: "mcp-server", audiences: []string{"vault"}, scopes: []string{"inventory:read"}, ttlSeconds: 60},
		},
	}
}
