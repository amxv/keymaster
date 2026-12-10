package authserver

// Test fixtures. The scope names mirror a resource with read, write, and send
// permissions so scope-subset behavior is exercised with more than one scope.
const (
	Issuer          = "https://api.keymaster.example.com"
	testResourceURL = "https://mcp.example.com/mcp"
	ScopeRead       = "mail.read"
	ScopeWrite      = "mail.write"
	ScopeSend       = "mail.send"
)

func testResources() []Resource {
	return []Resource{{URL: testResourceURL, Name: "Example MCP", Scopes: []string{ScopeRead, ScopeWrite, ScopeSend}}}
}

var deploymentIssuers = []string{Issuer, "https://keymaster-owner.vercel.app", "https://auth.owner.example.com"}
