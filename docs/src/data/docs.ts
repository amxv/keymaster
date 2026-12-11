export const siteConfig = {
  name: "keymaster",
  strapline: "Passkey OAuth for your MCP servers",
  description:
    "Self-hosted, passkey-powered OAuth for personal MCP infrastructure. Connect AI assistants without putting API keys in URLs.",
  repoUrl: "https://github.com/amxv/keymaster",
  accentColor: "#4346d3",
  accentColorDark: "#aab4ff",
  footerSections: [
    {
      title: "keymaster",
      text: "Self-hosted, passkey-powered OAuth 2.1 for the MCP servers you run yourself. Apache 2.0."
    },
    {
      title: "What it replaces",
      text: "Secret keys in MCP URLs. Each server checks a short-lived token for its own address instead."
    },
    {
      title: "Repository",
      linkPrefix: "Source: ",
      linkHref: "https://github.com/amxv/keymaster",
      linkLabel: "github.com/amxv/keymaster"
    }
  ]
} as const;

export const docCategories = ["Start", "Reference"] as const;

export const primaryNav = [
  { href: "/docs", label: "Docs" },
  { href: siteConfig.repoUrl, label: "GitHub", external: true }
];
