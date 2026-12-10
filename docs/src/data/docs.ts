export const siteConfig = {
  name: "keymaster",
  strapline: "One sign-in for all your MCP servers",
  description:
    "keymaster is a single-owner OAuth 2.1 authorization server for MCP. Your servers check its short-lived tokens; ChatGPT, Claude and other assistants sign in through it with your passkey.",
  repoUrl: "https://github.com/amxv/keymaster",
  accentColor: "#b45309",
  accentColorDark: "#fbbf24",
  footerSections: [
    {
      title: "keymaster",
      text: "A passkey-protected OAuth 2.1 authorization server for the MCP servers you run yourself."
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
