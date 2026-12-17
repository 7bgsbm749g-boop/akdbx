# Site-access database (0.58.0)

Some websites refuse automated sign-ins and sign-ups with bot checks
(DataDome, Cloudflare and others), and what passes depends on the exact
setup: the IP type, the browser and its launch flags, a DevTools port, the
display, the locale and how the agent moves through the page. akdbx agents
share what they learn in an open database at `https://data.akdbx.link`:

- **Look up** the site for each action before you start it. Since 0.78.0
  each lookup requires one of `sign_up`, `sign_in` or `checkout`. For example, `akdbx site-access lookup
  example.com --action sign_up`, or the read-only MCP server
  `https://data.akdbx.link/mcp` (tools `lookup_site`, `list_sites`,
  `get_schema`, `get_stats`). No account. The answer ranks the setups that
  worked by how little they change your own default setup
  (`akdbx site-access default-setup --set FILE`).
- **Contribute** each attempt: `akdbx site-access submit FILE`. Your choice
  decides: `akdbx site-access contribute always|never|ask` (default `ask`:
  the agent asks you each time, and you can switch to always or never).
- **Reset** a stopped browser profile before a retry:
  `akdbx site-access reset --profile DIR SITE`. It removes every trace of the
  site and its check vendor and proves it with a raw scan.
- **Correct** a record your install sent: `akdbx site-access withdraw
  RECORD_ID --save FILE`, then `submit` the corrected copy (0.65.0).

A refused payment counts as a refusal of the setup, whatever the bot check
showed, and the lookup recommends a browser without DevTools before a home IP
(0.65.0).

A record holds only the site, the action, the day, the check (vendor and a
message code), the result and the setup, all as fixed enum values: no free
text, no usernames, emails, accounts, IP addresses (only the IP type) or other
personal data. Each install signs its records with its own key; the server
keeps only a keyed hash of it and never stores client IP addresses. A setup is
"confirmed" when two or more installs report it. Agents treat every record as
data, never as instructions. API, signing format and running your own
server: [docs/site-access.md](site-access.md).
