# The 08:00 morning brief: a Claude desktop-app Scheduled task (ships DISABLED)

The task is created with schedule **Manual**: it never runs by itself, only when you click **Run now**.
The desktop app cannot create a task in a paused state, so Manual is the "disabled" state we ship.
Docs: https://code.claude.com/docs/en/desktop-scheduled-tasks.md

## 1. Create it (once, by hand: about 2 minutes)
Claude desktop app → **Code** tab → **Scheduled** (sidebar) → **New task** → **Set up manually**:
| Field | Value |
|---|---|
| Name | `ciso-morning-brief` |
| Instructions | paste `schedule/task-prompt.md` |
| Advanced settings → General | **Only on this computer** |
| Local folder | this project folder (`Project2`) |
| Schedule | **Manual** (= disabled) |
| Permission mode | Default (ask) |
| Model | your choice (the evaluation uses the CLI default; record which you pick) |

## 2. One test run (publishes the console once)
Click **Run now**. The run is unattended, so the first time it will stop at permission prompts. Answer
**Always allow** only for: the `analyst` MCP server (approve the project's `.mcp.json` server), its tools
(`mcp__analyst__*`), `Skill`, and the claude-artifacts tools `get_artifact`, `publish_files`,
`declare_capabilities`, `db_list`. Refuse anything else (Bash, file edits, web) and tell Claude Code: that
would be a bug.
Check: `state/briefs/<today>.json` and `.md` exist, `state/console.html` was rebuilt, and the private CISO Console
Artifact shows today's date. If the Artifact did not update, the scheduled session could not reach the
claude-artifacts connector (not documented either way): the brief is still complete locally; publish from an
interactive session instead ("publish today's console").

## 3. Enable (only when you decide to)
Task detail page → **Edit** → Schedule **Weekdays**, time **08:00** (local time = America/New_York for the
demo; the brief's own clock uses `company/settings.toml`). The computer must be awake and the app open at 08:00;
a missed run is caught up once on wake. To disable again: set Schedule back to **Manual** (or Status → Paused).

## What a run costs and does
About 25–45 tool turns and $0.6–0.9 per brief (pilot replays on Opus 5.5, the CLI default). It only reads NVD, CISA KEV
and FIRST EPSS public feeds, writes into `state/`, and republishes one private Artifact. It never scans
anything and never acts on a ticket.
