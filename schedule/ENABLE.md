# The 08:00 morning brief: a Claude desktop-app Scheduled task (ships DISABLED, runs LOCKED DOWN)

The task is created with schedule **Manual**: it never runs by itself, only when you click **Run now**.
The desktop app cannot create a task in a paused state, so Manual is the "disabled" state we ship.
Docs: https://code.claude.com/docs/en/desktop-scheduled-tasks

## Why the task runs from `agent_run/`, not from `Project2/`
Agent runs are locked down in configuration, not only in the prompt (see `SECURITY.md`). The lockdown lives in
`agent_run/.claude/settings.json`, which only applies to sessions started IN `agent_run/`. The development chat
runs from `Project2/` and is not affected. `agent_run/` holds:
- `.claude/settings.json`: an ALLOW-LIST model. `defaultMode: dontAsk` means anything not allowed is refused,
  never prompted, in the CLI. allow = `mcp__analyst__*`, `mcp__kev__*`, `Skill`, `Read(./publish/**)`, and the
  4 claude-artifacts tools.
  deny, as a second layer (152 rules), covers:
  - Bash, WebFetch, WebSearch, Write/Edit, Agent, plan mode, and reads of `.env` / `~/.ssh` / `~/.aws`;
  - every other claude-artifacts tool;
  - the Outlook / Teams / SharePoint / Gmail / Google / Chrome / computer-use / browser / remote-devices servers;
  - every DESKTOP-APP server seen in the scheduled test (`terminal`, `ccd_*`, `scheduled-tasks`, `visualize`,
    `easel`, `mcp-registry`, `Claude_Code_iOS_Simulator`), denied at server level;
  - the desktop built-ins `SendUserFile`, `SearchPlugins`, `SuggestPluginInstall`, `SuggestSkills`.

  Reads and writes are blocked outside `agent_run/`, claude.ai connectors are off, and Claude Code's sandbox is
  on (network: NVD, CISA, FIRST only).
- `publish/console.html`: written by `save_brief` in live runs only. It is the one file the agent reads and
  publishes; `state/` stays unreadable to it.
- `.mcp.json`: the `analyst` and `kev` servers only.
- `.claude/skills/`: exact copies of the two skills (regenerate with `.venv/bin/python scripts/build_agent_run.py`;
  a test fails if they drift).

## 1. Create it (once, by hand: about 2 minutes)
Claude desktop app → **Code** tab → **Scheduled** (sidebar) → **New task** → **Set up manually**:
| Field | Value |
|---|---|
| Name | `ciso-morning-brief` |
| Instructions | paste `schedule/task-prompt.md` |
| Advanced settings → General | **Only on this computer** |
| Local folder | **`Project2/agent_run`** (not `Project2`) |
| Schedule | **Manual** (= disabled) |
| Permission mode | **Default (ask)**. The folder's settings switch it to `dontAsk`; do not pick Auto or Bypass (both are disabled by the folder's settings anyway) |
| Model | your choice (the evaluation uses the CLI default; record which you pick) |

If you already created the task with `Project2` as its folder: Edit → Local folder → `Project2/agent_run`.

## 2. Check that the lockdown is really applied (the docs do not say so for scheduled tasks)
The docs say that allow rules in `~/.claude/settings.json` also apply to scheduled tasks. They do NOT say
whether the task folder's own `.claude/settings.json` and `.mcp.json` are loaded. So check once:
1. Click **Run now**, open the run's session, and type `/status`. Under **Setting sources** you should see
   the project settings of `.../Project2/agent_run`. Then `/permissions`: the deny list should show `Bash`,
   `WebFetch`, `mcp__claude_ai_Microsoft_365__*` etc.
2. If the project settings are NOT listed, the task is not locked down. Do not enable it. Tell Claude
   Code, and the fallback is to put the same rules into `~/.claude/settings.json` (user scope), which the docs
   say scheduled tasks load. That would also apply to every other Claude Code session of this macOS user, which
   is why we did not do it by default.
3. The `analyst` server in `agent_run/.mcp.json` may need a one-time approval ("Approve project MCP servers").
   Approve only `analyst` and `kev`.
4. Workspace trust: the first locked-down `claude -p` replay printed "Ignoring 7 permissions.allow entries from
   .claude/settings.json: this workspace has not been trusted". Deny rules and `dontAsk` WERE applied (the
   denied tools were missing from the session); only the allow list waits for trust. Replays pass the same
   allow list on the command line. For the scheduled task, accept the trust dialog for the folder if the app
   shows one. If `/permissions` shows no allow rules, the run will refuse the analyst tools and stop: safe,
   but tell Claude Code.

## 3. One test run (publishes the console once)
The desktop docs say "The `dontAsk` permission mode is available only in the CLI", and the task's own mode
outranks a project `defaultMode`. So in the desktop app the deny list does the work. A tool outside the allow
list that is not denied would prompt, and the unattended run would stall: safe, but tell Claude Code which tool.
Check:
- `state/briefs/<today>.json` and `.md` exist, and `state/console.html` and `agent_run/publish/console.html` were
  rebuilt;
- the private CISO Console Artifact shows today's date;
- the run's transcript has no refused-tool messages other than ones you expect.
If the Artifact did not update, the claude-artifacts tools were not reachable from the scheduled session.
This may be because `disableClaudeAiConnectors` also hides them (undocumented). The brief is still complete
locally; publish from an interactive session ("publish today's console") and tell Claude Code, so the setting
can be reviewed deliberately rather than loosened in a hurry.

## 3b. Stricter alternative: a launchd job running `claude -p` (not set up; documented only)
A macOS launchd agent can run, at 08:00 on weekdays:
`cd Project2/agent_run && claude -p "Run the morning brief for today." --settings .claude/settings.json
--setting-sources project,local --permission-mode dontAsk --strict-mcp-config --mcp-config .mcp.json
--allowedTools mcp__analyst Skill`.
That is exactly how the replays run, and there no desktop-app tool exists. But **Artifact publishing does
not work there**: with `--strict-mcp-config` only the servers in `--mcp-config` load. Our replays' first event
lists `mcp_servers: [analyst]` and no claude-artifacts tools. That job would save the brief and the local console
HTML only, which is our rule for `claude -p` runs anyway. Publishing would then happen in an interactive session.

## 4. Enable (only when you decide to)
Task detail page → **Edit** → Schedule **Weekdays**, time **08:00** (local time = America/New_York for the
demo; the brief's own clock uses `company/settings.toml`). The computer must be awake and the app open at 08:00;
a missed run is caught up once on wake. To disable again: set Schedule back to **Manual** (or Status → Paused).

## What a run costs and does
About 25–45 tool turns and $0.6–0.9 per brief (pilot replays on Opus 5.5, the CLI default). It only reads the NVD,
CISA KEV and FIRST EPSS public feeds, writes into `state/`, and republishes one private Artifact. It never scans
anything and never acts on a ticket. For production, run it as a dedicated macOS user or in a container
(`SECURITY.md`).
