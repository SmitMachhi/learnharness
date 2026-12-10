# GitHub Sync (Core Plugin)

Cross-device backup and sync for LearnHarness over GitHub HTTPS — zero `git` binary required, zero runtime npm dependencies, zero server hosting.

## What syncs (strict allowlist)

- `chats/<id>.json` — lossless deterministic split-brain forking if two devices answer the same session independently.
- `jobs/<id>.json` — settled jobs only (`status !== "running"`).
- `graph/{nodes,chains,sessions,coverage}.jsonl` — 3-way deletion-safe line-set merge.
- `graph/{sources,source-organization,render-settings,format}.json` — with schema-version refusal on older app builds.
- `prompts/**/*.md` and `themes/<id>.json`.
- `settings.json` — portable preferences only; keeps `models`, `agent.models`, `agent.search`, `agent.fileAccess`, `customProvider`, `dictation`, and `claudeCode` strictly device-local so different APIs and OSes never break each other.
- `core-plugin-data/flashcards/` — merges FSRS-6 reviews, schedules, decks, and propositions while keeping `modelOverride` local; Flashcards reloads live from disk via `plugin-data-changed` with no restart required.
- `core-plugin-data/{drawing-pad,rich-code-blocks,coding-questions}/settings.json`.

## What never syncs

- `auth.json` and subscription credentials (outside `LH_DATA_DIR`).
- Third-party `plugins/*` code and `plugins/*/data/` (prevents leaking third-party keys).
- `core-plugin-data/coding-questions/test-runs/`, `usage.jsonl`, `agents/`, `tasks/`.
- `graph/positions.json`, `graph-backup-*/`, `debug/`, `*.tmp-*`, and this plugin's own `credentials.json`.

## Honest limits

- Single files larger than 45 MiB are skipped with a warning (GitHub REST blob cap).
- Imported notes `sources.json` IDs hash absolute local file paths, which remain OS-specific.
- Optional AES-256-GCM encryption encrypts file contents on this device (binding each file path as AAD); file paths and sizes remain visible on GitHub. Offering a passphrase during initial setup encrypts commit #1 directly so plaintext never touches GitHub history; toggling encryption later rewrites branch history via an orphan commit.
- Local token and derived key storage use `0o600` in `core-plugin-data/github-sync/credentials.json` (never returned to UI or synced).
- On quit, the app waits up to 15 seconds for a running sync to finish and then runs one last sync. A Windows shutdown or sign-out, a crash, or a killed process skips that last sync; changes since the previous sync go up on the next one.
- Background job results still waiting for their chat stay on this device until delivered, so they never arrive twice.
