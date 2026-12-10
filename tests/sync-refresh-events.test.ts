import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { after, it } from "node:test";

// Server imports happen only after redirecting all app storage to a fresh directory.
const DATA = fs.mkdtempSync(path.join(os.tmpdir(), "sync-refresh-events-"));
process.env.LH_DATA_DIR = DATA;
process.env.LH_AUTH_FILE = path.join(DATA, "auth.json");
after(() => fs.rmSync(DATA, { recursive: true, force: true }));

const { subscribe } = await import("../src/core/events.ts");
const { notifyLearningDataChanged } = await import("../src/server/plugins.ts");
const { writeSettings } = await import("../src/store/settings.ts");
const { writeRenderSettings } = await import("../src/store/render-settings.ts");
const { promptOverrides } = await import("../src/store/prompt-overrides.ts");
const { themeStore } = await import("../src/store/themes.ts");

function collect(run: () => void): string[] {
	const seen: string[] = [];
	const off = subscribe((event) => { seen.push(event.type); });
	try { run(); } finally { off(); }
	return seen;
}

it("a sync pull of settings, render settings, prompts or themes tells open views to reload", () => {
	assert.deepEqual(collect(() => notifyLearningDataChanged(["settings.json"])), ["settings-changed"]);
	assert.deepEqual(
		collect(() => notifyLearningDataChanged(["graph/render-settings.json"])),
		["activity-changed", "sources-changed", "settings-changed"],
	);
	assert.deepEqual(collect(() => notifyLearningDataChanged(["prompts\\teacher\\intro.md"])), ["prompts-changed"]);
	assert.deepEqual(collect(() => notifyLearningDataChanged(["themes/ocean.json"])), ["themes-changed"]);
	assert.deepEqual(collect(() => notifyLearningDataChanged(["chats/c1.json"])), ["chats-changed", "record-changed"]);
	const everything = collect(() => notifyLearningDataChanged());
	for (const type of ["settings-changed", "prompts-changed", "themes-changed", "plugin-data-changed"]) {
		assert.ok(everything.includes(type), `${type} on an unscoped change`);
	}
});

it("app saves of the same files send the same reload signals", () => {
	assert.deepEqual(collect(() => writeSettings({ version: 1 })), ["settings-changed"]);
	assert.ok(collect(() => writeRenderSettings({})).includes("settings-changed"));
	assert.deepEqual(collect(() => promptOverrides.writeOverride("teacher/10-intro.md", "Hello")), ["prompts-changed"]);
	assert.deepEqual(collect(() => promptOverrides.deleteOverride("teacher/10-intro.md")), ["prompts-changed"]);
	const theme = { name: "Ocean", mode: "dark" as const, colors: {} };
	assert.deepEqual(collect(() => themeStore.writeTheme("ocean", theme as never)), ["themes-changed"]);
	assert.deepEqual(collect(() => themeStore.deleteTheme("ocean")), ["themes-changed"]);
});
