import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { describe, it } from "node:test";
import {
	MACHINE_LOCAL_AGENT_SETTING_KEYS,
	MACHINE_LOCAL_SETTING_KEYS,
	type AgentSettings,
	type UserSettings,
} from "../src/core/settings.ts";
import { LOCAL_AGENT_SETTINGS, LOCAL_TOP_SETTINGS } from "../plugins/github-sync/src/merge.ts";
import { createHostHold } from "../src/server/host-hold.ts";
import { createPluginHost } from "../src/server/plugin-host.ts";

function makeTempDir(prefix: string): string {
	return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writePlugin(root: string, id: string, backendCode: string): void {
	const dist = path.join(root, id, "dist");
	fs.mkdirSync(dist, { recursive: true });
	fs.writeFileSync(
		path.join(dist, "manifest.json"),
		JSON.stringify({
			apiVersion: 1,
			id,
			name: id,
			version: "0.1.0",
			minAppVersion: "0.7.0",
			backend: "backend.cjs",
		}),
	);
	fs.writeFileSync(path.join(dist, "backend.cjs"), backendCode);
}

describe("plugin lifecycle hooks (beforeQuit, ctx.host, settings classification)", () => {
	it("exposes ctx.host (acquireHold, onIdle, notifyDataChanged, dataFormats) and runs beforeQuit cleanly", async () => {
		const root = makeTempDir("lh-lifecycle-");
		const learningDir = path.join(root, "data");
		const pluginsDir = path.join(learningDir, "plugins");
		fs.mkdirSync(pluginsDir, { recursive: true });
		fs.writeFileSync(
			path.join(learningDir, "plugins-state.json"),
			JSON.stringify({ version: 1, enabled: { "alpha-sync": true }, communityEnabled: true }),
		);

		const logFile = path.join(learningDir, "order.log");
		writePlugin(
			pluginsDir,
			"alpha-sync",
			`
			const fs = require("node:fs");
			const path = require("node:path");
			exports.beforeQuit = async (ctx) => {
				fs.appendFileSync(path.join(ctx.learningDirectory, "order.log"), "beforeQuit:" + ctx.dataFormats.chat + "\\n");
			};
			exports.activate = (ctx) => {
				fs.appendFileSync(path.join(${JSON.stringify(learningDir)}, "order.log"), "activate-alpha:" + Boolean(ctx.host) + "\\n");
				ctx.handle("notify-check", async () => {
					ctx.host.notifyDataChanged(["chats/c1.json", "core-plugin-data/flashcards/flashcards.json"]);
					return { formats: ctx.host.dataFormats };
				});
			};
			`,
		);

		const hold = createHostHold({
			isBusy: () => false,
			subscribe: () => () => {},
			emitHoldChanged: () => {},
		});
		const notified: string[][] = [];
		const host = createPluginHost({
			directory: pluginsDir,
			appVersion: "0.7.0",
			createServices: () => ({
				learning: {} as never,
				inference: {} as never,
				agents: { dispose() {} } as never,
				workers: { dispose() {} } as never,
				createBackgroundTool: () => ({}) as never,
			}),
			hostLifecycle: {
				learningDirectory: learningDir,
				dataFormats: { chat: 2, graph: 1, settings: 1 },
				acquireHold: hold.acquire,
				onIdle: hold.onIdle,
				notifyDataChanged: (paths) => { notified.push([...(paths ?? [])]); },
			},
		});

		try {
			await host.initialize();

			const result = await host.call("alpha-sync", "notify-check") as { formats: { chat: number } };
			assert.equal(result.formats.chat, 2);
			assert.deepEqual(notified, [["chats/c1.json", "core-plugin-data/flashcards/flashcards.json"]]);

			await host.runBeforeQuit(2_000);
			const lines = fs.readFileSync(logFile, "utf8").trim().split("\n");
			assert.deepEqual(lines, ["activate-alpha:true", "beforeQuit:2"]);
		} finally {
			await host.dispose();
			fs.rmSync(root, { recursive: true, force: true });
		}
	});

	it("aborts slow beforeQuit hooks at the timeout boundary without hanging", async () => {
		const root = makeTempDir("lh-timeout-");
		const learningDir = path.join(root, "data");
		const pluginsDir = path.join(learningDir, "plugins");
		fs.mkdirSync(pluginsDir, { recursive: true });
		fs.writeFileSync(
			path.join(learningDir, "plugins-state.json"),
			JSON.stringify({ version: 1, enabled: { "slow-sync": true }, communityEnabled: true }),
		);

		const abortedFlag = path.join(learningDir, "aborted.txt");
		writePlugin(
			pluginsDir,
			"slow-sync",
			`
			const fs = require("node:fs");
			exports.activate = () => {};
			exports.beforeQuit = (ctx) => new Promise((resolve) => {
				ctx.signal.addEventListener("abort", () => {
					fs.writeFileSync(${JSON.stringify(abortedFlag)}, "aborted");
					resolve();
				}, { once: true });
			});
			`,
		);

		const hold = createHostHold({
			isBusy: () => false,
			subscribe: () => () => {},
			emitHoldChanged: () => {},
		});
		const host = createPluginHost({
			directory: pluginsDir,
			appVersion: "0.7.0",
			createServices: () => ({
				learning: {} as never,
				inference: {} as never,
				agents: { dispose() {} } as never,
				workers: { dispose() {} } as never,
				createBackgroundTool: () => ({}) as never,
			}),
			hostLifecycle: {
				learningDirectory: learningDir,
				dataFormats: { chat: 2, graph: 1, settings: 1 },
				acquireHold: hold.acquire,
				onIdle: hold.onIdle,
			},
		});

		try {
			await host.initialize();
			const started = Date.now();
			await host.runBeforeQuit(60);
			assert.ok(Date.now() - started < 1_000);
			assert.equal(fs.readFileSync(abortedFlag, "utf8"), "aborted");
		} finally {
			await host.dispose();
			fs.rmSync(root, { recursive: true, force: true });
		}
	});

	it("bounds non-cooperative hung beforeQuit hooks and skips beforeQuit when the host is busy", async () => {
		const root = makeTempDir("lh-hung-");
		const learningDir = path.join(root, "data");
		const pluginsDir = path.join(learningDir, "plugins");
		fs.mkdirSync(pluginsDir, { recursive: true });
		fs.writeFileSync(
			path.join(learningDir, "plugins-state.json"),
			JSON.stringify({ version: 1, enabled: { "hung-sync": true }, communityEnabled: true }),
		);

		const quitRanFile = path.join(learningDir, "quit-ran.txt");
		writePlugin(
			pluginsDir,
			"hung-sync",
			`
			const fs = require("node:fs");
			exports.beforeQuit = () => {
				fs.writeFileSync(${JSON.stringify(quitRanFile)}, "ran");
				return new Promise(() => { /* never settles even on abort */ });
			};
			exports.activate = () => {};
			`,
		);

		let busy = true;
		const hold = createHostHold({
			isBusy: () => busy,
			subscribe: () => () => {},
			emitHoldChanged: () => {},
		});
		const host = createPluginHost({
			directory: pluginsDir,
			appVersion: "0.7.0",
			createServices: () => ({
				learning: {} as never,
				inference: {} as never,
				agents: { dispose() {} } as never,
				workers: { dispose() {} } as never,
				createBackgroundTool: () => ({}) as never,
			}),
			hostLifecycle: {
				learningDirectory: learningDir,
				dataFormats: { chat: 2, graph: 1, settings: 1 },
				acquireHold: hold.acquire,
				onIdle: hold.onIdle,
			},
		});

		try {
			await host.initialize();
			// While native work is busy (acquireHold returns null), beforeQuit must be skipped.
			await host.runBeforeQuit(200);
			assert.equal(fs.existsSync(quitRanFile), false);

			// Once idle, a non-cooperative hung beforeQuit is still bounded by the timeout.
			busy = false;
			const started = Date.now();
			await host.runBeforeQuit(50);
			assert.ok(Date.now() - started < 1_000, "non-cooperative beforeQuit must not deadlock quit");
			assert.equal(fs.existsSync(quitRanFile), true);
		} finally {
			await host.dispose();
			fs.rmSync(root, { recursive: true, force: true });
		}
	});

	it("waits for a sync already holding writes, then runs beforeQuit, and keeps the hold until a timed-out hook stops", async () => {
		const root = makeTempDir("lh-quit-wait-");
		const learningDir = path.join(root, "data");
		const pluginsDir = path.join(learningDir, "plugins");
		fs.mkdirSync(pluginsDir, { recursive: true });
		fs.writeFileSync(
			path.join(learningDir, "plugins-state.json"),
			JSON.stringify({ version: 1, enabled: { "wait-sync": true }, communityEnabled: true }),
		);
		const quitRanFile = path.join(learningDir, "quit-ran.txt");
		const unwindMs = 150;
		writePlugin(
			pluginsDir,
			"wait-sync",
			`
			const fs = require("node:fs");
			exports.activate = () => {};
			exports.beforeQuit = (ctx) => new Promise((resolve) => {
				fs.appendFileSync(${JSON.stringify(quitRanFile)}, "ran\\n");
				// Cooperative, but needs time to unwind after an abort (a request in flight).
				ctx.signal.addEventListener("abort", () => setTimeout(resolve, ${unwindMs}), { once: true });
			});
			`,
		);
		const hold = createHostHold({ isBusy: () => false, subscribe: () => () => {}, emitHoldChanged: () => {} });
		const host = createPluginHost({
			directory: pluginsDir,
			appVersion: "0.7.0",
			createServices: () => ({
				learning: {} as never,
				inference: {} as never,
				agents: { dispose() {} } as never,
				workers: { dispose() {} } as never,
				createBackgroundTool: () => ({}) as never,
			}),
			hostLifecycle: {
				learningDirectory: learningDir,
				dataFormats: { chat: 2, graph: 1, settings: 1 },
				acquireHold: hold.acquire,
				holdActive: () => hold.snapshot().active,
				onIdle: hold.onIdle,
			},
		});
		try {
			await host.initialize();
			// A sync is running: it holds writes and finishes 200 ms into quit.
			const syncHold = hold.acquire("other-sync", "Other sync is syncing");
			assert.ok(syncHold);
			setTimeout(() => syncHold.release(), 200);
			const started = Date.now();
			const quitting = host.runBeforeQuit(500);
			// The hook ran after the sync released, then hit the budget and was aborted.
			await quitting;
			const elapsed = Date.now() - started;
			assert.ok(elapsed >= 200 && elapsed < 1_500, `quit waited for the sync (${elapsed} ms)`);
			assert.equal(fs.readFileSync(quitRanFile, "utf8"), "ran\n");
			// The hook is still unwinding: its hold must keep writers out until it stops.
			assert.equal(hold.snapshot().active, true, "hold kept while the timed-out hook unwinds");
			await new Promise((resolve) => setTimeout(resolve, unwindMs + 100));
			assert.equal(hold.snapshot().active, false, "hold released once the hook stopped");
		} finally {
			await host.dispose();
			fs.rmSync(root, { recursive: true, force: true });
		}
	});

	it("keeps core MACHINE_LOCAL_SETTING_KEYS exhaustive against UserSettings/AgentSettings and in lockstep with github-sync", () => {
		// Compile-time exhaustiveness: adding any new known key to UserSettings or AgentSettings
		// without classifying it as portable or local fails TypeScript typecheck!
		type KnownUserSettingsKey = Exclude<keyof UserSettings, string & {}> extends never
			? "version" | "general" | "dictation" | "claudeCode" | "agent" | "models" | "customProvider" | "appearance" | "graph" | "compaction"
			: never;
		type KnownKeys = { [K in keyof UserSettings as string extends K ? never : K]: "portable" | "local" };
		const topClassification: KnownKeys = {
			version: "portable",
			general: "portable",
			dictation: "local",
			claudeCode: "local",
			agent: "portable",
			models: "local",
			customProvider: "local",
			appearance: "portable",
			graph: "portable",
			compaction: "portable",
		};
		const agentClassification: Record<keyof AgentSettings, "portable" | "local"> = {
			workerRequestConcurrency: "portable",
			models: "local",
			tools: "portable",
			search: "local",
			graphTools: "portable",
			prompts: "portable",
			fileAccess: "local",
		};
		void (null as unknown as KnownUserSettingsKey);

		const expectedLocalTop = Object.entries(topClassification)
			.filter(([, kind]) => kind === "local")
			.map(([k]) => k)
			.sort();
		const expectedLocalAgent = Object.entries(agentClassification)
			.filter(([, kind]) => kind === "local")
			.map(([k]) => k)
			.sort();

		assert.deepEqual([...MACHINE_LOCAL_SETTING_KEYS].sort(), expectedLocalTop);
		assert.deepEqual([...MACHINE_LOCAL_AGENT_SETTING_KEYS].sort(), expectedLocalAgent);
		assert.deepEqual([...LOCAL_TOP_SETTINGS].sort(), [...MACHINE_LOCAL_SETTING_KEYS].sort());
		assert.deepEqual([...LOCAL_AGENT_SETTINGS].sort(), [...MACHINE_LOCAL_AGENT_SETTING_KEYS].sort());
	});
});
