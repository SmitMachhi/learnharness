import * as fs from "node:fs";
import * as path from "node:path";
import { PATHS, GRAPH_FORMAT_FILE, RENDER_SETTINGS_FILE } from "../../config.ts";
import packageJson from "../../package.json";
import { CURRENT_CHAT_VERSION } from "../core/contracts/chat.ts";
import { CURRENT_GRAPH_FORMAT_VERSION } from "../core/contracts/graph.ts";
import { CURRENT_SETTINGS_VERSION } from "../core/settings.ts";
import { emit, subscribe } from "../core/events.ts";
import { acquireHostHold, getActiveHostHold, onHostIdle, withSuppressedHostIdle } from "./host-hold.ts";
import { createPluginAgentService } from "../agent/plugin-agents.ts";
import { createPluginWorkerService } from "../agent/plugin-workers.ts";
import { refreshWorkerRequestAdmission } from "../agent/worker-request-admission.ts";
import { registerJobAbort, unregisterJobAbort } from "../agent/subagents/aborts.ts";
import { createPluginAgentRecordStore } from "../store/plugin-agent-records.ts";
import { createPluginTaskRecordStore, readPluginTaskRecord, recoverPluginTaskRecords } from "../store/plugin-task-records.ts";
import corePluginIds from "../../core-plugins.json";
import { assertGraphFormat } from "../store/graph-format.ts";
import { createPluginLearningData } from "./plugin-learning.ts";
import { createPluginInference } from "./plugin-inference.ts";
import { createPluginBackgroundTool, recoverPluginBackgroundJob } from "./plugin-background-tools.ts";
import { registerPluginWorkerActivity } from "./plugin-worker-activity.ts";
import { deliverJobResult, setPluginJobRecovery } from "./jobs.ts";
import { createPluginHost } from "./plugin-host.ts";
import { createCommunityPluginCatalog } from "./community-plugin-catalog.ts";
import { createPluginTransport } from "./plugin-transport.ts";
import { createPluginDocumentConverter } from "./plugin-documents.ts";
import type { AgentBuildOptions } from "../agent/teacher-agent.ts";
import { stores } from "./stores.ts";
import { isTurnRunning } from "./turn-liveness.ts";
import { compactionInFlight } from "./compaction.ts";

export const pluginDirectory = path.join(/* turbopackIgnore: true */ PATHS.data, "plugins");
// Explicitly staged by build-server, not discovered by Next's filesystem tracer.
const core = {
	directory: path.join(/* turbopackIgnore: true */ PATHS.root, "core-plugins"),
	dataDirectory: path.join(/* turbopackIgnore: true */ PATHS.data, "core-plugin-data"),
	ids: corePluginIds,
};
const coreData = { directory: core.dataDirectory, ids: core.ids };
const DATA_FORMATS = Object.freeze({
	chat: CURRENT_CHAT_VERSION,
	graph: CURRENT_GRAPH_FORMAT_VERSION,
	settings: CURRENT_SETTINGS_VERSION,
});
type Host = ReturnType<typeof createPluginHost>;
interface Runtime { host: Host; ready: Promise<void> }
interface PluginGlobal { __lhPlugins?: Runtime; __lhDesktopLifecycleWired?: boolean }

/** Tell open views and plugins which learning-data files changed on disk outside
 *  the app's own stores (a storage sync pull), so in-memory copies reload. */
export function notifyLearningDataChanged(changedPaths?: readonly string[]): void {
	withSuppressedHostIdle(() => {
		if (!changedPaths) {
			emit("chats-changed", {});
			emit("sources-changed", {});
			emit("activity-changed", {});
			emit("jobs-changed", {});
			emit("plugin-data-changed", {});
			emit("settings-changed", {});
			emit("prompts-changed", {});
			emit("themes-changed", {});
			refreshWorkerRequestAdmission();
			return;
		}
		let chatsChanged = false;
		let graphChanged = false;
		let jobsChanged = false;
		let settingsChanged = false;
		let promptsChanged = false;
		let themesChanged = false;
		const chatIds = new Set<string>();
		const pluginIds = new Set<string>();
		for (const raw of changedPaths) {
			const rel = raw.replace(/\\/g, "/");
			if (rel.startsWith("chats/") && rel.endsWith(".json")) {
				chatsChanged = true;
				const id = rel.slice("chats/".length, -".json".length);
				if (id && !id.includes("/")) chatIds.add(id);
			} else if (rel === "settings.json") {
				settingsChanged = true;
			} else if (rel.startsWith("prompts/")) {
				promptsChanged = true;
			} else if (rel.startsWith("themes/")) {
				themesChanged = true;
			} else if (rel.startsWith("graph/")) {
				graphChanged = true;
				if (rel === "graph/render-settings.json") settingsChanged = true;
			} else if (rel.startsWith("jobs/")) {
				jobsChanged = true;
			} else if (rel.startsWith("core-plugin-data/")) {
				const seg = rel.split("/")[1];
				if (seg) pluginIds.add(seg);
			}
		}
		if (chatsChanged) {
			emit("chats-changed", {});
			for (const chatId of chatIds) emit("record-changed", { chatId });
		}
		if (graphChanged) {
			emit("activity-changed", {});
			emit("sources-changed", {});
		}
		if (jobsChanged) {
			emit("jobs-changed", {});
		}
		if (pluginIds.size > 0) {
			emit("plugin-data-changed", { pluginIds: [...pluginIds] });
		}
		if (settingsChanged) {
			emit("settings-changed", {});
			// The request concurrency limit is read from settings once; a pulled value must apply now.
			refreshWorkerRequestAdmission();
		}
		if (promptsChanged) emit("prompts-changed", {});
		if (themesChanged) emit("themes-changed", {});
	});
}

function wireDesktopQuitIpc(host: Host): void {
	const g = globalThis as typeof globalThis & PluginGlobal;
	if (g.__lhDesktopLifecycleWired || typeof process.send !== "function") return;
	g.__lhDesktopLifecycleWired = true;
	process.on("message", (msg: unknown) => {
		if (!msg || typeof msg !== "object") return;
		const record = msg as { type?: unknown; id?: unknown };
		if (record.type !== "lh:before-quit" || typeof record.id !== "string") return;
		void host.runBeforeQuit().finally(() => {
			try { process.send?.({ type: "lh:before-quit-done", id: record.id }); } catch { /* parent closed */ }
		});
	});
}

/** Single composition for every Next entry. Importing this module does not load
 * plugin code or touch plugin storage; instrumentation (or a route) initializes it. */
function runtime(): Runtime {
	const global = globalThis as typeof globalThis & PluginGlobal;
	if (global.__lhPlugins) return global.__lhPlugins;
	const learning = createPluginLearningData({
		directory: PATHS.data, chatStore: stores.chatStore, graphStore: stores.graphStore,
		isBusy: isTurnRunning, isCompacting: compactionInFlight,
		readMetadata(name) {
			assertGraphFormat();
			try { return JSON.parse(fs.readFileSync(name === "format.json" ? GRAPH_FORMAT_FILE : RENDER_SETTINGS_FILE, "utf8")); }
			catch (error) { if ((error as NodeJS.ErrnoException).code === "ENOENT") return null; throw error; }
		},
	});
	const installationErrors: Record<string, string> = Object.create(null);
	const host = createPluginHost({
		directory: pluginDirectory, core, appVersion: packageJson.version, installationErrors,
		// The process-global runtime owns one admission slot across all plugins
		// and every separately compiled Next route module.
		convertDocument: createPluginDocumentConverter().convert,
		createServices({ manifest, dataDirectory, signal }) {
			const inference = createPluginInference({ signal, dataDirectory });
			const agents = createPluginAgentService({
				store: createPluginAgentRecordStore(path.join(/* turbopackIgnore: true */ dataDirectory, "agents")),
				engineFor: inference.engineFor, onUsage: inference.onUsage, signal,
				onChange: () => { if (!signal.aborted) emit("plugin-message", { pluginId: manifest.id, topic: "agents-changed" }); },
			});
			const workerActivity = registerPluginWorkerActivity({
				pluginId: manifest.id, pluginName: manifest.name, signal,
				cancel: taskId => workers.cancel(taskId),
			});
			const workers = createPluginWorkerService({
				store: createPluginTaskRecordStore(path.join(/* turbopackIgnore: true */ dataDirectory, "tasks")),
				engineFor: inference.engineFor, onUsage: inference.onUsage, signal,
				onChange: workerActivity,
			});
			return { learning, inference: inference.inference, agents, workers,
				createBackgroundTool(context, definition) {
					return createPluginBackgroundTool({
						pluginId: manifest.id, context, definition, workers, signal, jobStore: stores.jobStore,
						deliver: deliverJobResult, isActive: () => !signal.aborted,
						registerAbort: registerJobAbort, unregisterAbort: unregisterJobAbort,
					});
				},
			};
		},
		subscribeEvents: subscribe,
		hostLifecycle: {
			learningDirectory: PATHS.data,
			dataFormats: DATA_FORMATS,
			acquireHold: acquireHostHold,
			holdActive: () => getActiveHostHold().active,
			onIdle: onHostIdle,
			notifyDataChanged: notifyLearningDataChanged,
		},
		onChange: communityEnabled => emit("plugins-changed", { communityEnabled }),
		onNotification: (notification) => emit("plugin-message", notification),
	});
	wireDesktopQuitIpc(host);
	// Defer recovery/activation until the process-wide holder is published.
	const ready = Promise.resolve().then(async () => {
		setPluginJobRecovery(job => recoverPluginBackgroundJob(job, {
			jobStore: stores.jobStore, deliver: deliverJobResult,
			readTask: (pluginId, taskId, requestId) => readPluginTaskRecord(pluginDirectory, pluginId, taskId, requestId, coreData),
			registerAbort: registerJobAbort, unregisterAbort: unregisterJobAbort,
		}));
		// Exclusive bootstrap sweep, including disabled packages whose services
		// will not construct. Read-only job recovery never activates plugin code.
		for (const [id, error] of Object.entries(recoverPluginTaskRecords(pluginDirectory, coreData))) {
			installationErrors[id] = `Task recovery failed: ${error}`;
		}
		// List and Off stay available during asynchronous saved community activation.
		await host.initialize({ backgroundCommunity: true });
	});
	global.__lhPlugins = { host, ready };
	return global.__lhPlugins;
}

export async function initializePlugins(): Promise<void> { await runtime().ready; }
export async function getPluginHost(): Promise<Host> {
	const { host, ready } = runtime();
	await ready;
	return host;
}
/** Await startup once; actual factories run synchronously during per-turn Agent construction. */
export async function getPluginAgentContributions(): Promise<NonNullable<AgentBuildOptions["pluginContributions"]>> {
	return (await getPluginHost()).agentContributions;
}
/** Await startup before reading canonical truth; the returned resolver itself is synchronous. */
export async function getPluginQuestionTypeResolver(): Promise<Host["resolveQuestionType"]> {
	return (await getPluginHost()).resolveQuestionType;
}
export const pluginTransport = createPluginTransport({ getHost: getPluginHost, directory: pluginDirectory });

export const communityPluginCatalog = createCommunityPluginCatalog({ getHost: getPluginHost, appVersion: packageJson.version, coreIds: core.ids });
