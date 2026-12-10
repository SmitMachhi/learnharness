/**
 * Cooperative process-wide write hold & idle detector for storage/sync plugins.
 *
 * Usage:
 *   - acquireHostHold(pluginId, reason): grants an exclusive hold only when no
 *     turn, compaction, extraction or live sub-agent job is running. Returns
 *     null if busy or another hold is active.
 *   - holdRequestRefusal(request): called by proxy.ts; blocks mutating HTTP
 *     methods (POST/PUT/PATCH/DELETE) with 503 while a hold is active, except
 *     DELETE /api/hold and the holding plugin's own /api/plugins/<id>/call.
 *   - onHostIdle(listener): debounced busy->idle callback fired after active
 *     work settles, never triggered by releasing a hold.
 *
 * Honest limits:
 *   - Cooperative and process-local only. Does not lock files against external
 *     OS processes touching LH_DATA_DIR outside LearnHarness.
 *   - Stored on globalThis so every separately bundled Next.js route module
 *     shares one lock (same pattern as turn-liveness.ts and compaction.ts).
 */

import { emit, subscribe, type ServerEvent } from "../core/events.ts";
import type { PluginHostHold } from "../core/plugins.ts";
import { hasLiveJobs } from "../agent/subagents/aborts.ts";
import { extractionStatuses } from "../agent/subagents/extraction.ts";
import { hasRunningCompactions } from "./compaction.ts";
import { hasActivePumps } from "./jobs.ts";
import { pluginWorkerActivities } from "./plugin-worker-activity.ts";
import { hasActiveSideChats } from "./side-chat.ts";
import { hasRunningTurns } from "./turn-liveness.ts";
import { hasHostWork } from "./host-work.ts";

export interface ActiveHoldSnapshot {
	readonly active: boolean;
	readonly pluginId?: string;
	readonly reason?: string;
}

export interface HostHoldDeps {
	isBusy(): boolean;
	subscribe(listener: (event: ServerEvent) => void): () => void;
	emitHoldChanged(payload: { active: boolean; reason?: string }): void;
	idleDebounceMs?: number;
	cancelGraceMs?: number;
}

interface ActiveHoldEntry {
	readonly token: symbol;
	readonly pluginId: string;
	readonly reason: string;
	readonly controller: AbortController;
	cancelTimer: ReturnType<typeof setTimeout> | null;
}

const MUTATING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);
const IDLE_TRIGGER_EVENTS = new Set<ServerEvent["type"]>([
	"turn-settled",
	"jobs-changed",
	"activity-changed",
	"compaction-changed",
]);
const DEFAULT_IDLE_DEBOUNCE_MS = 15_000;
const DEFAULT_CANCEL_GRACE_MS = 10_000;

export function createHostHold(deps: HostHoldDeps) {
	const debounceMs = deps.idleDebounceMs ?? DEFAULT_IDLE_DEBOUNCE_MS;
	const cancelGraceMs = deps.cancelGraceMs ?? DEFAULT_CANCEL_GRACE_MS;
	let current: ActiveHoldEntry | null = null;
	let idleSuppressedDepth = 0;
	const idleListeners = new Set<() => void>();
	let idleTimer: ReturnType<typeof setTimeout> | null = null;
	let unsubscribeBus: (() => void) | null = null;

	function clearIdleTimer() {
		if (idleTimer !== null) {
			clearTimeout(idleTimer);
			idleTimer = null;
		}
	}

	function scheduleIdleCheck() {
		if (idleSuppressedDepth > 0 || idleListeners.size === 0 || current !== null) return;
		clearIdleTimer();
		idleTimer = setTimeout(() => {
			idleTimer = null;
			if (idleSuppressedDepth > 0 || current !== null || deps.isBusy()) return;
			for (const listener of [...idleListeners]) {
				try { listener(); }
				catch (error) { console.error("[host-hold] idle listener failed:", error); }
			}
		}, debounceMs);
		if (typeof idleTimer === "object" && "unref" in idleTimer) idleTimer.unref();
	}

	function ensureBusSubscription() {
		if (unsubscribeBus !== null || idleListeners.size === 0) return;
		unsubscribeBus = deps.subscribe((event) => {
			if (idleSuppressedDepth > 0) return;
			if (event.type === "turn-started") {
				clearIdleTimer();
				return;
			}
			if (IDLE_TRIGGER_EVENTS.has(event.type) && !deps.isBusy()) {
				scheduleIdleCheck();
			}
		});
	}

	function releaseEntry(entry: ActiveHoldEntry) {
		if (entry.cancelTimer !== null) {
			clearTimeout(entry.cancelTimer);
			entry.cancelTimer = null;
		}
		if (current?.token !== entry.token) return;
		current = null;
		deps.emitHoldChanged({ active: false });
	}

	function armCancelGrace(entry: ActiveHoldEntry) {
		if (entry.cancelTimer !== null || current?.token !== entry.token) return;
		entry.cancelTimer = setTimeout(() => {
			entry.cancelTimer = null;
			releaseEntry(entry);
		}, cancelGraceMs);
		if (typeof entry.cancelTimer === "object" && "unref" in entry.cancelTimer) entry.cancelTimer.unref();
	}

	function acquire(pluginId: string, reason: string, parentSignal?: AbortSignal): PluginHostHold | null {
		const trimmed = reason.trim();
		if (!pluginId || !trimmed) throw new Error("Host hold requires a pluginId and non-empty reason.");
		if (parentSignal?.aborted || current !== null || deps.isBusy()) return null;
		clearIdleTimer();
		const controller = new AbortController();
		const entry: ActiveHoldEntry = { token: Symbol("host-hold"), pluginId, reason: trimmed, controller, cancelTimer: null };
		current = entry;
		const onParentAbort = () => {
			controller.abort(parentSignal?.reason);
			// Keep exclusion intact while the holder cooperatively unwinds; safety timer caps hung holders.
			armCancelGrace(entry);
		};
		parentSignal?.addEventListener("abort", onParentAbort, { once: true });
		deps.emitHoldChanged({ active: true, reason: trimmed });
		return {
			signal: controller.signal,
			release() {
				parentSignal?.removeEventListener("abort", onParentAbort);
				releaseEntry(entry);
			},
		};
	}

	function cancel(): boolean {
		if (current === null) return false;
		const entry = current;
		entry.controller.abort(new Error("Hold cancelled by user."));
		// Do not clear current before the holder finishes unwinding and calls release().
		armCancelGrace(entry);
		return true;
	}

	function suppressIdle<T>(fn: () => T): T {
		idleSuppressedDepth++;
		try { return fn(); }
		finally { idleSuppressedDepth--; }
	}

	function snapshot(): ActiveHoldSnapshot {
		return current === null
			? { active: false }
			: { active: true, pluginId: current.pluginId, reason: current.reason };
	}

	function onIdle(listener: () => void): () => void {
		idleListeners.add(listener);
		ensureBusSubscription();
		return () => {
			idleListeners.delete(listener);
			if (idleListeners.size === 0) {
				clearIdleTimer();
				unsubscribeBus?.();
				unsubscribeBus = null;
			}
		};
	}

	function requestRefusal(request: { method: string; nextUrl?: { pathname: string }; url: string }): string | null {
		if (current === null) return null;
		if (!MUTATING_METHODS.has(request.method.toUpperCase())) return null;
		const pathname = request.nextUrl?.pathname ?? new URL(request.url, "http://127.0.0.1").pathname;
		if (request.method.toUpperCase() === "DELETE" && pathname === "/api/hold") return null;
		const ownPrefix = `/api/plugins/${encodeURIComponent(current.pluginId)}/call`;
		if (pathname === ownPrefix) return null;
		return `${current.reason}. Try again in a moment.`;
	}

	return {
		acquire,
		cancel,
		snapshot,
		onIdle,
		suppressIdle,
		isIdle: () => current === null && !deps.isBusy(),
		requestRefusal,
	};
}

type HostHoldController = ReturnType<typeof createHostHold>;
interface HostHoldGlobal { __lhHostHold?: HostHoldController }

function defaultController(): HostHoldController {
	const g = globalThis as typeof globalThis & HostHoldGlobal;
	return (g.__lhHostHold ??= createHostHold({
		isBusy: () =>
			hasRunningTurns() ||
			hasRunningCompactions() ||
			extractionStatuses().length > 0 ||
			hasLiveJobs() ||
			hasActiveSideChats() ||
			hasActivePumps() ||
			pluginWorkerActivities().length > 0 ||
			hasHostWork(),
		subscribe,
		emitHoldChanged: (payload) => emit("hold-changed", payload),
	}));
}

export function acquireHostHold(pluginId: string, reason: string, parentSignal?: AbortSignal): PluginHostHold | null {
	return defaultController().acquire(pluginId, reason, parentSignal);
}

export function cancelActiveHostHold(): boolean {
	return defaultController().cancel();
}

export function getActiveHostHold(): ActiveHoldSnapshot {
	return defaultController().snapshot();
}

export function isHostHoldActive(): boolean {
	return defaultController().snapshot().active;
}

export function withSuppressedHostIdle<T>(fn: () => T): T {
	return defaultController().suppressIdle(fn);
}

export function onHostIdle(listener: () => void): () => void {
	return defaultController().onIdle(listener);
}

export function holdRequestRefusal(request: { method: string; nextUrl?: { pathname: string }; url: string }): string | null {
	return defaultController().requestRefusal(request);
}
