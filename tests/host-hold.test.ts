import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { ServerEvent } from "../src/core/events.ts";
import { createHostHold } from "../src/server/host-hold.ts";

function fakeBus() {
	const listeners = new Set<(event: ServerEvent) => void>();
	return {
		subscribe(fn: (event: ServerEvent) => void) {
			listeners.add(fn);
			return () => listeners.delete(fn);
		},
		emit(event: ServerEvent) {
			for (const fn of [...listeners]) fn(event);
		},
	};
}

describe("host-hold", () => {
	it("grants exclusive hold when idle, blocks mutating routes, allows reads/cancel/holder calls", () => {
		const bus = fakeBus();
		const holdEvents: Array<{ active: boolean; reason?: string }> = [];
		let busy = false;
		const controller = createHostHold({
			isBusy: () => busy,
			subscribe: bus.subscribe,
			emitHoldChanged: (p) => holdEvents.push(p),
		});

		const hold = controller.acquire("github-sync", "GitHub Sync is syncing");
		assert.ok(hold);
		assert.deepEqual(controller.snapshot(), {
			active: true,
			pluginId: "github-sync",
			reason: "GitHub Sync is syncing",
		});
		assert.equal(controller.acquire("other", "Other sync"), null);

		// Mutating API calls are refused with the hold reason.
		assert.match(controller.requestRefusal({ method: "POST", url: "http://127.0.0.1/api/chat" }) ?? "", /GitHub Sync is syncing/);
		assert.match(controller.requestRefusal({ method: "PUT", url: "http://127.0.0.1/api/settings/general" }) ?? "", /GitHub Sync is syncing/);
		// GET reads, DELETE /api/hold, and the holder's own call endpoint stay allowed.
		assert.equal(controller.requestRefusal({ method: "GET", url: "http://127.0.0.1/api/chats" }), null);
		assert.equal(controller.requestRefusal({ method: "DELETE", url: "http://127.0.0.1/api/hold" }), null);
		assert.equal(controller.requestRefusal({ method: "POST", url: "http://127.0.0.1/api/plugins/github-sync/call" }), null);
		// Other plugins' mutating calls remain blocked.
		assert.ok(controller.requestRefusal({ method: "POST", url: "http://127.0.0.1/api/plugins/flashcards/call" }));

		hold.release();
		assert.deepEqual(controller.snapshot(), { active: false });
		assert.equal(controller.requestRefusal({ method: "POST", url: "http://127.0.0.1/api/chat" }), null);
		assert.deepEqual(holdEvents, [
			{ active: true, reason: "GitHub Sync is syncing" },
			{ active: false },
		]);

		// Refuses when native work is running.
		busy = true;
		assert.equal(controller.acquire("github-sync", "Sync"), null);
	});

	it("aborts hold signal on cancel without releasing exclusion until holder releases (or grace expires)", async () => {
		const bus = fakeBus();
		const controller = createHostHold({
			isBusy: () => false,
			subscribe: bus.subscribe,
			emitHoldChanged: () => {},
			cancelGraceMs: 40,
		});

		const hold = controller.acquire("github-sync", "Syncing")!;
		assert.equal(hold.signal.aborted, false);
		assert.equal(controller.cancel(), true);
		assert.equal(hold.signal.aborted, true);
		// Exclusion stays active while holder cooperatively unwinds!
		assert.equal(controller.snapshot().active, true);
		hold.release();
		assert.equal(controller.snapshot().active, false);

		// Uncooperative holder still expires safely after cancelGraceMs.
		const parent = new AbortController();
		const hold2 = controller.acquire("github-sync", "Syncing again", parent.signal)!;
		parent.abort(new Error("plugin disabled"));
		assert.equal(hold2.signal.aborted, true);
		assert.equal(controller.snapshot().active, true);
		await new Promise((r) => setTimeout(r, 70));
		assert.equal(controller.snapshot().active, false);
	});

	it("fires onIdle after debounced settle, suppresses during new turn, hold release, or suppressIdle", async () => {
		const bus = fakeBus();
		let busy = false;
		const controller = createHostHold({
			isBusy: () => busy,
			subscribe: bus.subscribe,
			emitHoldChanged: () => {},
			idleDebounceMs: 25,
		});

		let fires = 0;
		const off = controller.onIdle(() => { fires++; });

		// A turn settles -> idle fires once after debounce.
		bus.emit({ type: "turn-settled", chatId: "c1" });
		await new Promise((r) => setTimeout(r, 60));
		assert.equal(fires, 1);

		// A new turn starts before debounce expires -> cancels pending idle fire.
		bus.emit({ type: "turn-settled", chatId: "c1" });
		bus.emit({ type: "turn-started", chatId: "c2" });
		await new Promise((r) => setTimeout(r, 60));
		assert.equal(fires, 1);

		// Acquiring and releasing a hold never triggers onIdle by itself.
		const hold = controller.acquire("github-sync", "Sync")!;
		hold.release();
		await new Promise((r) => setTimeout(r, 60));
		assert.equal(fires, 1);

		// Events emitted inside suppressIdle (like post-sync notifyDataChanged) never re-trigger onIdle!
		controller.suppressIdle(() => {
			bus.emit({ type: "activity-changed" } as ServerEvent);
			bus.emit({ type: "jobs-changed" });
		});
		await new Promise((r) => setTimeout(r, 60));
		assert.equal(fires, 1);

		// Busy check at timer expiry prevents firing.
		busy = true;
		bus.emit({ type: "jobs-changed" });
		await new Promise((r) => setTimeout(r, 60));
		assert.equal(fires, 1);
		off();
	});
});
