import assert from "node:assert/strict";
import { it } from "node:test";
import { acquireHostHold } from "../src/server/host-hold.ts";
import { beginHostWork, hasHostWork, hostHoldActive, hostWorkRefusal } from "../src/server/host-work.ts";

it("slow app work keeps a storage sync from taking the write hold until it ends", () => {
	const end = beginHostWork("Notes import");
	assert.ok(end);
	assert.equal(hasHostWork(), true);
	assert.equal(acquireHostHold("github-sync", "GitHub Sync is syncing"), null, "busy while work runs");
	end();
	end(); // a second end is harmless
	assert.equal(hasHostWork(), false);
	const hold = acquireHostHold("github-sync", "GitHub Sync is syncing");
	assert.ok(hold, "free once the work ended");
	hold.release();
});

it("slow app work refuses to start while a storage sync holds writes", () => {
	const hold = acquireHostHold("github-sync", "GitHub Sync is syncing");
	assert.ok(hold);
	try {
		assert.equal(hostHoldActive(), true);
		assert.equal(beginHostWork("Side conversation"), null);
		assert.equal(hostWorkRefusal(), "GitHub Sync is syncing. Try again in a moment.");
		assert.equal(hasHostWork(), false);
	} finally {
		hold.release();
	}
	assert.equal(hostHoldActive(), false);
	const end = beginHostWork("Side conversation");
	assert.ok(end);
	end();
});
