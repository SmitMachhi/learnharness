import assert from "node:assert/strict";
import { it } from "node:test";
import { createGitHubClient, GitHubApiError, type FetchLike } from "../src/github.ts";

const LIMIT_MS = 200;
const user = Buffer.from(JSON.stringify({ login: "alice", name: "Alice" }));
const client = (fetchImpl: FetchLike) => createGitHubClient({ token: "tok", apiBase: "https://api.example.test", requestTimeoutMs: LIMIT_MS, fetchImpl });
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/** A body that sends `chunks` pieces of `data`, waiting `gapMs` before each. */
function slowBody(data: Buffer, chunks: number, gapMs: number): ReadableStream<Uint8Array> {
	const size = Math.ceil(data.length / chunks);
	let sent = 0;
	return new ReadableStream<Uint8Array>({
		async pull(out) {
			await sleep(gapMs);
			if (sent >= data.length) { out.close(); return; }
			out.enqueue(new Uint8Array(data.subarray(sent, sent + size)));
			sent += size;
		},
	});
}

function assertStalled(error: unknown): true {
	assert.ok(error instanceof GitHubApiError);
	assert.equal(error.kind, "network");
	assert.match(error.message, /did not answer within/);
	return true;
}

it("fails a GitHub request that never answers instead of waiting forever", async () => {
	let aborted = false;
	const gh = client((_url, init) => new Promise((_, reject) => {
		init?.signal?.addEventListener("abort", () => {
			aborted = true;
			reject(init.signal!.reason);
		}, { once: true });
	}));
	const started = Date.now();
	await assert.rejects(() => gh.getUser(), assertStalled);
	assert.equal(aborted, true, "the stalled request is aborted");
	assert.ok(Date.now() - started < 1_000);
});

it("lets a slow answer finish while data keeps arriving, longer than the limit in total", async () => {
	const gh = client(async () => new Response(slowBody(user, 8, 40), { status: 200 }));
	const started = Date.now();
	assert.equal((await gh.getUser()).login, "alice");
	assert.ok(Date.now() - started > LIMIT_MS * 1.5, "took well over the limit in total");
});

it("fails an answer that stops arriving halfway", async () => {
	const gh = client(async () => new Response(new ReadableStream<Uint8Array>({
		start(out) { out.enqueue(new Uint8Array(user.subarray(0, 5))); },
		// Never sends the rest and never closes, even when aborted.
	}), { status: 200 }));
	await assert.rejects(() => gh.getUser(), assertStalled);
});

it("gives an upload time by size before the answer starts", async () => {
	// A small body still earns one second, far more than the 200 ms limit.
	const gh = client(async (_url, init) => {
		await sleep(300);
		assert.equal(init?.signal?.aborted, false);
		return new Response(JSON.stringify({ name: "repo", owner: { login: "alice" }, full_name: "alice/repo", private: true, default_branch: "main", node_id: "R_1" }), { status: 201 });
	});
	assert.equal((await gh.createPrivateRepo("repo")).fullName, "alice/repo");
});
