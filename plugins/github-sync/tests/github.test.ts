import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createGitHubClient, GitHubApiError, parseRepoFullName, type FetchLike } from "../src/github.ts";

function jsonResp(status: number, body: unknown, headers: Record<string, string> = {}): Response {
	return new Response(body === undefined ? null : JSON.stringify(body), {
		status,
		headers: { "Content-Type": "application/json", ...headers },
	});
}

describe("github-sync GitHub API client", () => {
	it("parses valid owner/repo inputs and rejects malformed/credentialed URLs", () => {
		assert.deepEqual(parseRepoFullName("alice/learnharness-data"), { owner: "alice", repo: "learnharness-data" });
		assert.deepEqual(parseRepoFullName("https://github.com/alice/learnharness-data.git"), { owner: "alice", repo: "learnharness-data" });
		assert.throws(() => parseRepoFullName("not-a-repo"), GitHubApiError);
		assert.throws(() => parseRepoFullName("https://ghp_secret@github.com/alice/data"), GitHubApiError);
	});

	it("handles Device Flow start + pending/slow_down/authorized poll sequence", async () => {
		let pollCount = 0;
		const fetchImpl: FetchLike = async (url) => {
			if (String(url).endsWith("/login/device/code")) {
				return jsonResp(200, { device_code: "dev123", user_code: "ABCD-1234", verification_uri: "https://github.com/login/device", expires_in: 900, interval: 5 });
			}
			pollCount++;
			if (pollCount === 1) return jsonResp(200, { error: "authorization_pending" });
			if (pollCount === 2) return jsonResp(200, { error: "slow_down", interval: 10 });
			return jsonResp(200, { access_token: "gho_test_token" });
		};

		const gh = createGitHubClient({ fetchImpl });
		const start = await gh.startDeviceFlow("Iv1.testclient");
		assert.equal(start.userCode, "ABCD-1234");
		assert.deepEqual(await gh.pollDeviceFlow("Iv1.testclient", start.deviceCode), { status: "pending" });
		assert.deepEqual(await gh.pollDeviceFlow("Iv1.testclient", start.deviceCode), { status: "pending", interval: 10 });
		assert.deepEqual(await gh.pollDeviceFlow("Iv1.testclient", start.deviceCode), { status: "authorized", accessToken: "gho_test_token" });
	});

	it("supports 0-quota ETag 304 polling and classifies 401, 422 CAS, and 429 rate-limit errors", async () => {
		let scenario: "304" | "401" | "422" | "429" = "304";
		let seenIfNoneMatch: string | null = null;
		const fetchImpl: FetchLike = async (_url, init) => {
			seenIfNoneMatch = new Headers(init?.headers).get("if-none-match");
			if (scenario === "304") return new Response(null, { status: 304, headers: { ETag: '"etag-1"' } });
			if (scenario === "401") return jsonResp(401, { message: "Bad credentials" });
			if (scenario === "422") return jsonResp(422, { message: "Update is not a fast forward" });
			return jsonResp(429, { message: "API rate limit exceeded" }, { "Retry-After": "42" });
		};

		const gh = createGitHubClient({ token: "tok", fetchImpl });
		const head = await gh.checkRefHead("alice", "data", "main", '"etag-1"');
		assert.equal(seenIfNoneMatch, '"etag-1"');
		assert.equal(head.status, "unchanged");

		scenario = "401";
		await assert.rejects(() => gh.getUser(), (err: unknown) => err instanceof GitHubApiError && err.kind === "unauthorized");

		scenario = "422";
		await assert.rejects(() => gh.getUser(), (err: unknown) => err instanceof GitHubApiError && err.kind === "conflict-cas");

		scenario = "429";
		await assert.rejects(
			() => gh.getUser(),
			(err: unknown) => err instanceof GitHubApiError && err.kind === "rate-limited" && err.retryAfterSec === 42,
		);
	});
});
