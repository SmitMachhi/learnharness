/**
 * Deterministic 3-Device Chaos Simulator for LearnHarness GitHub Sync.
 *
 * Uses an in-memory GitHub Git Data REST server (real blobs, trees, commits,
 * ETag 304 checks, atomic compare-and-swap PATCH ref force:false) to stress-test
 * real multi-device failure modes:
 *   1. Two devices answering Question #4 side-by-side (split-brain fork + zero loss).
 *   2. Stale-tab submission guard catching already-answered lessons.
 *   3. Simultaneous push race (422 CAS retry convergence).
 *   4. Flashcards live reload (dual FSRS-6 reviews + plugin-data-changed notification).
 *   5. Heterogeneous devices (API 1 Anthropic + Windows C:\ paths vs API 2 Gemini + macOS paths).
 *   6. 3-device graph additions + deletion propagation without zombie nodes.
 *   7. Optional AES-256-GCM encryption across devices + wrong-passphrase refusal.
 *   8. Mid-upload network failure leaving remote 100% atomic + schema downgrade refusal + foreign repo refusal.
 */

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { describe, it } from "node:test";
import { createSyncController } from "../src/backend.ts";
import { createGitHubClient, type FetchLike } from "../src/github.ts";
import { createEncryptionMeta } from "../src/merge.ts";

interface FakeRepo {
	owner: string;
	name: string;
	defaultBranch: string;
	private: boolean;
	blobs: Map<string, Buffer>;
	trees: Map<string, Map<string, string>>; // treeSha -> (path -> blobSha)
	commits: Map<string, { treeSha: string; parents: string[]; message: string }>;
	refs: Map<string, string>; // branch -> commitSha
	etags: Map<string, string>;
}

function sha1(input: Buffer | string): string {
	return createHash("sha1").update(input).digest("hex");
}

function createFakeGitHubServer() {
	const repos = new Map<string, FakeRepo>();
	let failNextPatchCount = 0;
	let failMidBlobAfter: number | null = null;
	let rateLimitNextCount = 0;
	let blobUploads = 0;
	let commitSeq = 0;
	let treeGets = 0;
	let lastDeviceCodeBody: Record<string, unknown> | null = null;
	let beforeRefSwap: (() => Promise<void> | void) | null = null;
	let beforeRefPatch: (() => Promise<void> | void) | null = null;

	function json(status: number, body: unknown, headers: Record<string, string> = {}): Response {
		return new Response(body === undefined ? null : JSON.stringify(body), {
			status,
			headers: { "Content-Type": "application/json", ...headers },
		});
	}

	function seedRepo(owner: string, name: string, files: Record<string, string | Buffer> = {}, branch = "main") {
		const repo: FakeRepo = {
			owner,
			name,
			defaultBranch: branch,
			private: true,
			blobs: new Map(),
			trees: new Map(),
			commits: new Map(),
			refs: new Map(),
			etags: new Map(),
		};
		const entries = Object.entries(files);
		if (entries.length > 0) {
			const tree = new Map<string, string>();
			for (const [rel, val] of entries) {
				const buf = Buffer.isBuffer(val) ? val : Buffer.from(val, "utf8");
				const bSha = sha1(buf);
				repo.blobs.set(bSha, buf);
				tree.set(rel, bSha);
			}
			const tSha = sha1(`tree-${++commitSeq}`);
			repo.trees.set(tSha, tree);
			const cSha = sha1(`commit-${++commitSeq}`);
			repo.commits.set(cSha, { treeSha: tSha, parents: [], message: "seed" });
			repo.refs.set(branch, cSha);
			repo.etags.set(branch, `"etag-${cSha}"`);
		}
		repos.set(`${owner}/${name}`, repo);
		return repo;
	}

	const fetchImpl: FetchLike = async (rawUrl, init = {}) => {
		const url = new URL(String(rawUrl));
		const method = (init.method ?? "GET").toUpperCase();
		const headers = new Headers(init.headers);
		const body = typeof init.body === "string" ? (JSON.parse(init.body) as Record<string, unknown>) : undefined;

		if (url.pathname === "/login/device/code" && method === "POST") {
			lastDeviceCodeBody = body ?? null;
			return json(200, {
				device_code: "dev_code_test",
				user_code: "TEST-1234",
				verification_uri: "https://github.com/login/device",
				expires_in: 900,
				interval: 5,
			});
		}

		if (rateLimitNextCount > 0) {
			rateLimitNextCount--;
			return json(429, { message: "You have exceeded a secondary rate limit." }, { "Retry-After": "0" });
		}

		if (url.pathname === "/graphql" && method === "POST") {
			// GraphQL updateRefs: moves a ref only if it still points at beforeOid. Like GitHub, a refused
			// swap comes back as HTTP 200 with a generic error and no type.
			if (beforeRefSwap) {
				const hook = beforeRefSwap;
				beforeRefSwap = null;
				await hook();
			}
			const vars = (body?.variables ?? {}) as { repositoryId?: string; refUpdates?: Array<{ name: string; beforeOid: string; afterOid: string; force?: boolean }> };
			const target = [...repos.entries()].find(([k]) => `repo:${k}` === vars.repositoryId)?.[1];
			const generic = json(200, { errors: [{ message: "Something went wrong while executing your query." }] });
			if (!target) return json(200, { data: null, errors: [{ type: "NOT_FOUND", message: "Could not resolve to a node" }] });
			for (const update of vars.refUpdates ?? []) {
				const branch = update.name.replace(/^refs\/heads\//, "");
				const current = target.refs.get(branch) ?? "0000000000000000000000000000000000000000";
				if (current !== update.beforeOid || !target.commits.has(update.afterOid)) return generic;
				if (!update.force && !target.commits.get(update.afterOid)!.parents.includes(current)) {
					return json(200, { data: { updateRefs: null }, errors: [{ type: "UNPROCESSABLE", message: "rejecting non-fast forward update" }] });
				}
			}
			for (const update of vars.refUpdates ?? []) {
				const branch = update.name.replace(/^refs\/heads\//, "");
				target.refs.set(branch, update.afterOid);
				target.etags.set(branch, `"etag-${update.afterOid}"`);
			}
			return json(200, { data: { updateRefs: { clientMutationId: null } } });
		}

		if (url.pathname === "/user") return json(200, { login: "alice", name: "Alice" });
		if (url.pathname === "/user/repos" && method === "POST") {
			const name = String(body?.name ?? "learnharness-data");
			const r = seedRepo("alice", name);
			return json(201, { name: r.name, full_name: `alice/${r.name}`, default_branch: r.defaultBranch, private: true, owner: { login: "alice" } });
		}

		const repoMatch = /^\/repos\/([^/]+)\/([^/]+)(.*)$/.exec(url.pathname);
		if (!repoMatch) return json(404, { message: `Unhandled ${url.pathname}` });
		const key = `${repoMatch[1]}/${repoMatch[2]}`;
		const rest = repoMatch[3]!;
		const repo = repos.get(key);
		if (!repo) return json(404, { message: "Not Found" });

		if (rest === "" && method === "GET") {
			return json(200, { node_id: `repo:${key}`, name: repo.name, full_name: key, default_branch: repo.defaultBranch, private: repo.private, owner: { login: repo.owner } });
		}

		// Contents API bootstrap for empty repos
		const contentsMatch = /^\/contents\/(.+)$/.exec(rest);
		if (contentsMatch && method === "PUT") {
			const rel = decodeURIComponent(contentsMatch[1]!);
			const branch = String(body?.branch ?? repo.defaultBranch);
			const buf = Buffer.from(String(body?.content ?? ""), "base64");
			const bSha = sha1(buf);
			repo.blobs.set(bSha, buf);
			const prevCommitSha = repo.refs.get(branch);
			const prevTree = prevCommitSha ? new Map(repo.trees.get(repo.commits.get(prevCommitSha)!.treeSha)!) : new Map<string, string>();
			prevTree.set(rel, bSha);
			const tSha = sha1(`tree-${++commitSeq}`);
			repo.trees.set(tSha, prevTree);
			const cSha = sha1(`commit-${++commitSeq}`);
			repo.commits.set(cSha, { treeSha: tSha, parents: prevCommitSha ? [prevCommitSha] : [], message: String(body?.message ?? "") });
			repo.refs.set(branch, cSha);
			repo.etags.set(branch, `"etag-${cSha}"`);
			return json(201, { commit: { sha: cSha, tree: { sha: tSha } } });
		}

		// Ref GET & PATCH (CAS)
		const refMatch = /^\/git\/ref\/heads\/(.+)$/.exec(rest);
		const refsMatch = /^\/git\/refs\/heads\/(.+)$/.exec(rest);
		if (refMatch && method === "GET") {
			const branch = decodeURIComponent(refMatch[1]!);
			const head = repo.refs.get(branch);
			if (!head) return json(409, { message: "Git Repository is empty." });
			const etag = repo.etags.get(branch)!;
			if (headers.get("if-none-match") === etag) return new Response(null, { status: 304, headers: { ETag: etag } });
			return json(200, { object: { sha: head } }, { ETag: etag });
		}
		if (refsMatch && method === "PATCH") {
			if (beforeRefPatch) {
				const hook = beforeRefPatch;
				beforeRefPatch = null;
				await hook();
			}
			const branch = decodeURIComponent(refsMatch[1]!);
			const nextSha = String(body?.sha ?? "");
			const force = body?.force === true;
			const commit = repo.commits.get(nextSha);
			if (!commit) return json(422, { message: "Unknown commit" });
			if (failNextPatchCount > 0) {
				failNextPatchCount--;
				return json(422, { message: "Update is not a fast forward" });
			}
			const current = repo.refs.get(branch);
			if (!force && current && !commit.parents.includes(current)) {
				return json(422, { message: "Update is not a fast forward" });
			}
			repo.refs.set(branch, nextSha);
			repo.etags.set(branch, `"etag-${nextSha}"`);
			return json(200, { object: { sha: nextSha } });
		}

		// Blobs
		if (rest === "/git/blobs" && method === "POST") {
			blobUploads++;
			if (failMidBlobAfter !== null && blobUploads > failMidBlobAfter) {
				throw new Error("Simulated laptop lid close mid-upload");
			}
			const buf = Buffer.from(String(body?.content ?? ""), body?.encoding === "base64" ? "base64" : "utf8");
			const bSha = sha1(buf);
			repo.blobs.set(bSha, buf);
			return json(201, { sha: bSha });
		}
		const blobGet = /^\/git\/blobs\/([^/]+)$/.exec(rest);
		if (blobGet && method === "GET") {
			const buf = repo.blobs.get(blobGet[1]!);
			if (!buf) return json(404, { message: "Blob not found" });
			return json(200, { content: buf.toString("base64"), encoding: "base64" });
		}

		// Trees
		if (rest === "/git/trees" && method === "POST") {
			const baseTreeSha = typeof body?.base_tree === "string" ? body.base_tree : undefined;
			const next = baseTreeSha ? new Map(repo.trees.get(baseTreeSha)!) : new Map<string, string>();
			for (const item of (body?.tree as Array<{ path: string; sha: string | null }>) ?? []) {
				if (item.sha === null) next.delete(item.path);
				else next.set(item.path, item.sha);
			}
			const tSha = sha1(`tree-${++commitSeq}`);
			repo.trees.set(tSha, next);
			return json(201, { sha: tSha });
		}
		const treeGet = /^\/git\/trees\/([^/]+)$/.exec(rest);
		if (treeGet && method === "GET") {
			treeGets++;
			const tree = repo.trees.get(treeGet[1]!);
			if (!tree) return json(404, { message: "Tree not found" });
			return json(200, {
				truncated: false,
				tree: [...tree.entries()].map(([p, sha]) => ({ path: p, type: "blob", sha, size: repo.blobs.get(sha)?.byteLength ?? 0 })),
			});
		}

		// Commits
		if (rest === "/git/commits" && method === "POST") {
			const cSha = sha1(`commit-${++commitSeq}`);
			repo.commits.set(cSha, {
				treeSha: String(body?.tree ?? ""),
				parents: Array.isArray(body?.parents) ? (body.parents as string[]) : [],
				message: String(body?.message ?? ""),
			});
			return json(201, { sha: cSha });
		}
		const commitGet = /^\/git\/commits\/([^/]+)$/.exec(rest);
		if (commitGet && method === "GET") {
			const c = repo.commits.get(commitGet[1]!);
			if (!c) return json(404, { message: "Commit not found" });
			return json(200, { sha: commitGet[1], tree: { sha: c.treeSha }, parents: c.parents.map((sha) => ({ sha })) });
		}

		return json(404, { message: `Unhandled ${method} ${rest}` });
	};

	return {
		fetchImpl,
		repos,
		seedRepo,
		injectCasConflicts(n: number) { failNextPatchCount = n; },
		injectMidUploadCrashAfter(n: number | null) { blobUploads = 0; failMidBlobAfter = n; },
		injectRateLimits(n: number) { rateLimitNextCount = n; },
		/** Runs once, right before the next GraphQL ref swap is checked (after all uploads). */
		beforeNextRefSwap(fn: () => Promise<void> | void) { beforeRefSwap = fn; },
		/** Runs once, right before the next REST branch update (a normal push) is applied. */
		beforeNextRefPatch(fn: () => Promise<void> | void) { beforeRefPatch = fn; },
		get treeGets() { return treeGets; },
		resetTreeGets() { treeGets = 0; },
		get lastDeviceCodeBody() { return lastDeviceCodeBody; },
		headFiles(owner: string, name: string): Map<string, Buffer> {
			const repo = repos.get(`${owner}/${name}`)!;
			const head = repo.refs.get(repo.defaultBranch);
			if (!head) return new Map();
			const tree = repo.trees.get(repo.commits.get(head)!.treeSha)!;
			return new Map([...tree.entries()].map(([p, sha]) => [p, repo.blobs.get(sha)!]));
		},
	};
}

function makeDevice(
	name: string,
	server: ReturnType<typeof createFakeGitHubServer>,
	opts: { formats?: { chat: number; graph: number; settings: number }; clockIso?: string } = {},
) {
	const root = fs.mkdtempSync(path.join(os.tmpdir(), `lh-chaos-${name}-`));
	const learningDir = path.join(root, "data");
	const pluginDataDir = path.join(root, "plugin-data");
	fs.mkdirSync(learningDir, { recursive: true });
	fs.mkdirSync(pluginDataDir, { recursive: true });
	const notifiedPaths: string[][] = [];
	const ctrl = createSyncController({
		learningDirectory: learningDir,
		dataDirectory: pluginDataDir,
		dataFormats: opts.formats ?? { chat: 2, graph: 1, settings: 1 },
		deviceName: name,
		fetchImpl: server.fetchImpl,
		now: opts.clockIso ? () => new Date(opts.clockIso!) : () => new Date("2026-11-25T15:30:00Z"),
		host: {
			acquireHold: () => ({ signal: new AbortController().signal, release() {} }),
			onIdle: () => () => {},
			notifyDataChanged: (paths) => {
				notifiedPaths.push([...(paths ?? [])]);
			},
			dataFormats: opts.formats ?? { chat: 2, graph: 1, settings: 1 },
		},
	});
	return {
		root,
		learningDir,
		pluginDataDir,
		ctrl,
		notifiedPaths,
		write(rel: string, content: string) {
			const full = path.join(learningDir, ...rel.split("/"));
			fs.mkdirSync(path.dirname(full), { recursive: true });
			fs.writeFileSync(full, content, "utf8");
		},
		read(rel: string): string | null {
			const full = path.join(learningDir, ...rel.split("/"));
			return fs.existsSync(full) ? fs.readFileSync(full, "utf8") : null;
		},
		remove(rel: string) {
			fs.rmSync(path.join(learningDir, ...rel.split("/")), { force: true });
		},
		cleanup() { fs.rmSync(root, { recursive: true, force: true }); },
	};
}

describe("3-device chaos simulator", () => {
	it("handles side-by-side split-brain answers, stale-tab detection, and 422 CAS push races", async () => {
		const server = createFakeGitHubServer();
		const dev1 = makeDevice("WinPC", server);
		const dev2 = makeDevice("MacBook", server);
		try {
			await dev1.ctrl.connectPat("github_pat_dev1");
			await dev1.ctrl.createAndLinkRepo("learnharness-data");
			dev1.write("chats/chat_q4.json", JSON.stringify({
				id: "chat_q4", title: "Linear Algebra",
				messages: [{ id: "m1", role: "user", content: "start" }, { id: "m2", role: "assistant", content: "Question 4?" }],
			}));
			await dev1.ctrl.sync();

			await dev2.ctrl.connectPat("github_pat_dev2");
			await dev2.ctrl.linkExistingRepo("alice/learnharness-data");
			await dev2.ctrl.sync();
			assert.ok(dev2.read("chats/chat_q4.json"));

			// Side-by-side: Dev 1 answers Q4 and pushes; Dev 2 STILL has stale 2-message tab AND answers Q4!
			dev1.write("chats/chat_q4.json", JSON.stringify({
				id: "chat_q4", title: "Linear Algebra",
				messages: [
					{ id: "m1", role: "user", content: "start" },
					{ id: "m2", role: "assistant", content: "Question 4?" },
					{ id: "m3_win", role: "user", content: "Answer from WinPC" },
				],
			}));
			await dev1.ctrl.sync();

			// Dev 2 detects remote ahead via 0-quota ETag check before syncing!
			assert.equal((await dev2.ctrl.checkRemoteAhead()).ahead, true);

			// Dev 2 answers Q4 locally too (split-brain) + simulate simultaneous 422 push race!
			dev2.write("chats/chat_q4.json", JSON.stringify({
				id: "chat_q4", title: "Linear Algebra",
				messages: [
					{ id: "m1", role: "user", content: "start" },
					{ id: "m2", role: "assistant", content: "Question 4?" },
					{ id: "m3_mac", role: "user", content: "Answer from MacBook" },
				],
			}));
			server.injectCasConflicts(1);
			const res = await dev2.ctrl.sync();
			assert.equal(res.status, "synced");
			assert.ok(res.resolutions.some((r) => r.action === "forked-chat"));

			// Dev 1 syncs -> BOTH devices now have BOTH timelines (canonical + forked valid session) AND live UI notification fired!
			await dev1.ctrl.sync();
			assert.ok(dev1.notifiedPaths.some((paths) => paths.some((p) => p.startsWith("chats/"))));
			const dev1Chats = fs.readdirSync(path.join(dev1.learningDir, "chats")).sort();
			const dev2Chats = fs.readdirSync(path.join(dev2.learningDir, "chats")).sort();
			assert.equal(dev1Chats.length, 2);
			assert.deepEqual(dev1Chats, dev2Chats);

			// Cancelling a sync via AbortSignal returns "cancelled" cleanly without polluting lastError!
			const ac = new AbortController();
			ac.abort(new Error("Hold cancelled by user."));
			const cancelled = await dev1.ctrl.sync({ signal: ac.signal });
			assert.equal(cancelled.status, "cancelled");
			assert.equal(dev1.ctrl.getStatus().lastError, null);

			// Stale-tab freshness state records latest synced message count & ID for stale-tab-guard!
			const fresh = dev2.ctrl.getStatus().sessionFreshness["chat_q4"];
			assert.ok(fresh);
			assert.equal(fresh.messageCount, 3);
			assert.equal(fresh.lastMessageId, "m3_win");
		} finally {
			dev1.cleanup();
			dev2.cleanup();
		}
	});

	it("isolates API 1 (Windows) vs API 2 (macOS), merges 3-device graph deletions, and notifies Flashcards live reload", async () => {
		const server = createFakeGitHubServer();
		// Intentionally skewed system clocks (1970 vs 2028) to prove zero clock dependence!
		const win = makeDevice("WinPC", server, { clockIso: "1970-01-02T00:00:00Z" });
		const mac = makeDevice("MacBook", server, { clockIso: "2028-05-01T00:00:00Z" });
		const linux = makeDevice("LinuxBox", server, { clockIso: "2026-11-25T15:00:00Z" });
		try {
			await win.ctrl.connectPat("tok");
			await win.ctrl.createAndLinkRepo("learnharness-data");
			win.write("settings.json", JSON.stringify({
				version: 1,
				appearance: { theme: "ivory" },
				models: { strong: { provider: "anthropic", id: "claude-sonnet" } },
				agent: { fileAccess: { restricted: true, folders: ["C:\\Users\\Alice\\Notes"] } },
			}));
			win.write("graph/nodes.jsonl", '{"id":"n_base1"}\n{"id":"n_base2"}\n');
			win.write("core-plugin-data/flashcards/flashcards.json", JSON.stringify({
				version: 1, revision: 1,
				settings: { retention: 0.9, modelOverride: { provider: "anthropic", id: "claude-haiku" } },
				decks: [{ id: "d1", propositionIds: ["p1"] }],
				propositions: { p1: { id: "p1", version: 1, cues: [{ id: "c1" }] } },
				reviews: [{ id: "r1", reviewedAt: "2026-11-24T10:00:00Z", propositionId: "p1", cueId: "c1", rating: 3 }],
				batches: [],
			}));
			await win.ctrl.sync();

			// Mac (API 2 Gemini + POSIX paths) and Linux link & sync
			await mac.ctrl.connectPat("tok");
			await mac.ctrl.linkExistingRepo("alice/learnharness-data");
			mac.write("settings.json", JSON.stringify({
				version: 1,
				appearance: { theme: "midnight" },
				models: { strong: { provider: "google", id: "gemini-2.5-pro" } },
				agent: { fileAccess: { restricted: true, folders: ["/Users/alice/Notes"] } },
			}));
			await mac.ctrl.sync();

			await linux.ctrl.connectPat("tok");
			await linux.ctrl.linkExistingRepo("alice/learnharness-data");
			await linux.ctrl.sync();

			// Verify Mac did NOT get poisoned by Windows C:\ paths or Anthropic model!
			const macSettings = JSON.parse(mac.read("settings.json")!);
			assert.deepEqual(macSettings.models, { strong: { provider: "google", id: "gemini-2.5-pro" } });
			assert.deepEqual(macSettings.agent.fileAccess, { restricted: true, folders: ["/Users/alice/Notes"] });
			assert.equal(macSettings.appearance.theme, "ivory");

			// 3-device graph divergence: Win deletes n_base2 & adds n_win; Mac adds n_mac; Linux adds n_linux
			win.write("graph/nodes.jsonl", '{"id":"n_base1"}\n{"id":"n_win"}\n');
			mac.write("graph/nodes.jsonl", '{"id":"n_base1"}\n{"id":"n_base2"}\n{"id":"n_mac"}\n');
			linux.write("graph/nodes.jsonl", '{"id":"n_base1"}\n{"id":"n_base2"}\n{"id":"n_linux"}\n');

			// Dual Flashcards reviews on Win & Mac
			const winCards = JSON.parse(win.read("core-plugin-data/flashcards/flashcards.json")!);
			winCards.reviews.push({ id: "r_win", reviewedAt: "2026-11-25T11:00:00Z", propositionId: "p1", cueId: "c1", rating: 4 });
			win.write("core-plugin-data/flashcards/flashcards.json", JSON.stringify(winCards));

			const macCards = JSON.parse(mac.read("core-plugin-data/flashcards/flashcards.json")!);
			macCards.reviews.push({ id: "r_mac", reviewedAt: "2026-11-25T12:00:00Z", propositionId: "p1", cueId: "c1", rating: 2 });
			mac.write("core-plugin-data/flashcards/flashcards.json", JSON.stringify(macCards));

			await win.ctrl.sync();
			const macSync = await mac.ctrl.sync();
			assert.equal(macSync.status, "synced");
			assert.ok(
				mac.notifiedPaths.some((paths) => paths.includes("core-plugin-data/flashcards/flashcards.json")),
				"Flashcards updates should notify host live instead of requesting a restart",
			);

			await linux.ctrl.sync();
			await win.ctrl.sync();
			await mac.ctrl.sync();

			// All 3 devices converged: n_base2 stays DELETED, and n_win + n_mac + n_linux ALL survived!
			for (const d of [win, mac, linux]) {
				const ids = d.read("graph/nodes.jsonl")!.trim().split("\n").map((l) => (JSON.parse(l) as { id: string }).id).sort();
				assert.deepEqual(ids, ["n_base1", "n_linux", "n_mac", "n_win"]);
				const fc = JSON.parse(d.read("core-plugin-data/flashcards/flashcards.json")!);
				assert.equal(fc.reviews.length, 3);
			}
		} finally {
			win.cleanup();
			mac.cleanup();
			linux.cleanup();
		}
	});

	it("encrypts end-to-end across devices, refuses wrong passphrase, refuses foreign repos, and survives mid-upload crashes", async () => {
		const server = createFakeGitHubServer();
		server.seedRepo("alice", "personal-blog", { "README.md": "# My Blog" });

		const dev1 = makeDevice("Dev1", server);
		const dev2 = makeDevice("Dev2", server);
		const olderApp = makeDevice("OldApp", server, { formats: { chat: 1, graph: 1, settings: 1 } });
		try {
			// Foreign non-empty repo is hard-refused!
			await dev1.ctrl.connectPat("tok");
			await assert.rejects(() => dev1.ctrl.linkExistingRepo("alice/personal-blog"), /non-LearnHarness files/);

			// Create clean sync repo & enable AES-256-GCM encryption
			await dev1.ctrl.createAndLinkRepo("encrypted-sync");
			dev1.write("chats/c_secret.json", JSON.stringify({ id: "c_secret", title: "Top Secret Notes", messages: [] }));
			await dev1.ctrl.sync();
			await dev1.ctrl.setEncryption({ enabled: true, passphrase: "my-strong-passphrase" });

			// Verify remote GitHub blobs are genuinely ciphertext (no plaintext leakage!)
			const remoteBlobs = server.headFiles("alice", "encrypted-sync");
			const rawRemoteChat = remoteBlobs.get("chats/c_secret.json")!;
			assert.equal(rawRemoteChat.subarray(0, 4).toString("ascii"), "LHS1");
			assert.equal(rawRemoteChat.includes(Buffer.from("Top Secret Notes")), false);

			// Dev 2 links encrypted repo: locked until passphrase, rejects wrong passphrase, unlocks with right one!
			await dev2.ctrl.connectPat("tok");
			const link = await dev2.ctrl.linkExistingRepo("alice/encrypted-sync");
			assert.equal(link.remoteEncrypted, true);
			assert.equal((await dev2.ctrl.sync()).status, "locked");
			await assert.rejects(() => dev2.ctrl.setEncryption({ enabled: true, passphrase: "wrong-password" }), /Incorrect encryption passphrase/);
			await dev2.ctrl.setEncryption({ enabled: true, passphrase: "my-strong-passphrase" });
			const dev2Sync = await dev2.ctrl.sync();
			assert.equal(dev2Sync.status, "synced");
			assert.match(dev2.read("chats/c_secret.json")!, /Top Secret Notes/);

			// Older app build (chat v1 < v2) refuses honestly before touching disk!
			await olderApp.ctrl.connectPat("tok");
			await assert.rejects(() => olderApp.ctrl.linkExistingRepo("alice/encrypted-sync"), /Update LearnHarness/);

			// Mid-upload crash (laptop lid closes after 1 blob) leaves remote ref 100% atomic & intact!
			const shaBeforeCrash = server.repos.get("alice/encrypted-sync")!.refs.get("main");
			dev1.write("chats/c_a.json", JSON.stringify({ id: "c_a", title: "A", messages: [] }));
			dev1.write("chats/c_b.json", JSON.stringify({ id: "c_b", title: "B", messages: [] }));
			server.injectMidUploadCrashAfter(1);
			await assert.rejects(() => dev1.ctrl.sync(), /Simulated laptop lid close/);
			assert.equal(server.repos.get("alice/encrypted-sync")!.refs.get("main"), shaBeforeCrash);

			// Recovery after crash succeeds cleanly!
			server.injectMidUploadCrashAfter(null);
			assert.equal((await dev1.ctrl.sync()).status, "synced");
			assert.equal((await dev2.ctrl.sync()).status, "synced");
			assert.ok(dev2.read("chats/c_a.json"));
			assert.ok(dev2.read("chats/c_b.json"));

			// Encryption mismatch recovery: Dev 1 disables encryption -> Dev 2 detects mismatch & recovers cleanly!
			await dev1.ctrl.setEncryption({ enabled: false });
			await assert.rejects(() => dev2.ctrl.sync(), /unencrypted on GitHub/);
			assert.equal(dev2.ctrl.getStatus().encryptionMismatch, true);
			const recovered = await dev2.ctrl.acceptUnencryptedRemote();
			assert.notEqual(recovered.status, "locked");
			assert.equal(dev2.ctrl.getStatus().encryptionMismatch, false);
			assert.equal(dev2.ctrl.getStatus().encryptionEnabled, false);
		} finally {
			dev1.cleanup();
			dev2.cleanup();
			olderApp.cleanup();
		}
	});

	it("auto-discovers existing learnharness-data repo on Device 2 in zero extra clicks", async () => {
		const server = createFakeGitHubServer();
		const dev1 = makeDevice("WinPC", server);
		const dev2 = makeDevice("MacBook", server);
		try {
			await dev1.ctrl.connectPat("tok1");
			await dev1.ctrl.createAndLinkRepo("learnharness-data");
			dev1.write("chats/c_auto.json", JSON.stringify({ id: "c_auto", title: "Auto Discovered Lesson", messages: [] }));
			await dev1.ctrl.sync();

			// Dev 2 connects -> tryAutoDiscoverDefaultRepo finds alice/learnharness-data & pulls immediately!
			await dev2.ctrl.connectPat("tok2");
			const discovered = await dev2.ctrl.tryAutoDiscoverDefaultRepo();
			assert.equal(discovered.discovered, true);
			assert.equal(discovered.repo?.repo, "learnharness-data");
			assert.equal(discovered.syncResult?.status, "synced");
			assert.match(dev2.read("chats/c_auto.json")!, /Auto Discovered Lesson/);
			assert.ok(dev2.notifiedPaths.some((p) => p.includes("chats/c_auto.json")));
		} finally {
			dev1.cleanup();
			dev2.cleanup();
		}
	});

	it("merges peer commits before orphan encryption toggle, works on empty repos, strips local settings, and skips corrupt local files", async () => {
		const server = createFakeGitHubServer();
		const devA = makeDevice("DevA", server);
		const devB = makeDevice("DevB", server);
		const emptyDev = makeDevice("EmptyDev", server);
		try {
			// H5 regression: enabling encryption on a brand-new completely EMPTY repo works cleanly!
			await emptyDev.ctrl.connectPat("tok_empty");
			await emptyDev.ctrl.createAndLinkRepo("brand-new-empty");
			const encEmpty = await emptyDev.ctrl.setEncryption({ enabled: true, passphrase: "empty-repo-pass" });
			assert.deepEqual(encEmpty, { enabled: true });

			// C2 regression: DevA & DevB sync; DevB pushes a new chat; DevA (stale!) toggles encryption -> DevB's chat MUST survive on BOTH!
			await devA.ctrl.connectPat("tok_a");
			await devA.ctrl.createAndLinkRepo("shared-enc");
			devA.write("settings.json", JSON.stringify({
				version: 1,
				appearance: { theme: "dark" },
				claudeCode: { enabled: true },
				models: { strong: { provider: "anthropic", id: "claude-sonnet" } },
				agent: { fileAccess: { restricted: true, folders: ["C:\\Private\\Notes"] } },
			}));
			devA.write("chats/c_initial.json", JSON.stringify({ id: "c_initial", title: "Init", messages: [] }));
			await devA.ctrl.sync();

			await devB.ctrl.connectPat("tok_b");
			await devB.ctrl.linkExistingRepo("alice/shared-enc");
			await devB.ctrl.sync();
			devB.write("chats/c_peer_work.json", JSON.stringify({ id: "c_peer_work", title: "Peer Unpulled Work", messages: [] }));
			await devB.ctrl.sync();

			// DevA enables encryption WITHOUT manually pulling first -> pre-sync merges c_peer_work BEFORE orphan commit!
			await devA.ctrl.setEncryption({ enabled: true, passphrase: "shared-secret-2026" });
			assert.ok(devA.read("chats/c_peer_work.json"));
			// Now disable encryption -> verify remote plaintext settings.json NEVER leaks models/fileAccess/claudeCode!
			await devA.ctrl.setEncryption({ enabled: false });
			const remoteSettings = JSON.parse(server.headFiles("alice", "shared-enc").get("settings.json")!.toString("utf8"));
			assert.equal("models" in remoteSettings, false);
			assert.equal("claudeCode" in remoteSettings, false);
			assert.equal(remoteSettings.agent?.fileAccess, undefined);
			// DevB accepts unencrypted repo & syncs -> c_peer_work is STILL intact on DevB too!
			await devB.ctrl.acceptUnencryptedRemote();
			assert.ok(devB.read("chats/c_peer_work.json"));

			// M3 regression: one damaged local JSONL line warns and skips without bricking sync or deleting remote!
			devA.write("graph/nodes.jsonl", '{"id":"n1"}\n{torn-trailing-line');
			devA.write("chats/c_healthy.json", JSON.stringify({ id: "c_healthy", title: "Still Syncs", messages: [] }));
			const res = await devA.ctrl.sync();
			assert.equal(res.status, "synced");
			assert.ok(res.warnings.some((w) => w.includes("graph/nodes.jsonl")));
			await devB.ctrl.sync();
			assert.ok(devB.read("chats/c_healthy.json"));
		} finally {
			devA.cleanup();
			devB.cleanup();
			emptyDev.cleanup();
		}
	});

	it("supports pre-upload encryption (zero plaintext commits), preserves skipped-file blob cache, ETag short-circuits, retries 429s, omits scope for GitHub Apps, and aborts runPool siblings", async () => {
		const server = createFakeGitHubServer();
		const dev1 = makeDevice("Dev1", server);
		const dev2 = makeDevice("Dev2", server);
		try {
			// 1. GitHub App (Iv...) omits OAuth scope; classic OAuth App (Ov...) requests "repo".
			await dev1.ctrl.startDeviceLogin("Iv23li_github_app");
			assert.equal("scope" in (server.lastDeviceCodeBody ?? {}), false);
			await dev1.ctrl.startDeviceLogin("Ov23li_oauth_app");
			assert.equal(server.lastDeviceCodeBody?.scope, "repo");

			// 2. Pre-upload encryption: commit #1 is ALREADY ciphertext — zero plaintext blobs ever touch GitHub!
			await dev1.ctrl.connectPat("tok_enc_first");
			await dev1.ctrl.createAndLinkRepo("zero-plaintext-repo");
			dev1.write("chats/c_zero.json", JSON.stringify({ id: "c_zero", title: "Never Plaintext", messages: [] }));
			const initialEncryption = createEncryptionMeta("zero-plaintext-pass");
			const firstSync = await dev1.ctrl.sync({ initialEncryption });
			assert.equal(firstSync.status, "synced");
			const repoObj = server.repos.get("alice/zero-plaintext-repo")!;
			for (const blob of repoObj.blobs.values()) {
				assert.equal(blob.includes(Buffer.from("Never Plaintext")), false, "plaintext must never exist in any GitHub blob");
			}
			const headChat = server.headFiles("alice", "zero-plaintext-repo").get("chats/c_zero.json")!;
			assert.equal(headChat.subarray(0, 4).toString("ascii"), "LHS1");

			// 3. ETag 304 short-circuit on unchanged sync() spends 0 fetchTree calls!
			await dev1.ctrl.checkRemoteAhead(); // populates remoteEtag
			server.resetTreeGets();
			const noopSync = await dev1.ctrl.sync();
			assert.equal(noopSync.status, "up-to-date");
			assert.equal(server.treeGets, 0, "ETag 304 short-circuit must skip fetchTree");

			// 4. HTTP 429 retry/backoff succeeds automatically!
			server.injectRateLimits(2);
			dev1.write("chats/c_retry.json", JSON.stringify({ id: "c_retry", title: "After 429", messages: [] }));
			const retriedSync = await dev1.ctrl.sync();
			assert.equal(retriedSync.status, "synced");

			// 5. Skipped-file remoteBlobSha cache preservation: damaged local file must NOT poison blob cache with remote's newer SHA!
			await dev2.ctrl.connectPat("tok_dev2");
			await dev2.ctrl.linkExistingRepo("alice/zero-plaintext-repo");
			await dev2.ctrl.setEncryption({ enabled: true, passphrase: "zero-plaintext-pass" });
			await dev2.ctrl.sync();

			// Dev1 updates graph/nodes.jsonl and pushes.
			dev1.write("graph/nodes.jsonl", '{"id":"n_from_dev1"}\n');
			await dev1.ctrl.sync();
			// Dev2 temporarily has a damaged graph/nodes.jsonl while syncing another file.
			dev2.write("graph/nodes.jsonl", "{damaged-json-line");
			dev2.write("chats/c_other.json", JSON.stringify({ id: "c_other", title: "Other", messages: [] }));
			const skippedSync = await dev2.ctrl.sync();
			assert.equal(skippedSync.status, "synced");
			// Dev2 repairs (deletes) the damaged file and re-syncs -> MUST pull n_from_dev1!
			dev2.remove("graph/nodes.jsonl");
			const repairedSync = await dev2.ctrl.sync();
			assert.equal(repairedSync.status, "synced");
			assert.match(dev2.read("graph/nodes.jsonl") ?? "", /n_from_dev1/);

			// 6. runPool aborts sibling workers immediately on first failure.
			let siblingAborted = false;
			const abortingClient = createGitHubClient({
				token: "tok",
				fetchImpl: async (url, init) => {
					const s = String(url);
					if (s.endsWith("/sha_fail")) return new Response(JSON.stringify({ message: "boom" }), { status: 500 });
					return new Promise<Response>((_resolve, reject) => {
						init?.signal?.addEventListener("abort", () => {
							siblingAborted = true;
							reject(new DOMException("Aborted", "AbortError"));
						}, { once: true });
					});
				},
			});
			await assert.rejects(() => abortingClient.fetchBlobs("alice", "r", [
				{ path: "a", sha: "sha_fail" },
				{ path: "b", sha: "sha_slow" },
			]));
			assert.equal(siblingAborted, true);
		} finally {
			dev1.cleanup();
			dev2.cleanup();
		}
	});

	it("pulls a peer's push after the remote-ahead poll when this device has no edits", async () => {
		const server = createFakeGitHubServer();
		const dev1 = makeDevice("WinPC", server);
		const dev2 = makeDevice("MacBook", server);
		try {
			await dev1.ctrl.connectPat("github_pat_dev1");
			await dev1.ctrl.createAndLinkRepo("learnharness-data");
			dev1.write("chats/c1.json", JSON.stringify({ id: "c1", title: "T", messages: [{ id: "m1", role: "user", content: "v1" }] }));
			await dev1.ctrl.sync();
			await dev2.ctrl.connectPat("github_pat_dev2");
			await dev2.ctrl.linkExistingRepo("alice/learnharness-data");
			await dev2.ctrl.sync();

			dev1.write("chats/c1.json", JSON.stringify({ id: "c1", title: "T", messages: [{ id: "m1", role: "user", content: "v1" }, { id: "m2", role: "user", content: "v2" }] }));
			await dev1.ctrl.sync();

			// The 60 s poll sees the peer's push, then auto-sync runs with no local edits.
			assert.equal((await dev2.ctrl.checkRemoteAhead()).ahead, true);
			assert.equal((await dev2.ctrl.checkRemoteAhead()).ahead, true, "a second poll must still report the remote ahead");
			const result = await dev2.ctrl.sync();
			assert.equal(result.status, "synced");
			assert.match(dev2.read("chats/c1.json") ?? "", /"v2"/);
			assert.equal((await dev2.ctrl.checkRemoteAhead()).ahead, false);
		} finally {
			dev1.cleanup();
			dev2.cleanup();
		}
	});

	it("never overwrites an app save that lands while the sync is pushing, and merges it on the next sync", async () => {
		const server = createFakeGitHubServer();
		const devA = makeDevice("DevA", server);
		const devB = makeDevice("DevB", server);
		const padFile = "core-plugin-data/drawing-pad/settings.json";
		const pad = (fields: Record<string, unknown>) => JSON.stringify({ revision: 1, darkInkColor: "#ffffff", lightInkColor: "#000000", imageScale: 50, ...fields });
		try {
			await devA.ctrl.connectPat("tok_a");
			await devA.ctrl.createAndLinkRepo("save-during-push");
			devA.write(padFile, pad({}));
			devA.write("chats/c1.json", JSON.stringify({ id: "c1", title: "One", messages: [] }));
			await devA.ctrl.sync();
			await devB.ctrl.connectPat("tok_b");
			await devB.ctrl.linkExistingRepo("alice/save-during-push");
			await devB.ctrl.sync();

			// DevA changes the image scale and pushes.
			devA.write(padFile, pad({ revision: 2, imageScale: 80 }));
			await devA.ctrl.sync();

			// DevB has its own edit to push, so its sync pushes and then pulls the pad file.
			devB.write("chats/c1.json", JSON.stringify({ id: "c1", title: "Renamed on B", messages: [] }));
			// While DevB's push is in flight, DevB's app saves a new ink colour.
			server.beforeNextRefPatch(() => { devB.write(padFile, pad({ revision: 2, darkInkColor: "#123456" })); });
			const first = await devB.ctrl.sync();
			assert.equal(first.status, "synced");
			assert.equal(JSON.parse(devB.read(padFile)!).darkInkColor, "#123456", "the save made during the push survives");

			const second = await devB.ctrl.sync();
			assert.equal(second.status, "synced");
			const merged = JSON.parse(devB.read(padFile)!);
			assert.equal(merged.darkInkColor, "#123456");
			assert.equal(merged.imageScale, 80, "the peer's change is merged in, not reverted");
			const remote = JSON.parse(server.headFiles("alice", "save-during-push").get(padFile)!.toString("utf8"));
			assert.equal(remote.darkInkColor, "#123456");
			assert.equal(remote.imageScale, 80);
		} finally {
			devA.cleanup();
			devB.cleanup();
		}
	});

	it("records what it pushed when a sync stops after the push, so a peer's later undo is not reverted", async () => {
		const server = createFakeGitHubServer();
		const devA = makeDevice("DevA", server);
		const devB = makeDevice("DevB", server);
		const padFile = "core-plugin-data/drawing-pad/settings.json";
		const pad = (fields: Record<string, unknown>) => JSON.stringify({ revision: 1, darkInkColor: "#ffffff", lightInkColor: "#000000", imageScale: 50, ...fields });
		try {
			await devA.ctrl.connectPat("tok_a");
			await devA.ctrl.createAndLinkRepo("stop-after-push");
			devA.write(padFile, pad({}));
			devA.write("chats/c1.json", JSON.stringify({ id: "c1", title: "One", messages: [] }));
			await devA.ctrl.sync();
			await devB.ctrl.connectPat("tok_b");
			await devB.ctrl.linkExistingRepo("alice/stop-after-push");
			await devB.ctrl.sync();

			// DevA edits the chat so DevB's next sync has something to pull after its push.
			devA.write("chats/c1.json", JSON.stringify({ id: "c1", title: "From A", messages: [] }));
			await devA.ctrl.sync();
			// DevB changes the ink colour; its sync is cancelled after GitHub takes the push.
			devB.write(padFile, pad({ revision: 2, darkInkColor: "#111111" }));
			const stop = new AbortController();
			server.beforeNextRefPatch(() => stop.abort());
			const cancelled = await devB.ctrl.sync({ signal: stop.signal });
			assert.equal(cancelled.status, "cancelled");
			assert.equal(cancelled.changedRemote, true);

			// DevA picks up DevB's colour, then puts the original settings back exactly.
			await devA.ctrl.sync();
			assert.equal(JSON.parse(devA.read(padFile)!).darkInkColor, "#111111");
			devA.write(padFile, pad({}));
			await devA.ctrl.sync();

			// With the old base, the original file looks unchanged on GitHub and DevB would push #111111 back.
			const finished = await devB.ctrl.sync();
			assert.equal(finished.status, "synced");
			assert.equal(JSON.parse(devB.read(padFile)!).darkInkColor, "#ffffff", "the peer's undo is kept");
			assert.equal(JSON.parse(devB.read("chats/c1.json")!).title, "From A");
			const remote = JSON.parse(server.headFiles("alice", "stop-after-push").get(padFile)!.toString("utf8"));
			assert.equal(remote.darkInkColor, "#ffffff");
		} finally {
			devA.cleanup();
			devB.cleanup();
		}
	});

	it("refuses to disconnect or relink while a sync runs, and never pushes a job still waiting for delivery", async () => {
		const server = createFakeGitHubServer();
		const dev = makeDevice("Dev", server);
		const jobFile = "jobs/j1.json";
		const job = (delivery: "pending" | "delivered") => JSON.stringify({
			id: "j1", kind: "research", chatId: "c1", toolCallId: "t1", status: "done", activity: "",
			createdAt: "2026-11-25T15:00:00Z", updatedAt: "2026-11-25T15:00:00Z",
			delivery: { kind: "result", status: delivery },
		});
		try {
			await dev.ctrl.connectPat("tok");
			await dev.ctrl.createAndLinkRepo("mid-sync");
			dev.write("chats/c1.json", JSON.stringify({ id: "c1", title: "One", messages: [] }));
			dev.write(jobFile, job("pending"));
			let disconnectError: unknown = null;
			let linkError: unknown = null;
			server.beforeNextRefPatch(async () => {
				try { dev.ctrl.disconnect(); } catch (error) { disconnectError = error; }
				try { await dev.ctrl.linkExistingRepo("alice/other"); } catch (error) { linkError = error; }
			});
			const first = await dev.ctrl.sync();
			assert.equal(first.status, "synced");
			assert.match(String(disconnectError), /A sync is running/);
			assert.match(String(linkError), /A sync is running/);
			assert.equal(dev.ctrl.getStatus().connected, true);
			assert.equal(server.headFiles("alice", "mid-sync").has(jobFile), false, "pending delivery stays on this device");
			// A waiting result does not block switching encryption on.
			await dev.ctrl.setEncryption({ enabled: true, passphrase: "my-strong-passphrase" });
			assert.equal(dev.ctrl.getStatus().encryptionEnabled, true);
			assert.equal(server.headFiles("alice", "mid-sync").has(jobFile), false);
			assert.equal(dev.read(jobFile), job("pending"), "the waiting result is untouched");

			dev.write(jobFile, job("delivered"));
			await dev.ctrl.sync();
			assert.equal(server.headFiles("alice", "mid-sync").has(jobFile), true, "pushed once delivered");
		} finally {
			dev.cleanup();
		}
	});

	it("refuses to push unencrypted when encryption was asked for but another device pushed plain data first", async () => {
		const server = createFakeGitHubServer();
		const devA = makeDevice("DevA", server);
		const devB = makeDevice("DevB", server);
		try {
			await devA.ctrl.connectPat("tok_a");
			await devA.ctrl.createAndLinkRepo("plain-first");
			devA.write("chats/c1.json", JSON.stringify({ id: "c1", title: "Plain", messages: [] }));
			await devA.ctrl.sync();
			const headBefore = server.headFiles("alice", "plain-first");

			await devB.ctrl.connectPat("tok_b");
			await devB.ctrl.linkExistingRepo("alice/plain-first");
			devB.write("chats/c2.json", JSON.stringify({ id: "c2", title: "Secret", messages: [] }));
			const initialEncryption = createEncryptionMeta("my-strong-passphrase");
			await assert.rejects(() => devB.ctrl.sync({ initialEncryption }), /unencrypted data in this repository/);
			assert.equal(devB.ctrl.getStatus().encryptionMismatch, true, "asks the learner to choose");
			assert.equal(server.headFiles("alice", "plain-first").has("chats/c2.json"), false, "nothing pushed in plain text");
			assert.equal(server.headFiles("alice", "plain-first").size, headBefore.size);
			// The message offers turning encryption on from Settings: that path must work.
			await devB.ctrl.setEncryption({ enabled: true, passphrase: "my-strong-passphrase" });
			assert.equal(devB.ctrl.getStatus().encryptionEnabled, true);
			assert.equal(devB.ctrl.getStatus().encryptionMismatch, false);
			assert.equal(server.headFiles("alice", "plain-first").has("chats/c2.json"), true, "pushed once encrypted");
			assert.equal(JSON.parse(devB.read("chats/c1.json")!).title, "Plain", "the peer's data was pulled first");
			for (const repo of server.repos.values()) {
				for (const blob of repo.blobs.values()) {
					assert.equal(blob.toString("utf8").includes("Secret"), false, "no blob ever held the chat in plain text");
				}
			}
		} finally {
			devA.cleanup();
			devB.cleanup();
		}
	});

	it("lets only one controller sync a data folder, and keeps notes cleared during a sync cleared", async () => {
		const server = createFakeGitHubServer();
		const dev = makeDevice("Dev", server);
		// The same folder, as after turning the plugin off and on while a sync still runs.
		const second = createSyncController({
			learningDirectory: dev.learningDir,
			dataDirectory: dev.pluginDataDir,
			dataFormats: { chat: 2, graph: 1, settings: 1 },
			deviceName: "Dev",
			fetchImpl: server.fetchImpl,
			host: {
				acquireHold: () => ({ signal: new AbortController().signal, release() {} }),
				onIdle: () => () => {},
				notifyDataChanged: () => {},
				dataFormats: { chat: 2, graph: 1, settings: 1 },
			},
		});
		try {
			await dev.ctrl.connectPat("tok");
			await dev.ctrl.createAndLinkRepo("one-owner");
			dev.write("chats/c1.json", JSON.stringify({ id: "c1", title: "One", messages: [] }));
			dev.write("settings.json", "{ not json");
			let secondResult: { status: string } | null = null;
			server.beforeNextRefPatch(async () => {
				secondResult = await second.sync();
				dev.ctrl.clearNotes();
			});
			const first = await dev.ctrl.sync();
			assert.equal(first.status, "synced");
			assert.ok(first.warnings.some((w) => /damaged/.test(w)), "this run found a warning");
			assert.equal(secondResult!.status, "busy", "the second controller waits its turn");
			assert.deepEqual(dev.ctrl.getStatus().lastWarnings, [], "the learner's clear is kept");
			assert.equal((await second.sync()).status, "up-to-date", "free once the first sync ended");
		} finally {
			dev.cleanup();
		}
	});

	it("uses a new encryption key saved before the push when the app stopped before keeping it", async () => {
		const server = createFakeGitHubServer();
		const dev = makeDevice("Dev", server);
		try {
			await dev.ctrl.connectPat("tok");
			await dev.ctrl.createAndLinkRepo("pending-key");
			dev.write("chats/c1.json", JSON.stringify({ id: "c1", title: "One", messages: [] }));
			await dev.ctrl.sync();
			await dev.ctrl.setEncryption({ enabled: true, passphrase: "my-strong-passphrase" });
			// Rewind credentials to the moment after the push and before the key was kept.
			const credFile = path.join(dev.pluginDataDir, "credentials.json");
			const creds = JSON.parse(fs.readFileSync(credFile, "utf8")) as Record<string, string>;
			fs.writeFileSync(credFile, JSON.stringify({ token: creds.token, pendingEncryptionKey: creds.encryptionKey }));
			dev.write("chats/c1.json", JSON.stringify({ id: "c1", title: "Two", messages: [] }));
			const result = await dev.ctrl.sync();
			assert.equal(result.status, "synced", "no passphrase needed");
			const after = JSON.parse(fs.readFileSync(credFile, "utf8")) as Record<string, string>;
			assert.equal(after.encryptionKey, creds.encryptionKey);
			assert.equal(after.pendingEncryptionKey, undefined);
		} finally {
			dev.cleanup();
		}
	});

	it("never overwrites a peer's push made during an encryption switch, and refuses the switch while files are skipped", async () => {
		const server = createFakeGitHubServer();
		const devA = makeDevice("DevA", server);
		const devB = makeDevice("DevB", server);
		try {
			await devA.ctrl.connectPat("tok_a");
			await devA.ctrl.createAndLinkRepo("race-enc");
			devA.write("chats/c1.json", JSON.stringify({ id: "c1", title: "One", messages: [] }));
			await devA.ctrl.sync();
			await devB.ctrl.connectPat("tok_b");
			await devB.ctrl.linkExistingRepo("alice/race-enc");
			await devB.ctrl.sync();

			// DevB pushes after DevA checked the head but before DevA's branch swap.
			server.beforeNextRefSwap(async () => {
				devB.write("chats/peer.json", JSON.stringify({ id: "peer", title: "Peer", messages: [] }));
				const pushed = await devB.ctrl.sync();
				assert.equal(pushed.status, "synced");
			});
			await assert.rejects(
				() => devA.ctrl.setEncryption({ enabled: true, passphrase: "race-pass-2026" }),
				/Another device pushed to GitHub while updating encryption/,
			);
			assert.ok(server.headFiles("alice", "race-enc").has("chats/peer.json"), "peer's push must survive on GitHub");

			// Retry after the failed switch picks up the peer's chat and keeps it.
			await devA.ctrl.setEncryption({ enabled: true, passphrase: "race-pass-2026" });
			assert.ok(devA.read("chats/peer.json"));
			assert.ok(server.headFiles("alice", "race-enc").has("chats/peer.json"));

			// A file this device cannot read right now must not vanish from every device.
			devA.write("graph/nodes.jsonl", '{"id":"n1"}\n{torn-trailing-line');
			await assert.rejects(
				() => devA.ctrl.setEncryption({ enabled: false }),
				/Encryption was not changed: .*graph\/nodes\.jsonl/,
			);
			const manifest = JSON.parse(server.headFiles("alice", "race-enc").get("sync-manifest.json")?.toString("utf8") ?? "{}");
			assert.equal(manifest.encryption?.enabled, true, "remote stays encrypted after the refused switch");
		} finally {
			devA.cleanup();
			devB.cleanup();
		}
	});
});
