import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { createRequire } from "node:module";
import { describe, it } from "node:test";
import {
	assertCompatibleManifest,
	createEncryptionMeta,
	DEFAULT_SCRYPT_PARAMS,
	decryptPayload,
	detectCaseCollisions,
	encryptPayload,
	extractPortableSettings,
	isAllowedSyncPath,
	isForeignRepo,
	mergeChatRecords,
	mergeFlashcardsJson,
	mergeGraphLedger,
	mergeSettingsJson,
	mergeSourceOrganizationJson,
	parseSyncManifest,
	planThreeWaySync,
	scanSecretWarnings,
	verifyKeyMatchesMeta,
	verifyPassphrase,
} from "../src/merge.ts";

const requireFromHere = createRequire(import.meta.url);

describe("github-sync merge & policy", () => {
	it("enforces strict allowlist and blocks credentials, test-runs, positions, and third-party plugins", () => {
		assert.equal(isAllowedSyncPath("chats/chat_123.json"), true);
		assert.equal(isAllowedSyncPath("jobs/job_1.json"), true);
		assert.equal(isAllowedSyncPath("graph/nodes.jsonl"), true);
		assert.equal(isAllowedSyncPath("graph/source-organization.json"), true);
		assert.equal(isAllowedSyncPath("prompts/teacher/01.md"), true);
		assert.equal(isAllowedSyncPath("themes/warm-paper.json"), true);
		assert.equal(isAllowedSyncPath("settings.json"), true);
		assert.equal(isAllowedSyncPath("core-plugin-data/flashcards/flashcards.json"), true);
		assert.equal(isAllowedSyncPath("core-plugin-data/flashcards/sources/12345678-1234-1234-1234-123456789abc.md"), true);
		assert.equal(isAllowedSyncPath("core-plugin-data/drawing-pad/settings.json"), true);

		// Blocked security/ephemeral paths
		assert.equal(isAllowedSyncPath("auth.json"), false);
		assert.equal(isAllowedSyncPath("plugins/listening/data/credentials.json"), false);
		assert.equal(isAllowedSyncPath("plugins/github-sync/data/credentials.json"), false);
		assert.equal(isAllowedSyncPath("core-plugin-data/github-sync/credentials.json"), false);
		assert.equal(isAllowedSyncPath("core-plugin-data/coding-questions/test-runs/q1/run.js"), false);
		assert.equal(isAllowedSyncPath("core-plugin-data/flashcards/usage.jsonl"), false);
		assert.equal(isAllowedSyncPath("graph/positions.json"), false);
		assert.equal(isAllowedSyncPath("debug/provider-events/c1.jsonl"), false);
		assert.equal(isAllowedSyncPath("../auth.json"), false);
		assert.equal(isAllowedSyncPath("C:\\Users\\alice\\chats\\c1.json"), false);
		assert.deepEqual(detectCaseCollisions(["chats/A.json", "chats/a.json"]), ["chats/A.json vs chats/a.json"]);
	});

	it("splits settings.json cleanly across API1/API2 and Windows/macOS without ping-pong or lockout", () => {
		const device1Win = JSON.stringify({
			version: 1,
			appearance: { theme: "ivory" },
			models: { strong: { provider: "anthropic", id: "claude-sonnet" } },
			customProvider: { baseUrl: "http://localhost:11434" },
			dictation: { language: "en" },
			agent: {
				models: { extractor: { provider: "anthropic", id: "claude-haiku" } },
				search: { engine: "tavily" },
				fileAccess: { restricted: true, folders: ["C:\\Users\\Alice\\Courses"] },
				prompts: { "teacher/01.md": true },
			},
		});
		const device2Mac = JSON.stringify({
			version: 1,
			appearance: { theme: "midnight" },
			models: { strong: { provider: "google", id: "gemini-2.5-pro" } },
			agent: {
				search: { engine: "exa" },
				fileAccess: { restricted: true, folders: ["/Users/alice/Courses"] },
				prompts: { "teacher/01.md": false },
			},
		});

		const portableFromWin = extractPortableSettings(JSON.parse(device1Win));
		assert.equal("models" in portableFromWin, false);
		assert.equal("customProvider" in portableFromWin, false);
		assert.equal("dictation" in portableFromWin, false);
		assert.equal("fileAccess" in (portableFromWin.agent as Record<string, unknown>), false);
		assert.equal("search" in (portableFromWin.agent as Record<string, unknown>), false);

		const mergedOnMac = mergeSettingsJson(null, device2Mac, JSON.stringify(portableFromWin));
		const parsedMac = JSON.parse(mergedOnMac.localResult);
		// Mac keeps its Gemini model, Exa search, and POSIX folder paths!
		assert.deepEqual(parsedMac.models, { strong: { provider: "google", id: "gemini-2.5-pro" } });
		assert.deepEqual(parsedMac.agent.fileAccess, { restricted: true, folders: ["/Users/alice/Courses"] });
		assert.deepEqual(parsedMac.agent.search, { engine: "exa" });
		// Portable preference (theme, prompts) still synced!
		assert.equal(parsedMac.appearance.theme, "ivory");
		assert.equal(parsedMac.agent.prompts["teacher/01.md"], true);
	});

	it("merges graph/*.jsonl 3-way keeping additions and never resurrecting deletions", () => {
		const base = '{"id":"n_1"}\n{"id":"n_2"}\n{"id":"n_3"}\n';
		const local = '{"id":"n_1"}\n{"id":"n_3"}\n{"id":"n_local"}\n'; // deleted n_2, added n_local
		const remote = '{"id":"n_1"}\n{"id":"n_2"}\n{"id":"n_remote"}\n'; // deleted n_3, added n_remote

		const merged = mergeGraphLedger(base, local, remote);
		const lines = merged.trim().split("\n");
		assert.deepEqual(lines, ['{"id":"n_1"}', '{"id":"n_local"}', '{"id":"n_remote"}']);
	});

	it("forks split-brain chats losslessly and fast-forwards prefix extensions", () => {
		const baseMsgs = [{ id: "m1", role: "user", content: "hi" }, { id: "m2", role: "assistant", content: "q4" }];
		const localExt = JSON.stringify({ id: "chat_1", title: "Calculus", messages: [...baseMsgs, { id: "m3a", role: "user", content: "ansA" }] });
		const remoteSamePrefix = JSON.stringify({ id: "chat_1", title: "Calculus", messages: baseMsgs });
		const ff = mergeChatRecords(localExt, remoteSamePrefix, "MacBook", new Date("2026-11-25T15:00:00Z"));
		assert.equal(ff.forked, undefined);
		assert.equal(ff.canonical, localExt);

		const remoteDiverged = JSON.stringify({ id: "chat_1", title: "Calculus", messages: [...baseMsgs, { id: "m3b", role: "user", content: "ansB" }] });
		const forked = mergeChatRecords(localExt, remoteDiverged, "MacBook", new Date("2026-11-25T15:00:00Z"), () => "chat_fork_1");
		assert.equal(forked.canonical, remoteDiverged);
		assert.ok(forked.forked);
		assert.equal(forked.forked.newChatId, "chat_fork_1");
		assert.equal(forked.forked.title, "Copy (MacBook): Calculus");
		const parsedFork = JSON.parse(forked.forked.content);
		assert.equal(parsedFork.id, "chat_fork_1");
		assert.equal(parsedFork.messages.length, 3);
	});

	it("merges flashcards reviews, decks, propositions while keeping local modelOverride", () => {
		const base = JSON.stringify({
			version: 1, revision: 2,
			settings: { retention: 0.9, modelOverride: null },
			decks: [{ id: "d1", name: "Math", propositionIds: ["p1"] }],
			propositions: { p1: { id: "p1", version: 1, cues: [{ id: "c1" }] } },
			reviews: [{ id: "r1", reviewedAt: "2026-11-24T10:00:00Z", propositionId: "p1", cueId: "c1", rating: 3 }],
			batches: [],
		});
		const local = JSON.stringify({
			version: 1, revision: 3,
			settings: { retention: 0.9, modelOverride: { provider: "anthropic", id: "claude-haiku" } },
			decks: [{ id: "d1", name: "Math", propositionIds: ["p1", "p2"] }],
			propositions: {
				p1: { id: "p1", version: 1, cues: [{ id: "c1" }] },
				p2: { id: "p2", version: 1, cues: [{ id: "c2" }] },
			},
			reviews: [
				{ id: "r1", reviewedAt: "2026-11-24T10:00:00Z", propositionId: "p1", cueId: "c1", rating: 3 },
				{ id: "r2", reviewedAt: "2026-11-25T09:00:00Z", propositionId: "p2", cueId: "c2", rating: 4 },
			],
			batches: [],
		});
		const remote = JSON.stringify({
			version: 1, revision: 4,
			settings: { retention: 0.85, modelOverride: null },
			decks: [{ id: "d1", name: "Math", propositionIds: ["p1", "p3"] }],
			propositions: {
				p1: { id: "p1", version: 2, cues: [{ id: "c1" }, { id: "c1b" }] },
				p3: { id: "p3", version: 1, cues: [{ id: "c3" }] },
			},
			reviews: [
				{ id: "r1", reviewedAt: "2026-11-24T10:00:00Z", propositionId: "p1", cueId: "c1", rating: 3 },
				{ id: "r3", reviewedAt: "2026-11-25T10:00:00Z", propositionId: "p3", cueId: "c3", rating: 2 },
			],
			batches: [],
		});

		const merged = mergeFlashcardsJson(base, local, remote);
		const localOut = JSON.parse(merged.localResult);
		const portableOut = JSON.parse(merged.portableResult);
		assert.equal(localOut.revision, 5);
		assert.equal(localOut.reviews.length, 3);
		assert.deepEqual(Object.keys(localOut.propositions).sort(), ["p1", "p2", "p3"]);
		assert.deepEqual(localOut.decks[0].propositionIds.sort(), ["p1", "p2", "p3"]);
		assert.equal(localOut.settings.retention, 0.85);
		assert.deepEqual(localOut.settings.modelOverride, { provider: "anthropic", id: "claude-haiku" });
		assert.equal(portableOut.settings.modelOverride, null);
	});

	it("encrypts and decrypts payloads with AES-256-GCM + scrypt and rejects wrong passphrases", () => {
		const { meta, key } = createEncryptionMeta("correct-horse-battery");
		assert.ok(verifyPassphrase("correct-horse-battery", meta));
		assert.equal(verifyPassphrase("wrong-passphrase", meta), null);

		const plain = Buffer.from(JSON.stringify({ secret: "lesson transcript", n: 42 }));
		const encrypted = encryptPayload(plain, key);
		assert.equal(encrypted.subarray(0, 4).toString("ascii"), "LHS1");
		assert.equal(encrypted.includes(Buffer.from("lesson transcript")), false);
		assert.deepEqual(decryptPayload(encrypted, key), plain);

		const { key: otherKey } = createEncryptionMeta("different-passphrase");
		assert.throws(() => decryptPayload(encrypted, otherKey));
	});

	it("refuses foreign repos, newer schema versions, and flags leaked secrets", () => {
		assert.equal(isForeignRepo(["README.md", "index.html"]), true);
		assert.equal(isForeignRepo(["sync-manifest.json", "chats/c1.json"]), false);
		assert.equal(isForeignRepo([]), false);

		const newerManifest = parseSyncManifest(JSON.stringify({
			kind: "learnharness-sync",
			manifestVersion: 1,
			formats: { chat: 3, graph: 1, settings: 1 },
			updatedAt: "2026-11-25T00:00:00Z",
			device: "FuturePC",
		}));
		assert.throws(
			() => assertCompatibleManifest(newerManifest, { chat: 2, graph: 1, settings: 1 }),
			/Update LearnHarness/,
		);

		const warnings = scanSecretWarnings(new Map([["prompts/system-prompt.md", Buffer.from("use sk-ant-1234567890abcdefghijklmno")]]));
		assert.equal(warnings.length, 1);
	});

	it("keeps edited files over remote deletes and relinks jobs for forked chats", () => {
		const base = new Map<string, Buffer>([
			["chats/c1.json", Buffer.from(JSON.stringify({ id: "c1", title: "T", messages: [{ id: "m1" }] }))],
			["chats/c2.json", Buffer.from(JSON.stringify({ id: "c2", title: "Deleted", messages: [{ id: "m1" }] }))],
		]);
		const local = new Map<string, Buffer>([
			["chats/c1.json", Buffer.from(JSON.stringify({ id: "c1", title: "T", messages: [{ id: "m1" }, { id: "m2a" }] }))],
			["jobs/j_local.json", Buffer.from(JSON.stringify({ id: "j_local", chatId: "c1", status: "done" }))],
			["chats/c2.json", Buffer.from(JSON.stringify({ id: "c2", title: "Edited while deleted", messages: [{ id: "m1" }, { id: "m2" }] }))],
		]);
		const remote = new Map<string, Buffer>([
			["chats/c1.json", Buffer.from(JSON.stringify({ id: "c1", title: "T", messages: [{ id: "m1" }, { id: "m2b" }] }))],
			// c2 deleted on remote!
		]);

		const plan = planThreeWaySync({ base, local, remote, deviceName: "Laptop", makeChatId: () => "c1_fork" });
		// c1 forked, and local job relinked to c1_fork!
		assert.ok(plan.localWrites.has("chats/c1_fork.json"));
		const relinkedJob = JSON.parse(plan.remoteWrites.get("jobs/j_local.json")!.toString("utf8"));
		assert.equal(relinkedJob.chatId, "c1_fork");
		// c2 edited locally while deleted remotely -> kept, never destroyed!
		assert.ok(plan.remoteWrites.has("chats/c2.json"));
		assert.equal(plan.localDeletes.has("chats/c2.json"), false);
		assert.ok(plan.resolutions.some((r) => r.path === "chats/c2.json" && r.action === "kept-edited-over-delete"));
	});

	it("converges flashcards pure pulls without revision ping-pong and preserves fileSources/receipts/cue deletions", () => {
		const baseFc = JSON.stringify({
			version: 1, revision: 5,
			settings: { retention: 0.9, modelOverride: null },
			decks: [{ id: "d1", name: "Math", newLimit: 20, propositionIds: ["p1"] }],
			propositions: { p1: { id: "p1", version: 1, cues: [{ id: "c1", q: "Q1" }, { id: "c2", q: "Q2" }] } },
			reviews: [],
			batches: [],
			fileSources: {},
			creationReceipts: [],
		});
		const localDevA = JSON.stringify({
			...JSON.parse(baseFc),
			settings: { retention: 0.9, modelOverride: { provider: "anthropic", id: "claude-haiku" }, thinkingOverride: "medium" },
		});
		const remoteDevB = JSON.stringify({
			...JSON.parse(baseFc),
			revision: 6,
			reviews: [{ id: "r1", at: 1764065000000, propositionId: "p1", cueId: "c1", rating: 3 }],
		});

		// Pure pull: Dev A keeps revision: 6 (NO bump to 7!) and keeps local modelOverride + thinkingOverride!
		const pullPlan = planThreeWaySync({
			base: new Map([["core-plugin-data/flashcards/flashcards.json", Buffer.from(baseFc)]]),
			local: new Map([["core-plugin-data/flashcards/flashcards.json", Buffer.from(localDevA)]]),
			remote: new Map([["core-plugin-data/flashcards/flashcards.json", Buffer.from(remoteDevB)]]),
			deviceName: "DevA",
		});
		const pulledLocal = pullPlan.localWrites.get("core-plugin-data/flashcards/flashcards.json")!;
		assert.equal(JSON.parse(pulledLocal.toString("utf8")).revision, 6);
		assert.equal(JSON.parse(pulledLocal.toString("utf8")).settings.thinkingOverride, "medium");
		// Second sync immediately after pure pull MUST be a complete no-op (zero ping-pong!).
		const secondPlan = planThreeWaySync({
			base: pullPlan.nextBase,
			local: new Map([["core-plugin-data/flashcards/flashcards.json", pulledLocal]]),
			remote: new Map([["core-plugin-data/flashcards/flashcards.json", Buffer.from(remoteDevB)]]),
			deviceName: "DevA",
		});
		assert.equal(secondPlan.changedLocal, false);
		assert.equal(secondPlan.changedRemote, false);

		// Concurrent merge: preserves fileSources, receipts, deck rename, and deleted cues stay deleted!
		const localEdited = JSON.stringify({
			version: 1, revision: 6,
			settings: { retention: 0.9, modelOverride: null },
			decks: [{ id: "d1", name: "Calculus Renamed", newLimit: 30, propositionIds: ["p1"] }, { id: "d_pdf", name: "PDF Deck", propositionIds: [] }],
			propositions: { p1: { id: "p1", version: 2, cues: [{ id: "c1", q: "Q1" }] } }, // deleted c2!
			reviews: [],
			batches: [],
			fileSources: { "12345678-1234-1234-1234-123456789abc": { id: "12345678-1234-1234-1234-123456789abc", deckId: "d_pdf", name: "notes.pdf" } },
			creationReceipts: [{ requestId: "req-1", propositionId: "p1", cueId: "c1" }],
		});
		const merged = mergeFlashcardsJson(baseFc, localEdited, remoteDevB);
		const out = JSON.parse(merged.portableResult);
		assert.equal(out.decks.find((d: { id: string }) => d.id === "d1").name, "Calculus Renamed");
		assert.ok(out.fileSources["12345678-1234-1234-1234-123456789abc"]);
		assert.equal(out.creationReceipts.length, 1);
		assert.deepEqual(out.propositions.p1.cues.map((c: { id: string }) => c.id), ["c1"]);
	});

	it("merges source-organization.json preserving folder/placement integrity and chat fast-forward sideChats", () => {
		const baseOrg = JSON.stringify({ version: 1, folders: [], placements: {} });
		const localOrg = JSON.stringify({
			version: 1,
			folders: [{ id: "f_a", name: "Physics", parentId: null, createdAt: "2026-11-25T00:00:00Z" }],
			placements: { chat_1: { folderId: "f_a" } },
		});
		const remoteOrg = JSON.stringify({
			version: 1,
			folders: [{ id: "f_b", name: "Math", parentId: null, createdAt: "2026-11-25T00:00:00Z" }],
			placements: { chat_2: { folderId: "f_b" } },
		});
		const mergedOrg = JSON.parse(mergeSourceOrganizationJson(baseOrg, localOrg, remoteOrg));
		const folderIds = new Set(mergedOrg.folders.map((f: { id: string }) => f.id));
		assert.equal(folderIds.has("f_a"), true);
		assert.equal(folderIds.has("f_b"), true);
		assert.equal(mergedOrg.placements.chat_1.folderId, "f_a");
		assert.equal(mergedOrg.placements.chat_2.folderId, "f_b");

		// Fast-forward chat preserves local sideChats + title rename!
		const baseChat = JSON.stringify({ id: "c1", title: "Old Title", messages: [{ id: "m1", role: "user", content: "hi" }], sideChats: [] });
		const localChat = JSON.stringify({
			id: "c1", title: "Renamed Title",
			messages: [{ id: "m1", role: "user", content: "hi" }],
			sideChats: [{ id: "s1", messages: [{ id: "sm1", role: "user", text: "side q" }] }],
		});
		const remoteChat = JSON.stringify({
			id: "c1", title: "Old Title",
			messages: [{ id: "m1", role: "user", content: "hi" }, { id: "m2", role: "assistant", content: "hello" }],
			sideChats: [],
		});
		const ff = mergeChatRecords(localChat, remoteChat, "Laptop", new Date(), () => "fork", baseChat);
		assert.equal(ff.forked, undefined);
		const canonical = JSON.parse(ff.canonical);
		assert.equal(canonical.title, "Renamed Title");
		assert.equal(canonical.messages.length, 2);
		assert.equal(canonical.sideChats.length, 1);

		// claudeCode stays machine-local & verifyKeyMatchesMeta catches mismatched keys.
		const portable = extractPortableSettings({ version: 1, claudeCode: { enabled: true }, appearance: { theme: "dark" } });
		assert.equal("claudeCode" in portable, false);
		const { meta, key } = createEncryptionMeta("passphrase-123");
		assert.deepEqual(meta.params, DEFAULT_SCRYPT_PARAMS);
		assert.equal(verifyKeyMatchesMeta(key, meta), true);
		assert.equal(verifyKeyMatchesMeta(createEncryptionMeta("other-passphrase").key, meta), false);
	});

	it("uses deterministic fork IDs across retries, binds GCM AAD to file path, reconciles Flashcards schedule, and rejects future schemas", () => {
		// Deterministic fork ID: same divergence point -> identical forkId even if local added another follow-up message!
		const baseMsgs = [{ id: "m1", role: "user", content: "hi" }];
		const local1 = JSON.stringify({ id: "chat_det", title: "Calc", messages: [...baseMsgs, { id: "m2a", role: "user", content: "A" }] });
		const local2 = JSON.stringify({ id: "chat_det", title: "Calc", messages: [...baseMsgs, { id: "m2a", role: "user", content: "A" }, { id: "m3a", role: "assistant", content: "A2" }] });
		const remote = JSON.stringify({ id: "chat_det", title: "Calc", messages: [...baseMsgs, { id: "m2b", role: "user", content: "B" }] });
		const f1 = mergeChatRecords(local1, remote, "MacBook");
		const f2 = mergeChatRecords(local2, remote, "MacBook");
		assert.ok(f1.forked && f2.forked);
		assert.equal(f1.forked.newChatId, f2.forked.newChatId);
		assert.match(f1.forked.newChatId, /^chat_fork_[0-9a-f]{12}$/);

		// GCM AAD binds ciphertext strictly to its relative file path (blocks cross-path blob swap).
		const { meta, key } = createEncryptionMeta("aad-strong-pass");
		const parsedManifest = parseSyncManifest(JSON.stringify({
			kind: "learnharness-sync",
			manifestVersion: 1,
			formats: { chat: 2, graph: 1, settings: 1 },
			encryption: meta,
			updatedAt: "2026-11-26T00:00:00Z",
			device: "TestPC",
		}));
		assert.deepEqual(parsedManifest.encryption?.params, DEFAULT_SCRYPT_PARAMS);
		const plain = Buffer.from('{"id":"c1"}');
		const enc = encryptPayload(plain, key, "chats/c1.json");
		assert.deepEqual(decryptPayload(enc, key, "chats/c1.json"), plain);
		assert.throws(() => decryptPayload(enc, key, "chats/c2.json"));
		assert.throws(() => decryptPayload(enc, key));

		// Flashcards p.schedule reconciles to latest merged review's after snapshot.
		const baseFc = JSON.stringify({
			version: 1, revision: 1, settings: { retention: 0.9, modelOverride: null },
			decks: [{ id: "d1", name: "Math", propositionIds: ["p1"] }],
			propositions: { p1: { id: "p1", version: 1, schedule: { state: "new", due: 0 }, cues: [{ id: "c1" }] } },
			reviews: [], batches: [],
		});
		const localFc = JSON.stringify({
			version: 1, revision: 2, settings: { retention: 0.9, modelOverride: null },
			decks: [{ id: "d1", name: "Math", propositionIds: ["p1"] }],
			propositions: { p1: { id: "p1", version: 2, schedule: { state: "review", stability: 4, due: 1000 }, cues: [{ id: "c1" }] } },
			reviews: [{ id: "r_old", at: 1000, propositionId: "p1", cueId: "c1", rating: 3, after: { state: "review", stability: 4, due: 1000 } }],
			batches: [],
		});
		const remoteFc = JSON.stringify({
			version: 1, revision: 2, settings: { retention: 0.9, modelOverride: null },
			decks: [{ id: "d1", name: "Math", propositionIds: ["p1"] }],
			propositions: { p1: { id: "p1", version: 2, schedule: { state: "review", stability: 12, due: 2000 }, cues: [{ id: "c1" }] } },
			reviews: [{ id: "r_new", at: 2000, propositionId: "p1", cueId: "c1", rating: 4, after: { state: "review", stability: 12, due: 2000 } }],
			batches: [],
		});
		const mergedSched = JSON.parse(mergeFlashcardsJson(baseFc, localFc, remoteFc).portableResult);
		assert.deepEqual(mergedSched.propositions.p1.schedule, { state: "review", stability: 12, due: 2000 });

		// Future schema version refusal for Flashcards and source-organization.
		assert.throws(
			() => mergeFlashcardsJson(null, JSON.stringify({ version: 2 }), baseFc),
			/format v2/,
		);
		assert.throws(
			() => mergeSourceOrganizationJson(null, JSON.stringify({ version: 2, folders: [], placements: {} }), JSON.stringify({ version: 1, folders: [], placements: {} })),
			/format v2/,
		);
	});

	it("round-trips a real Flashcards openStore() merge and live reload across two stores", () => {
		const { openStore } = requireFromHere("../../flashcards/src/store.cjs") as {
			openStore: (dir: string) => {
				get: () => Record<string, unknown>;
				reload: () => Record<string, unknown>;
				change: <T>(fn: (s: Record<string, unknown>) => T) => T;
			};
		};
		const root = fs.mkdtempSync(path.join(os.tmpdir(), "lh-fc-store-merge-"));
		try {
			const dirA = path.join(root, "devA");
			const dirB = path.join(root, "devB");
			const storeA = openStore(dirA);
			storeA.change((s) => {
				(s.decks as unknown[]).push({ id: "d1", name: "Calculus", newLimit: 20, propositionIds: ["p1"] });
				(s.propositions as Record<string, unknown>).p1 = {
					id: "p1", origin: "manual", name: "Chain Rule", statement: "",
					cues: [{ id: "c1", question: "d/dx f(g(x))?", answer: "f'(g(x))g'(x)", latestRating: null }],
					schedule: { state: "new", due: 0 }, firstReviewedAt: null, learningCueId: null, version: 1,
				};
			});
			const baseRaw = fs.readFileSync(path.join(dirA, "flashcards.json"), "utf8");
			fs.mkdirSync(dirB, { recursive: true });
			fs.writeFileSync(path.join(dirB, "flashcards.json"), baseRaw, "utf8");
			const storeB = openStore(dirB);

			// Device A sets a local modelOverride and logs review rA; Device B adds deck d2 and logs later review rB.
			storeA.change((s) => {
				(s.settings as Record<string, unknown>).modelOverride = { provider: "anthropic", id: "claude-haiku" };
				const p1 = (s.propositions as Record<string, Record<string, unknown>>).p1!;
				p1.schedule = { state: "review", stability: 3, due: 1500 };
				(s.reviews as unknown[]).push({
					id: "rA", at: 1500, propositionId: "p1", cueId: "c1", rating: 3,
					after: { state: "review", stability: 3, due: 1500 },
				});
			});
			storeB.change((s) => {
				(s.decks as unknown[]).push({ id: "d2", name: "Linear Algebra", newLimit: 15, propositionIds: [] });
				const p1 = (s.propositions as Record<string, Record<string, unknown>>).p1!;
				p1.schedule = { state: "review", stability: 9, due: 2500 };
				(s.reviews as unknown[]).push({
					id: "rB", at: 2500, propositionId: "p1", cueId: "c1", rating: 4,
					after: { state: "review", stability: 9, due: 2500 },
				});
			});

			const rawA = fs.readFileSync(path.join(dirA, "flashcards.json"), "utf8");
			const rawB = fs.readFileSync(path.join(dirB, "flashcards.json"), "utf8");
			const merged = mergeFlashcardsJson(baseRaw, rawA, rawB);
			fs.writeFileSync(path.join(dirA, "flashcards.json"), merged.localResult, "utf8");
			fs.writeFileSync(path.join(dirB, "flashcards.json"), merged.portableResult, "utf8");

			const reloadedA = storeA.reload() as {
				decks: Array<{ id: string }>;
				reviews: Array<{ id: string }>;
				settings: { modelOverride: { provider: string } | null };
				propositions: Record<string, { schedule: { stability: number } }>;
			};
			const reloadedB = storeB.reload() as typeof reloadedA;
			assert.deepEqual(reloadedA.decks.map((d) => d.id).sort(), ["d1", "d2"]);
			assert.deepEqual(reloadedA.reviews.map((r) => r.id), ["rA", "rB"]);
			assert.equal(reloadedA.propositions.p1!.schedule.stability, 9);
			assert.equal(reloadedA.settings.modelOverride?.provider, "anthropic");
			assert.equal(reloadedB.settings.modelOverride, null);
			assert.deepEqual(reloadedB.reviews.map((r) => r.id), ["rA", "rB"]);
		} finally {
			fs.rmSync(root, { recursive: true, force: true });
		}
	});
});
