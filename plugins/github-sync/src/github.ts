/**
 * Zero-dependency GitHub Device Flow, PAT verification, and atomic Git Data API
 * client over Node's built-in fetch.
 *
 * Usage:
 *   - Pass { fetch, token, apiBase, oauthBase } explicitly (no module-level state).
 *   - checkRefHead() sends If-None-Match so unchanged 304 responses cost 0 GitHub
 *     rate-limit quota.
 *   - commitChanges() uploads blobs -> creates tree -> creates commit -> updates
 *     branch ref with force: false (atomic compare-and-swap on GitHub).
 *
 * Honest limits:
 *   - GitHub REST blobs cap around 50-100 MiB; merge.ts skips files > 45 MiB.
 *   - Empty repos (0 commits) are bootstrapped via PUT /contents/sync-manifest.json
 *     because GitHub's /git/blobs endpoint rejects completely empty repositories.
 */

import { SYNC_MANIFEST_PATH } from "./merge.ts";

export type FetchLike = typeof fetch;

export type GitHubErrorKind =
	| "unauthorized"
	| "not-found"
	| "conflict-cas"
	| "rate-limited"
	| "empty-repo"
	| "validation"
	| "network"
	| "unknown";

export class GitHubApiError extends Error {
	constructor(
		public readonly kind: GitHubErrorKind,
		message: string,
		public readonly status = 0,
		public readonly retryAfterSec?: number,
	) {
		super(message);
		this.name = "GitHubApiError";
	}
}

export interface GitHubClientConfig {
	readonly token?: string;
	readonly apiBase?: string;
	readonly oauthBase?: string;
	readonly fetchImpl?: FetchLike;
	/** Longest one GitHub request may go with no data moving. Default 60 s. */
	readonly requestTimeoutMs?: number;
}

export interface DeviceCodeStart {
	readonly deviceCode: string;
	readonly userCode: string;
	readonly verificationUri: string;
	readonly expiresIn: number;
	readonly interval: number;
}

export type DevicePollResult =
	| { readonly status: "authorized"; readonly accessToken: string }
	| { readonly status: "pending"; readonly interval?: number }
	| { readonly status: "expired" }
	| { readonly status: "denied" };

export interface GitHubUser {
	readonly login: string;
	readonly name?: string;
}

export interface GitHubRepoInfo {
	readonly owner: string;
	readonly repo: string;
	readonly fullName: string;
	readonly defaultBranch: string;
	readonly isPrivate: boolean;
}

export interface RefHeadCheck {
	readonly status: "unchanged" | "empty" | "head";
	readonly commitSha?: string;
	readonly etag?: string;
}

export interface RemoteTreeEntry {
	readonly path: string;
	readonly sha: string;
	readonly size: number;
}

export interface RemoteTreeSnapshot {
	readonly commitSha: string;
	readonly treeSha: string;
	readonly entries: Map<string, RemoteTreeEntry>;
}

const DEFAULT_API_BASE = "https://api.github.com";
const DEFAULT_OAUTH_BASE = "https://github.com";
const USER_AGENT = "LearnHarness-GitHub-Sync/1.0";
const DEFAULT_CONCURRENCY = 6;
const MAX_RATE_LIMIT_RETRIES = 3;
/** A stalled request must not keep the write hold forever: fail the sync cleanly instead.
 *  Counts time with no progress, so a big file on a slow connection still finishes. */
const DEFAULT_REQUEST_TIMEOUT_MS = 60_000;
const UPLOAD_BYTES_PER_SECOND = 256 * 1024;

/** Aborts a request once no data has moved for `idleMs`. The first wait (before the
 *  answer starts) also gets `firstExtraMs`. `watch` wraps the response body so each
 *  chunk read restarts the clock and the end of the body stops it. */
function stallWatch(idleMs: number, firstExtraMs: number) {
	const controller = new AbortController();
	let timer: ReturnType<typeof setTimeout> | undefined;
	const arm = (ms: number) => {
		if (timer !== undefined) clearTimeout(timer);
		timer = setTimeout(() => {
			controller.abort(new GitHubApiError("network", `GitHub did not answer within ${Math.round(idleMs / 1000)} seconds.`));
		}, ms);
		if (typeof timer === "object" && "unref" in timer) timer.unref();
	};
	const stop = () => { if (timer !== undefined) clearTimeout(timer); timer = undefined; };
	const stalled = new Promise<never>((_, reject) => {
		controller.signal.addEventListener("abort", () => reject(controller.signal.reason), { once: true });
	});
	stalled.catch(() => {});
	arm(idleMs + firstExtraMs);
	return {
		signal: controller.signal,
		stop,
		watch(res: Response): Response {
			if (!res.body || res.status === 204 || res.status === 304) { stop(); return res; }
			arm(idleMs);
			const reader = res.body.getReader();
			const body = new ReadableStream<Uint8Array>({
				async pull(out) {
					try {
						const { done, value } = await Promise.race([reader.read(), stalled]);
						if (done) { stop(); out.close(); return; }
						arm(idleMs);
						out.enqueue(value);
					} catch (error) {
						stop();
						out.error(error);
					}
				},
				cancel(reason) {
					stop();
					return reader.cancel(reason);
				},
			});
			return new Response(body, { status: res.status, statusText: res.statusText, headers: res.headers });
		},
	};
}
const MAX_AUTO_RETRY_WAIT_SEC = 10;
const UPDATE_REFS_MUTATION =
	"mutation($repositoryId: ID!, $refUpdates: [RefUpdate!]!) { updateRefs(input: { repositoryId: $repositoryId, refUpdates: $refUpdates }) { clientMutationId } }";

function sleepAbortable(ms: number, signal?: AbortSignal): Promise<void> {
	if (ms <= 0) return Promise.resolve();
	return new Promise((resolve, reject) => {
		if (signal?.aborted) {
			reject(signal.reason ?? new DOMException("Aborted", "AbortError"));
			return;
		}
		const onAbort = () => {
			clearTimeout(timer);
			reject(signal?.reason ?? new DOMException("Aborted", "AbortError"));
		};
		const timer = setTimeout(() => {
			signal?.removeEventListener("abort", onAbort);
			resolve();
		}, ms);
		signal?.addEventListener("abort", onAbort, { once: true });
	});
}

async function runPool<T, R>(
	items: readonly T[],
	concurrency: number,
	worker: (item: T, signal: AbortSignal) => Promise<R>,
	parentSignal?: AbortSignal,
): Promise<R[]> {
	if (items.length === 0) return [];
	const results = new Array<R>(items.length);
	const poolController = new AbortController();
	const workerSignal = parentSignal ? AbortSignal.any([parentSignal, poolController.signal]) : poolController.signal;
	let next = 0;
	let firstError: unknown;
	let hasError = false;

	const runners = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
		while (!hasError && !workerSignal.aborted) {
			const idx = next++;
			if (idx >= items.length) break;
			try {
				results[idx] = await worker(items[idx]!, workerSignal);
			} catch (err) {
				if (!hasError) {
					hasError = true;
					firstError = err;
					poolController.abort(err);
				}
				break;
			}
		}
	});
	await Promise.all(runners);
	if (hasError) throw firstError;
	workerSignal.throwIfAborted();
	return results;
}

function classifyError(status: number, bodyText: string, headers: Headers): GitHubApiError {
	let apiMsg = "";
	try {
		const parsed = JSON.parse(bodyText) as { message?: unknown };
		if (typeof parsed.message === "string") apiMsg = parsed.message;
	} catch { /* non-JSON body */ }
	const detail = apiMsg || bodyText.slice(0, 200) || `HTTP ${status}`;

	if (status === 401) {
		return new GitHubApiError("unauthorized", "GitHub token was rejected or revoked. Reconnect GitHub in Settings.", status);
	}
	if (status === 409 && /empty/i.test(detail)) {
		return new GitHubApiError("empty-repo", "GitHub repository is empty.", status);
	}
	if (status === 422 && /fast forward|update is not|reference already exists|reference cannot be updated/i.test(detail)) {
		return new GitHubApiError("conflict-cas", "Another device pushed to GitHub at the same time.", status);
	}
	if (status === 429 || (status === 403 && (/rate limit|secondary rate/i.test(detail) || headers.get("x-ratelimit-remaining") === "0"))) {
		const retryRaw = headers.get("retry-after");
		const resetRaw = headers.get("x-ratelimit-reset");
		let retryAfterSec: number | undefined;
		if (retryRaw !== null && retryRaw.trim() !== "") {
			const parsed = Number(retryRaw);
			if (Number.isFinite(parsed) && parsed >= 0) retryAfterSec = parsed;
		}
		if (retryAfterSec === undefined && resetRaw) {
			const delta = Math.ceil(Number(resetRaw) - Date.now() / 1000);
			if (Number.isFinite(delta) && delta >= 0) retryAfterSec = delta;
		}
		const effectiveRetry = retryAfterSec ?? 60;
		return new GitHubApiError("rate-limited", `GitHub rate limit reached. Retry in ${effectiveRetry}s.`, status, effectiveRetry);
	}
	if (status === 404) {
		return new GitHubApiError("not-found", `GitHub resource not found (${detail}).`, status);
	}
	if (status === 422 || status === 400) {
		return new GitHubApiError("validation", `GitHub rejected the request: ${detail}`, status);
	}
	return new GitHubApiError("unknown", `GitHub API error (${status}): ${detail}`, status);
}

/** Validate repo identifier ("owner/repo") without accepting URLs or credentials. */
export function parseRepoFullName(input: string): { owner: string; repo: string } {
	const trimmed = input.trim().replace(/^https?:\/\/github\.com\//i, "").replace(/\.git$/i, "").replace(/^\/+|\/+$/g, "");
	const parts = trimmed.split("/");
	if (parts.length !== 2 || !/^[A-Za-z0-9._-]+$/.test(parts[0]!) || !/^[A-Za-z0-9._-]+$/.test(parts[1]!)) {
		throw new GitHubApiError("validation", "Repository must be in owner/repo format (for example, yourname/learnharness-data).");
	}
	return { owner: parts[0]!, repo: parts[1]! };
}

function encodeBranchRef(branch: string): string {
	return branch.split("/").map(encodeURIComponent).join("/");
}

function safeVerificationUri(raw: unknown, oauthBase: string): string {
	const fallback = "https://github.com/login/device";
	if (typeof raw !== "string" || !raw.trim()) return fallback;
	try {
		const parsed = new URL(raw);
		const allowedOrigin = new URL(oauthBase).origin;
		if (parsed.protocol === "https:") return parsed.toString();
		if (parsed.origin === allowedOrigin && (parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost")) {
			return parsed.toString();
		}
	} catch { /* fallback */ }
	return fallback;
}

async function readJsonSafe(res: Response, context: string): Promise<Record<string, unknown>> {
	const text = await res.text().catch(() => "");
	if (!text) return {};
	try {
		const parsed = JSON.parse(text);
		return typeof parsed === "object" && parsed !== null ? (parsed as Record<string, unknown>) : {};
	} catch {
		throw new GitHubApiError("unknown", `${context} returned non-JSON response (HTTP ${res.status}).`, res.status);
	}
}

export function createGitHubClient(config: GitHubClientConfig) {
	const apiBase = (config.apiBase ?? DEFAULT_API_BASE).replace(/\/+$/, "");
	const oauthBase = (config.oauthBase ?? DEFAULT_OAUTH_BASE).replace(/\/+$/, "");
	const fetchImpl = config.fetchImpl ?? fetch;
	const requestTimeoutMs = config.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;

	async function apiFetch(
		endpoint: string,
		init: { method?: string; body?: unknown; headers?: Record<string, string>; signal?: AbortSignal } = {},
	): Promise<Response> {
		if (!config.token) throw new GitHubApiError("unauthorized", "Not connected to GitHub.");
		const headers: Record<string, string> = {
			Accept: "application/vnd.github+json",
			Authorization: `Bearer ${config.token}`,
			"User-Agent": USER_AGENT,
			"X-GitHub-Api-Version": "2022-11-28",
			...init.headers,
		};
		let body: string | undefined;
		if (init.body !== undefined) {
			headers["Content-Type"] = "application/json";
			body = JSON.stringify(init.body);
		}
		// Until the answer starts, an upload also gets time by size (fetch reports no upload progress).
		const uploadAllowanceMs = body ? Math.ceil(Buffer.byteLength(body) / UPLOAD_BYTES_PER_SECOND) * 1000 : 0;
		for (let attempt = 0; attempt <= MAX_RATE_LIMIT_RETRIES; attempt++) {
			let res: Response;
			const stall = stallWatch(requestTimeoutMs, uploadAllowanceMs);
			try {
				res = await fetchImpl(`${apiBase}${endpoint}`, {
					method: init.method ?? "GET",
					headers,
					body,
					signal: init.signal ? AbortSignal.any([init.signal, stall.signal]) : stall.signal,
				});
			} catch (error) {
				stall.stop();
				if (init.signal?.aborted) throw error;
				if (stall.signal.aborted) throw stall.signal.reason;
				throw new GitHubApiError("network", `Network error contacting GitHub: ${error instanceof Error ? error.message : String(error)}`);
			}
			// The caller reads the body after this returns: keep watching it for stalls.
			res = stall.watch(res);
			if (res.status === 304 || res.ok) return res;
			const text = await res.text().catch(() => "");
			const apiError = classifyError(res.status, text, res.headers);
			const retryWaitSec = apiError.retryAfterSec;
			if (
				apiError.kind === "rate-limited" &&
				attempt < MAX_RATE_LIMIT_RETRIES &&
				retryWaitSec !== undefined &&
				retryWaitSec <= MAX_AUTO_RETRY_WAIT_SEC
			) {
				const delayMs = retryWaitSec > 0 ? retryWaitSec * 1000 : Math.min(4000, 500 * 2 ** attempt);
				await sleepAbortable(delayMs, init.signal);
				continue;
			}
			throw apiError;
		}
		throw new GitHubApiError("rate-limited", "GitHub rate limit reached after retries.", 429);
	}

	/** RFC 8628 GitHub Device Flow step 1: request 8-char user code. Omit scope for GitHub Apps (Iv...) so single-repo installation permissions apply. */
	async function startDeviceFlow(clientId: string, scope?: string, signal?: AbortSignal): Promise<DeviceCodeStart> {
		const id = clientId.trim();
		if (!id) throw new GitHubApiError("validation", "GitHub OAuth / App client_id is required for Device Flow.");
		const payload: Record<string, string> = { client_id: id };
		if (scope) payload.scope = scope;
		let res: Response;
		try {
			res = await fetchImpl(`${oauthBase}/login/device/code`, {
				method: "POST",
				headers: { Accept: "application/json", "Content-Type": "application/json", "User-Agent": USER_AGENT },
				body: JSON.stringify(payload),
				signal,
			});
		} catch (error) {
			if (signal?.aborted) throw error;
			throw new GitHubApiError("network", `Could not start GitHub Device Flow: ${error instanceof Error ? error.message : String(error)}`);
		}
		const data = await readJsonSafe(res, "GitHub Device Flow");
		if (!res.ok || typeof data.device_code !== "string" || typeof data.user_code !== "string") {
			throw new GitHubApiError("validation", String(data.error_description ?? data.error ?? `Device flow failed (${res.status})`), res.status);
		}
		return {
			deviceCode: data.device_code,
			userCode: data.user_code,
			verificationUri: safeVerificationUri(data.verification_uri, oauthBase),
			expiresIn: typeof data.expires_in === "number" ? data.expires_in : 900,
			interval: typeof data.interval === "number" ? data.interval : 5,
		};
	}

	/** RFC 8628 GitHub Device Flow step 2: single non-blocking poll attempt. */
	async function pollDeviceFlow(clientId: string, deviceCode: string, signal?: AbortSignal): Promise<DevicePollResult> {
		let res: Response;
		try {
			res = await fetchImpl(`${oauthBase}/login/oauth/access_token`, {
				method: "POST",
				headers: { Accept: "application/json", "Content-Type": "application/json", "User-Agent": USER_AGENT },
				body: JSON.stringify({
					client_id: clientId.trim(),
					device_code: deviceCode,
					grant_type: "urn:ietf:params:oauth:grant-type:device_code",
				}),
				signal,
			});
		} catch (error) {
			if (signal?.aborted) throw error;
			throw new GitHubApiError("network", `Could not poll GitHub Device Flow: ${error instanceof Error ? error.message : String(error)}`);
		}
		const data = await readJsonSafe(res, "GitHub Device Flow poll");
		if (typeof data.access_token === "string" && data.access_token) {
			return { status: "authorized", accessToken: data.access_token };
		}
		if (data.error === "authorization_pending") return { status: "pending" };
		if (data.error === "slow_down") {
			return { status: "pending", interval: typeof data.interval === "number" ? data.interval : 10 };
		}
		if (data.error === "expired_token") return { status: "expired" };
		if (data.error === "access_denied") return { status: "denied" };
		throw new GitHubApiError("unknown", String(data.error_description ?? data.error ?? "Device flow authorization failed."));
	}

	async function getUser(signal?: AbortSignal): Promise<GitHubUser> {
		const res = await apiFetch("/user", { signal });
		const data = (await res.json()) as { login: string; name?: string | null };
		return { login: data.login, ...(data.name ? { name: data.name } : {}) };
	}

	async function getRepo(owner: string, repo: string, signal?: AbortSignal): Promise<GitHubRepoInfo> {
		const res = await apiFetch(`/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`, { signal });
		const data = (await res.json()) as {
			name: string;
			full_name: string;
			default_branch?: string;
			private?: boolean;
			owner: { login: string };
		};
		return {
			owner: data.owner.login,
			repo: data.name,
			fullName: data.full_name,
			defaultBranch: data.default_branch || "main",
			isPrivate: data.private === true,
		};
	}

	async function createPrivateRepo(name: string, signal?: AbortSignal): Promise<GitHubRepoInfo> {
		const res = await apiFetch("/user/repos", {
			method: "POST",
			body: {
				name: name.trim() || "learnharness-data",
				private: true,
				auto_init: false,
				description: "LearnHarness cross-device sync backup",
			},
			signal,
		});
		const data = (await res.json()) as {
			name: string;
			full_name: string;
			default_branch?: string;
			private?: boolean;
			owner: { login: string };
		};
		return {
			owner: data.owner.login,
			repo: data.name,
			fullName: data.full_name,
			defaultBranch: data.default_branch || "main",
			isPrivate: data.private === true,
		};
	}

	/** 0-quota conditional check for branch HEAD using If-None-Match ETag. */
	async function checkRefHead(
		owner: string,
		repo: string,
		branch: string,
		etag?: string,
		signal?: AbortSignal,
	): Promise<RefHeadCheck> {
		try {
			const res = await apiFetch(
				`/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/ref/heads/${encodeBranchRef(branch)}`,
				{ headers: etag ? { "If-None-Match": etag } : undefined, signal },
			);
			if (res.status === 304) return { status: "unchanged", etag: res.headers.get("etag") ?? etag };
			const data = (await res.json()) as { object?: { sha?: string } };
			return {
				status: "head",
				commitSha: data.object?.sha,
				etag: res.headers.get("etag") ?? undefined,
			};
		} catch (error) {
			if (error instanceof GitHubApiError && (error.kind === "empty-repo" || error.kind === "not-found")) {
				// Distinguish empty repo (repo exists, branch absent) from missing repo.
				await getRepo(owner, repo, signal);
				return { status: "empty" };
			}
			throw error;
		}
	}

	async function fetchTree(owner: string, repo: string, commitSha: string, signal?: AbortSignal): Promise<RemoteTreeSnapshot> {
		const commitRes = await apiFetch(
			`/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/commits/${encodeURIComponent(commitSha)}`,
			{ signal },
		);
		const commitData = (await commitRes.json()) as { tree: { sha: string } };
		const treeSha = commitData.tree.sha;
		const treeRes = await apiFetch(
			`/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/trees/${encodeURIComponent(treeSha)}?recursive=1`,
			{ signal },
		);
		const treeData = (await treeRes.json()) as {
			truncated?: boolean;
			tree: Array<{ path: string; type: string; sha: string; size?: number }>;
		};
		if (treeData.truncated) {
			throw new GitHubApiError("unknown", "Remote GitHub tree is truncated (too many files in repository).");
		}
		const entries = new Map<string, RemoteTreeEntry>();
		for (const item of treeData.tree) {
			if (item.type !== "blob") continue;
			entries.set(item.path, { path: item.path, sha: item.sha, size: item.size ?? 0 });
		}
		return { commitSha, treeSha, entries };
	}

	async function fetchBlobs(
		owner: string,
		repo: string,
		pathsAndShas: ReadonlyArray<{ path: string; sha: string }>,
		signal?: AbortSignal,
	): Promise<Map<string, Buffer>> {
		const out = new Map<string, Buffer>();
		await runPool(
			pathsAndShas,
			DEFAULT_CONCURRENCY,
			async ({ path: rel, sha }, itemSignal) => {
				const res = await apiFetch(
					`/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/blobs/${encodeURIComponent(sha)}`,
					{ signal: itemSignal },
				);
				const data = (await res.json()) as { content: string; encoding: string };
				const buf = data.encoding === "base64"
					? Buffer.from(data.content.replace(/\s+/g, ""), "base64")
					: Buffer.from(data.content, "utf8");
				out.set(rel, buf);
			},
			signal,
		);
		return out;
	}

	/**
	 * Atomic two-phase commit via GitHub Git Data API:
	 * 1. If repo is empty (no parentSha), bootstrap branch via Contents API.
	 * 2. Upload all changed blobs in parallel (concurrency 6).
	 * 3. Create tree + commit, then atomic PATCH ref (force: false unless orphan).
	 */
	async function commitChanges(params: {
		owner: string;
		repo: string;
		branch: string;
		parentSha?: string;
		baseTreeSha?: string;
		uploads: ReadonlyMap<string, Buffer>;
		deletions: ReadonlySet<string>;
		message: string;
		orphan?: boolean;
		signal?: AbortSignal;
	}): Promise<{ commitSha: string; treeSha: string }> {
		const { owner, repo, branch, uploads, deletions, message, orphan = false, signal } = params;
		let parentSha = params.parentSha;
		let baseTreeSha = params.baseTreeSha;

		// Bootstrap completely empty repository with sync-manifest.json via Contents API
		// (required even for orphan encryption commits because /git/blobs rejects empty repos).
		if (!parentSha) {
			const manifestBuf = uploads.get(SYNC_MANIFEST_PATH) ?? Buffer.from("{}\n");
			const bootRes = await apiFetch(
				`/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/contents/${encodeURIComponent(SYNC_MANIFEST_PATH)}`,
				{
					method: "PUT",
					body: {
						message: "Initialize LearnHarness sync",
						content: manifestBuf.toString("base64"),
						branch,
					},
					signal,
				},
			);
			const bootData = (await bootRes.json()) as { commit: { sha: string; tree: { sha: string } } };
			parentSha = bootData.commit.sha;
			baseTreeSha = bootData.commit.tree.sha;
			if (uploads.size === 1 && uploads.has(SYNC_MANIFEST_PATH) && deletions.size === 0) {
				return { commitSha: parentSha, treeSha: baseTreeSha };
			}
		}

		// Phase 1: upload changed blobs concurrently (aborting sibling workers on first failure).
		const uploadEntries = [...uploads.entries()];
		const uploadedShas = await runPool(
			uploadEntries,
			DEFAULT_CONCURRENCY,
			async ([rel, buf], itemSignal) => {
				const res = await apiFetch(
					`/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/blobs`,
					{
						method: "POST",
						body: { content: buf.toString("base64"), encoding: "base64" },
						signal: itemSignal,
					},
				);
				const data = (await res.json()) as { sha: string };
				return { path: rel, sha: data.sha };
			},
			signal,
		);

		// Phase 2: build tree (with base_tree for incremental deltas, or fresh tree for orphan reset).
		const treeItems: Array<{ path: string; mode: "100644"; type: "blob"; sha: string | null }> = [];
		for (const { path: rel, sha } of uploadedShas) {
			treeItems.push({ path: rel, mode: "100644", type: "blob", sha });
		}
		if (!orphan) {
			for (const rel of deletions) {
				if (!uploads.has(rel)) treeItems.push({ path: rel, mode: "100644", type: "blob", sha: null });
			}
		}

		const treeRes = await apiFetch(
			`/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/trees`,
			{
				method: "POST",
				body: {
					...(!orphan && baseTreeSha ? { base_tree: baseTreeSha } : {}),
					tree: treeItems,
				},
				signal,
			},
		);
		const treeData = (await treeRes.json()) as { sha: string };

		// Phase 3: create commit.
		const commitRes = await apiFetch(
			`/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/commits`,
			{
				method: "POST",
				body: {
					message,
					tree: treeData.sha,
					parents: !orphan && parentSha ? [parentSha] : [],
				},
				signal,
			},
		);
		const commitData = (await commitRes.json()) as { sha: string };

		// Phase 4: atomic compare-and-swap branch pointer update.
		if (orphan) {
			// A new history is never a fast-forward, and REST force:true overwrites whatever is there.
			// GraphQL updateRefs moves the branch only if it still points at parentSha.
			await swapRefExactly({ owner, repo, branch, beforeOid: parentSha!, afterOid: commitData.sha, signal });
		} else {
			await apiFetch(
				`/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/refs/heads/${encodeBranchRef(branch)}`,
				{
					method: "PATCH",
					body: { sha: commitData.sha, force: false },
					signal,
				},
			);
		}
		return { commitSha: commitData.sha, treeSha: treeData.sha };
	}

	async function swapRefExactly(params: {
		owner: string;
		repo: string;
		branch: string;
		beforeOid: string;
		afterOid: string;
		signal?: AbortSignal;
	}): Promise<void> {
		const { owner, repo, branch, beforeOid, afterOid, signal } = params;
		const repoRes = await apiFetch(`/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`, { signal });
		const nodeId = ((await repoRes.json()) as { node_id?: unknown }).node_id;
		if (typeof nodeId !== "string" || !nodeId) {
			throw new GitHubApiError("unknown", "GitHub did not return the repository id.");
		}
		let failure = "no result";
		try {
			const res = await apiFetch("/graphql", {
				method: "POST",
				body: {
					query: UPDATE_REFS_MUTATION,
					variables: {
						repositoryId: nodeId,
						refUpdates: [{ name: `refs/heads/${branch}`, beforeOid, afterOid, force: true }],
					},
				},
				signal,
			});
			const data = (await res.json()) as { data?: { updateRefs?: unknown }; errors?: Array<{ message?: unknown }> };
			if (!data.errors?.length && data.data?.updateRefs) return;
			failure = data.errors?.map((e) => String(e.message ?? "")).filter(Boolean).join("; ") || failure;
		} catch (error) {
			if (signal?.aborted) throw error;
			failure = error instanceof Error ? error.message : String(error);
		}
		// GitHub reports a refused swap only as a generic "Something went wrong" error,
		// so read the branch to learn whether another device moved it.
		const head = await checkRefHead(owner, repo, branch, undefined, signal);
		if (head.status === "head" && head.commitSha === afterOid) return;
		if (head.status !== "head" || head.commitSha !== beforeOid) {
			throw new GitHubApiError("conflict-cas", "Another device pushed to GitHub at the same time.", 409);
		}
		throw new GitHubApiError("unknown", `GitHub refused the branch update: ${failure}`);
	}

	return {
		startDeviceFlow,
		pollDeviceFlow,
		getUser,
		getRepo,
		createPrivateRepo,
		checkRefHead,
		fetchTree,
		fetchBlobs,
		commitChanges,
	};
}

export type GitHubClient = ReturnType<typeof createGitHubClient>;
