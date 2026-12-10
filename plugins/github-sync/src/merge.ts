/**
 * Pure LearnHarness sync policy, 3-way domain merge, settings split, schema
 * version guard, and optional client-side AES-256-GCM encryption.
 *
 * Usage:
 *   - All functions are pure and deterministic (no filesystem, network or
 *     module-level state). Pass snapshots of allowlisted files as
 *     Map<string, Buffer> (or string maps for text records).
 *   - planThreeWaySync() produces exact localWrites, localDeletes,
 *     remoteUploads, remoteDeletes, resolutions, warnings, and whether
 *     core-plugin-data changed (so live plugins such as Flashcards reload
 *     from disk on notification).
 *
 * Honest limits:
 *   - Strict allowlist: never syncs auth.json, third-party plugins/* data,
 *     coding-questions/test-runs/, debug/, graph/positions.json, or running jobs.
 *   - Single files above MAX_BLOB_BYTES (45 MiB) are skipped with a warning
 *     rather than failing the entire sync against GitHub's blob cap.
 *   - Never relies on wall-clock timestamps for conflict winners; decisions
 *     use content hashes and 3-way (base, local, remote) ancestry.
 */

import { createCipheriv, createDecipheriv, createHash, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import { gunzipSync, gzipSync } from "node:zlib";

export const SYNC_MANIFEST_PATH = "sync-manifest.json";
export const SYNC_MANIFEST_KIND = "learnharness-sync";
export const CURRENT_MANIFEST_VERSION = 1;
export const MAX_BLOB_BYTES = 45 * 1024 * 1024;

export interface FormatVersions {
	readonly chat: number;
	readonly graph: number;
	readonly settings: number;
}

export interface ScryptParams {
	readonly N: number;
	readonly r: number;
	readonly p: number;
}

export interface EncryptionMeta {
	readonly enabled: true;
	readonly kdf: "scrypt";
	readonly salt: string;
	readonly verifier: string;
	readonly params?: ScryptParams;
}

export interface SyncManifest {
	readonly kind: typeof SYNC_MANIFEST_KIND;
	readonly manifestVersion: number;
	readonly formats: FormatVersions;
	readonly encryption?: EncryptionMeta;
	readonly updatedAt: string;
	readonly device: string;
}

export interface ResolutionNote {
	readonly path: string;
	readonly action:
		| "merged-graph"
		| "merged-settings"
		| "merged-flashcards"
		| "forked-chat"
		| "kept-edited-over-delete"
		| "saved-conflict-copy"
		| "skipped-oversized";
	/** Human-readable item label (e.g. lesson title, "Flashcards", "Knowledge graph"). */
	readonly label?: string;
	/** Target chat ID when the note refers to a navigable session (such as a conflict copy). */
	readonly chatId?: string;
	readonly detail: string;
}

export interface SyncPlan {
	readonly localWrites: Map<string, Buffer>;
	readonly localDeletes: Set<string>;
	readonly remoteWrites: Map<string, Buffer>;
	readonly remoteDeletes: Set<string>;
	readonly nextBase: Map<string, Buffer>;
	readonly resolutions: ResolutionNote[];
	readonly warnings: string[];
	readonly touchesPluginData: boolean;
	readonly changedLocal: boolean;
	readonly changedRemote: boolean;
}

// ─── Allowlist & Path Safety ────────────────────────────────────────────────

const SAFE_ID = /^[A-Za-z0-9_-]+$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const GRAPH_LEDGERS = new Set([
	"graph/nodes.jsonl",
	"graph/chains.jsonl",
	"graph/sessions.jsonl",
	"graph/coverage.jsonl",
]);
const GRAPH_JSON_FILES = new Set([
	"graph/sources.json",
	"graph/source-organization.json",
	"graph/render-settings.json",
	"graph/format.json",
]);
const CORE_PLUGIN_SETTINGS = new Set([
	"core-plugin-data/drawing-pad/settings.json",
	"core-plugin-data/rich-code-blocks/settings.json",
	"core-plugin-data/coding-questions/settings.json",
]);

/** Normalize relative path to strict POSIX form; returns null if unsafe. */
export function normalizeRelPath(raw: string): string | null {
	if (typeof raw !== "string" || !raw || raw.length > 512) return null;
	if (/[\x00-\x1f]/.test(raw)) return null;
	const posix = raw.replace(/\\/g, "/");
	if (posix.startsWith("/") || /^[A-Za-z]:/.test(posix)) return null;
	const parts = posix.split("/");
	if (parts.some((p) => !p || p === "." || p === "..")) return null;
	return parts.join("/");
}

/** Strict allowlist of safe LearnHarness learning-data paths. */
export function isAllowedSyncPath(raw: string): boolean {
	const rel = normalizeRelPath(raw);
	if (!rel) return false;
	if (rel === "settings.json") return true;
	if (GRAPH_LEDGERS.has(rel) || GRAPH_JSON_FILES.has(rel) || CORE_PLUGIN_SETTINGS.has(rel)) return true;
	if (rel === "core-plugin-data/flashcards/flashcards.json") return true;

	const parts = rel.split("/");
	if (parts.length === 2 && parts[0] === "chats" && parts[1]!.endsWith(".json")) {
		return SAFE_ID.test(parts[1]!.slice(0, -5));
	}
	if (parts.length === 2 && parts[0] === "jobs" && parts[1]!.endsWith(".json")) {
		return SAFE_ID.test(parts[1]!.slice(0, -5));
	}
	if (parts.length === 2 && parts[0] === "themes" && parts[1]!.endsWith(".json")) {
		return SAFE_ID.test(parts[1]!.slice(0, -5));
	}
	if (parts[0] === "prompts" && parts.length >= 2 && rel.endsWith(".md")) {
		return parts.every((seg) => /^[A-Za-z0-9._-]+$/.test(seg));
	}
	if (
		parts.length === 4 &&
		parts[0] === "core-plugin-data" &&
		parts[1] === "flashcards" &&
		parts[2] === "sources" &&
		parts[3]!.endsWith(".md")
	) {
		return UUID_RE.test(parts[3]!.slice(0, -3));
	}
	return false;
}

export function isPluginDataPath(rel: string): boolean {
	return rel.startsWith("core-plugin-data/");
}

export function isGraphLedgerPath(rel: string): boolean {
	return GRAPH_LEDGERS.has(rel);
}

export function isChatPath(rel: string): boolean {
	return rel.startsWith("chats/") && rel.endsWith(".json");
}

export function isJobPath(rel: string): boolean {
	return rel.startsWith("jobs/") && rel.endsWith(".json");
}

export function detectCaseCollisions(paths: Iterable<string>): string[] {
	const seen = new Map<string, string>();
	const collisions: string[] = [];
	for (const p of paths) {
		const lower = p.toLowerCase();
		const existing = seen.get(lower);
		if (existing && existing !== p) collisions.push(`${existing} vs ${p}`);
		else seen.set(lower, p);
	}
	return collisions;
}

export function sha256Hex(buf: Buffer | string): string {
	return createHash("sha256").update(buf).digest("hex");
}

// ─── Format Guard, Repo Safety & Validation ─────────────────────────────────

export function isForeignRepo(remotePaths: readonly string[]): boolean {
	return remotePaths.length > 0 && !remotePaths.includes(SYNC_MANIFEST_PATH);
}

export function parseSyncManifest(raw: string): SyncManifest {
	let parsed: unknown;
	try { parsed = JSON.parse(raw); }
	catch { throw new Error("Remote sync-manifest.json is not valid JSON."); }
	if (!isObject(parsed) || parsed.kind !== SYNC_MANIFEST_KIND) {
		throw new Error("Remote repository does not contain a valid LearnHarness sync manifest.");
	}
	if (typeof parsed.manifestVersion !== "number" || !Number.isInteger(parsed.manifestVersion) || parsed.manifestVersion < 1) {
		throw new Error("Remote sync-manifest.json has an invalid manifestVersion.");
	}
	if (!isObject(parsed.formats)) {
		throw new Error("Remote sync-manifest.json is missing format versions.");
	}
	const { chat, graph, settings } = parsed.formats;
	if (
		typeof chat !== "number" || !Number.isInteger(chat) ||
		typeof graph !== "number" || !Number.isInteger(graph) ||
		typeof settings !== "number" || !Number.isInteger(settings)
	) {
		throw new Error("Remote sync-manifest.json has invalid format versions.");
	}
	let encryption: EncryptionMeta | undefined;
	if (parsed.encryption !== undefined) {
		if (
			!isObject(parsed.encryption) ||
			parsed.encryption.enabled !== true ||
			parsed.encryption.kdf !== "scrypt" ||
			typeof parsed.encryption.salt !== "string" ||
			typeof parsed.encryption.verifier !== "string"
		) {
			throw new Error("Remote sync-manifest.json has an unsupported encryption header.");
		}
		let params: ScryptParams | undefined;
		if (isObject(parsed.encryption.params)) {
			const { N, r, p } = parsed.encryption.params;
			if (typeof N === "number" && typeof r === "number" && typeof p === "number" && N >= 16384 && N <= 1048576 && r >= 1 && p >= 1) {
				params = { N, r, p };
			}
		}
		encryption = {
			enabled: true,
			kdf: "scrypt",
			salt: parsed.encryption.salt,
			verifier: parsed.encryption.verifier,
			...(params ? { params } : {}),
		};
	}
	return {
		kind: SYNC_MANIFEST_KIND,
		manifestVersion: parsed.manifestVersion,
		formats: { chat, graph, settings },
		...(encryption ? { encryption } : {}),
		updatedAt: typeof parsed.updatedAt === "string" ? parsed.updatedAt : "",
		device: typeof parsed.device === "string" ? parsed.device : "unknown",
	};
}

export function assertCompatibleManifest(manifest: SyncManifest, localFormats: FormatVersions): void {
	if (manifest.manifestVersion > CURRENT_MANIFEST_VERSION) {
		throw new Error(
			`Remote backup uses sync manifest v${manifest.manifestVersion}, but this build supports up to v${CURRENT_MANIFEST_VERSION}. Update LearnHarness first.`,
		);
	}
	if (
		manifest.formats.chat > localFormats.chat ||
		manifest.formats.graph > localFormats.graph ||
		manifest.formats.settings > localFormats.settings
	) {
		throw new Error(
			`Remote data was written by a newer LearnHarness format (chat v${manifest.formats.chat}, graph v${manifest.formats.graph}, settings v${manifest.formats.settings}). Update LearnHarness on this computer before syncing.`,
		);
	}
}

/** A finished job whose result has not yet reached its chat. */
export function isJobAwaitingDelivery(raw: string): boolean {
	try {
		const parsed = JSON.parse(raw) as { status?: unknown; delivery?: { status?: unknown } };
		return parsed.status !== "running" && parsed.delivery?.status === "pending";
	} catch {
		return false;
	}
}

export function isSettledJobContent(raw: string): boolean {
	try {
		const parsed = JSON.parse(raw) as { status?: unknown; delivery?: { status?: unknown } };
		// A result still waiting for its chat would be delivered again on every device that pulls it.
		return parsed.status !== "running" && parsed.delivery?.status !== "pending";
	} catch {
		return false;
	}
}

/** Validate JSON/JSONL integrity before uploading so corrupt local files never poison remote. */
export function validateSyncContent(rel: string, content: Buffer): string | null {
	if (content.byteLength > MAX_BLOB_BYTES) {
		return `${rel} exceeds the ${Math.round(MAX_BLOB_BYTES / (1024 * 1024))} MiB single-file sync limit.`;
	}
	const text = content.toString("utf8");
	if (rel.endsWith(".json")) {
		let parsed: unknown;
		try { parsed = JSON.parse(text); }
		catch { return `${rel} is not valid JSON.`; }
		const expectsObject =
			rel === "settings.json" ||
			rel === "graph/source-organization.json" ||
			rel === "core-plugin-data/flashcards/flashcards.json" ||
			isChatPath(rel) ||
			isJobPath(rel);
		if (expectsObject && !isObject(parsed)) {
			return `${rel} must contain a JSON object.`;
		}
	} else if (rel.endsWith(".jsonl")) {
		for (const [idx, line] of text.split("\n").entries()) {
			const trimmed = line.trim();
			if (!trimmed) continue;
			try { JSON.parse(trimmed); }
			catch { return `${rel} has invalid JSON on line ${idx + 1}.`; }
		}
	}
	return null;
}

const SECRET_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
	{ label: "OpenAI/Anthropic-style API key", regex: /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b/ },
	{ label: "GitHub token", regex: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/ },
	{ label: "AWS access key", regex: /\bAKIA[0-9A-Z]{16}\b/ },
];

export function scanSecretWarnings(files: ReadonlyMap<string, Buffer>): string[] {
	const warnings: string[] = [];
	for (const [rel, buf] of files) {
		if (!rel.startsWith("prompts/") && rel !== "settings.json") continue;
		const text = buf.toString("utf8");
		for (const { label, regex } of SECRET_PATTERNS) {
			if (regex.test(text)) {
				warnings.push(`Potential ${label} detected in ${rel}; consider removing it or enabling Sync encryption.`);
				break;
			}
		}
	}
	return warnings;
}

// ─── Optional AES-256-GCM + scrypt Encryption ───────────────────────────────

const ENC_MAGIC = Buffer.from("LHS1", "ascii");
const VERIFIER_TAG = "learnharness-sync-key-verifier-v1";

export const MIN_PASSPHRASE_LENGTH = 8;
export const DEFAULT_SCRYPT_PARAMS: ScryptParams = { N: 16384, r: 8, p: 1 };

function normalizeScryptParams(params?: ScryptParams): ScryptParams {
	const p = params ?? DEFAULT_SCRYPT_PARAMS;
	const validPowerOfTwo = Number.isInteger(p.N) && p.N >= 1024 && p.N <= 1048576 && (p.N & (p.N - 1)) === 0;
	if (!validPowerOfTwo || !Number.isInteger(p.r) || p.r < 1 || p.r > 32 || !Number.isInteger(p.p) || p.p < 1 || p.p > 16) {
		throw new Error("Unsupported encryption scrypt parameters in sync-manifest.json.");
	}
	return p;
}

export function deriveEncryptionKey(passphrase: string, saltBase64: string, params?: ScryptParams): Buffer {
	if (!passphrase || passphrase.length < 4) {
		throw new Error("Encryption passphrase must be at least 4 characters.");
	}
	const scryptParams = normalizeScryptParams(params);
	const salt = Buffer.from(saltBase64, "base64");
	const maxmem = Math.max(32 * 1024 * 1024, 256 * scryptParams.N * scryptParams.r);
	return scryptSync(passphrase, salt, 32, { N: scryptParams.N, r: scryptParams.r, p: scryptParams.p, maxmem });
}

function keyVerifier(key: Buffer): string {
	return createHash("sha256").update(key).update(VERIFIER_TAG).digest("base64");
}

export function createEncryptionMeta(passphrase: string, params: ScryptParams = DEFAULT_SCRYPT_PARAMS): { meta: EncryptionMeta; key: Buffer } {
	if (!passphrase || passphrase.length < MIN_PASSPHRASE_LENGTH) {
		throw new Error(`Choose an encryption passphrase of at least ${MIN_PASSPHRASE_LENGTH} characters.`);
	}
	const scryptParams = normalizeScryptParams(params);
	const salt = randomBytes(16).toString("base64");
	const key = deriveEncryptionKey(passphrase, salt, scryptParams);
	return {
		meta: { enabled: true, kdf: "scrypt", salt, verifier: keyVerifier(key), params: scryptParams },
		key,
	};
}

export function verifyKeyMatchesMeta(key: Buffer, meta: EncryptionMeta): boolean {
	if (key.length !== 32) return false;
	const expected = Buffer.from(meta.verifier, "base64");
	const actual = Buffer.from(keyVerifier(key), "base64");
	return expected.length === actual.length && timingSafeEqual(expected, actual);
}

export function verifyPassphrase(passphrase: string, meta: EncryptionMeta): Buffer | null {
	const key = deriveEncryptionKey(passphrase, meta.salt, meta.params);
	return verifyKeyMatchesMeta(key, meta) ? key : null;
}

export function encryptPayload(plain: Buffer, key: Buffer, aadPath?: string): Buffer {
	const compressed = gzipSync(plain);
	const iv = randomBytes(12);
	const cipher = createCipheriv("aes-256-gcm", key, iv);
	if (aadPath) cipher.setAAD(Buffer.from(aadPath, "utf8"));
	const encrypted = Buffer.concat([cipher.update(compressed), cipher.final()]);
	const tag = cipher.getAuthTag();
	return Buffer.concat([ENC_MAGIC, iv, tag, encrypted]);
}

export function decryptPayload(blob: Buffer, key: Buffer, aadPath?: string): Buffer {
	if (blob.length < ENC_MAGIC.length + 12 + 16 || !blob.subarray(0, 4).equals(ENC_MAGIC)) {
		throw new Error("Encrypted payload has an invalid header.");
	}
	const iv = blob.subarray(4, 16);
	const tag = blob.subarray(16, 32);
	const ciphertext = blob.subarray(32);
	const decipher = createDecipheriv("aes-256-gcm", key, iv);
	if (aadPath) decipher.setAAD(Buffer.from(aadPath, "utf8"));
	decipher.setAuthTag(tag);
	const compressed = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
	return gunzipSync(compressed);
}

// ─── Portable settings.json Split & Merge ───────────────────────────────────

export const LOCAL_TOP_SETTINGS: ReadonlySet<string> = new Set(["models", "customProvider", "dictation", "claudeCode"]);
export const LOCAL_AGENT_SETTINGS: ReadonlySet<string> = new Set(["models", "search", "fileAccess"]);

function isObject(v: unknown): v is Record<string, unknown> {
	return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** Strip machine-local provider/model/OS-path fields before uploading settings.json. */
export function extractPortableSettings(raw: Record<string, unknown>): Record<string, unknown> {
	const out: Record<string, unknown> = {};
	for (const [key, value] of Object.entries(raw)) {
		if (LOCAL_TOP_SETTINGS.has(key)) continue;
		if (key === "agent" && isObject(value)) {
			const agentOut: Record<string, unknown> = {};
			for (const [aKey, aVal] of Object.entries(value)) {
				if (LOCAL_AGENT_SETTINGS.has(aKey)) continue;
				agentOut[aKey] = structuredClone(aVal);
			}
			if (Object.keys(agentOut).length > 0) out.agent = agentOut;
			continue;
		}
		out[key] = structuredClone(value);
	}
	return out;
}

function stableJson(v: unknown): string {
	if (v === undefined) return "undefined";
	if (v === null || typeof v !== "object") return JSON.stringify(v);
	if (Array.isArray(v)) return `[${v.map(stableJson).join(",")}]`;
	const keys = Object.keys(v as Record<string, unknown>).sort();
	return `{${keys.map((k) => `${JSON.stringify(k)}:${stableJson((v as Record<string, unknown>)[k])}`).join(",")}}`;
}

function mergeRecord3Way(
	base: Record<string, unknown>,
	local: Record<string, unknown>,
	remote: Record<string, unknown>,
): Record<string, unknown> {
	const keys = new Set([...Object.keys(base), ...Object.keys(local), ...Object.keys(remote)]);
	const out: Record<string, unknown> = {};
	for (const key of keys) {
		const b = base[key], l = local[key], r = remote[key];
		const lbSame = stableJson(l) === stableJson(b);
		const rbSame = stableJson(r) === stableJson(b);
		if (stableJson(l) === stableJson(r)) {
			if (l !== undefined) out[key] = structuredClone(l);
		} else if (lbSame) {
			if (r !== undefined) out[key] = structuredClone(r);
		} else if (rbSame) {
			if (l !== undefined) out[key] = structuredClone(l);
		} else if (isObject(l) && isObject(r)) {
			out[key] = mergeRecord3Way(isObject(b) ? b : {}, l, r);
		} else if (r !== undefined) {
			out[key] = structuredClone(r);
		} else if (l !== undefined) {
			// Local edited a key that remote deleted -> keep local edit (symmetric edit-over-delete).
			out[key] = structuredClone(l);
		}
	}
	return out;
}

/** Merge portable settings 3-way while strictly preserving this device's local keys. */
export function mergeSettingsJson(
	baseRaw: string | null,
	localRaw: string | null,
	remoteRaw: string | null,
): { localResult: string; portableResult: string } {
	const baseObj = baseRaw ? (JSON.parse(baseRaw) as Record<string, unknown>) : {};
	const localObj = localRaw ? (JSON.parse(localRaw) as Record<string, unknown>) : {};
	const remoteObj = remoteRaw ? (JSON.parse(remoteRaw) as Record<string, unknown>) : {};

	const mergedPortable = mergeRecord3Way(
		extractPortableSettings(baseObj),
		extractPortableSettings(localObj),
		extractPortableSettings(remoteObj),
	);

	// Re-attach this machine's local-only fields untouched.
	const combined: Record<string, unknown> = structuredClone(mergedPortable);
	for (const key of LOCAL_TOP_SETTINGS) {
		if (localObj[key] !== undefined) combined[key] = structuredClone(localObj[key]);
	}
	if (isObject(localObj.agent)) {
		const localAgentParts: Record<string, unknown> = {};
		for (const key of LOCAL_AGENT_SETTINGS) {
			if (localObj.agent[key] !== undefined) localAgentParts[key] = structuredClone(localObj.agent[key]);
		}
		if (Object.keys(localAgentParts).length > 0) {
			combined.agent = { ...(isObject(combined.agent) ? combined.agent : {}), ...localAgentParts };
		}
	}

	return {
		localResult: `${JSON.stringify(combined, null, "\t")}\n`,
		portableResult: `${JSON.stringify(mergedPortable, null, "\t")}\n`,
	};
}

// ─── 3-Way Deletion-Safe Graph JSONL Merge ──────────────────────────────────

function splitLedgerLines(text: string): string[] {
	return text.split("\n").map((l) => l.trim()).filter((l) => l.length > 0);
}

function nodeLineId(line: string): string | null {
	try {
		const parsed = JSON.parse(line) as { id?: unknown; op?: unknown };
		if (typeof parsed.id === "string" && parsed.id && !parsed.op) return parsed.id;
	} catch { /* ignore */ }
	return null;
}

/**
 * Deletion-safe 3-way line-set merge for graph/*.jsonl:
 * - A line present in base that either local or remote deleted stays deleted.
 * - Any line absent from base that either side added survives (deduped).
 * - If remote replaced a base node create-line (same id), insert the replacement
 *   at the original position so first-line node identity ordering is preserved.
 */
export function mergeGraphLedger(baseRaw: string | null, localRaw: string, remoteRaw: string): string {
	const baseSet = new Set(baseRaw ? splitLedgerLines(baseRaw) : []);
	const localLines = splitLedgerLines(localRaw);
	const remoteLines = splitLedgerLines(remoteRaw);
	const remoteSet = new Set(remoteLines);

	// Map node ID -> remote newly added create-line for in-place replacement of deleted base create-lines.
	const remoteAddedById = new Map<string, string>();
	for (const line of remoteLines) {
		if (baseSet.has(line)) continue;
		const id = nodeLineId(line);
		if (id && !remoteAddedById.has(id)) remoteAddedById.set(id, line);
	}

	const merged: string[] = [];
	const seen = new Set<string>();
	for (const line of localLines) {
		if (baseSet.has(line) && !remoteSet.has(line)) {
			const id = nodeLineId(line);
			const replacement = id ? remoteAddedById.get(id) : undefined;
			if (replacement && !seen.has(replacement)) {
				seen.add(replacement);
				merged.push(replacement);
			}
			continue; // deleted (or replaced in place) on remote
		}
		if (!seen.has(line)) {
			seen.add(line);
			merged.push(line);
		}
	}
	for (const line of remoteLines) {
		if (baseSet.has(line)) continue; // already kept if local kept it, or deleted by local
		if (!seen.has(line)) {
			seen.add(line);
			merged.push(line);
		}
	}
	return merged.length > 0 ? `${merged.join("\n")}\n` : "";
}

// ─── Source Organization 3-Way Schema-Safe Merge ────────────────────────────

interface SourceFolderRecord {
	id: string;
	name: string;
	parentId: string | null;
	createdAt: string;
	importPath?: string;
	[key: string]: unknown;
}

interface SourcePlacementRecord {
	folderId: string | null;
	name?: string;
	[key: string]: unknown;
}

interface SourceOrgRecord {
	version: number;
	folders: SourceFolderRecord[];
	placements: Record<string, SourcePlacementRecord>;
}

/**
 * Schema-safe 3-way merge for graph/source-organization.json:
 * - Merges folders 3-way by id (preserving additions from both devices).
 * - Keeps any folder still referenced by a surviving placement (referential integrity).
 * - Breaks parent folder cycles or dangling parentIds cleanly to null.
 * - Guarantees parseSourceOrganization() accepts the output on all devices.
 */
export function mergeSourceOrganizationJson(
	baseRaw: string | null,
	localRaw: string,
	remoteRaw: string,
): string {
	const parseOrg = (raw: string | null): SourceOrgRecord => {
		if (!raw) return { version: 1, folders: [], placements: {} };
		const p = JSON.parse(raw) as Partial<SourceOrgRecord>;
		const ver = typeof p.version === "number" ? p.version : 1;
		if (ver > 1) {
			throw new Error(`Remote graph/source-organization.json uses format v${ver}, but this build supports up to v1. Update LearnHarness on this computer before syncing.`);
		}
		return {
			version: ver,
			folders: Array.isArray(p.folders) ? p.folders : [],
			placements: isObject(p.placements) ? (p.placements as Record<string, SourcePlacementRecord>) : {},
		};
	};
	const base = parseOrg(baseRaw);
	const local = parseOrg(localRaw);
	const remote = parseOrg(remoteRaw);

	// 1. Merge placements 3-way by source id.
	const mergedPlacements = mergeRecord3Way(
		base.placements as Record<string, unknown>,
		local.placements as Record<string, unknown>,
		remote.placements as Record<string, unknown>,
	) as Record<string, SourcePlacementRecord>;

	const referencedFolderIds = new Set<string>();
	for (const p of Object.values(mergedPlacements)) {
		if (p && typeof p.folderId === "string" && p.folderId) referencedFolderIds.add(p.folderId);
	}

	// 2. Merge folders 3-way by folder id; retain any folder still referenced by a placement.
	const bFolders = new Map(base.folders.map((f) => [f.id, f]));
	const lFolders = new Map(local.folders.map((f) => [f.id, f]));
	const rFolders = new Map(remote.folders.map((f) => [f.id, f]));
	const allFolderIds = new Set([...bFolders.keys(), ...lFolders.keys(), ...rFolders.keys()]);
	const folderMap = new Map<string, SourceFolderRecord>();
	for (const id of allFolderIds) {
		const b = bFolders.get(id), l = lFolders.get(id), r = rFolders.get(id);
		if (l && r) {
			folderMap.set(id, mergeRecord3Way((b ?? {}) as Record<string, unknown>, l as Record<string, unknown>, r as Record<string, unknown>) as SourceFolderRecord);
		} else if (l && !r) {
			if (!b || stableJson(l) !== stableJson(b) || referencedFolderIds.has(id)) {
				folderMap.set(id, structuredClone(l));
			}
		} else if (r && !l) {
			if (!b || stableJson(r) !== stableJson(b) || referencedFolderIds.has(id)) {
				folderMap.set(id, structuredClone(r));
			}
		}
	}

	// 3. Enforce acyclic parentId pointers and valid folderIds.
	const folders = [...folderMap.values()];
	const folderById = new Map(folders.map((f) => [f.id, f]));
	for (const folder of folders) {
		if (folder.parentId === null) continue;
		const seen = new Set<string>([folder.id]);
		let cursor: string | null = folder.parentId;
		let valid = true;
		while (cursor !== null) {
			if (seen.has(cursor) || !folderById.has(cursor)) { valid = false; break; }
			seen.add(cursor);
			cursor = folderById.get(cursor)!.parentId;
		}
		if (!valid) folder.parentId = null;
	}

	// 4. Sanitize placements against final folder set.
	const placements: Record<string, SourcePlacementRecord> = {};
	for (const [sourceId, p] of Object.entries(mergedPlacements)) {
		if (!isObject(p)) continue;
		const folderId = typeof p.folderId === "string" && folderById.has(p.folderId) ? p.folderId : null;
		const clean: SourcePlacementRecord = { folderId };
		if (typeof p.name === "string" && p.name.trim()) clean.name = p.name.trim();
		if (clean.folderId !== null || clean.name !== undefined) placements[sourceId] = clean;
	}

	return `${JSON.stringify({ version: Math.max(local.version, remote.version, 1), folders, placements }, null, "\t")}\n`;
}

// ─── Chat Merge & Lossless Split-Brain Fork ─────────────────────────────────

interface MinimalSideThread {
	id: string;
	messages?: Array<{ id?: string; [key: string]: unknown }>;
	[key: string]: unknown;
}

interface MinimalChat {
	id: string;
	title?: string;
	messages?: Array<{ id?: string; role?: string; content?: unknown }>;
	sideChats?: MinimalSideThread[];
	extractions?: Array<Record<string, unknown>>;
	imageSnapshots?: Record<string, unknown>;
	[key: string]: unknown;
}

function isMessagePrefix(shorter: readonly { id?: string }[], longer: readonly { id?: string }[]): boolean {
	if (shorter.length > longer.length) return false;
	for (let i = 0; i < shorter.length; i++) {
		if (stableJson(shorter[i]) !== stableJson(longer[i])) return false;
	}
	return true;
}

function mergeSideChats3Way(
	baseThreads: readonly MinimalSideThread[],
	localThreads: readonly MinimalSideThread[],
	remoteThreads: readonly MinimalSideThread[],
): MinimalSideThread[] {
	const bMap = new Map(baseThreads.map((t) => [t.id, t]));
	const lMap = new Map(localThreads.map((t) => [t.id, t]));
	const rMap = new Map(remoteThreads.map((t) => [t.id, t]));
	const ids = new Set([...bMap.keys(), ...lMap.keys(), ...rMap.keys()]);
	const out: MinimalSideThread[] = [];
	for (const id of ids) {
		const b = bMap.get(id), l = lMap.get(id), r = rMap.get(id);
		if (l && r) {
			const lMsgs = Array.isArray(l.messages) ? l.messages : [];
			const rMsgs = Array.isArray(r.messages) ? r.messages : [];
			const mergedMsgs: Array<{ id?: string; [key: string]: unknown }> = [];
			const seen = new Set<string>();
			for (const m of [...rMsgs, ...lMsgs]) {
				const k = typeof m.id === "string" && m.id ? m.id : stableJson(m);
				if (!seen.has(k)) { seen.add(k); mergedMsgs.push(structuredClone(m)); }
			}
			const baseRest = structuredClone((b ?? {}) as Record<string, unknown>);
			const localRest = structuredClone(l as Record<string, unknown>);
			const remoteRest = structuredClone(r as Record<string, unknown>);
			delete baseRest.messages; delete localRest.messages; delete remoteRest.messages;
			out.push({ ...(mergeRecord3Way(baseRest, localRest, remoteRest) as MinimalSideThread), id, messages: mergedMsgs });
		} else if (l && !r) {
			if (!b || stableJson(l) !== stableJson(b)) out.push(structuredClone(l));
		} else if (r && !l) {
			if (!b || stableJson(r) !== stableJson(b)) out.push(structuredClone(r));
		}
	}
	return out;
}

function mergeChatFastForwardMetadata(
	base: MinimalChat | null,
	local: MinimalChat,
	remote: MinimalChat,
	winner: MinimalChat,
	winnerRaw: string,
): string {
	const out = structuredClone(winner);
	// Title 3-way (respect rename on either side).
	if (local.title !== remote.title) {
		if (base && local.title !== base.title && remote.title === base.title) out.title = local.title;
		else if (base && remote.title !== base.title && local.title === base.title) out.title = remote.title;
	}
	// Side-chat threads 3-way (never drop side questions when the other device advanced main chat).
	if (Array.isArray(local.sideChats) || Array.isArray(remote.sideChats)) {
		out.sideChats = mergeSideChats3Way(base?.sideChats ?? [], local.sideChats ?? [], remote.sideChats ?? []);
	}
	// Extractions append-only union.
	if (Array.isArray(local.extractions) || Array.isArray(remote.extractions)) {
		const extMap = new Map<string, Record<string, unknown>>();
		for (const e of [...(remote.extractions ?? []), ...(local.extractions ?? [])]) {
			extMap.set(String(e.id ?? stableJson(e)), structuredClone(e));
		}
		out.extractions = [...extMap.values()];
	}
	// Image snapshots 3-way.
	if (isObject(local.imageSnapshots) || isObject(remote.imageSnapshots)) {
		out.imageSnapshots = mergeRecord3Way(
			isObject(base?.imageSnapshots) ? base!.imageSnapshots : {},
			isObject(local.imageSnapshots) ? local.imageSnapshots : {},
			isObject(remote.imageSnapshots) ? remote.imageSnapshots : {},
		);
	}
	return stableJson(out) === stableJson(winner) ? winnerRaw : JSON.stringify(out, null, "\t");
}

function deterministicForkId(
	oldChatId: string,
	localMsgs: readonly { id?: string }[],
	remoteMsgs: readonly { id?: string }[],
): string {
	// Hash oldChatId + first divergent local message id so retries after crash/abort
	// (even if the learner added another reply!) converge onto the exact same fork id.
	let divIdx = 0;
	while (divIdx < localMsgs.length && divIdx < remoteMsgs.length && stableJson(localMsgs[divIdx]) === stableJson(remoteMsgs[divIdx])) {
		divIdx++;
	}
	const divMsg = localMsgs[divIdx] ?? localMsgs.at(-1);
	const divKey = typeof divMsg?.id === "string" && divMsg.id ? divMsg.id : stableJson(divMsg ?? oldChatId);
	return `chat_fork_${sha256Hex(`${oldChatId}:${divKey}`).slice(0, 12)}`;
}

export interface ChatMergeOutcome {
	readonly canonical: string;
	readonly forked?: {
		readonly oldChatId: string;
		readonly newChatId: string;
		readonly path: string;
		readonly content: string;
		readonly title: string;
	};
}

/**
 * Pure, deterministic merge of two diverged copies of chats/<id>.json:
 * - Fast-forwards if one side strictly extends (or matches) the other's message
 *   prefix, while 3-way merging sideChats, title, extractions, and imageSnapshots.
 * - On true split-brain (both sides added different replies), keeps remote as
 *   canonical and forks local into a deterministic ChatRecord ID (no wall clock).
 */
export function mergeChatRecords(
	localRaw: string,
	remoteRaw: string,
	deviceName: string,
	_now?: Date,
	makeId?: () => string,
	baseRaw: string | null = null,
): ChatMergeOutcome {
	if (localRaw === remoteRaw) return { canonical: remoteRaw };
	const base = baseRaw ? (JSON.parse(baseRaw) as MinimalChat) : null;
	const local = JSON.parse(localRaw) as MinimalChat;
	const remote = JSON.parse(remoteRaw) as MinimalChat;
	const localMsgs = Array.isArray(local.messages) ? local.messages : [];
	const remoteMsgs = Array.isArray(remote.messages) ? remote.messages : [];

	// Same messages or strict prefix extension -> fast-forward AND merge non-message metadata!
	if (remoteMsgs.length >= localMsgs.length && isMessagePrefix(localMsgs, remoteMsgs)) {
		return { canonical: mergeChatFastForwardMetadata(base, local, remote, remote, remoteRaw) };
	}
	if (localMsgs.length > remoteMsgs.length && isMessagePrefix(remoteMsgs, localMsgs)) {
		return { canonical: mergeChatFastForwardMetadata(base, local, remote, local, localRaw) };
	}

	// True split-brain: deterministic fork id + pure title (no wall clock -> idempotent on retry!).
	const newChatId = makeId ? makeId() : deterministicForkId(local.id, localMsgs, remoteMsgs);
	const baseTitle = typeof local.title === "string" && local.title.trim() ? local.title.trim() : "Untitled session";
	const cleanDev = deviceName.trim() || "this device";
	const prefix = `Copy (${cleanDev}): `;
	const forkedTitle = baseTitle.startsWith(prefix) ? baseTitle : `${prefix}${baseTitle}`;
	const forkedRecord: MinimalChat = {
		...structuredClone(local),
		id: newChatId,
		title: forkedTitle,
	};
	return {
		canonical: remoteRaw,
		forked: {
			oldChatId: local.id,
			newChatId,
			path: `chats/${newChatId}.json`,
			content: JSON.stringify(forkedRecord, null, "\t"),
			title: forkedTitle,
		},
	};
}

// ─── Flashcards FSRS-6 Domain Merge ─────────────────────────────────────────

interface FlashcardsState {
	version: number;
	revision: number;
	settings: Record<string, unknown>;
	decks: Array<{ id: string; propositionIds?: string[]; [key: string]: unknown }>;
	propositions: Record<string, { id?: string; version?: number; cues?: Array<{ id: string; [key: string]: unknown }>; [key: string]: unknown }>;
	reviews: Array<Record<string, unknown>>;
	batches: Array<Record<string, unknown>>;
	fileSources?: Record<string, { id: string; deckId?: string; [key: string]: unknown }>;
	creationReceipts?: Array<Record<string, unknown>>;
	deletionReceipts?: Array<Record<string, unknown>>;
	pendingSourceRemovals?: string[];
	[key: string]: unknown;
}

function reviewKey(r: Record<string, unknown>): string {
	return [r.id, r.reviewedAt, r.at, r.propositionId, r.cueId, r.rating].map((v) => String(v ?? "")).join("|");
}

function mergeIdArray3Way(base: readonly string[], local: readonly string[], remote: readonly string[]): string[] {
	const baseSet = new Set(base);
	const remoteSet = new Set(remote);
	const out: string[] = [];
	const seen = new Set<string>();
	for (const id of local) {
		if (baseSet.has(id) && !remoteSet.has(id)) continue;
		if (!seen.has(id)) { seen.add(id); out.push(id); }
	}
	for (const id of remote) {
		if (baseSet.has(id)) continue;
		if (!seen.has(id)) { seen.add(id); out.push(id); }
	}
	return out;
}

function mergeCues3Way(
	baseCues: readonly { id: string; [key: string]: unknown }[],
	localCues: readonly { id: string; [key: string]: unknown }[],
	remoteCues: readonly { id: string; [key: string]: unknown }[],
	preferLocal: boolean,
): Array<{ id: string; [key: string]: unknown }> {
	const bMap = new Map(baseCues.map((c) => [c.id, c]));
	const lMap = new Map(localCues.map((c) => [c.id, c]));
	const rMap = new Map(remoteCues.map((c) => [c.id, c]));
	const ids = new Set([...lMap.keys(), ...rMap.keys()]);
	const out: Array<{ id: string; [key: string]: unknown }> = [];
	for (const id of ids) {
		const b = bMap.get(id), l = lMap.get(id), r = rMap.get(id);
		if (l && r) {
			if (stableJson(l) === stableJson(r)) out.push(structuredClone(r));
			else if (b && stableJson(l) === stableJson(b)) out.push(structuredClone(r));
			else if (b && stableJson(r) === stableJson(b)) out.push(structuredClone(l));
			else out.push(structuredClone(preferLocal ? l : r));
		} else if (l && !r) {
			if (!b || stableJson(l) !== stableJson(b)) out.push(structuredClone(l));
		} else if (r && !l) {
			if (!b || stableJson(r) !== stableJson(b)) out.push(structuredClone(r));
		}
	}
	return out;
}

const FLASHCARDS_LOCAL_SETTINGS = ["modelOverride", "thinkingOverride"] as const;

export function stripFlashcardsLocalModel(raw: string): string {
	const state = JSON.parse(raw) as FlashcardsState;
	const copy = structuredClone(state);
	if (isObject(copy.settings)) {
		if ("modelOverride" in copy.settings) copy.settings.modelOverride = null;
		if ("thinkingOverride" in copy.settings) delete copy.settings.thinkingOverride;
	}
	return JSON.stringify(copy);
}

/** Pure-pull helper: adopt remote flashcards.json verbatim (no revision bump!) while keeping local model/thinking overrides. */
export function attachFlashcardsLocalModel(remoteRaw: string, localRaw: string | null): string {
	const remote = JSON.parse(remoteRaw) as FlashcardsState;
	if (typeof remote.version === "number" && remote.version > 1) {
		throw new Error(`Remote flashcards.json uses format v${remote.version}, but this build supports up to v1. Update LearnHarness on this computer before syncing.`);
	}
	if (!localRaw) return remoteRaw;
	const local = JSON.parse(localRaw) as FlashcardsState;
	const out = structuredClone(remote);
	if (!isObject(out.settings)) out.settings = {};
	if (isObject(local.settings)) {
		if ("modelOverride" in local.settings) out.settings.modelOverride = structuredClone(local.settings.modelOverride);
		if ("thinkingOverride" in local.settings) out.settings.thinkingOverride = structuredClone(local.settings.thinkingOverride);
	}
	return JSON.stringify(out);
}

/** Merge two diverged flashcards.json files while preserving local overrides, FSRS schedules, and all schema fields. */
export function mergeFlashcardsJson(
	baseRaw: string | null,
	localRaw: string,
	remoteRaw: string,
): { localResult: string; portableResult: string } {
	const base = baseRaw ? (JSON.parse(baseRaw) as FlashcardsState) : null;
	const local = JSON.parse(localRaw) as FlashcardsState;
	const remote = JSON.parse(remoteRaw) as FlashcardsState;
	if ((typeof remote.version === "number" && remote.version > 1) || (typeof local.version === "number" && local.version > 1)) {
		throw new Error(`flashcards.json uses format v${Math.max(local.version ?? 1, remote.version ?? 1)}, but this build supports up to v1. Update LearnHarness on this computer before syncing.`);
	}

	// Reviews: append-only union deduplicated by reviewKey, sorted deterministically by timestamp.
	const reviewMap = new Map<string, Record<string, unknown>>();
	for (const r of [...(remote.reviews ?? []), ...(local.reviews ?? [])]) {
		reviewMap.set(reviewKey(r), structuredClone(r));
	}
	const reviews = [...reviewMap.values()].sort((a, b) => {
		const ta = typeof a.at === "number" ? a.at : Date.parse(String(a.reviewedAt ?? "")) || 0;
		const tb = typeof b.at === "number" ? b.at : Date.parse(String(b.reviewedAt ?? "")) || 0;
		return ta - tb || String(a.id ?? "").localeCompare(String(b.id ?? ""));
	});
	// Track latest review per proposition so p.schedule always agrees with the merged FSRS-6 review log!
	const latestReviewByProp = new Map<string, Record<string, unknown>>();
	for (const r of reviews) {
		if (typeof r.propositionId === "string" && r.propositionId) {
			latestReviewByProp.set(r.propositionId, r);
		}
	}

	// Propositions: 3-way per proposition ID with 3-way cue deletion preservation and FSRS schedule reconciliation.
	const baseProps = base?.propositions ?? {};
	const localProps = local.propositions ?? {};
	const remoteProps = remote.propositions ?? {};
	const propIds = new Set([...Object.keys(baseProps), ...Object.keys(localProps), ...Object.keys(remoteProps)]);
	const propositions: FlashcardsState["propositions"] = {};
	for (const id of propIds) {
		const b = baseProps[id], l = localProps[id], r = remoteProps[id];
		if (l && r) {
			if (stableJson(l) === stableJson(r)) {
				propositions[id] = structuredClone(r);
			} else if (b && stableJson(l) === stableJson(b)) {
				propositions[id] = structuredClone(r);
			} else if (b && stableJson(r) === stableJson(b)) {
				propositions[id] = structuredClone(l);
			} else {
				const lVer = typeof l.version === "number" ? l.version : 0;
				const rVer = typeof r.version === "number" ? r.version : 0;
				const preferLocal = lVer > rVer;
				const winner = structuredClone(preferLocal ? l : r);
				if (Array.isArray(l.cues) || Array.isArray(r.cues)) {
					winner.cues = mergeCues3Way(b?.cues ?? [], l.cues ?? [], r.cues ?? [], preferLocal);
				}
				// Reconcile FSRS-6 schedule state with the latest merged review's `after` snapshot.
				const latestRev = latestReviewByProp.get(id);
				if (latestRev && isObject(latestRev.after)) {
					winner.schedule = structuredClone(latestRev.after);
					const st = (latestRev.after as { state?: unknown }).state;
					if (typeof latestRev.cueId === "string") {
						winner.learningCueId = st === 1 || st === 3 ? latestRev.cueId : null;
						const cue = Array.isArray(winner.cues) ? winner.cues.find((c) => c.id === latestRev.cueId) : undefined;
						if (cue) {
							if (typeof latestRev.rating === "number") cue.latestRating = latestRev.rating;
							if (typeof latestRev.at === "number") cue.lastReviewedAt = latestRev.at;
						}
					}
					if (typeof latestRev.at === "number" && (winner.firstReviewedAt == null || (typeof winner.firstReviewedAt === "number" && latestRev.at < winner.firstReviewedAt))) {
						winner.firstReviewedAt = latestRev.at;
					}
				}
				winner.version = Math.max(lVer, rVer) + 1;
				propositions[id] = winner;
			}
		} else if (l && !r) {
			if (!b || stableJson(l) !== stableJson(b)) propositions[id] = structuredClone(l);
		} else if (r && !l) {
			if (!b || stableJson(r) !== stableJson(b)) propositions[id] = structuredClone(r);
		}
	}

	// Decks: 3-way per deck ID (metadata + propositionIds + edit-over-delete).
	const baseDecks = new Map((base?.decks ?? []).map((d) => [d.id, d]));
	const localDecks = new Map((local.decks ?? []).map((d) => [d.id, d]));
	const remoteDecks = new Map((remote.decks ?? []).map((d) => [d.id, d]));
	const deckIds = new Set([...baseDecks.keys(), ...localDecks.keys(), ...remoteDecks.keys()]);
	const decks: FlashcardsState["decks"] = [];
	for (const id of deckIds) {
		const b = baseDecks.get(id), l = localDecks.get(id), r = remoteDecks.get(id);
		if (l && r) {
			const mergedIds = mergeIdArray3Way(b?.propositionIds ?? [], l.propositionIds ?? [], r.propositionIds ?? [])
				.filter((pid) => Object.hasOwn(propositions, pid));
			const bMeta = structuredClone((b ?? {}) as Record<string, unknown>);
			const lMeta = structuredClone(l as Record<string, unknown>);
			const rMeta = structuredClone(r as Record<string, unknown>);
			delete bMeta.propositionIds; delete lMeta.propositionIds; delete rMeta.propositionIds;
			const mergedDeck = mergeRecord3Way(bMeta, lMeta, rMeta) as FlashcardsState["decks"][number];
			decks.push({ ...mergedDeck, id, propositionIds: mergedIds });
		} else if (l && !r) {
			if (!b || stableJson(l) !== stableJson(b)) {
				const copy = structuredClone(l);
				if (Array.isArray(copy.propositionIds)) copy.propositionIds = copy.propositionIds.filter((pid) => Object.hasOwn(propositions, pid));
				decks.push(copy);
			}
		} else if (r && !l) {
			if (!b || stableJson(r) !== stableJson(b)) {
				const copy = structuredClone(r);
				if (Array.isArray(copy.propositionIds)) copy.propositionIds = copy.propositionIds.filter((pid) => Object.hasOwn(propositions, pid));
				decks.push(copy);
			}
		}
	}
	const deckIdSet = new Set(decks.map((d) => d.id));

	// Batches, creationReceipts, deletionReceipts: append-only union by id/requestId.
	const unionByKey = (
		a: readonly Record<string, unknown>[] | undefined,
		b: readonly Record<string, unknown>[] | undefined,
		keyField: string,
	) => {
		const m = new Map<string, Record<string, unknown>>();
		for (const item of [...(a ?? []), ...(b ?? [])]) {
			m.set(String(item[keyField] ?? stableJson(item)), structuredClone(item));
		}
		return [...m.values()];
	};
	const batches = unionByKey(remote.batches, local.batches, "id");
	const creationReceipts = unionByKey(remote.creationReceipts, local.creationReceipts, "requestId");
	const deletionReceipts = unionByKey(remote.deletionReceipts, local.deletionReceipts, "requestId");

	// fileSources: 3-way merge filtered to surviving decks.
	const rawFileSources = mergeRecord3Way(
		(base?.fileSources ?? {}) as Record<string, unknown>,
		(local.fileSources ?? {}) as Record<string, unknown>,
		(remote.fileSources ?? {}) as Record<string, unknown>,
	) as NonNullable<FlashcardsState["fileSources"]>;
	const fileSources: NonNullable<FlashcardsState["fileSources"]> = {};
	for (const [sid, src] of Object.entries(rawFileSources)) {
		if (!isObject(src)) continue;
		if (typeof src.deckId === "string" && !deckIdSet.has(src.deckId)) continue;
		fileSources[sid] = src;
	}
	const pendingSourceRemovals = mergeIdArray3Way(
		base?.pendingSourceRemovals ?? [],
		local.pendingSourceRemovals ?? [],
		remote.pendingSourceRemovals ?? [],
	);

	// Settings: 3-way portable fields, keeping local modelOverride & thinkingOverride untouched.
	const cleanSettings = (s: Record<string, unknown> | undefined) => {
		const copy = structuredClone(s ?? {});
		for (const k of FLASHCARDS_LOCAL_SETTINGS) delete copy[k];
		return copy;
	};
	const mergedSettingsPortable = mergeRecord3Way(
		cleanSettings(base?.settings),
		cleanSettings(local.settings),
		cleanSettings(remote.settings),
	);
	const localSettingsOverrides: Record<string, unknown> = {
		modelOverride: isObject(local.settings) ? local.settings.modelOverride ?? null : null,
	};
	if (isObject(local.settings) && "thinkingOverride" in local.settings) {
		localSettingsOverrides.thinkingOverride = structuredClone(local.settings.thinkingOverride);
	}

	const revision = Math.max(local.revision ?? 0, remote.revision ?? 0) + 1;
	const portableState: FlashcardsState = {
		...structuredClone(remote),
		version: Math.max(local.version ?? 1, remote.version ?? 1),
		revision,
		settings: { ...mergedSettingsPortable, modelOverride: null },
		decks,
		propositions,
		reviews,
		batches,
		...(Object.keys(fileSources).length > 0 || local.fileSources || remote.fileSources ? { fileSources } : {}),
		...(creationReceipts.length > 0 || local.creationReceipts || remote.creationReceipts ? { creationReceipts } : {}),
		...(deletionReceipts.length > 0 || local.deletionReceipts || remote.deletionReceipts ? { deletionReceipts } : {}),
		...(pendingSourceRemovals.length > 0 || local.pendingSourceRemovals || remote.pendingSourceRemovals ? { pendingSourceRemovals } : {}),
	};
	const localState: FlashcardsState = {
		...structuredClone(portableState),
		settings: { ...mergedSettingsPortable, ...localSettingsOverrides },
	};
	return {
		localResult: JSON.stringify(localState),
		portableResult: JSON.stringify(portableState),
	};
}

// ─── Master 3-Way Sync Planner ──────────────────────────────────────────────

export interface PlanSyncInput {
	readonly base: ReadonlyMap<string, Buffer>;
	readonly local: ReadonlyMap<string, Buffer>;
	readonly remote: ReadonlyMap<string, Buffer>;
	readonly deviceName: string;
	readonly now?: Date;
	readonly makeChatId?: () => string;
}

function bufEqual(a: Buffer | undefined, b: Buffer | undefined): boolean {
	if (a === undefined && b === undefined) return true;
	if (a === undefined || b === undefined) return false;
	return a.equals(b);
}

/**
 * Pure 3-way planner over allowlisted LearnHarness files.
 * Compares (base, local, remote) without relying on wall-clock timestamps.
 */
export function planThreeWaySync(input: PlanSyncInput): SyncPlan {
	const now = input.now ?? new Date();
	const localWrites = new Map<string, Buffer>();
	const localDeletes = new Set<string>();
	const remoteWrites = new Map<string, Buffer>();
	const remoteDeletes = new Set<string>();
	const nextBase = new Map<string, Buffer>();
	const resolutions: ResolutionNote[] = [];
	const warnings: string[] = [];
	const chatForks = new Map<string, string>(); // oldChatId -> newChatId

	const allPaths = new Set<string>([
		...input.base.keys(),
		...input.local.keys(),
		...input.remote.keys(),
	]);

	// Process chats before jobs so forked chat IDs can relink newly created local jobs.
	const orderedPaths = [...allPaths].sort((a, b) => {
		const rank = (p: string) => (isChatPath(p) ? 0 : isJobPath(p) ? 2 : 1);
		return rank(a) - rank(b) || a.localeCompare(b);
	});

	for (const rel of orderedPaths) {
		if (!isAllowedSyncPath(rel)) continue;

		const bRaw = input.base.get(rel);
		const lRaw = input.local.get(rel);
		const rRaw = input.remote.get(rel);

		// Oversized local files are skipped safely with warning instead of failing sync.
		if (lRaw && lRaw.byteLength > MAX_BLOB_BYTES) {
			warnings.push(`${rel} exceeds ${Math.round(MAX_BLOB_BYTES / (1024 * 1024))} MiB and was skipped.`);
			resolutions.push({ path: rel, action: "skipped-oversized", detail: "Exceeded single-file sync limit" });
			if (bRaw) nextBase.set(rel, bRaw);
			continue;
		}

		// Special case: settings.json always strips machine-local keys on remote.
		if (rel === "settings.json") {
			const lPortable = lRaw ? Buffer.from(`${JSON.stringify(extractPortableSettings(JSON.parse(lRaw.toString("utf8")) as Record<string, unknown>), null, "\t")}\n`) : undefined;
			const lSameBase = bufEqual(lPortable, bRaw);
			const rSameBase = bufEqual(rRaw, bRaw);
			if (bufEqual(lPortable, rRaw)) {
				if (rRaw) nextBase.set(rel, rRaw);
				continue;
			}
			if (lSameBase && rRaw) {
				const { localResult, portableResult } = mergeSettingsJson(bRaw?.toString("utf8") ?? null, lRaw?.toString("utf8") ?? null, rRaw.toString("utf8"));
				const localBuf = Buffer.from(localResult);
				const portBuf = Buffer.from(portableResult);
				if (!bufEqual(localBuf, lRaw)) localWrites.set(rel, localBuf);
				nextBase.set(rel, portBuf);
				continue;
			}
			if (rSameBase && lPortable) {
				remoteWrites.set(rel, lPortable);
				nextBase.set(rel, lPortable);
				continue;
			}
			// Both changed portable settings -> 3-way field merge preserving device-local keys.
			const { localResult, portableResult } = mergeSettingsJson(
				bRaw?.toString("utf8") ?? null,
				lRaw?.toString("utf8") ?? null,
				rRaw?.toString("utf8") ?? null,
			);
			const localBuf = Buffer.from(localResult);
			const portBuf = Buffer.from(portableResult);
			if (!bufEqual(localBuf, lRaw)) localWrites.set(rel, localBuf);
			if (!bufEqual(portBuf, rRaw)) remoteWrites.set(rel, portBuf);
			nextBase.set(rel, portBuf);
			resolutions.push({ path: rel, action: "merged-settings", label: "Preferences", detail: "Merged shared preferences while keeping this device's models and folders." });
			continue;
		}

		// Special case: flashcards.json always strips modelOverride on remote.
		if (rel === "core-plugin-data/flashcards/flashcards.json") {
			const lPortable = lRaw ? Buffer.from(stripFlashcardsLocalModel(lRaw.toString("utf8"))) : undefined;
			const lSameBase = bufEqual(lPortable, bRaw);
			const rSameBase = bufEqual(rRaw, bRaw);
			if (bufEqual(lPortable, rRaw)) {
				if (rRaw) nextBase.set(rel, rRaw);
				continue;
			}
			if (lRaw && rRaw && !lSameBase && !rSameBase) {
				const { localResult, portableResult } = mergeFlashcardsJson(bRaw?.toString("utf8") ?? null, lRaw.toString("utf8"), rRaw.toString("utf8"));
				const localBuf = Buffer.from(localResult);
				const portBuf = Buffer.from(portableResult);
				localWrites.set(rel, localBuf);
				remoteWrites.set(rel, portBuf);
				nextBase.set(rel, portBuf);
				resolutions.push({ path: rel, action: "merged-flashcards", label: "Flashcards", detail: "Combined reviews and decks from both devices." });
				continue;
			}
			if (lSameBase && rRaw) {
				// Pure pull: adopt remote verbatim (preserving revision -> zero ping-pong!) while keeping local model/thinking overrides.
				const localBuf = Buffer.from(attachFlashcardsLocalModel(rRaw.toString("utf8"), lRaw?.toString("utf8") ?? null));
				if (!bufEqual(localBuf, lRaw)) localWrites.set(rel, localBuf);
				nextBase.set(rel, rRaw);
				continue;
			}
			if (rSameBase && lPortable) {
				remoteWrites.set(rel, lPortable);
				nextBase.set(rel, lPortable);
				continue;
			}
			if (!lRaw && rRaw && bRaw && rSameBase) {
				remoteDeletes.add(rel);
				continue;
			}
			if (lRaw && !rRaw && bRaw && lSameBase) {
				localDeletes.add(rel);
				continue;
			}
			if (lPortable && !rRaw) {
				remoteWrites.set(rel, lPortable);
				nextBase.set(rel, lPortable);
			} else if (rRaw && !lRaw) {
				localWrites.set(rel, rRaw);
				nextBase.set(rel, rRaw);
			}
			continue;
		}

		// Standard 3-way cases when at least one side matches base or sides match each other.
		if (bufEqual(lRaw, rRaw)) {
			if (lRaw) nextBase.set(rel, lRaw);
			continue;
		}
		const lUnchanged = bufEqual(lRaw, bRaw);
		const rUnchanged = bufEqual(rRaw, bRaw);

		if (lUnchanged && !rUnchanged) {
			if (rRaw) { localWrites.set(rel, rRaw); nextBase.set(rel, rRaw); }
			else { localDeletes.add(rel); }
			continue;
		}
		if (rUnchanged && !lUnchanged) {
			// If this is a newly created local job for a forked chat, relink it to the fork.
			if (lRaw && isJobPath(rel)) {
				const relinked = maybeRelinkJob(lRaw, chatForks);
				if (relinked) {
					localWrites.set(rel, relinked);
					remoteWrites.set(rel, relinked);
					nextBase.set(rel, relinked);
					continue;
				}
			}
			if (lRaw) { remoteWrites.set(rel, lRaw); nextBase.set(rel, lRaw); }
			else { remoteDeletes.add(rel); }
			continue;
		}

		// Delete-vs-Edit conflict: never silently destroy new work.
		if (!lRaw && rRaw) {
			localWrites.set(rel, rRaw);
			nextBase.set(rel, rRaw);
			resolutions.push({ path: rel, action: "kept-edited-over-delete", label: humanLabelForPath(rel, rRaw), detail: "Kept version edited on another device." });
			continue;
		}
		if (lRaw && !rRaw) {
			remoteWrites.set(rel, lRaw);
			nextBase.set(rel, lRaw);
			resolutions.push({ path: rel, action: "kept-edited-over-delete", label: humanLabelForPath(rel, lRaw), detail: "Kept your local edits instead of deleting." });
			continue;
		}

		// Both local and remote exist and both changed from base!
		if (lRaw && rRaw) {
			if (isGraphLedgerPath(rel)) {
				const merged = Buffer.from(mergeGraphLedger(bRaw?.toString("utf8") ?? null, lRaw.toString("utf8"), rRaw.toString("utf8")));
				if (!bufEqual(merged, lRaw)) localWrites.set(rel, merged);
				if (!bufEqual(merged, rRaw)) remoteWrites.set(rel, merged);
				nextBase.set(rel, merged);
				resolutions.push({ path: rel, action: "merged-graph", label: "Knowledge graph", detail: "Combined updates from both devices." });
				continue;
			}
			if (isChatPath(rel)) {
				const outcome = mergeChatRecords(lRaw.toString("utf8"), rRaw.toString("utf8"), input.deviceName, now, input.makeChatId, bRaw?.toString("utf8") ?? null);
				const canonicalBuf = Buffer.from(outcome.canonical);
				if (!bufEqual(canonicalBuf, lRaw)) localWrites.set(rel, canonicalBuf);
				if (!bufEqual(canonicalBuf, rRaw)) remoteWrites.set(rel, canonicalBuf);
				nextBase.set(rel, canonicalBuf);
				if (outcome.forked) {
					const forkBuf = Buffer.from(outcome.forked.content);
					localWrites.set(outcome.forked.path, forkBuf);
					remoteWrites.set(outcome.forked.path, forkBuf);
					nextBase.set(outcome.forked.path, forkBuf);
					chatForks.set(outcome.forked.oldChatId, outcome.forked.newChatId);
					resolutions.push({
						path: rel,
						action: "forked-chat",
						label: humanLabelForPath(rel, lRaw),
						chatId: outcome.forked.newChatId,
						detail: `Both devices answered independently — saved your local reply as "${outcome.forked.title}".`,
					});
				}
				continue;
			}
			if (rel === "graph/source-organization.json") {
				const mergedBuf = Buffer.from(mergeSourceOrganizationJson(bRaw?.toString("utf8") ?? null, lRaw.toString("utf8"), rRaw.toString("utf8")));
				if (!bufEqual(mergedBuf, lRaw)) localWrites.set(rel, mergedBuf);
				if (!bufEqual(mergedBuf, rRaw)) remoteWrites.set(rel, mergedBuf);
				nextBase.set(rel, mergedBuf);
				resolutions.push({ path: rel, action: "merged-graph", label: "Folders & organization", detail: "Combined folder and placement changes from both devices." });
				continue;
			}
			if (rel.endsWith(".json")) {
				// Generic JSON (sources.json, render-settings.json, plugin settings): 3-way key merge.
				const bObj = bRaw ? (JSON.parse(bRaw.toString("utf8")) as Record<string, unknown>) : {};
				const lObj = JSON.parse(lRaw.toString("utf8")) as Record<string, unknown>;
				const rObj = JSON.parse(rRaw.toString("utf8")) as Record<string, unknown>;
				const mergedBuf = Buffer.from(`${JSON.stringify(mergeRecord3Way(bObj, lObj, rObj), null, "\t")}\n`);
				if (!bufEqual(mergedBuf, lRaw)) localWrites.set(rel, mergedBuf);
				if (!bufEqual(mergedBuf, rRaw)) remoteWrites.set(rel, mergedBuf);
				nextBase.set(rel, mergedBuf);
				resolutions.push({ path: rel, action: "merged-settings", label: humanLabelForPath(rel), detail: "Merged concurrent updates (remote kept on same-field collisions)." });
				continue;
			}
			// Text/Markdown files (prompts/*.md, flashcards/sources/*.md): keep remote + save local conflict copy when path allows it.
			const ext = rel.endsWith(".md") ? ".md" : "";
			const stem = ext ? rel.slice(0, -ext.length) : rel;
			const safeDev = input.deviceName.replace(/[^A-Za-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "") || "device";
			const copyPath = `${stem}.conflict-${safeDev}${ext}`;
			if (isAllowedSyncPath(copyPath)) {
				localWrites.set(rel, rRaw);
				nextBase.set(rel, rRaw);
				localWrites.set(copyPath, lRaw);
				remoteWrites.set(copyPath, lRaw);
				nextBase.set(copyPath, lRaw);
				resolutions.push({ path: rel, action: "saved-conflict-copy", label: humanLabelForPath(rel), detail: `Kept remote version; saved your local version as ${copyPath}.` });
			} else {
				// Fixed-ID files (e.g. flashcards/sources/<uuid>.md) cannot take a .conflict suffix: preserve local rather than silently overwriting.
				remoteWrites.set(rel, lRaw);
				nextBase.set(rel, lRaw);
				resolutions.push({ path: rel, action: "saved-conflict-copy", label: humanLabelForPath(rel), detail: "Kept your local edits (source file IDs cannot be renamed)." });
			}
		}
	}

	const touchesPluginData = [...localWrites.keys(), ...localDeletes].some(isPluginDataPath);
	return {
		localWrites,
		localDeletes,
		remoteWrites,
		remoteDeletes,
		nextBase,
		resolutions,
		warnings,
		touchesPluginData,
		changedLocal: localWrites.size > 0 || localDeletes.size > 0,
		changedRemote: remoteWrites.size > 0 || remoteDeletes.size > 0,
	};
}

function humanLabelForPath(rel: string, content?: Buffer): string {
	if (rel === "settings.json") return "Preferences";
	if (rel === "core-plugin-data/flashcards/flashcards.json") return "Flashcards";
	if (rel.startsWith("graph/")) return "Knowledge graph";
	if (isChatPath(rel) && content) {
		try {
			const parsed = JSON.parse(content.toString("utf8")) as { title?: unknown };
			if (typeof parsed.title === "string" && parsed.title.trim()) return parsed.title.trim();
		} catch { /* fallback below */ }
		return "Lesson";
	}
	if (rel.startsWith("prompts/")) return `Prompt (${rel.slice("prompts/".length)})`;
	if (rel.startsWith("themes/")) return `Theme (${rel.slice("themes/".length, -".json".length)})`;
	return rel;
}

function maybeRelinkJob(raw: Buffer, chatForks: ReadonlyMap<string, string>): Buffer | null {
	if (chatForks.size === 0) return null;
	try {
		const parsed = JSON.parse(raw.toString("utf8")) as { chatId?: unknown };
		if (typeof parsed.chatId === "string" && chatForks.has(parsed.chatId)) {
			return Buffer.from(JSON.stringify({ ...parsed, chatId: chatForks.get(parsed.chatId) }, null, "\t"));
		}
	} catch { /* keep as-is */ }
	return null;
}
