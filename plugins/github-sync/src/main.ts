/**
 * LearnHarness GitHub Sync frontend:
 *   - 3-step Settings flow (Sign in -> Auto-discover or Link/Create -> Done).
 *   - Optional pre-upload encryption offered before commit #1 so plaintext never
 *     touches GitHub history.
 *   - Per-render widget scope (zero PluginUiHost portal leaks) + draft/focus
 *     preservation across background SSE updates.
 *   - Serialized RFC 8628 Device Flow polling (honors slow_down & survives remount).
 *   - Draft-preserving stale-tab submission guard awaiting non-blocking boot check.
 */

import type {
	PluginAction,
	PluginFrontendContext,
	PluginSubmission,
	PluginSubmissionContext,
} from "learnharness-plugin-api";
import type { PublicSyncStatus, SyncRunResult } from "./backend.ts";

const SYNC_ICON =
	'<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 0 0-9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/><path d="M3 12a9 9 0 0 0 9 9 9.75 9.75 0 0 0 6.74-2.74L21 16"/><path d="M16 16h5v5"/></svg>';
const PAT_CREATE_URL = "https://github.com/settings/personal-access-tokens/new";
const ENC_HONEST_NOTE = "File contents are encrypted on this device before upload (file paths and sizes remain visible on GitHub).";

function el<K extends keyof HTMLElementTagNameMap>(
	tag: K,
	className?: string,
	text?: string,
): HTMLElementTagNameMap[K] {
	const node = document.createElement(tag);
	if (className) node.className = className;
	if (text !== undefined) node.textContent = text;
	return node;
}

function formatTime(iso: string | null): string {
	if (!iso) return "Never";
	const date = new Date(iso);
	return Number.isNaN(date.getTime()) ? iso : date.toLocaleString();
}

function isSafeExternalUri(uri: string): boolean {
	try {
		const parsed = new URL(uri);
		if (parsed.protocol === "https:") return true;
		if (parsed.protocol === "http:" && (parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost")) return true;
	} catch { /* invalid */ }
	return false;
}

export async function activate(ctx: PluginFrontendContext): Promise<() => void> {
	let status: PublicSyncStatus | null = null;
	let bootCheckAwaited = false;
	const listeners = new Set<() => void>();
	const notify = () => {
		ctx.refreshActions();
		for (const fn of [...listeners]) fn();
	};

	async function refreshStatus(): Promise<PublicSyncStatus | null> {
		if (ctx.signal.aborted) return status;
		try {
			status = await ctx.call<PublicSyncStatus>("status");
			notify();
		} catch { /* backend unavailable during shutdown */ }
		return status;
	}

	const offNote = ctx.onNotification((note) => {
		if (note.topic === "state" && note.data && typeof note.data === "object") {
			status = note.data as PublicSyncStatus;
			notify();
		}
	});
	const offResync = ctx.onResync(() => { void refreshStatus(); });

	const staleOverride = new Map<string, string>();

	function promptStaleTab(
		opts: { diskCount: number; localCount: number; remoteAheadOnly: boolean },
		dialogSignal: AbortSignal,
	): Promise<"refresh" | "send" | "cancel"> {
		return new Promise((resolve) => {
			if (dialogSignal.aborted) { resolve("cancel"); return; }
			let settled = false;
			const finish = (choice: "refresh" | "send" | "cancel") => {
				if (settled) return;
				settled = true;
				handle.dispose();
				resolve(choice);
			};
			const handle = ctx.ui.openDialog(
				{
					title: opts.remoteAheadOnly ? "Updates available on GitHub" : "Session updated on another device",
					onClose: () => finish("cancel"),
					content(container, signal) {
						const wrap = el("div", "lh-sync-dialog");
						wrap.append(
							el("h3", "lh-sync-h3", opts.remoteAheadOnly ? "Newer changes are waiting on GitHub" : "This lesson has newer messages"),
							el(
								"p",
								"lh-sync-muted",
								opts.remoteAheadOnly
									? "Another device pushed updates to GitHub. Sync now to load any newer messages in place (your typed draft stays intact), or send anyway."
									: `This tab shows ${opts.localCount} messages, while your synced copy has ${opts.diskCount}. Load the latest messages in place (your typed draft stays intact), or send anyway onto the latest messages.`,
							),
						);
						const row = el("div", "lh-sync-row");
						const refreshSlot = el("div");
						const sendSlot = el("div");
						row.append(refreshSlot, sendSlot);
						wrap.append(row);
						container.append(wrap);
						ctx.ui.mountButton(refreshSlot, {
							label: opts.remoteAheadOnly ? "Sync & load latest" : "Load latest messages",
							variant: "default",
							onClick: () => finish("refresh"),
						}, { signal });
						ctx.ui.mountButton(sendSlot, {
							label: opts.remoteAheadOnly ? "Send anyway" : "Send anyway onto latest",
							variant: "outline",
							onClick: () => finish("send"),
						}, { signal });
					},
				},
				{ signal: dialogSignal },
			);
			dialogSignal.addEventListener("abort", () => finish("cancel"), { once: true });
		});
	}

	const offInterceptor = ctx.registerSubmissionInterceptor({
		id: "stale-tab-guard",
		priority: 10,
		async intercept(input: PluginSubmission, context: PluginSubmissionContext) {
			// Gate the first send briefly on the non-blocking background boot ETag check.
			if (!bootCheckAwaited) {
				bootCheckAwaited = true;
				try {
					status = await ctx.call<PublicSyncStatus>("wait-boot-check", { timeoutMs: 2000 });
					notify();
				} catch { /* proceed with current status */ }
			}
			const fresh = status?.sessionFreshness[context.sessionId];
			const tabCount = context.messages.length;
			const tabLastId = (context.messages.at(-1) as { id?: string } | undefined)?.id;
			const isDiskStale = Boolean(
				fresh && (
					fresh.messageCount > tabCount ||
					(tabLastId !== undefined && fresh.lastMessageId !== undefined && fresh.lastMessageId !== tabLastId && fresh.messageCount >= tabCount)
				),
			);
			const isRemoteAhead = Boolean(status?.connected && status.repo && status.remoteAhead && !status.encryptionLocked);
			if (!isDiskStale && !isRemoteAhead) return input;

			const overrideKey = `${fresh?.messageCount ?? 0}:${status?.remoteHeadSha ?? ""}:${isRemoteAhead ? 1 : 0}`;
			if (staleOverride.get(context.sessionId) === overrideKey) return input;

			const dialogSignal = AbortSignal.any([ctx.signal, context.signal]);
			const choice = await promptStaleTab(
				{ diskCount: fresh?.messageCount ?? tabCount, localCount: tabCount, remoteAheadOnly: !isDiskStale && isRemoteAhead },
				dialogSignal,
			);
			if (choice === "refresh") {
				if (isRemoteAhead) {
					await ctx.call("sync").catch(() => {});
					await refreshStatus();
				}
				await ctx.call("refresh-session", { chatId: context.sessionId }).catch(() => {});
				return null;
			}
			if (choice === "send") {
				staleOverride.set(context.sessionId, overrideKey);
				return input;
			}
			return null;
		},
	});

	function showSyncSummaryDialog(result: SyncRunResult) {
		const dialog = ctx.ui.openDialog(
			{
				title: "GitHub Sync",
				content(container, signal) {
					const wrap = el("div", "lh-sync-dialog");
					wrap.append(el("h3", "lh-sync-h3", result.message));
					if (result.resolutions.length > 0) {
						const list = el("ul", "lh-sync-list");
						for (const note of result.resolutions) {
							const item = el("li");
							item.append(el("strong", undefined, `${note.label ?? note.path}: `), document.createTextNode(note.detail));
							if (note.chatId) {
								const openLink = el("button", "lh-sync-inline-link", "Open copy");
								openLink.type = "button";
								openLink.addEventListener("click", () => {
									dialog.dispose();
									ctx.app.openSession(note.chatId!);
								});
								item.append(" ", openLink);
							}
							list.append(item);
						}
						wrap.append(list);
					}
					if (result.warnings.length > 0) {
						for (const w of result.warnings) wrap.append(el("p", "lh-sync-warn", w));
					}
					const btnRow = el("div", "lh-sync-row");
					const closeSlot = el("div");
					btnRow.append(closeSlot);
					wrap.append(btnRow);
					container.append(wrap);
					ctx.ui.mountButton(closeSlot, {
						label: "Done",
						variant: "default",
						onClick: () => dialog.dispose(),
					}, { signal });
				},
			},
			{ signal: ctx.signal },
		);
	}

	const syncAction: PluginAction = {
		id: "sync-now",
		icon: SYNC_ICON,
		shortcut: { scope: "app", defaultBinding: "mod+shift+y" },
		get name() {
			if (status?.busy) return "Syncing…";
			if (!status?.connected || !status?.repo) return "Set up sync";
			if (status?.encryptionLocked || status?.encryptionMismatch) return "Sync needs attention";
			if (status?.remoteAhead) return "Sync updates";
			return "Sync now";
		},
		disabled: () => Boolean(status?.busy),
		async run() {
			const current = status ?? (await refreshStatus());
			if (!current?.connected || !current.repo || current.encryptionLocked || current.encryptionMismatch) {
				ctx.app.openSettings();
				return;
			}
			try {
				const result = await ctx.call<SyncRunResult>("sync");
				await refreshStatus();
				if (result.resolutions.length > 0 || result.warnings.length > 0) {
					showSyncSummaryDialog(result);
				}
			} catch {
				await refreshStatus();
				ctx.app.openSettings();
			}
		},
	};

	const offAction = ctx.registerAction(syncAction);
	const offPlace = ctx.placeAction({ id: "sidebar-sync", actionId: "sync-now", location: "sidebar" });

	const offSettings = ctx.registerSettings((container, signal) => {
		let pollTimeout: ReturnType<typeof setTimeout> | null = null;
		let pollActive = false;
		let pollIntervalSec = 5;
		let renderScope: AbortController | null = null;
		let feedback = "";
		let feedbackKind: "ok" | "err" | "warn" = "ok";
		let lastSeenBackendError: string | null = null;
		let confirmingDisconnect = false;
		let confirmingDisableEnc = false;
		let lastScreenKey = "";

		const drafts = {
			pat: "",
			clientId: "",
			createName: "learnharness-data",
			existingRepo: "",
			initEncPass: "",
			initEncConfirm: "",
			unlockPass: "",
			encPass: "",
			encConfirm: "",
		};
		const openDetails = {
			pat: false,
			adv: false,
			existing: false,
			createAlt: false,
			initEnc: false,
		};

		const stopPoll = () => {
			pollActive = false;
			if (pollTimeout !== null) {
				clearTimeout(pollTimeout);
				pollTimeout = null;
			}
		};

		function setFeedback(text: string, kind: "ok" | "err" | "warn" = "ok") {
			feedback = text;
			feedbackKind = kind;
			render(true);
		}

		function scheduleNextPoll(delaySec: number) {
			if (!pollActive || signal.aborted) return;
			if (pollTimeout !== null) clearTimeout(pollTimeout);
			pollTimeout = setTimeout(() => {
				pollTimeout = null;
				void runDevicePollTick();
			}, Math.max(5, delaySec) * 1000);
		}

		async function runDevicePollTick() {
			if (!pollActive || signal.aborted) return;
			try {
				const res = await ctx.call<{
					status: string;
					interval?: number;
					userLogin?: string;
					discovered?: boolean;
					repo?: { owner: string; repo: string };
					remoteEncrypted?: boolean;
					syncResult?: SyncRunResult;
					syncError?: string;
				}>("device-poll");
				if (!pollActive || signal.aborted) return;
				if (res.status === "authorized") {
					stopPoll();
					await refreshStatus();
					if (res.syncError) {
						setFeedback(res.syncError, "err");
					} else if (res.discovered && res.remoteEncrypted) {
						setFeedback(`Connected as @${res.userLogin ?? "github"} and found ${res.repo?.owner}/${res.repo?.repo}. Enter your passphrase to unlock.`, "ok");
					} else if (res.discovered && res.syncResult) {
						setFeedback(res.syncResult.message, res.syncResult.warnings.length > 0 ? "warn" : "ok");
					} else {
						setFeedback(`Connected as @${res.userLogin ?? "github"}.`, "ok");
					}
					return;
				}
				if (res.status === "expired" || res.status === "denied") {
					stopPoll();
					await refreshStatus();
					setFeedback(`GitHub sign-in ${res.status}. Try again.`, "err");
					return;
				}
				if (typeof res.interval === "number" && res.interval > pollIntervalSec) {
					pollIntervalSec = res.interval;
				}
				scheduleNextPoll(pollIntervalSec);
			} catch {
				pollIntervalSec = Math.min(30, pollIntervalSec + 5);
				scheduleNextPoll(pollIntervalSec);
			}
		}

		function startDevicePolling(intervalSec: number) {
			if (pollActive) return;
			pollActive = true;
			pollIntervalSec = Math.max(5, intervalSec);
			scheduleNextPoll(pollIntervalSec);
		}

		function screenKeyOf(s: PublicSyncStatus | null): string {
			if (!s) return "loading";
			return [
				s.connected ? "1" : "0",
				s.authMethod ?? "",
				s.repo ? `${s.repo.owner}/${s.repo.repo}` : "",
				s.pendingDeviceFlow ? "devflow" : "idle",
				s.encryptionLocked ? "locked" : s.encryptionEnabled ? "enc" : "plain",
				s.encryptionMismatch ? "mismatch" : "",
				s.busy ? "busy" : "",
			].join("|");
		}

		function bindDraft(input: HTMLInputElement, key: keyof typeof drafts, fieldName: string) {
			input.dataset.syncField = fieldName;
			input.value = drafts[key];
			input.addEventListener("input", () => { drafts[key] = input.value; });
		}

		function validateOptionalInitialPassphrase(): { ok: true; passphrase?: string } | { ok: false } {
			const pass = drafts.initEncPass;
			const confirm = drafts.initEncConfirm;
			if (!pass && !confirm) return { ok: true };
			if (pass.length < 8) {
				setFeedback("Choose an encryption passphrase of at least 8 characters (or leave blank to sync without encryption).", "err");
				return { ok: false };
			}
			if (pass !== confirm) {
				setFeedback("Encryption passphrases do not match.", "err");
				return { ok: false };
			}
			return { ok: true, passphrase: pass };
		}

		function renderStatusCard(s: PublicSyncStatus, childSignal: AbortSignal): HTMLElement {
			const card = el("div", "lh-sync-card");
			const header = el("div", "lh-sync-header");
			header.append(el("strong", undefined, s.connected ? `Connected as @${s.userLogin ?? "GitHub"}` : "GitHub Sync"));
			const badgeSlot = el("div");
			header.append(badgeSlot);
			card.append(header);
			ctx.ui.mountBadge(
				badgeSlot,
				{
					text: s.busy
						? "Syncing…"
						: s.encryptionLocked
							? "Locked"
							: s.encryptionMismatch
								? "Action needed"
								: s.remoteAhead
									? "Updates ready"
									: s.connected && s.repo
										? "Ready"
										: "Setup needed",
				},
				{ signal: childSignal },
			);

			if (s.repo) {
				card.append(el("p", "lh-sync-muted", `${s.repo.owner}/${s.repo.repo} · Last synced: ${formatTime(s.lastSyncAt)}`));
			}

			if (s.encryptionMismatch) {
				const mismatchBox = el("div", "lh-sync-banner");
				mismatchBox.append(el("p", "lh-sync-warn", "This repository is unencrypted on GitHub, while this device expects encryption."));
				const acceptSlot = el("div");
				mismatchBox.append(acceptSlot);
				ctx.ui.mountButton(acceptSlot, {
					label: "Accept unencrypted repository",
					variant: "outline",
					disabled: s.busy,
					onClick: async () => {
						try {
							const res = await ctx.call<SyncRunResult>("accept-unencrypted");
							await refreshStatus();
							setFeedback(res.message, "ok");
						} catch (err) {
							setFeedback(err instanceof Error ? err.message : String(err), "err");
						}
					},
				}, { signal: childSignal });
				card.append(mismatchBox);
			}

			const primaryMsg = feedback || s.lastError || "";
			const primaryKind: "ok" | "err" | "warn" = feedback ? feedbackKind : "err";
			if (primaryMsg) {
				card.append(el("p", primaryKind === "err" ? "lh-sync-err" : primaryKind === "warn" ? "lh-sync-warn" : "lh-sync-ok", primaryMsg));
			}
			return card;
		}

		function mountPatForm(parent: HTMLElement, primary: boolean, childSignal: AbortSignal) {
			const help = el("p", "lh-sync-muted");
			help.append("Create a ");
			const patLink = el("a", "lh-sync-link", "Fine-Grained Personal Access Token");
			patLink.href = PAT_CREATE_URL;
			patLink.target = "_blank";
			patLink.rel = "noreferrer";
			help.append(patLink, " scoped to your private sync repository with Contents: Read & Write.");
			const patInput = el("input", "lh-sync-input");
			patInput.type = "password";
			patInput.placeholder = "github_pat_…";
			bindDraft(patInput, "pat", "pat");
			const patBtnSlot = el("div", "lh-sync-row");
			parent.append(help, patInput, patBtnSlot);
			ctx.ui.mountButton(patBtnSlot, {
				label: "Connect with token",
				variant: primary ? "default" : "outline",
				onClick: async () => {
					try {
						const res = await ctx.call<{
							userLogin: string;
							discovered?: boolean;
							repo?: { owner: string; repo: string };
							remoteEncrypted?: boolean;
							syncResult?: SyncRunResult;
							syncError?: string;
						}>("connect-pat", { token: patInput.value });
						drafts.pat = "";
						await refreshStatus();
						if (res.syncError) {
							setFeedback(res.syncError, "err");
						} else if (res.discovered && res.remoteEncrypted) {
							setFeedback(`Connected as @${res.userLogin} and found ${res.repo?.owner}/${res.repo?.repo}. Enter your passphrase to unlock.`, "ok");
						} else if (res.discovered && res.syncResult) {
							setFeedback(res.syncResult.message, res.syncResult.warnings.length > 0 ? "warn" : "ok");
						} else {
							setFeedback(`Connected as @${res.userLogin}.`, "ok");
						}
					} catch (err) {
						setFeedback(err instanceof Error ? err.message : String(err), "err");
					}
				},
			}, { signal: childSignal });
		}

		function renderAuthCard(s: PublicSyncStatus, childSignal: AbortSignal): HTMLElement {
			const authCard = el("div", "lh-sync-card");
			authCard.append(
				el("h4", "lh-sync-h4", "Connect GitHub"),
				el(
					"div",
					"lh-sync-scope-note",
					"Synced: chats, knowledge graph, flashcards, prompts, and themes.\nStays only on this device: API keys, model choices, and local folders.",
				),
			);

			if (s.pendingDeviceFlow) {
				const code = s.pendingDeviceFlow.userCode;
				const uri = isSafeExternalUri(s.pendingDeviceFlow.verificationUri)
					? s.pendingDeviceFlow.verificationUri
					: "https://github.com/login/device";
				authCard.append(
					el("p", "lh-sync-muted", "Enter this code on GitHub to finish connecting:"),
					el("div", "lh-sync-code", code),
				);
				const flowRow = el("div", "lh-sync-row");
				const copyOpenSlot = el("div");
				const cancelSlot = el("div");
				flowRow.append(copyOpenSlot, cancelSlot);
				authCard.append(flowRow);
				ctx.ui.mountButton(copyOpenSlot, {
					label: "Copy code & open GitHub",
					variant: "default",
					onClick: () => {
						void navigator.clipboard?.writeText(code).catch(() => {});
						window.open(uri, "_blank", "noopener,noreferrer");
						setFeedback(`Copied ${code}. Approve access in your browser—LearnHarness will finish automatically.`, "ok");
					},
				}, { signal: childSignal });
				ctx.ui.mountButton(cancelSlot, {
					label: "Cancel",
					variant: "outline",
					onClick: async () => {
						stopPoll();
						await ctx.call("device-cancel").catch(() => {});
						await refreshStatus();
						setFeedback("Sign-in cancelled.", "ok");
					},
				}, { signal: childSignal });
				return authCard;
			}

			if (s.clientId) {
				const devBtnSlot = el("div", "lh-sync-row");
				authCard.append(devBtnSlot);
				ctx.ui.mountButton(devBtnSlot, {
					label: "Sign in with GitHub",
					variant: "default",
					onClick: async () => {
						try {
							const started = await ctx.call<{ userCode: string; verificationUri: string; interval: number }>("device-start");
							await refreshStatus();
							startDevicePolling(started.interval);
							setFeedback("", "ok");
						} catch (err) {
							setFeedback(err instanceof Error ? err.message : String(err), "err");
						}
					},
				}, { signal: childSignal });

				const patDetails = el("details", "lh-sync-details");
				patDetails.open = openDetails.pat;
				patDetails.addEventListener("toggle", () => { openDetails.pat = patDetails.open; });
				patDetails.append(el("summary", "lh-sync-summary", "Or use a Personal Access Token"));
				const patBody = el("div", "lh-sync-details-body");
				mountPatForm(patBody, false, childSignal);
				patDetails.append(patBody);
				authCard.append(patDetails);
			} else {
				mountPatForm(authCard, true, childSignal);

				const advDetails = el("details", "lh-sync-details");
				advDetails.open = openDetails.adv;
				advDetails.addEventListener("toggle", () => { openDetails.adv = advDetails.open; });
				advDetails.append(el("summary", "lh-sync-summary", "Advanced: sign in with a custom GitHub App"));
				const advBody = el("div", "lh-sync-details-body");
				const clientIdInput = el("input", "lh-sync-input");
				clientIdInput.type = "text";
				clientIdInput.placeholder = "GitHub App Client ID";
				bindDraft(clientIdInput, "clientId", "clientId");
				const advBtnSlot = el("div", "lh-sync-row");
				advBody.append(clientIdInput, advBtnSlot);
				ctx.ui.mountButton(advBtnSlot, {
					label: "Sign in with GitHub code",
					variant: "outline",
					onClick: async () => {
						try {
							const started = await ctx.call<{ userCode: string; verificationUri: string; interval: number }>("device-start", { clientId: clientIdInput.value });
							await refreshStatus();
							startDevicePolling(started.interval);
							setFeedback("", "ok");
						} catch (err) {
							setFeedback(err instanceof Error ? err.message : String(err), "err");
						}
					},
				}, { signal: childSignal });
				advDetails.append(advBody);
				authCard.append(advDetails);
			}
			return authCard;
		}

		function mountInitialEncryptionSection(parent: HTMLElement) {
			const encDetails = el("details", "lh-sync-details");
			encDetails.open = openDetails.initEnc;
			encDetails.addEventListener("toggle", () => { openDetails.initEnc = encDetails.open; });
			encDetails.append(el("summary", "lh-sync-summary", "Encrypt before first upload (optional)"));
			const encBody = el("div", "lh-sync-details-body");
			encBody.append(
				el("p", "lh-sync-muted", `Set a passphrase now so plaintext never touches GitHub history. ${ENC_HONEST_NOTE}`),
			);
			const initPass = el("input", "lh-sync-input");
			initPass.type = "password";
			initPass.placeholder = "Passphrase (at least 8 characters)";
			bindDraft(initPass, "initEncPass", "initEncPass");
			const initConfirm = el("input", "lh-sync-input");
			initConfirm.type = "password";
			initConfirm.placeholder = "Confirm passphrase";
			bindDraft(initConfirm, "initEncConfirm", "initEncConfirm");
			encBody.append(initPass, initConfirm);
			encDetails.append(encBody);
			parent.append(encDetails);
		}

		function renderRepoCard(s: PublicSyncStatus, childSignal: AbortSignal): HTMLElement {
			const repoCard = el("div", "lh-sync-card");
			const isPat = s.authMethod === "pat";

			const mountCreateForm = (target: HTMLElement, primary: boolean) => {
				if (primary) {
					target.append(el("p", "lh-sync-muted", "LearnHarness will create a private repository on your GitHub account and upload your current study data."));
				}
				const createName = el("input", "lh-sync-input");
				createName.placeholder = "Private repository name";
				bindDraft(createName, "createName", "createName");
				target.append(createName);
				if (primary) mountInitialEncryptionSection(target);
				const createSlot = el("div", "lh-sync-row");
				target.append(createSlot);
				ctx.ui.mountButton(createSlot, {
					label: "Create private repo & start syncing",
					variant: primary ? "default" : "outline",
					disabled: s.busy,
					onClick: async () => {
						const enc = validateOptionalInitialPassphrase();
						if (!enc.ok) return;
						try {
							const res = await ctx.call<{ repo: { owner: string; repo: string }; syncResult?: SyncRunResult }>("create-repo", {
								name: createName.value,
								...(enc.passphrase ? { passphrase: enc.passphrase } : {}),
							});
							drafts.initEncPass = "";
							drafts.initEncConfirm = "";
							await refreshStatus();
							setFeedback(res.syncResult?.message ?? `Synced to ${res.repo.owner}/${res.repo.repo}.`, "ok");
						} catch (err) {
							setFeedback(err instanceof Error ? err.message : String(err), "err");
						}
					},
				}, { signal: childSignal });
			};

			const mountLinkForm = (target: HTMLElement, primary: boolean) => {
				if (primary) {
					target.append(el("p", "lh-sync-muted", "Enter the private GitHub repository your token can access (empty or already used by LearnHarness)."));
				}
				const existingInput = el("input", "lh-sync-input");
				existingInput.placeholder = `${s.userLogin ?? "owner"}/learnharness-data`;
				bindDraft(existingInput, "existingRepo", "existingRepo");
				target.append(existingInput);
				if (primary) mountInitialEncryptionSection(target);
				const linkSlot = el("div", "lh-sync-row");
				target.append(linkSlot);
				ctx.ui.mountButton(linkSlot, {
					label: "Link & sync",
					variant: primary ? "default" : "outline",
					disabled: s.busy,
					onClick: async () => {
						const enc = validateOptionalInitialPassphrase();
						if (!enc.ok) return;
						try {
							const res = await ctx.call<{ repo: { owner: string; repo: string }; remoteEncrypted: boolean; syncResult?: SyncRunResult }>("link-repo", {
								fullName: existingInput.value,
								...(enc.passphrase ? { passphrase: enc.passphrase } : {}),
							});
							drafts.existingRepo = "";
							drafts.initEncPass = "";
							drafts.initEncConfirm = "";
							await refreshStatus();
							setFeedback(
								res.remoteEncrypted && !res.syncResult
									? `Linked ${res.repo.owner}/${res.repo.repo}. Enter your passphrase below to unlock.`
									: res.syncResult?.message ?? `Synced with ${res.repo.owner}/${res.repo.repo}.`,
								res.syncResult?.warnings.length ? "warn" : "ok",
							);
						} catch (err) {
							setFeedback(err instanceof Error ? err.message : String(err), "err");
						}
					},
				}, { signal: childSignal });
			};

			repoCard.append(el("h4", "lh-sync-h4", "Start syncing"));
			if (isPat) {
				// Single-repo Fine-Grained PATs cannot call POST /user/repos; lead with Link existing repo.
				mountLinkForm(repoCard, true);
				const createDetails = el("details", "lh-sync-details");
				createDetails.open = openDetails.createAlt;
				createDetails.addEventListener("toggle", () => { openDetails.createAlt = createDetails.open; });
				createDetails.append(el("summary", "lh-sync-summary", "Create a new private repository instead"));
				const createBody = el("div", "lh-sync-details-body");
				mountCreateForm(createBody, false);
				createDetails.append(createBody);
				repoCard.append(createDetails);
			} else {
				mountCreateForm(repoCard, true);
				const existingDetails = el("details", "lh-sync-details");
				existingDetails.open = openDetails.existing;
				existingDetails.addEventListener("toggle", () => { openDetails.existing = existingDetails.open; });
				existingDetails.append(el("summary", "lh-sync-summary", "Use an existing repository instead"));
				const existingBody = el("div", "lh-sync-details-body");
				mountLinkForm(existingBody, false);
				existingDetails.append(existingBody);
				repoCard.append(existingDetails);
			}
			return repoCard;
		}

		function renderConnectedCards(s: PublicSyncStatus, root: HTMLElement, childSignal: AbortSignal) {
			if (s.encryptionLocked) {
				const unlockCard = el("div", "lh-sync-card");
				unlockCard.append(
					el("h4", "lh-sync-h4", "Unlock encrypted repository"),
					el("p", "lh-sync-muted", "Enter your sync passphrase to decrypt and sync this device."),
				);
				const unlockInput = el("input", "lh-sync-input");
				unlockInput.type = "password";
				unlockInput.placeholder = "Enter repository passphrase";
				bindDraft(unlockInput, "unlockPass", "unlockPass");
				const unlockRow = el("div", "lh-sync-row");
				const unlockSlot = el("div");
				unlockRow.append(unlockSlot);
				unlockCard.append(unlockInput, unlockRow);
				ctx.ui.mountButton(unlockSlot, {
					label: "Unlock & sync",
					variant: "default",
					disabled: s.busy,
					onClick: async () => {
						try {
							const res = await ctx.call<{ unlocked?: boolean; syncResult?: SyncRunResult }>("set-encryption", { enabled: true, passphrase: unlockInput.value });
							drafts.unlockPass = "";
							await refreshStatus();
							setFeedback(res.syncResult?.message ?? "Repository unlocked and synced.", res.syncResult?.warnings.length ? "warn" : "ok");
						} catch (err) {
							await refreshStatus();
							setFeedback(err instanceof Error ? err.message : String(err), "err");
						}
					},
				}, { signal: childSignal });
				root.append(unlockCard);
			}

			const actionsCard = el("div", "lh-sync-card");
			const btnRow = el("div", "lh-sync-row");
			const syncSlot = el("div");
			btnRow.append(syncSlot);
			ctx.ui.mountButton(syncSlot, {
				label: s.busy ? "Syncing…" : "Sync now",
				variant: "default",
				disabled: s.busy || s.encryptionLocked || s.encryptionMismatch,
				onClick: async () => {
					try {
						const res = await ctx.call<SyncRunResult>("sync");
						await refreshStatus();
						setFeedback(res.message, res.warnings.length > 0 ? "warn" : "ok");
					} catch (err) {
						await refreshStatus();
						setFeedback(err instanceof Error ? err.message : String(err), "err");
					}
				},
			}, { signal: childSignal });

			if (s.busy) {
				const cancelBusySlot = el("div");
				btnRow.append(cancelBusySlot);
				ctx.ui.mountButton(cancelBusySlot, {
					label: "Cancel",
					variant: "outline",
					onClick: async () => {
						await ctx.call("cancel-sync").catch(() => {});
					},
				}, { signal: childSignal });
			}
			actionsCard.append(btnRow);

			const rowsSlot = el("div", "lh-sync-rows");
			actionsCard.append(rowsSlot);
			ctx.ui.mountSettingsRows(rowsSlot, {
				rows: [
					{
						key: "autoSync",
						type: "toggle",
						label: "Automatic sync",
						description: s.hostHooksAvailable
							? "Sync automatically in the background on launch, when idle, and on quit."
							: "Check for updates in the background automatically.",
						value: s.autoSync,
						onChange: async (enabled) => {
							try {
								await ctx.call("set-settings", { autoSync: enabled });
								await refreshStatus();
							} catch (err) {
								setFeedback(err instanceof Error ? err.message : String(err), "err");
							}
						},
					},
					{
						key: "deviceName",
						type: "text",
						label: "Device name",
						description: "Used to label copies if two devices answer the same lesson at once.",
						value: s.deviceName,
						onChange: async (name) => {
							try {
								await ctx.call("set-settings", { deviceName: name });
								await refreshStatus();
							} catch (err) {
								setFeedback(err instanceof Error ? err.message : String(err), "err");
							}
						},
					},
				],
			}, { signal: childSignal });
			root.append(actionsCard);

			if (s.lastResolutions.length > 0 || s.lastWarnings.length > 0) {
				const logCard = el("div", "lh-sync-card");
				const logHead = el("div", "lh-sync-header");
				logHead.append(el("h4", "lh-sync-h4", "Sync notes"));
				const clearBtn = el("button", "lh-sync-inline-link", "Dismiss");
				clearBtn.type = "button";
				clearBtn.addEventListener("click", async () => {
					await ctx.call("clear-notes").catch(() => {});
					await refreshStatus();
					setFeedback("", "ok");
				});
				logHead.append(clearBtn);
				logCard.append(logHead);

				const list = el("ul", "lh-sync-list");
				for (const r of s.lastResolutions) {
					const item = el("li");
					item.append(el("strong", undefined, `${r.label ?? r.path}: `), document.createTextNode(r.detail));
					if (r.chatId) {
						const openBtn = el("button", "lh-sync-inline-link", "Open copy");
						openBtn.type = "button";
						openBtn.addEventListener("click", () => ctx.app.openSession(r.chatId!));
						item.append(" ", openBtn);
					}
					list.append(item);
				}
				for (const w of s.lastWarnings) list.append(el("li", "lh-sync-warn", w));
				logCard.append(list);
				root.append(logCard);
			}

			if (!s.encryptionLocked) {
				const encCard = el("div", "lh-sync-card");
				encCard.append(
					el("h4", "lh-sync-h4", "End-to-end encryption"),
					el(
						"p",
						"lh-sync-muted",
						s.encryptionEnabled
							? `Active (AES-256-GCM). ${ENC_HONEST_NOTE}`
							: `${ENC_HONEST_NOTE} Save your passphrase safely—if forgotten, your GitHub backup cannot be decrypted.`,
					),
				);
				if (!s.encryptionEnabled) {
					const passInput = el("input", "lh-sync-input");
					passInput.type = "password";
					passInput.placeholder = "Passphrase (at least 8 characters)";
					bindDraft(passInput, "encPass", "encPass");
					const confirmInput = el("input", "lh-sync-input");
					confirmInput.type = "password";
					confirmInput.placeholder = "Confirm passphrase";
					bindDraft(confirmInput, "encConfirm", "encConfirm");
					const encRow = el("div", "lh-sync-row");
					const enableSlot = el("div");
					encRow.append(enableSlot);
					encCard.append(passInput, confirmInput, encRow);
					ctx.ui.mountButton(enableSlot, {
						label: "Enable encryption",
						variant: "outline",
						disabled: s.busy,
						onClick: async () => {
							if (passInput.value.length < 8) {
								setFeedback("Choose an encryption passphrase of at least 8 characters.", "err");
								return;
							}
							if (passInput.value !== confirmInput.value) {
								setFeedback("Passphrases do not match.", "err");
								return;
							}
							try {
								await ctx.call("set-encryption", { enabled: true, passphrase: passInput.value });
								drafts.encPass = "";
								drafts.encConfirm = "";
								await refreshStatus();
								setFeedback("Encryption enabled. Your synced backup is now encrypted.", "ok");
							} catch (err) {
								setFeedback(err instanceof Error ? err.message : String(err), "err");
							}
						},
					}, { signal: childSignal });
				} else {
					const encRow = el("div", "lh-sync-row");
					if (!confirmingDisableEnc) {
						const disableSlot = el("div");
						encRow.append(disableSlot);
						ctx.ui.mountButton(disableSlot, {
							label: "Disable encryption",
							variant: "outline",
							disabled: s.busy,
							onClick: () => {
								confirmingDisableEnc = true;
								render(true);
							},
						}, { signal: childSignal });
					} else {
						const confirmSlot = el("div");
						const cancelSlot = el("div");
						encRow.append(confirmSlot, cancelSlot);
						ctx.ui.mountButton(confirmSlot, {
							label: "Confirm: switch to unencrypted",
							variant: "destructive",
							disabled: s.busy,
							onClick: async () => {
								confirmingDisableEnc = false;
								try {
									await ctx.call("set-encryption", { enabled: false });
									await refreshStatus();
									setFeedback("Encryption disabled. Your backup is now stored unencrypted.", "warn");
								} catch (err) {
									setFeedback(err instanceof Error ? err.message : String(err), "err");
								}
							},
						}, { signal: childSignal });
						ctx.ui.mountButton(cancelSlot, {
							label: "Cancel",
							variant: "outline",
							onClick: () => {
								confirmingDisableEnc = false;
								render(true);
							},
						}, { signal: childSignal });
					}
					encCard.append(encRow);
				}
				root.append(encCard);
			}

			const footerCard = el("div", "lh-sync-card lh-sync-footer");
			footerCard.append(
				el("p", "lh-sync-muted", `Connected to ${s.repo!.owner}/${s.repo!.repo} as @${s.userLogin ?? "GitHub"}. Disconnecting only unlinks this device; your local learning data stays untouched.`),
			);
			const footerRow = el("div", "lh-sync-row");
			if (!confirmingDisconnect) {
				const discSlot = el("div");
				footerRow.append(discSlot);
				ctx.ui.mountButton(discSlot, {
					label: "Disconnect GitHub",
					variant: "outline",
					disabled: s.busy,
					onClick: () => {
						confirmingDisconnect = true;
						render(true);
					},
				}, { signal: childSignal });
			} else {
				const confirmSlot = el("div");
				const cancelSlot = el("div");
				footerRow.append(confirmSlot, cancelSlot);
				ctx.ui.mountButton(confirmSlot, {
					label: "Confirm disconnect",
					variant: "destructive",
					disabled: s.busy,
					onClick: async () => {
						confirmingDisconnect = false;
						try {
							await ctx.call("disconnect");
							await refreshStatus();
							setFeedback("Disconnected from GitHub. Your local learning data was not touched.", "ok");
						} catch (err) {
							setFeedback(err instanceof Error ? err.message : String(err), "err");
						}
					},
				}, { signal: childSignal });
				ctx.ui.mountButton(cancelSlot, {
					label: "Cancel",
					variant: "outline",
					onClick: () => {
						confirmingDisconnect = false;
						render(true);
					},
				}, { signal: childSignal });
			}
			footerCard.append(footerRow);
			root.append(footerCard);
		}

		function render(force = false) {
			if (signal.aborted) return;
			const s = status;

			if (s && s.lastError && s.lastError !== lastSeenBackendError) {
				lastSeenBackendError = s.lastError;
				if (feedbackKind !== "err") feedback = "";
			} else if (s && !s.lastError) {
				lastSeenBackendError = null;
			}

			if (s?.pendingDeviceFlow && !pollActive) {
				startDevicePolling(s.pendingDeviceFlow.interval);
			} else if (!s?.pendingDeviceFlow && pollActive) {
				stopPoll();
			}

			const nextScreenKey = screenKeyOf(s);
			const activeEl = document.activeElement;
			const typingInside =
				!force &&
				activeEl instanceof HTMLInputElement &&
				container.contains(activeEl) &&
				nextScreenKey === lastScreenKey;
			if (typingInside) return;
			lastScreenKey = nextScreenKey;

			const prevFocusedField = activeEl instanceof HTMLInputElement && container.contains(activeEl)
				? activeEl.dataset.syncField
				: undefined;
			const prevSelStart = activeEl instanceof HTMLInputElement ? activeEl.selectionStart : null;
			const prevSelEnd = activeEl instanceof HTMLInputElement ? activeEl.selectionEnd : null;

			renderScope?.abort();
			renderScope = new AbortController();
			const childSignal = AbortSignal.any([signal, renderScope.signal]);

			container.innerHTML = "";
			const root = el("div", "lh-sync-settings");

			if (!s) {
				root.append(el("p", "lh-sync-muted", "Loading GitHub Sync…"));
				container.append(root);
				return;
			}

			root.append(renderStatusCard(s, childSignal));
			if (!s.connected) root.append(renderAuthCard(s, childSignal));
			else if (!s.repo) root.append(renderRepoCard(s, childSignal));
			else renderConnectedCards(s, root, childSignal);

			container.append(root);

			if (prevFocusedField) {
				const restored = container.querySelector<HTMLInputElement>(`input[data-sync-field="${prevFocusedField}"]`);
				if (restored) {
					restored.focus();
					if (prevSelStart !== null && prevSelEnd !== null) {
						try { restored.setSelectionRange(prevSelStart, prevSelEnd); } catch { /* unsupported */ }
					}
				}
			}
		}

		const onStateUpdate = () => render(false);
		listeners.add(onStateUpdate);
		render(true);
		void refreshStatus();
		signal.addEventListener("abort", () => {
			stopPoll();
			renderScope?.abort();
			listeners.delete(onStateUpdate);
		}, { once: true });
		return () => {
			stopPoll();
			renderScope?.abort();
			listeners.delete(onStateUpdate);
		};
	});

	void refreshStatus();

	return () => {
		offNote();
		offResync();
		offInterceptor();
		offPlace();
		offAction();
		offSettings();
		listeners.clear();
	};
}
