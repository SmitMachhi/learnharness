/**
 * Slow app work that writes learning data and spans awaits (notes import,
 * side chats, chat deletion, custom-provider setup, compaction start). While
 * any runs, the host counts as busy, so a storage sync cannot take the write
 * hold and then have this work write over its pull.
 *
 * Work refuses to start while a hold is active; callers answer 503 like the
 * proxy does. Start and the hold check happen in one synchronous step, so no
 * hold can be granted in between.
 *
 * No imports on purpose: host-hold.ts reads this registry for its busy check,
 * and the modules that start work must not import host-hold.ts (cycle).
 * Both share state through globalThis like the other busy registries.
 */

interface HostWorkGlobal {
	__lhHostWork?: Map<symbol, string>;
	__lhHostHold?: { snapshot(): { active: boolean; reason?: string } };
}

const g = globalThis as typeof globalThis & HostWorkGlobal;

function registry(): Map<symbol, string> {
	return (g.__lhHostWork ??= new Map());
}

/** Begin slow work. Returns its end function (safe to call twice), or null while a hold is active. */
export function beginHostWork(reason: string): (() => void) | null {
	if (g.__lhHostHold?.snapshot().active) return null;
	const token = Symbol(reason);
	registry().set(token, reason);
	return () => { registry().delete(token); };
}

/** True while a storage sync holds writes. For work that should simply not start then. */
export function hostHoldActive(): boolean {
	return g.__lhHostHold?.snapshot().active === true;
}

export function hasHostWork(): boolean {
	return registry().size > 0;
}

/** The 503 message for work refused because a hold is active. */
export function hostWorkRefusal(): string {
	const reason = g.__lhHostHold?.snapshot().reason;
	return `${reason ?? "LearnHarness is syncing"}. Try again in a moment.`;
}
