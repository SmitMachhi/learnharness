"use client";

/**
 * Slim status banner shown while a plugin holds an exclusive host write-hold
 * (for example, while syncing learning data). Subscribes to "hold-changed"
 * over the shared SSE channel and fetches /api/hold on mount and reconnect.
 */

import { useCallback, useEffect, useRef, useState } from "react";
import { useServerEvent, useServerResync } from "@/components/server-events";

interface HoldViewState {
	active: boolean;
	reason?: string;
}

export default function HoldBanner() {
	const [hold, setHold] = useState<HoldViewState>({ active: false });
	const [cancelling, setCancelling] = useState(false);
	// Monotonic generation counter prevents stale GET /api/hold responses from overwriting newer SSE events.
	const eventGenRef = useRef(0);

	const refresh = useCallback(async () => {
		const gen = eventGenRef.current;
		try {
			const res = await fetch("/api/hold", { cache: "no-store" });
			if (!res.ok || gen !== eventGenRef.current) return;
			const data = (await res.json()) as HoldViewState;
			if (gen !== eventGenRef.current) return;
			setHold(data.active ? { active: true, reason: data.reason } : { active: false });
			if (!data.active) setCancelling(false);
		} catch {
			// Ignore transient fetch errors while reconnecting.
		}
	}, []);

	useEffect(() => {
		void refresh();
	}, [refresh]);

	useServerResync(() => {
		void refresh();
	});

	useServerEvent("hold-changed", (payload) => {
		eventGenRef.current += 1;
		setHold(payload.active ? { active: true, reason: payload.reason } : { active: false });
		if (!payload.active) setCancelling(false);
	});

	if (!hold.active) return null;

	const cancel = async () => {
		if (cancelling) return;
		setCancelling(true);
		try {
			const res = await fetch("/api/hold", { method: "DELETE" });
			if (!res.ok) {
				setCancelling(false);
				return;
			}
			const data = (await res.json().catch(() => ({}))) as { cancelled?: boolean };
			if (data.cancelled === false) {
				// Hold already released before DELETE arrived; reconcile immediately instead of wedging.
				setCancelling(false);
				void refresh();
			}
		} catch {
			setCancelling(false);
		}
	};

	return (
		<div
			data-testid="hold-banner"
			role="status"
			aria-live="polite"
			className="fixed top-3 left-1/2 z-[200] flex -translate-x-1/2 items-center gap-3 rounded-lg border border-border bg-popover px-4 py-2 text-sm shadow-lg"
		>
			<span className="font-medium">{hold.reason ?? "Working"}…</span>
			<button
				type="button"
				disabled={cancelling}
				onClick={() => void cancel()}
				className="rounded-md bg-accent px-2.5 py-1 text-xs font-medium transition-colors hover:bg-accent/80 disabled:opacity-50"
			>
				{cancelling ? "Cancelling…" : "Cancel"}
			</button>
		</div>
	);
}
