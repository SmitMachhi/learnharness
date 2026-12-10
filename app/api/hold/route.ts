import { NextResponse } from "next/server";
import { cancelActiveHostHold, getActiveHostHold } from "@/src/server";

export function GET() {
	const hold = getActiveHostHold();
	return NextResponse.json(
		hold.active ? { active: true, reason: hold.reason } : { active: false },
		{ headers: { "Cache-Control": "no-store" } },
	);
}

export function DELETE() {
	return NextResponse.json(
		{ cancelled: cancelActiveHostHold() },
		{ headers: { "Cache-Control": "no-store" } },
	);
}
