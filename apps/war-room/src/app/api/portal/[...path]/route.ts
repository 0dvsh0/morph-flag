import type { NextRequest } from "next/server";
import { forwardToDefenseCore } from "../../../../lib/defense-proxy";

export const dynamic = "force-dynamic";

export async function GET(
  request: NextRequest,
  context: { params: Promise<{ path: string[] }> },
) {
  const { path } = await context.params;
  return forwardToDefenseCore(request, path);
}

export async function POST(
  request: NextRequest,
  context: { params: Promise<{ path: string[] }> },
) {
  const { path } = await context.params;
  return forwardToDefenseCore(request, path);
}
