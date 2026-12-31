import { callback } from "@/lib/core/broker";
import { broker } from "@/lib/env";

/* A provider's only OAuth redirect URL, e.g. https://broker.example.com/square/callback. Unknown provider: 404. */
export const dynamic = "force-dynamic";
type Ctx = { params: Promise<{ provider: string }> };
export const GET = async (req: Request, { params }: Ctx) => callback(req, broker(), (await params).provider);
