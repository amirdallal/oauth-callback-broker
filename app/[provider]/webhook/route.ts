import { webhook } from "@/lib/core/broker";
import { broker } from "@/lib/env";

/* A provider's only webhook URL, e.g. https://broker.example.com/square/webhook. Unknown provider: 404. */
export const dynamic = "force-dynamic";
type Ctx = { params: Promise<{ provider: string }> };
export const POST = async (req: Request, { params }: Ctx) => webhook(req, broker(), (await params).provider);
