import { account } from "@/lib/core/broker";
import { broker } from "@/lib/env";

/* A site registers (POST) or removes (DELETE) the provider account it is connected to, e.g. /sites/square/account. */
export const dynamic = "force-dynamic";
type Ctx = { params: Promise<{ provider: string }> };
export const POST = async (req: Request, { params }: Ctx) => account(req, broker(), (await params).provider);
export const DELETE = async (req: Request, { params }: Ctx) => account(req, broker(), (await params).provider);
