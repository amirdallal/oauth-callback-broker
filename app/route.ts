/* The bare host says what it is and nothing else. */
export const GET = () => new Response("OAuth callback broker\n", { headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" } });
