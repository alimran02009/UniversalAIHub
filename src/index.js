export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/api/health") {
      if (request.method !== "GET") {
        return Response.json(
          { ok: false, error: "Method not allowed" },
          { status: 405, headers: { Allow: "GET" } }
        );
      }

      try {
        await env.DB.prepare("SELECT 1 AS ok").first();

        return Response.json({
          ok: true,
          service: "UniversalAIHub API",
          database: "connected"
        });
      } catch {
        return Response.json(
          {
            ok: false,
            service: "UniversalAIHub API",
            database: "unavailable"
          },
          { status: 503 }
        );
      }
    }

    if (url.pathname.startsWith("/api/")) {
      return Response.json(
        { ok: false, error: "API route not found" },
        { status: 404 }
      );
    }

    return env.ASSETS.fetch(request);
  }
};
