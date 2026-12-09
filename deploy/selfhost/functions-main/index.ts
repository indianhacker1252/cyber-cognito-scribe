// Edge-runtime router: /functions/v1/<name> -> /home/deno/functions/<name>
Deno.serve(async (req: Request) => {
  const name = new URL(req.url).pathname.split("/").filter(Boolean)[0];
  if (!name || name === "main" || name.startsWith("_")) {
    return new Response(JSON.stringify({ error: "missing function name" }), { status: 400, headers: { "Content-Type": "application/json" } });
  }
  try {
    const worker = await EdgeRuntime.userWorkers.create({
      servicePath: `/home/deno/functions/${name}`,
      memoryLimitMb: 150,
      workerTimeoutMs: 5 * 60 * 1000,
      noModuleCache: false,
      envVars: Object.entries(Deno.env.toObject()),
    });
    return await worker.fetch(req);
  } catch (e) {
    return new Response(JSON.stringify({ error: String(e) }), { status: 200, headers: { "Content-Type": "application/json" } });
  }
});
