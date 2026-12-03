import { useState } from "react";
import { supabase } from "@/integrations/supabase/client";
import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { toast } from "sonner";
import { Rocket } from "lucide-react";
import { useQuery } from "@tanstack/react-query";

// Kicks off an Option-B agent session (VPS runtime picks it up within ~3s)
export function AgentSessionStarter({ targetId }: { targetId: string }) {
  const [provider, setProvider] = useState<"lovable" | "openai" | "gemini">("lovable");
  const [busy, setBusy] = useState(false);
  const sessions = useQuery({
    queryKey: ["agent-sessions", targetId],
    queryFn: async () => {
      const { data, error } = await supabase.from("agent_sessions")
        .select("id,status,error_message,runtime_stopped_at,completed_at")
        .eq("target_id", targetId).order("created_at", { ascending: false }).limit(1).maybeSingle();
      if (error) throw error;
      return data;
    },
    refetchInterval: 2000,
  });
  const latest = sessions.data;
  const stopping = latest?.status === "aborted" && !latest.runtime_stopped_at && !!latest.completed_at && Date.now() - new Date(latest.completed_at).getTime() < 120000;
  const active = latest?.status === "queued" || latest?.status === "running" || stopping;

  const modelFor = {
    lovable: "google/gemini-3.8-flash",
    openai: "gpt-4.1-mini",
    gemini: "gemini-2.0-flash-exp",
  }[provider];

  async function start() {
    setBusy(true);
    try {
      const { data, error } = await supabase.functions.invoke("agent-start", {
        body: { target_id: targetId, provider, model: modelFor, budget_credits: 300, budget_seconds: 3600 },
      });
      if (error) throw error;
      if ((data as any)?.error) throw new Error((data as any).error);
      toast.success("Agent session queued", { description: `session ${(data as any).session.id.slice(0, 8)} — VPS runtime will pick it up.` });
      await sessions.refetch();
    } catch (e: any) {
      toast.error("Failed to start agent", { description: e?.message ?? String(e) });
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex items-center gap-2 flex-wrap">
      <Select value={provider} onValueChange={(v) => setProvider(v as any)}>
        <SelectTrigger className="w-40 h-9"><SelectValue /></SelectTrigger>
        <SelectContent>
          <SelectItem value="lovable">Lovable AI (Gemini)</SelectItem>
          <SelectItem value="openai">OpenAI (VPS key)</SelectItem>
          <SelectItem value="gemini">Gemini (VPS key)</SelectItem>
        </SelectContent>
      </Select>
      <Button onClick={start} disabled={busy || active} size="sm" className="gap-2">
        <Rocket className="w-4 h-4" />
        {busy ? "Starting…" : stopping ? "Stopping…" : active ? "Agent Active" : "Start Agent Scan"}
      </Button>
      {latest?.status === "failed" && <p className="text-xs text-destructive break-words max-w-full">{latest.error_message || "Agent scan failed"}</p>}
    </div>
  );
}
