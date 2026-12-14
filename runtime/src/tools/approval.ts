import { createHash } from "node:crypto";
import { db } from "../db.js";

// Only a human-reviewed, unexpired exact request can unlock an active proof.
// The runtime gateway permits reads/inserts here, never approval updates.
export async function requireToolApproval(targetId: string, operation: string, request: unknown) {
  const digest = createHash("sha256").update(JSON.stringify({ operation, request })).digest("hex");
  const { data, error } = await db.from("pending_approvals").select("id,status,evidence,reviewed_at")
    .eq("target_id", targetId).eq("finding_type", "runtime_active_proof").order("created_at", { ascending: false }).limit(100);
  if (error) throw new Error(`approval lookup failed: ${error.message}`);
  const matching = (data ?? []).filter((row: any) => row.evidence?.request_digest === digest);
  const approved = matching.find((row: any) => row.status === "approved" &&
    Date.now() - Date.parse(row.reviewed_at) >= 0 && Date.now() - Date.parse(row.reviewed_at) < 30 * 60 * 1000);
  if (approved) return null;
  const pending = matching.find((row: any) => row.status === "pending" || row.status === "rejected");
  if (pending) return { ok: false, approval_required: true, approval_id: pending.id };
  const result = await db.from("pending_approvals").insert({
    target_id: targetId, finding_type: "runtime_active_proof", severity: "high",
    title: `Review active proof: ${operation}`, status: "pending",
    description: "Review this exact non-destructive proof request before execution. Approval expires after 30 minutes.",
    evidence: { operation, request_digest: digest, request },
  }).select("id").maybeSingle();
  if (result.error) throw new Error(`approval queue failed: ${result.error.message}`);
  return { ok: false, approval_required: true, approval_id: result.data?.id };
}
