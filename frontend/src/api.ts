import { GraphData, InvestigationSummary } from "./types";

export const API_BASE = import.meta.env.VITE_API_URL || "http://localhost:8000";

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: {
      ...(init?.body instanceof FormData ? {} : { "Content-Type": "application/json" }),
      ...(init?.headers || {}),
    },
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(text || `HTTP ${res.status}`);
  }
  return res.json();
}

export const api = {
  listInvestigations: () => req<{ investigations: InvestigationSummary[] }>("/investigations"),
  createInvestigation: (payload: Record<string, unknown>) =>
    req<{ id: string }>("/investigations", { method: "POST", body: JSON.stringify(payload) }),
  uploadArtifact: (invId: string, file: File) => {
    const fd = new FormData();
    fd.append("file", file);
    return req<{ id: string; sha256: string }>(`/investigations/${invId}/artifacts`, { method: "POST", body: fd });
  },
  getGraph: (invId: string) => req<GraphData>(`/investigations/${invId}/graph`),
  start: (invId: string) => req(`/investigations/${invId}/start`, { method: "POST" }),
  pause: (invId: string) => req(`/investigations/${invId}/pause`, { method: "POST" }),
  resume: (invId: string) => req(`/investigations/${invId}/resume`, { method: "POST" }),
  stop: (invId: string) => req(`/investigations/${invId}/stop`, { method: "POST" }),
  comment: (nodeId: string, body: string) =>
    req(`/nodes/${nodeId}/comments`, { method: "POST", body: JSON.stringify({ body }) }),
  prune: (nodeId: string, reason: string) =>
    req(`/nodes/${nodeId}/prune`, { method: "POST", body: JSON.stringify({ reason }) }),
  fork: (nodeId: string, hint: string) =>
    req(`/nodes/${nodeId}/fork`, { method: "POST", body: JSON.stringify({ hint }) }),
  rewind: (nodeId: string) => req(`/nodes/${nodeId}/rewind`, { method: "POST" }),
  approveNode: (nodeId: string) => req(`/nodes/${nodeId}/approve`, { method: "POST" }),
  whyNode: (nodeId: string) => req<{ reasoning: string; parent_evidence: Array<{ id: string; title: string; type: string }> }>(`/nodes/${nodeId}/why`),
  answerCheckpoint: (cpId: string, answer: string, action: string) =>
    req(`/checkpoints/${cpId}/answer`, { method: "POST", body: JSON.stringify({ answer, action }) }),
  setFindingVerdict: (findingId: string, verdict: "confirmed" | "rejected") =>
    req(`/findings/${findingId}/verdict`, { method: "POST", body: JSON.stringify({ verdict }) }),
  verifyEvents: (invId: string) => req<{ valid: boolean; checked_count: number }>(`/investigations/${invId}/events/verify`),
};
