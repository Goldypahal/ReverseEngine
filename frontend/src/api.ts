import { GraphData, InvestigationSummary } from "./types";

export const API_BASE = import.meta.env.VITE_API_URL || "http://localhost:8000";

export function getAuthToken(): string {
  return localStorage.getItem("rs_token") || "";
}

export function setAuthToken(token: string): void {
  if (token) localStorage.setItem("rs_token", token);
  else localStorage.removeItem("rs_token");
}

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const token = getAuthToken();
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: {
      ...(init?.body instanceof FormData ? {} : { "Content-Type": "application/json" }),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(init?.headers || {}),
    },
  });
  if (res.status === 401) {
    setAuthToken("");
    throw new Error("UNAUTHORIZED");
  }
  if (!res.ok) {
    const text = await res.text();
    throw new Error(text || `HTTP ${res.status}`);
  }
  return res.json();
}

export const api = {
  login: (email: string, password: string) =>
    req<{ token: string; email: string; role: string }>("/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    }),
  register: (email: string, name: string, password: string) =>
    req<{ token: string; email: string; role: string }>("/auth/register", {
      method: "POST",
      body: JSON.stringify({ email, name, password }),
    }),
  oidcLogin: (redirectUri: string) =>
    req<{ authorization_url: string }>(`/auth/oidc/login?redirect_uri=${encodeURIComponent(redirectUri)}`),
  oidcCallback: (code: string, redirectUri: string) =>
    req<{ token: string; email: string; role: string }>("/auth/oidc/callback", {
      method: "POST",
      body: JSON.stringify({ code, redirect_uri: redirectUri }),
    }),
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
  rejectNode: (nodeId: string) => req(`/nodes/${nodeId}/reject`, { method: "POST" }),
  editHypothesis: (nodeId: string, title: string, body: string) =>
    req(`/nodes/${nodeId}`, { method: "PATCH", body: JSON.stringify({ title, body }) }),
  rerunProbe: (nodeId: string) => req(`/nodes/${nodeId}/rerun`, { method: "POST" }),
  shareInvestigation: (invId: string, email: string) =>
    req<{ share_id: string; share_token: string }>(`/investigations/${invId}/share`, {
      method: "POST",
      body: JSON.stringify({ email }),
    }),
  deleteInvestigation: (invId: string) => req(`/investigations/${invId}`, { method: "DELETE" }),
  downloadSpec: async (invId: string, format: "md" | "html" | "pdf") => {
    const token = getAuthToken();
    const res = await fetch(`${API_BASE}/investigations/${invId}/spec?format=${format}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `spec_${invId.slice(0, 8)}.${format}`;
    a.click();
    URL.revokeObjectURL(url);
  },
  whyNode: (nodeId: string) => req<{ reasoning: string; parent_evidence: Array<{ id: string; title: string; type: string }> }>(`/nodes/${nodeId}/why`),
  answerCheckpoint: (cpId: string, answer: string, action: string) =>
    req(`/checkpoints/${cpId}/answer`, { method: "POST", body: JSON.stringify({ answer, action }) }),
  setFindingVerdict: (findingId: string, verdict: "confirmed" | "rejected") =>
    req(`/findings/${findingId}/verdict`, { method: "POST", body: JSON.stringify({ verdict }) }),
  verifyEvents: (invId: string) => req<{ valid: boolean; checked_count: number }>(`/investigations/${invId}/events/verify`),
};
