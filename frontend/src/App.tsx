import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import ReactFlow, { Background, Controls, Edge, MiniMap, Node } from "reactflow";
import "reactflow/dist/style.css";
import {
  AlertTriangle,
  Check,
  FileText,
  GitBranch,
  Moon,
  Pause,
  Play,
  Plus,
  RotateCcw,
  Scissors,
  ShieldCheck,
  Square,
  Sun,
  Trash2,
  X,
} from "lucide-react";
import { api, API_BASE, getAuthToken, setAuthToken } from "./api";
import { GraphData, GraphNode, InvestigationSummary } from "./types";

const TYPE_COLORS: Record<string, string> = {
  observation: "#0ea5e9",
  hypothesis: "#8b5cf6",
  probe: "#f59e0b",
  result: "#10b981",
  finding: "#22c55e",
  comment: "#64748b",
  checkpoint: "#ef4444",
};

export default function App() {
  const [token, setToken] = useState<string>(() => getAuthToken());
  const [authMode, setAuthMode] = useState<"login" | "register">("login");
  const [authEmail, setAuthEmail] = useState("");
  const [authName, setAuthName] = useState("");
  const [authPassword, setAuthPassword] = useState("");
  const [authError, setAuthError] = useState("");

  const [theme, setTheme] = useState<"light" | "dark">("dark");
  const [investigations, setInvestigations] = useState<InvestigationSummary[]>([]);
  const [activeId, setActiveId] = useState<string>("");
  const [graph, setGraph] = useState<GraphData | null>(null);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [viewMode, setViewMode] = useState<"graph" | "timeline" | "branches">("graph");
  const [typeFilter, setTypeFilter] = useState<string>("all");
  const [branchFilter, setBranchFilter] = useState<string>("all");
  const [minConfidence, setMinConfidence] = useState<number>(0);
  const [editingHyp, setEditingHyp] = useState<boolean>(false);
  const [editTitle, setEditTitle] = useState<string>("");
  const [editBody, setEditBody] = useState<string>("");
  const [shareEmail, setShareEmail] = useState<string>("");
  const [commentText, setCommentText] = useState("");
  const [steeringMode, setSteeringMode] = useState<"none" | "prune" | "fork">("none");
  const [steeringInput, setSteeringInput] = useState("");
  const [cpAnswer, setCpAnswer] = useState("");
  const [whyInfo, setWhyInfo] = useState<string | null>(null);
  const [showCreate, setShowCreate] = useState(false);

  // Create form state
  const [newTitle, setNewTitle] = useState("Sample Binary Investigation");
  const [newGoal, setNewGoal] = useState("Document this file format so I can write a parser");
  const [newAutonomy, setNewAutonomy] = useState("guided");
  const [newPermission, setNewPermission] = useState("own_it");
  const [permissionAccepted, setPermissionAccepted] = useState(false);
  const [newMaxCost, setNewMaxCost] = useState(5.0);
  const [newMaxWall, setNewMaxWall] = useState(1800);
  const [newMaxRuns, setNewMaxRuns] = useState(50);
  const [newScopeHosts, setNewScopeHosts] = useState("");
  const [newRateLimit, setNewRateLimit] = useState(2.0);
  const [newTargetUrl, setNewTargetUrl] = useState("");
  const [newContextNotes, setNewContextNotes] = useState("");
  const [evidenceTab, setEvidenceTab] = useState<"text" | "json" | "hex">("text");
  const [uploadFiles, setUploadFiles] = useState<FileList | null>(null);

  const commentInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
  }, [theme]);

  // Handle Auth0 / OIDC callback (?code=...)
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const code = params.get("code");
    if (code && !token) {
      const redirectUri = `${window.location.origin}/callback`;
      api
        .oidcCallback(code, redirectUri)
        .then((res) => {
          setAuthToken(res.token);
          setToken(res.token);
          window.history.replaceState({}, "", "/");
        })
        .catch((err) => setAuthError((err as Error).message));
    }
  }, [token]);

  const refreshList = useCallback(async () => {
    if (!token) return;
    try {
      const res = await api.listInvestigations();
      setInvestigations(res.investigations);
      if (!activeId && res.investigations.length > 0) {
        setActiveId(res.investigations[0].id);
      }
    } catch (err) {
      if ((err as Error).message === "UNAUTHORIZED") setToken("");
    }
  }, [activeId, token]);

  const refreshGraph = useCallback(async () => {
    if (!activeId || !token) return;
    try {
      const data = await api.getGraph(activeId);
      setGraph(data);
    } catch (err) {
      if ((err as Error).message === "UNAUTHORIZED") setToken("");
    }
  }, [activeId, token]);

  useEffect(() => {
    refreshList();
  }, [refreshList]);

  useEffect(() => {
    if (!activeId || !token) return;
    refreshGraph();
    const wsUrl =
      API_BASE.replace(/^http/, "ws") +
      `/investigations/${activeId}/stream?token=${encodeURIComponent(token)}`;
    const ws = new WebSocket(wsUrl);
    ws.onmessage = () => {
      refreshGraph();
    };
    const timer = setInterval(refreshGraph, 2500);
    return () => {
      ws.close();
      clearInterval(timer);
    };
  }, [activeId, token, refreshGraph]);

  const selectedNode: GraphNode | undefined = useMemo(
    () => graph?.nodes.find((n) => n.id === selectedNodeId),
    [graph, selectedNodeId]
  );

  const waitingCheckpoint = useMemo(
    () => graph?.nodes.find((n) => n.type === "checkpoint" && n.status === "waiting_for_human"),
    [graph]
  );

  const waitingProbe = useMemo(
    () => graph?.nodes.find((n) => n.type === "probe" && n.status === "waiting_for_human"),
    [graph]
  );

  // Keyboard shortcuts (UI-04)
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (["INPUT", "TEXTAREA", "SELECT"].includes((e.target as HTMLElement)?.tagName)) return;
      if (e.code === "Space" && activeId) {
        e.preventDefault();
        if (graph?.investigation_status === "running") api.pause(activeId).then(refreshGraph);
        else api.resume(activeId).then(refreshGraph);
      } else if (e.key.toLowerCase() === "c") {
        e.preventDefault();
        commentInputRef.current?.focus();
      } else if (e.key.toLowerCase() === "a" && waitingProbe) {
        api.approveNode(waitingProbe.id).then(refreshGraph);
      } else if (e.key.toLowerCase() === "r") {
        if (waitingProbe) {
          api.rejectNode(waitingProbe.id).then(refreshGraph);
        } else if (selectedNode && graph) {
          const f = graph.findings.find((x) => x.node_id === selectedNode.id);
          if (f) api.setFindingVerdict(f.id, "rejected").then(refreshGraph);
        }
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [activeId, graph, waitingProbe, selectedNode, refreshGraph]);

  const filteredNodes = useMemo(() => {
    if (!graph) return [];
    return graph.nodes.filter(
      (n) =>
        (typeFilter === "all" || n.type === typeFilter) &&
        (branchFilter === "all" || n.branch_id === branchFilter) &&
        n.confidence >= minConfidence
    );
  }, [graph, typeFilter, branchFilter, minConfidence]);

  // Hierarchical tree layout computed from parent_ids
  const rfNodes: Node[] = useMemo(() => {
    const depthMap = new Map<string, number>();
    const laneCount = new Map<number, number>();
    for (const n of filteredNodes) {
      let d = 0;
      for (const pid of n.parent_ids || []) {
        d = Math.max(d, (depthMap.get(pid) ?? 0) + 1);
      }
      depthMap.set(n.id, d);
    }
    return filteredNodes.map((n) => {
      const depth = depthMap.get(n.id) ?? 0;
      const lane = laneCount.get(depth) ?? 0;
      laneCount.set(depth, lane + 1);
      return {
        id: n.id,
        position: { x: lane * 270 + 40, y: depth * 150 + 30 },
        data: {
          label: (
            <div className={`node-card node-status-${n.status}`}>
              <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 4 }}>
                <span className="badge" style={{ borderColor: TYPE_COLORS[n.type], color: TYPE_COLORS[n.type] }}>
                  {n.type}
                </span>
                <span style={{ opacity: 0.7 }}>{Math.round(n.confidence * 100)}%</span>
              </div>
              <div style={{ fontWeight: 600 }}>{n.title}</div>
            </div>
          ),
        },
      };
    });
  }, [filteredNodes]);

  const rfEdges: Edge[] = useMemo(() => {
    if (!graph) return [];
    const visible = new Set(filteredNodes.map((n) => n.id));
    return graph.edges
      .filter((e) => visible.has(e.from_node) && visible.has(e.to_node))
      .map((e) => ({
        id: e.id,
        source: e.from_node,
        target: e.to_node,
        label: e.relation,
        animated: e.relation === "tests",
      }));
  }, [graph, filteredNodes]);

  async function handleCreateInvestigation(e: React.FormEvent) {
    e.preventDefault();
    const hosts = newScopeHosts
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const res = await api.createInvestigation({
      title: newTitle,
      goal: newGoal,
      target_url: newTargetUrl || undefined,
      autonomy_level: newAutonomy,
      permission_basis: newPermission,
      permission_accepted: permissionAccepted,
      budgets: { max_cost_usd: newMaxCost, max_wall_seconds: newMaxWall, max_probe_runs: newMaxRuns },
      scope_hosts: hosts,
      rate_limit_rps: newRateLimit,
      context_notes: newContextNotes,
    });
    if (uploadFiles) {
      for (let i = 0; i < uploadFiles.length; i++) {
        await api.uploadArtifact(res.id, uploadFiles[i]);
      }
    }
    setShowCreate(false);
    setActiveId(res.id);
    await refreshList();
    await api.start(res.id);
    await refreshGraph();
  }

  async function handleAuthSubmit(e: React.FormEvent) {
    e.preventDefault();
    setAuthError("");
    try {
      const res =
        authMode === "login"
          ? await api.login(authEmail, authPassword)
          : await api.register(authEmail, authName, authPassword);
      setAuthToken(res.token);
      setToken(res.token);
    } catch (err) {
      setAuthError((err as Error).message);
    }
  }

  if (!token) {
    return (
      <div className="app-shell" style={{ alignItems: "center", justifyContent: "center" }}>
        <form className="modal" onSubmit={handleAuthSubmit}>
          <h2 style={{ margin: 0 }}>ReverseScope Sign In</h2>
          {authError && <div style={{ color: "#ef4444", fontSize: "0.85rem" }}>{authError}</div>}
          <input type="email" value={authEmail} onChange={(e) => setAuthEmail(e.target.value)} placeholder="Email" required />
          {authMode === "register" && (
            <input value={authName} onChange={(e) => setAuthName(e.target.value)} placeholder="Full Name" required />
          )}
          <input type="password" value={authPassword} onChange={(e) => setAuthPassword(e.target.value)} placeholder="Password" required />
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <button type="button" className="btn" onClick={() => setAuthMode((m) => (m === "login" ? "register" : "login"))}>
              {authMode === "login" ? "Need an account? Register" : "Have an account? Sign In"}
            </button>
            <button type="submit" className="btn btn-primary">
              {authMode === "login" ? "Sign In" : "Register"}
            </button>
          </div>
          <button
            type="button"
            className="btn"
            onClick={async () => {
              try {
                const { authorization_url } = await api.oidcLogin(`${window.location.origin}/callback`);
                window.location.href = authorization_url;
              } catch (err) {
                setAuthError((err as Error).message);
              }
            }}
          >
            Sign in with Auth0 / SSO
          </button>
        </form>
      </div>
    );
  }

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="topbar-group">
          <strong>ReverseScope</strong>
          <select value={activeId} onChange={(e) => setActiveId(e.target.value)} aria-label="Select investigation">
            <option value="">-- Select investigation --</option>
            {investigations.map((i) => (
              <option key={i.id} value={i.id}>
                {i.title} ({i.status})
              </option>
            ))}
          </select>
          <button className="btn btn-primary" onClick={() => setShowCreate(true)}>
            <Plus size={14} /> New
          </button>
        </div>

        {activeId && graph && (
          <div className="topbar-group">
            <span className="badge">{graph.investigation_status}</span>
            <span className="badge">Cost: ${graph.spent_cost_usd.toFixed(4)}</span>
            {graph.investigation_status === "running" ? (
              <button className="btn" onClick={() => api.pause(activeId).then(refreshGraph)}>
                <Pause size={14} /> Pause
              </button>
            ) : (
              <button className="btn" onClick={() => api.start(activeId).then(refreshGraph)}>
                <Play size={14} /> Start
              </button>
            )}
            <button className="btn" onClick={() => api.stop(activeId).then(refreshGraph)}>
              <Square size={14} /> Stop
            </button>
            <button className="btn" onClick={() => api.downloadSpec(activeId, "md")}>
              <FileText size={14} /> Spec MD
            </button>
            <button className="btn" onClick={() => api.downloadSpec(activeId, "html")}>
              Spec HTML
            </button>
            <button className="btn" onClick={() => api.downloadSpec(activeId, "pdf")}>
              Spec PDF
            </button>
            <button
              className="btn"
              onClick={async () => {
                if (confirm("Delete this investigation and all its artifacts?")) {
                  await api.deleteInvestigation(activeId);
                  setActiveId("");
                  setGraph(null);
                  refreshList();
                }
              }}
            >
              <Trash2 size={14} /> Delete
            </button>
            <button
              className="btn"
              onClick={async () => {
                const v = await api.verifyEvents(activeId);
                alert(`Audit Hash Chain Valid: ${v.valid} (${v.checked_count} events)`);
              }}
            >
              <ShieldCheck size={14} /> Verify Log
            </button>
          </div>
        )}

        <div className="topbar-group">
          <button className="btn" onClick={() => setTheme((t) => (t === "dark" ? "light" : "dark"))} aria-label="Toggle theme">
            {theme === "dark" ? <Sun size={14} /> : <Moon size={14} />}
          </button>
          <button
            className="btn"
            onClick={() => {
              setAuthToken("");
              setToken("");
              setActiveId("");
              setGraph(null);
            }}
          >
            Sign Out
          </button>
        </div>
      </header>

      {(waitingCheckpoint || waitingProbe) && (
        <div className="checkpoint-banner">
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <AlertTriangle size={18} />
            <div>
              <strong>{waitingCheckpoint ? "Stuck Checkpoint:" : "Approval Required:"}</strong>{" "}
              {waitingCheckpoint ? waitingCheckpoint.body : waitingProbe?.title}
            </div>
          </div>
          <div className="topbar-group">
            {waitingCheckpoint && (
              <>
                <input
                  placeholder="Answer or hint..."
                  value={cpAnswer}
                  onChange={(e) => setCpAnswer(e.target.value)}
                />
                <button
                  className="btn btn-primary"
                  onClick={() => api.answerCheckpoint(waitingCheckpoint.id, cpAnswer || "Continue", "continue").then(refreshGraph)}
                >
                  Continue
                </button>
              </>
            )}
            {waitingProbe && (
              <button className="btn btn-primary" onClick={() => api.approveNode(waitingProbe.id).then(refreshGraph)}>
                <Check size={14} /> Approve Probe (A)
              </button>
            )}
          </div>
        </div>
      )}

      <main className="workspace">
        {/* Left Pane: Activity Feed & Findings */}
        <aside className="pane">
          <div className="pane-header">Activity Feed & Findings</div>
          {graph?.nodes.map((n) => (
            <div
              key={n.id}
              className={`feed-item ${selectedNodeId === n.id ? "selected" : ""}`}
              onClick={() => setSelectedNodeId(n.id)}
            >
              <div style={{ display: "flex", justifyContent: "space-between" }}>
                <span className="badge">{n.type}</span>
                <span style={{ fontSize: "0.72rem", opacity: 0.75 }}>{n.status}</span>
              </div>
              <div style={{ marginTop: 4, fontWeight: 500 }}>{n.title}</div>
            </div>
          ))}
        </aside>

        {/* Center Pane: Interactive Investigation Map */}
        <section style={{ position: "relative", minHeight: 0 }}>
          <div
            style={{
              position: "absolute",
              top: 10,
              left: 10,
              zIndex: 10,
              display: "flex",
              gap: 6,
            }}
          >
            <select value={typeFilter} onChange={(e) => setTypeFilter(e.target.value)} aria-label="Filter by node type">
              <option value="all">All Types</option>
              <option value="hypothesis">Hypotheses</option>
              <option value="probe">Probes</option>
              <option value="result">Results</option>
              <option value="finding">Findings</option>
              <option value="checkpoint">Checkpoints</option>
            </select>
            <select value={branchFilter} onChange={(e) => setBranchFilter(e.target.value)} aria-label="Filter by branch">
              <option value="all">All Branches</option>
              {(graph?.branches || []).map((b, i) => (
                <option key={b.id} value={b.id}>
                  Branch {i + 1} ({b.active ? "active" : "pruned"})
                </option>
              ))}
            </select>
            <select value={String(minConfidence)} onChange={(e) => setMinConfidence(Number(e.target.value))} aria-label="Filter by min confidence">
              <option value="0">Confidence ≥ 0%</option>
              <option value="0.5">Confidence ≥ 50%</option>
              <option value="0.75">Confidence ≥ 75%</option>
            </select>
            <button className="btn" onClick={() => setViewMode((m) => (m === "graph" ? "timeline" : m === "timeline" ? "branches" : "graph"))}>
              {viewMode === "graph" ? "Timeline" : viewMode === "timeline" ? "Compare Branches" : "Graph"}
            </button>
          </div>

          {viewMode === "graph" ? (
            <ReactFlow
              nodes={rfNodes}
              edges={rfEdges}
              onNodeClick={(_, node) => setSelectedNodeId(node.id)}
              fitView
            >
              <Background />
              <Controls />
              <MiniMap />
            </ReactFlow>
          ) : viewMode === "timeline" ? (
            <div style={{ padding: "3.5rem 1rem 1rem", overflowY: "auto", height: "100%" }}>
              {filteredNodes.map((n) => (
                <div key={n.id} className="feed-item" onClick={() => setSelectedNodeId(n.id)}>
                  <span className="badge">{n.type}</span> <strong>{n.title}</strong>
                  <div style={{ fontSize: "0.78rem", opacity: 0.8 }}>{n.body.slice(0, 140)}</div>
                </div>
              ))}
            </div>
          ) : (
            <div style={{ padding: "3.5rem 1rem 1rem", overflowY: "auto", height: "100%", display: "grid", gap: 10 }}>
              {(graph?.branches || []).map((b, i) => {
                const bNodes = (graph?.nodes || []).filter((n) => n.branch_id === b.id);
                const confirmed = bNodes.filter((n) => n.status === "confirmed").length;
                return (
                  <div key={b.id} className="node-card" style={{ maxWidth: "100%" }}>
                    <div style={{ display: "flex", justifyContent: "space-between" }}>
                      <strong>Branch {i + 1}</strong>
                      <span className="badge">{b.active ? "active" : "inactive/pruned"}</span>
                    </div>
                    <div style={{ fontSize: "0.8rem", marginTop: 4 }}>Hint: {b.hint || "none"}</div>
                    {b.pruned_reason && <div style={{ fontSize: "0.78rem", color: "#ef4444" }}>Pruned: {b.pruned_reason}</div>}
                    <div style={{ fontSize: "0.78rem", marginTop: 4 }}>
                      Nodes: {bNodes.length} · Confirmed: {confirmed}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </section>

        {/* Right Pane: Node Detail & Steering */}
        <aside className="pane pane-right">
          <div className="pane-header">Node Detail & Steering</div>
          {selectedNode ? (
            <div style={{ padding: "0.85rem", display: "flex", flexDirection: "column", gap: "0.75rem" }}>
              <div>
                <span className="badge">{selectedNode.type}</span>{" "}
                <span className="badge">{selectedNode.status}</span>
                <h3 style={{ margin: "0.4rem 0" }}>{selectedNode.title}</h3>
                <div style={{ fontSize: "0.8rem", opacity: 0.8 }}>
                  Confidence: {(selectedNode.confidence * 100).toFixed(0)}% · By: {selectedNode.created_by}
                </div>
              </div>

              <div style={{ display: "flex", gap: 4 }}>
                <button className={`btn ${evidenceTab === "text" ? "btn-primary" : ""}`} onClick={() => setEvidenceTab("text")}>Text</button>
                <button className={`btn ${evidenceTab === "json" ? "btn-primary" : ""}`} onClick={() => setEvidenceTab("json")}>JSON</button>
                <button className={`btn ${evidenceTab === "hex" ? "btn-primary" : ""}`} onClick={() => setEvidenceTab("hex")}>Hex</button>
              </div>
              {evidenceTab === "text" && <div className="code-block">{selectedNode.body || "(no body)"}</div>}
              {evidenceTab === "json" && (
                <div className="code-block">{JSON.stringify(selectedNode.metadata || {}, null, 2)}</div>
              )}
              {evidenceTab === "hex" && (
                <div className="code-block">
                  {Array.isArray((selectedNode.metadata?.output as Record<string, unknown>)?.lines)
                    ? ((selectedNode.metadata?.output as Record<string, unknown>).lines as Array<{ offset: string; hex: string; ascii: string }>)
                        .map((l) => `${l.offset}  ${l.hex.padEnd(48, " ")}  |${l.ascii}|`)
                        .join("\n")
                    : selectedNode.body || "(no hex lines)"}
                </div>
              )}
              {graph && (
                <div style={{ fontSize: "0.75rem", opacity: 0.8 }}>
                  Confidence history:{" "}
                  {graph.nodes
                    .slice(0, graph.nodes.findIndex((n) => n.id === selectedNode.id) + 1)
                    .map((n) => `${Math.round(n.confidence * 100)}%`)
                    .join(" → ")}
                </div>
              )}

              {/* Steering Context Actions (UI-02) */}
              <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                <button
                  className="btn"
                  onClick={() => {
                    setSteeringMode((m) => (m === "prune" ? "none" : "prune"));
                    setSteeringInput("");
                  }}
                >
                  <Scissors size={13} /> Prune
                </button>
                <button
                  className="btn"
                  onClick={() => {
                    setSteeringMode((m) => (m === "fork" ? "none" : "fork"));
                    setSteeringInput("");
                  }}
                >
                  <GitBranch size={13} /> Fork
                </button>
                <button className="btn" onClick={() => api.rewind(selectedNode.id).then(refreshGraph)}>
                  <RotateCcw size={13} /> Rewind
                </button>
                <button
                  className="btn"
                  onClick={async () => {
                    const w = await api.whyNode(selectedNode.id);
                    setWhyInfo(JSON.stringify(w, null, 2));
                  }}
                >
                  Why?
                </button>
                {selectedNode.type === "hypothesis" && (
                  <button
                    className="btn"
                    onClick={() => {
                      setEditTitle(selectedNode.title);
                      setEditBody(selectedNode.body);
                      setEditingHyp((v) => !v);
                    }}
                  >
                    Edit Hypothesis
                  </button>
                )}
                {selectedNode.type === "probe" && (
                  <button className="btn" onClick={() => api.rerunProbe(selectedNode.id).then(refreshGraph)}>
                    Re-run Probe
                  </button>
                )}
              </div>

              {editingHyp && selectedNode.type === "hypothesis" && (
                <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                  <input value={editTitle} onChange={(e) => setEditTitle(e.target.value)} />
                  <textarea rows={2} value={editBody} onChange={(e) => setEditBody(e.target.value)} />
                  <button
                    className="btn btn-primary"
                    onClick={async () => {
                      await api.editHypothesis(selectedNode.id, editTitle, editBody);
                      setEditingHyp(false);
                      refreshGraph();
                    }}
                  >
                    Save Hypothesis
                  </button>
                </div>
              )}

              {activeId && (
                <div style={{ display: "flex", gap: 6 }}>
                  <input
                    style={{ flex: 1 }}
                    placeholder="Share with reviewer email..."
                    value={shareEmail}
                    onChange={(e) => setShareEmail(e.target.value)}
                  />
                  <button
                    className="btn"
                    onClick={async () => {
                      if (!shareEmail.trim()) return;
                      await api.shareInvestigation(activeId, shareEmail.trim());
                      setShareEmail("");
                      alert("Shared with reviewer");
                    }}
                  >
                    Share
                  </button>
                </div>
              )}

              {steeringMode !== "none" && (
                <div style={{ display: "flex", gap: 6 }}>
                  <input
                    style={{ flex: 1 }}
                    placeholder={steeringMode === "prune" ? "Reason to prune subtree..." : "Hint for forked branch..."}
                    value={steeringInput}
                    onChange={(e) => setSteeringInput(e.target.value)}
                  />
                  <button
                    className="btn btn-primary"
                    onClick={async () => {
                      if (steeringMode === "prune") {
                        await api.prune(selectedNode.id, steeringInput || "Pruned by investigator");
                      } else {
                        await api.fork(selectedNode.id, steeringInput);
                      }
                      setSteeringMode("none");
                      setSteeringInput("");
                      refreshGraph();
                    }}
                  >
                    Confirm
                  </button>
                </div>
              )}

              {whyInfo && <div className="code-block">{whyInfo}</div>}

              {/* Comment Box (FR-40) */}
              <div style={{ display: "flex", gap: 6 }}>
                <input
                  ref={commentInputRef}
                  style={{ flex: 1 }}
                  placeholder="Add steering comment (C)..."
                  value={commentText}
                  onChange={(e) => setCommentText(e.target.value)}
                />
                <button
                  className="btn btn-primary"
                  onClick={async () => {
                    if (!commentText.trim()) return;
                    await api.comment(selectedNode.id, commentText);
                    setCommentText("");
                    refreshGraph();
                  }}
                >
                  Send
                </button>
              </div>

              {/* Findings Verdict */}
              {graph?.findings
                .filter((f) => f.node_id === selectedNode.id)
                .map((f) => (
                  <div key={f.id} style={{ display: "flex", gap: 6 }}>
                    <button className="btn btn-primary" onClick={() => api.setFindingVerdict(f.id, "confirmed").then(refreshGraph)}>
                      <Check size={13} /> Confirm Finding
                    </button>
                    <button className="btn" onClick={() => api.setFindingVerdict(f.id, "rejected").then(refreshGraph)}>
                      <X size={13} /> Reject
                    </button>
                  </div>
                ))}
            </div>
          ) : (
            <div style={{ padding: "1rem", opacity: 0.7, fontSize: "0.85rem" }}>
              Select a node on the investigation map to inspect reasoning, raw evidence, and steering controls.
            </div>
          )}
        </aside>
      </main>

      {showCreate && (
        <div className="modal-backdrop">
          <form className="modal" onSubmit={handleCreateInvestigation}>
            <h3 style={{ margin: 0 }}>New Investigation</h3>
            <input value={newTitle} onChange={(e) => setNewTitle(e.target.value)} placeholder="Title" required />
            <textarea rows={3} value={newGoal} onChange={(e) => setNewGoal(e.target.value)} placeholder="Goal in plain language" required />
            <label style={{ fontSize: "0.82rem" }}>
              Autonomy Level:
              <select style={{ width: "100%", marginTop: 4 }} value={newAutonomy} onChange={(e) => setNewAutonomy(e.target.value)}>
                <option value="step">Step (approve every probe)</option>
                <option value="guided">Guided (approve risky probes only)</option>
                <option value="auto">Auto (checkpoints on stuck events only)</option>
              </select>
            </label>
            <label style={{ fontSize: "0.82rem" }}>
              Permission Basis (SR-01):
              <select style={{ width: "100%", marginTop: 4 }} value={newPermission} onChange={(e) => setNewPermission(e.target.value)}>
                <option value="own_it">I own this target</option>
                <option value="written_authorisation">I have written authorisation</option>
                <option value="public_research">Public / authorised research</option>
              </select>
            </label>
            <label style={{ display: "flex", alignItems: "center", gap: 6, fontSize: "0.82rem" }}>
              <input type="checkbox" checked={permissionAccepted} onChange={(e) => setPermissionAccepted(e.target.checked)} required />
              I confirm I am authorised to reverse engineer this target.
            </label>
            <input type="url" value={newTargetUrl} onChange={(e) => setNewTargetUrl(e.target.value)} placeholder="Target URL (optional)" />
            <input value={newScopeHosts} onChange={(e) => setNewScopeHosts(e.target.value)} placeholder="Scope hosts (comma-separated, e.g. api.example.com)" />
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr 1fr", gap: 6 }}>
              <input type="number" step="0.5" value={newMaxCost} onChange={(e) => setNewMaxCost(Number(e.target.value))} title="Max LLM Cost ($)" />
              <input type="number" value={newMaxWall} onChange={(e) => setNewMaxWall(Number(e.target.value))} title="Max Wall Seconds" />
              <input type="number" value={newMaxRuns} onChange={(e) => setNewMaxRuns(Number(e.target.value))} title="Max Probe Runs" />
              <input type="number" step="0.5" value={newRateLimit} onChange={(e) => setNewRateLimit(Number(e.target.value))} title="Rate Limit (req/s)" />
            </div>
            <textarea rows={2} value={newContextNotes} onChange={(e) => setNewContextNotes(e.target.value)} placeholder="Known facts / description (optional)" />
            <input type="file" multiple onChange={(e) => setUploadFiles(e.target.files)} />
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
              <button type="button" className="btn" onClick={() => setShowCreate(false)}>Cancel</button>
              <button type="submit" className="btn btn-primary">Create & Start</button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
