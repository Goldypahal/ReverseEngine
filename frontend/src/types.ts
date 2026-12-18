export interface InvestigationSummary {
  id: string;
  title: string;
  goal: string;
  target_type: string;
  autonomy_level: string;
  status: string;
  created_at: string;
}

export interface GraphNode {
  id: string;
  branch_id: string;
  parent_ids: string[];
  type: "observation" | "hypothesis" | "probe" | "result" | "finding" | "comment" | "checkpoint";
  title: string;
  body: string;
  confidence: number;
  status: string;
  created_by: string;
  metadata: Record<string, unknown>;
  created_at: string;
}

export interface GraphEdge {
  id: string;
  from_node: string;
  to_node: string;
  relation: string;
}

export interface Finding {
  id: string;
  node_id: string;
  statement: string;
  confidence: number;
  evidence_for: string[];
  evidence_against: string[];
  human_verdict: string;
}

export interface StuckEvent {
  id: string;
  node_id: string;
  trigger: string;
  summary: string;
  questions: string[];
  resolved_by_node: string | null;
}

export interface GraphBranch {
  id: string;
  forked_from_node: string | null;
  hint: string | null;
  active: boolean;
  pruned_reason: string | null;
}

export interface GraphData {
  investigation_status: string;
  spent_cost_usd: number;
  nodes: GraphNode[];
  edges: GraphEdge[];
  branches?: GraphBranch[];
  findings: Finding[];
  stuck_events: StuckEvent[];
}
