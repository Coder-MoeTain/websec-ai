import { useMemo, useState } from "react";
import { useCommandCenter } from "../state/CommandCenterContext";

const COLORS: Record<string, string> = {
  Scanner: "#00d4ff",
  Execution: "#3b82f6",
  Observation: "#a78bfa",
  Artifact: "#22c55e",
  CandidateFinding: "#f59e0b",
  HumanReview: "#d946ef",
};

export function EvidenceGraph() {
  const { evidence } = useCommandCenter();
  const [selected, setSelected] = useState<string | null>(null);

  const layout = useMemo(() => {
    const nodes = evidence?.nodes || [];
    const byType: Record<string, typeof nodes> = {};
    for (const n of nodes) {
      (byType[n.type] ||= []).push(n);
    }
    const types = Object.keys(byType);
    const placed: Array<{ id: string; x: number; y: number; type: string; label: string }> = [];
    types.forEach((t, col) => {
      byType[t].forEach((n, row) => {
        placed.push({
          id: n.id,
          type: n.type,
          label: n.label,
          x: 70 + col * 168,
          y: 36 + row * 34,
        });
      });
    });
    const maxRows = Math.max(1, ...types.map((t) => byType[t].length), 1);
    return {
      nodes: placed,
      width: Math.max(760, 90 + types.length * 168),
      height: Math.max(280, 56 + maxRows * 34),
    };
  }, [evidence]);

  const pos = useMemo(() => Object.fromEntries(layout.nodes.map((n) => [n.id, n])), [layout]);
  const selectedNode = evidence?.nodes.find((n) => n.id === selected);

  return (
    <section className="panel">
      <div className="panel-h">
        <span>EVIDENCE GRAPH</span>
        <span className="pill">{evidence?.nodes.length || 0} nodes</span>
      </div>
      <div className="panel-b">
        <p className="meta-line">{evidence?.note || "No invented edges."}</p>
        <div className="graph-wrap">
          <svg
            className="graph-svg"
            viewBox={`0 0 ${layout.width} ${layout.height}`}
            style={{ minHeight: Math.min(layout.height, 720) }}
          >
            {(evidence?.edges || []).map((e, i) => {
              const a = pos[e.from];
              const b = pos[e.to];
              if (!a || !b) return null;
              return (
                <line
                  key={i}
                  x1={a.x}
                  y1={a.y}
                  x2={b.x}
                  y2={b.y}
                  stroke="rgba(37,99,235,0.28)"
                  strokeWidth={1}
                />
              );
            })}
            {layout.nodes.map((n) => (
              <g key={n.id} onClick={() => setSelected(n.id)} style={{ cursor: "pointer" }}>
                <circle cx={n.x} cy={n.y} r={selected === n.id ? 8 : 6} fill={COLORS[n.type] || "#94a3b8"} />
                <text className="node-label" x={n.x + 10} y={n.y + 3}>
                  {n.label.slice(0, 28)}
                </text>
              </g>
            ))}
          </svg>
        </div>
        {selectedNode ? (
          <pre className="terminal" style={{ maxHeight: 120 }}>
            {JSON.stringify(selectedNode, null, 2)}
          </pre>
        ) : null}
      </div>
    </section>
  );
}
