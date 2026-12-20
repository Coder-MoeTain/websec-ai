import { Suspense, useState } from "react";
import { Canvas } from "@react-three/fiber";
import { Html, OrbitControls } from "@react-three/drei";
import { useCommandCenter } from "../state/CommandCenterContext";
import {
  availabilityLabel,
  availabilityTone,
  classifyTool,
  lastRunLabel,
  statusReason,
} from "../lib/toolStatus";

const POS: Record<string, [number, number, number]> = {
  nmap_scan: [-1.6, 0.6, 0],
  zap_passive_or_active: [0, 0.9, 0],
  nuclei_scan: [1.6, 0.6, 0],
  nikto_scan: [-1.6, -0.7, 0],
  lynis_audit: [0, -0.9, 0],
  prowler_scan: [1.6, -0.7, 0],
};

function ToolNode({
  toolId,
  name,
  status,
  selected,
}: {
  toolId: string;
  name: string;
  status: string;
  selected: boolean;
}) {
  const pos = POS[toolId] || [0, 0, 0];
  const color =
    status === "COMPLETED"
      ? "#32d583"
      : status === "OUT_OF_SCOPE"
        ? "#fdb022"
        : status === "NOT_INSTALLED" || status === "BLOCKED" || status === "FAILED"
          ? "#f97066"
          : selected
            ? "#2dd4bf"
            : "#14958a";
  return (
    <group position={pos}>
      <mesh>
        <boxGeometry args={[0.55, 0.55, 0.55]} />
        <meshStandardMaterial
          color={color}
          emissive={color}
          emissiveIntensity={selected ? 0.8 : 0.25}
          metalness={0.4}
          roughness={0.3}
        />
      </mesh>
      <Html distanceFactor={8} center>
        <div style={{ color: "var(--text)", font: "600 10px IBM Plex Mono, monospace", textAlign: "center", width: 90 }}>
          {name}
        </div>
      </Html>
    </group>
  );
}

export function ToolHub3D({ standalone = false }: { standalone?: boolean }) {
  const { tools, toolRuntime, selectedTool, prefer2d, setPrefer2d, executions } = useCommandCenter();
  const [expanded, setExpanded] = useState<string | null>(null);
  const [showAllDetails, setShowAllDetails] = useState(false);
  const [query, setQuery] = useState("");
  const visibleTools = tools.filter((t) => {
    const q = query.trim().toLowerCase();
    if (!q) return true;
    return `${t.tool_id} ${t.name || ""} ${t.status || ""}`.toLowerCase().includes(q);
  });

  const lastByTool = new Map<string, { at?: string; duration?: number; status?: string; exit?: number }>();
  for (const ex of executions) {
    lastByTool.set(ex.tool_id, {
      at: ex.completed_at || ex.started_at,
      duration: ex.duration_ms,
      status: ex.status,
      exit: ex.exit_code,
    });
  }

  return (
    <section className="panel zone-panel" data-testid="security-tools-panel">
      <div className="panel-h">
        <span>Security Tools</span>
        <div className="panel-h-actions">
          <button type="button" className="btn ghost compact" onClick={() => setPrefer2d(!prefer2d)}>
            {prefer2d ? "3D" : "Hide 3D"}
          </button>
          <button
            type="button"
            className="btn ghost compact"
            onClick={() => setShowAllDetails((v) => !v)}
            aria-expanded={showAllDetails}
          >
            {showAllDetails ? "Hide details" : "View all tools"}
          </button>
        </div>
      </div>
      <div className="panel-b zone-body">
        {!prefer2d ? (
          <div className="scene-wrap scene-compact">
            <Canvas camera={{ position: [0, 0, 5.5], fov: 42 }} dpr={[1, 1.5]}>
              <ambientLight intensity={0.4} />
              <pointLight position={[2, 3, 4]} intensity={1} color="#2dd4bf" />
              <Suspense fallback={null}>
                {tools.map((t) => {
                  const id = String(t.tool_id);
                  return (
                    <ToolNode
                      key={id}
                      toolId={id}
                      name={String(t.name)}
                      status={toolRuntime[id] || String(t.status)}
                      selected={selectedTool === id}
                    />
                  );
                })}
              </Suspense>
              <OrbitControls enablePan={false} minDistance={4} maxDistance={8} />
            </Canvas>
          </div>
        ) : null}

        <div className="filter-row">
          <input
            className="field"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search tools…"
            aria-label="Search tools"
          />
        </div>
        <ul className="tool-rows" aria-label="Security tools">
          {visibleTools.map((t) => {
            const id = String(t.tool_id);
            const st = String(toolRuntime[id] || t.status || "IDLE");
            const klass = classifyTool(t, st);
            const avail = availabilityLabel(st, t);
            const tone = availabilityTone(avail, st);
            const reason = statusReason(t, st);
            const last = lastByTool.get(id);
            const lastLabel =
              last?.status ||
              lastRunLabel(t) ||
              (last?.at ? String(last.at).replace("T", " ").slice(0, 19) : "—");
            const open = showAllDetails || expanded === id;
            const scope = String(t.scope_status || (st === "OUT_OF_SCOPE" ? "OUT_OF_SCOPE" : "IN_SCOPE"));
            return (
              <li key={id} className={`tool-row ${selectedTool === id ? "selected" : ""}`}>
                <button
                  type="button"
                  className="tool-row-main"
                  onClick={() => setExpanded(open && expanded === id ? null : id)}
                  aria-expanded={open}
                >
                  <span className="tool-row-name">{String(t.name || t.display_name)}</span>
                  <span className={`pill ${klass === "REAL" ? "ok" : klass === "MOCK" ? "warn" : "bad"}`}>
                    {klass}
                  </span>
                  <span className={`pill ${tone}`}>{avail}</span>
                  <span className="tool-row-last meta-line">{lastLabel}</span>
                </button>
                {open ? (
                  <div className="tool-row-detail" data-testid={`tool-detail-${id}`}>
                    <dl className="kv-list compact-kv">
                      <div>
                        <dt>Tool ID / category</dt>
                        <dd>
                          <code>{id}</code> · {String(t.category || "—")}
                        </dd>
                      </div>
                      <div>
                        <dt>Installation</dt>
                        <dd>
                          <span className="pill">{String(t.installation_status || st)}</span>
                        </dd>
                      </div>
                      <div>
                        <dt>Runtime</dt>
                        <dd>
                          <span className="pill">{String(t.runtime_status || "—")}</span>
                        </dd>
                      </div>
                      <div>
                        <dt>Scope</dt>
                        <dd>
                          <span className={`pill ${scope === "OUT_OF_SCOPE" ? "warn" : "ok"}`}>{scope}</span>
                          {scope === "OUT_OF_SCOPE" ? (
                            <span className="meta-line"> · Outside web-lab scope</span>
                          ) : null}
                        </dd>
                      </div>
                      <div>
                        <dt>Authorization</dt>
                        <dd>{String(t.authorization_status || "REQUIRES_AUTHORIZATION")}</dd>
                      </div>
                      <div>
                        <dt>Legacy status</dt>
                        <dd>
                          <span className={`pill ${tone}`}>{st}</span>
                          {reason ? <span className="meta-line"> · {reason}</span> : null}
                        </dd>
                      </div>
                      <div>
                        <dt>Version</dt>
                        <dd>{String(t.version || "NOT RECORDED")}</dd>
                      </div>
                      <div>
                        <dt>Executable</dt>
                        <dd>
                          <code>
                            {String(t.executable_path || t.executable || t.path || "NOT RECORDED")}
                          </code>
                        </dd>
                      </div>
                      <div>
                        <dt>Last execution</dt>
                        <dd>
                          {String(t.last_execution_status || lastLabel)}
                          {t.duration_ms != null ? ` · ${Math.round(Number(t.duration_ms))} ms` : ""}
                        </dd>
                      </div>
                      {t.unavailable_reason ? (
                        <div>
                          <dt>Unavailable reason</dt>
                          <dd>{String(t.unavailable_reason)}</dd>
                        </div>
                      ) : null}
                    </dl>
                  </div>
                ) : null}
              </li>
            );
          })}
        </ul>
        {!tools.length ? (
          <p className="empty-state">{standalone ? "No tools loaded." : "Loading tools…"}</p>
        ) : null}
      </div>
    </section>
  );
}
