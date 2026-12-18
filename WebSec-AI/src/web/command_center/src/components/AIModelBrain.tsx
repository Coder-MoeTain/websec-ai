import { Suspense, useMemo, useRef, useState } from "react";
import { Canvas, useFrame } from "@react-three/fiber";
import { Float, MeshDistortMaterial, Sphere } from "@react-three/drei";
import type { Group } from "three";
import type { BrainState } from "../types";
import { useCommandCenter } from "../state/CommandCenterContext";

function BrainMesh({ state }: { state: BrainState }) {
  const ref = useRef<Group>(null);
  const color = useMemo(() => {
    switch (state) {
      case "ERROR":
        return "#ff3b5c";
      case "ANALYZING":
      case "RECEIVING_RESULT":
        return "#d946ef";
      case "SENDING_COMMAND":
      case "TOOL_SELECTION":
        return "#00d4ff";
      case "THINKING":
        return "#3b82f6";
      default:
        return "#60a5fa";
    }
  }, [state]);
  const speed = state === "IDLE" ? 0.4 : state === "ERROR" ? 0.2 : 1.2;

  useFrame((_, dt) => {
    if (!ref.current) return;
    ref.current.rotation.y += dt * speed * 0.6;
    ref.current.rotation.x = Math.sin(Date.now() * 0.001) * 0.08;
  });

  return (
    <Float speed={state === "IDLE" ? 1 : 2.5} floatIntensity={state === "IDLE" ? 0.4 : 1.1}>
      <group ref={ref}>
        <Sphere args={[1.05, 48, 48]}>
          <MeshDistortMaterial
            color={color}
            emissive={color}
            emissiveIntensity={state === "IDLE" ? 0.25 : 0.7}
            roughness={0.25}
            metalness={0.35}
            distort={state === "THINKING" || state === "ANALYZING" ? 0.35 : 0.15}
            speed={2}
            transparent
            opacity={0.92}
          />
        </Sphere>
        <Sphere args={[1.25, 24, 24]}>
          <meshBasicMaterial color={color} wireframe transparent opacity={0.18} />
        </Sphere>
      </group>
    </Float>
  );
}

function oodaLabel(brain: BrainState): string {
  switch (brain) {
    case "THINKING":
      return "Orient";
    case "TOOL_SELECTION":
      return "Decide";
    case "SENDING_COMMAND":
      return "Act";
    case "RECEIVING_RESULT":
    case "ANALYZING":
      return "Observe";
    case "ERROR":
      return "Error";
    default:
      return "Idle";
  }
}

export function AIModelBrain() {
  const { brain, status, prefer2d, selectedTool, liveEvents, events, mode } = useCommandCenter();
  const model = status?.model || {};
  const [copied, setCopied] = useState(false);
  const hash = String(model.adapter_sha256_prefix || model.adapter_sha256 || "—");
  const frozen = model.frozen === true || String(model.adapter || "").toUpperCase().includes("FROZEN");
  const decision = useMemo(() => {
    if (mode === "LIVE_SESSION") {
      const last = [...liveEvents].reverse().find((e) =>
        ["tool.proposed", "authorization.approved", "authorization.rejected", "agent.state_changed"].includes(
          e.event_type,
        ),
      );
      if (!last) return "—";
      return `${last.event_type}${last.tool_id ? ` · ${last.tool_id}` : ""}`;
    }
    const last = [...events].reverse()[0];
    return last ? `${last.category}: ${last.summary}` : "—";
  }, [mode, liveEvents, events]);

  const copyHash = async () => {
    if (!hash || hash === "—") return;
    try {
      await navigator.clipboard?.writeText(hash);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1200);
    } catch {
      /* ignore */
    }
  };

  return (
    <section className="panel zone-panel">
      <div className="panel-h">
        <span>AI BRAIN</span>
        <span className={`pill ${brain === "ERROR" ? "bad" : frozen ? "ok" : "warn"}`}>
          <span className="dot" />
          {frozen ? "FROZEN" : "MODEL"} · {brain}
        </span>
      </div>
      <div className="panel-b zone-body">
        <div className="scene-wrap scene-compact">
          {prefer2d ? (
            <div className="fallback-2d">
              <div
                className="fallback-orb"
                style={{ borderColor: brain === "ERROR" ? "var(--red)" : "var(--cyan)" }}
              />
              <div>{brain}</div>
            </div>
          ) : (
            <Canvas camera={{ position: [0, 0, 4.2], fov: 42 }} dpr={[1, 1.5]}>
              <ambientLight intensity={0.35} />
              <pointLight position={[3, 3, 4]} intensity={1.2} color="#00d4ff" />
              <Suspense fallback={null}>
                <BrainMesh state={brain} />
              </Suspense>
            </Canvas>
          )}
        </div>
        <dl className="kv-list compact-kv">
          <div>
            <dt>Model</dt>
            <dd>
              {String(model.base || "Qwen3.5-9B")} · {String(model.adapter || "FROZEN LoRA")}
            </dd>
          </div>
          <div>
            <dt>Adapter</dt>
            <dd className="hash-row">
              <code>{hash}</code>
              <button type="button" className="btn ghost compact" onClick={() => void copyHash()}>
                {copied ? "Copied" : "Copy"}
              </button>
            </dd>
          </div>
          <div>
            <dt>OODA</dt>
            <dd>{oodaLabel(brain)}</dd>
          </div>
          <div>
            <dt>Decision</dt>
            <dd>{decision}</dd>
          </div>
          <div>
            <dt>Tool</dt>
            <dd>{selectedTool || "—"}</dd>
          </div>
        </dl>
      </div>
    </section>
  );
}
