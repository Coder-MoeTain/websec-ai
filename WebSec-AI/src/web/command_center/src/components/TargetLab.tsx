import { Suspense, useRef } from "react";
import { Canvas, useFrame } from "@react-three/fiber";
import type { Mesh } from "three";
import { useCommandCenter } from "../state/CommandCenterContext";

const LAB_URL = "http://127.0.0.1:3000/";

function LabMesh({ trafficKind }: { trafficKind: string | null }) {
  const ref = useRef<Mesh>(null);
  useFrame((_, dt) => {
    if (ref.current) ref.current.rotation.y += dt * 0.35;
  });
  const color =
    trafficKind === "blocked"
      ? "#f97066"
      : trafficKind === "evidence"
        ? "#a23254"
        : trafficKind === "response"
          ? "#32d583"
          : trafficKind === "request"
            ? "#2dd4bf"
            : "#14958a";
  return (
    <mesh ref={ref}>
      <boxGeometry args={[1.4, 1.8, 0.7]} />
      <meshStandardMaterial color={color} emissive={color} emissiveIntensity={0.35} metalness={0.5} />
    </mesh>
  );
}

export function TargetLab() {
  const { status, traffic, prefer2d, liveSessionStatus } = useCommandCenter();
  const liveAuth = Boolean(status?.live_authorization?.live_session_authorized);
  const gateOpen = Boolean(status?.live_authorization?.live_scan_gate_open);
  const inferOpen = Boolean(status?.live_authorization?.live_infer_gate_open);
  // Never invent reachability — only show if API explicitly provides it
  const reachabilityRaw =
    liveSessionStatus?.target_reachable ??
    liveSessionStatus?.lab_reachable ??
    (status as Record<string, unknown> | null)?.lab_reachable ??
    (status as Record<string, unknown> | null)?.target_reachable;
  const reachability =
    reachabilityRaw === true ? "Reachable" : reachabilityRaw === false ? "Unreachable" : "Unverified";

  return (
    <section className="panel zone-panel">
      <div className="panel-h">
        <span>TARGET LAB</span>
        <span className={`pill ${liveAuth ? "ok" : "warn"}`}>
          <span className="dot" />
          {liveAuth ? "LIVE AUTH" : "NO LIVE AUTH"}
        </span>
      </div>
      <div className="panel-b zone-body">
        <div className="scene-wrap scene-compact">
          {prefer2d ? (
            <div className="fallback-2d">
              <div className="fallback-orb" style={{ borderRadius: 12, width: 64, height: 84 }} />
              <div>{traffic?.kind || "idle"}</div>
            </div>
          ) : (
            <Canvas camera={{ position: [2.2, 1.4, 3.4], fov: 42 }} dpr={[1, 1.5]}>
              <ambientLight intensity={0.4} />
              <pointLight position={[2, 3, 2]} intensity={1.1} color="#2dd4bf" />
              <Suspense fallback={null}>
                <LabMesh trafficKind={traffic?.kind || null} />
              </Suspense>
            </Canvas>
          )}
        </div>
        <dl className="kv-list compact-kv">
          <div>
            <dt>Target</dt>
            <dd>
              <code>{LAB_URL}</code>
            </dd>
          </div>
          <div>
            <dt>Reachability</dt>
            <dd className={reachabilityRaw === true ? "ok-text" : "warn-text"}>{reachability}</dd>
          </div>
          <div>
            <dt>Gates</dt>
            <dd>
              Scan {gateOpen ? "ON" : "OFF"} · Infer {inferOpen ? "ON" : "OFF"}
            </dd>
          </div>
        </dl>
      </div>
    </section>
  );
}
