import { Suspense, useRef } from "react";
import { Canvas, useFrame } from "@react-three/fiber";
import type { Mesh } from "three";
import { useCommandCenter } from "../state/CommandCenterContext";

function LabMesh({ trafficKind }: { trafficKind: string | null }) {
  const ref = useRef<Mesh>(null);
  useFrame((_, dt) => {
    if (ref.current) ref.current.rotation.y += dt * 0.35;
  });
  const color =
    trafficKind === "blocked"
      ? "#ff3b5c"
      : trafficKind === "evidence"
        ? "#d946ef"
        : trafficKind === "response"
          ? "#22c55e"
          : trafficKind === "request"
            ? "#00d4ff"
            : "#6366f1";
  return (
    <group>
      <mesh ref={ref}>
        <boxGeometry args={[1.4, 1.8, 0.7]} />
        <meshStandardMaterial color={color} emissive={color} emissiveIntensity={0.35} metalness={0.5} />
      </mesh>
      <mesh position={[0, 1.2, 0]}>
        <boxGeometry args={[0.9, 0.2, 0.5]} />
        <meshStandardMaterial color="#0ea5e9" emissive="#0ea5e9" emissiveIntensity={0.4} />
      </mesh>
      {/* visual traffic beads */}
      {trafficKind && trafficKind !== "blocked" ? (
        <mesh position={[trafficKind === "request" ? -1.5 : 1.5, 0.2, 0]}>
          <sphereGeometry args={[0.12, 12, 12]} />
          <meshBasicMaterial color={color} />
        </mesh>
      ) : null}
    </group>
  );
}

export function VulnerableLab3D() {
  const { status, assessment, traffic, prefer2d } = useCommandCenter();
  const auth = status?.live_authorization || status?.authorization || {};
  const liveAuth = Boolean(auth.live_session_authorized);
  const recorded = ((status?.authorization || {}).recorded || {}) as Record<string, unknown>;

  return (
    <section className="panel">
      <div className="panel-h">
        <span>VULNERABLE LAB</span>
        <span className={`pill ${liveAuth ? "ok" : "warn"}`}>
          <span className="dot" />
          {liveAuth ? "AUTHORIZED" : "NO LIVE AUTH"}
        </span>
      </div>
      <div className="panel-b">
        <div className="scene-wrap" style={{ height: 210 }}>
          {prefer2d ? (
            <div className="fallback-2d">
              <div className="fallback-orb" style={{ borderRadius: 12, width: 70, height: 90 }} />
              <div>Lab hologram · traffic: {traffic?.kind || "idle"}</div>
            </div>
          ) : (
            <Canvas camera={{ position: [2.2, 1.4, 3.4], fov: 42 }} dpr={[1, 1.5]}>
              <ambientLight intensity={0.4} />
              <pointLight position={[2, 3, 2]} intensity={1.1} color="#00d4ff" />
              <Suspense fallback={null}>
                <LabMesh trafficKind={traffic?.kind || null} />
              </Suspense>
            </Canvas>
          )}
        </div>
        <p className="meta-line">
          Recorded target: <strong>{assessment?.target_recorded || "http://127.0.0.1:3000"}</strong>
        </p>
        <p className="meta-line">
          Live session authorized: <strong>{String(liveAuth)}</strong>
        </p>
        <p className="meta-line">
          Recorded approval: {String(auth.approval_ref || recorded.approval_ref || "—")}
        </p>
        <p className="meta-line">Assessment mode: {assessment?.mode || "—"}</p>
        <p className="meta-line">
          Traffic animation reflects recorded events only — not packet capture.
        </p>
      </div>
    </section>
  );
}
