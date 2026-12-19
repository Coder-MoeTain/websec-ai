import { useEffect, useMemo, useState } from "react";

type Pack = Record<string, unknown> | null;

const WORKSPACES = [
  { id: "overview", label: "Overview", hash: "overview" },
  { id: "issues", label: "Issues", hash: "issues" },
  { id: "repositories", label: "Repositories", hash: "repositories" },
  { id: "dataset", label: "Datasets", hash: "dataset" },
  { id: "passive", label: "Scans", hash: "passive" },
  { id: "reports", label: "Reports", hash: "reports" },
  { id: "readiness", label: "Readiness", hash: "readiness" },
  { id: "train", label: "Train", hash: "train" },
  { id: "model", label: "Model", hash: "model" },
  { id: "experiments", label: "Experiments", hash: "experiments" },
  { id: "evaluate", label: "Evaluate", hash: "evaluate" },
  { id: "detect", label: "Detect", hash: "detect" },
  { id: "pilot", label: "Pilot", hash: "pilot" },
  { id: "settings", label: "Console settings", hash: "settings" },
  { id: "documentation", label: "Docs", hash: "documentation" },
] as const;

async function getJson(path: string): Promise<Pack> {
  const r = await fetch(path, { credentials: "same-origin" });
  if (!r.ok) throw new Error(`${path} HTTP ${r.status}`);
  return (await r.json()) as Record<string, unknown>;
}

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <div className="kpi-card">
      <span className="kpi-card-label">{label}</span>
      <strong className="kpi-card-value research-value">{value}</strong>
    </div>
  );
}

export function ResearchPage() {
  const [status, setStatus] = useState<Pack>(null);
  const [dataset, setDataset] = useState<Pack>(null);
  const [model, setModel] = useState<Pack>(null);
  const [train, setTrain] = useState<Pack>(null);
  const [error, setError] = useState<string | null>(null);
  const [workspace, setWorkspace] = useState<(typeof WORKSPACES)[number]["hash"]>("dataset");

  useEffect(() => {
    void Promise.all([
      getJson("/api/status"),
      getJson("/api/dataset/summary"),
      getJson("/api/model"),
      getJson("/api/train/status"),
    ])
      .then(([s, d, m, t]) => {
        setStatus(s);
        setDataset(d);
        setModel(m);
        setTrain(t);
      })
      .catch((e: Error) => setError(e.message));
  }, []);

  const readiness = (status?.readiness || {}) as Record<string, unknown>;
  const checks = (readiness.checks || {}) as Record<string, unknown>;
  const ready =
    checks.train_nonempty && checks.validation_nonempty && checks.test_disjoint_from_train
      ? "Ready"
      : status
        ? "Review"
        : "—";
  const checkpoint = model?.checkpoint;
  const modelLabel =
    typeof checkpoint === "object" && checkpoint
      ? (checkpoint as Record<string, unknown>).present
        ? "CodeBERT checkpoint"
        : "FROZEN research model"
      : String(model?.name ?? "FROZEN research model");

  const frameSrc = useMemo(() => `/?embed=1#${workspace}`, [workspace]);

  return (
    <div className="page-wrap research-page" data-testid="research-page">
      {error ? <p className="empty-state warn-text">{error}</p> : null}
      <section className="kpi-grid">
        <Stat label="Dataset records" value={String(dataset?.validated_records ?? "—")} />
        <Stat label="Train state" value={String(train?.status ?? "idle")} />
        <Stat label="Model" value={modelLabel} />
        <Stat label="Readiness" value={ready} />
      </section>
      <section className="panel">
        <div className="panel-h">
          <span>Research workspace</span>
        </div>
        <div className="panel-b">
          <p className="meta-line">
            Datasets, training, model, evaluation, detect, pilot, scans, reports, and console settings stay in this view.
          </p>
          <div className="btn-row research-links">
            {WORKSPACES.map((item) => (
              <button
                key={item.id}
                type="button"
                className={`btn ghost compact ${workspace === item.hash ? "active" : ""}`}
                onClick={() => setWorkspace(item.hash)}
              >
                {item.label}
              </button>
            ))}
            <a className="btn" href="/">
              Open research console
            </a>
            <a className="btn ghost" href="/#dataset">
              Datasets
            </a>
            <a className="btn ghost" href="/#train">
              Train
            </a>
            <a className="btn ghost" href="/#evaluate">
              Evaluate
            </a>
            <a className="btn ghost" href="/#detect">
              Detect
            </a>
            <a className="btn ghost" href="/#passive">
              Scans
            </a>
          </div>
          <iframe
            className="research-frame"
            title={`${workspace} research workspace`}
            src={frameSrc}
            data-testid="research-frame"
          />
        </div>
      </section>
    </div>
  );
}
