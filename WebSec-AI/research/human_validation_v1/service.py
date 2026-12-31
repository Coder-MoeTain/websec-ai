"""Human Validation Center service layer."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from research.human_validation_v1 import CONFIDENCE, DECISIONS, PROTOCOL_VERSION
from research.human_validation_v1 import importer, metrics, store
from src.web.auth import Principal

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_MAX_TEXT = 20_000
MANAGER_ROLES = {"researcher", "admin"}


class HVError(Exception):
    def __init__(self, code: str, message: str, status_code: int = 400):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def actor_id(principal: Principal) -> str:
    return principal.token_fingerprint


def is_manager(principal: Principal) -> bool:
    return principal.role in MANAGER_ROLES


def sanitize_text(value: str | None, *, field: str, required: bool = False, limit: int = _MAX_TEXT) -> str:
    text = "" if value is None else str(value)
    text = _CONTROL.sub("", text).strip()
    if required and not text:
        raise HVError("validation_error", f"{field} is required.")
    if len(text) > limit:
        raise HVError("validation_error", f"{field} exceeds {limit} characters.")
    return text


def content_hash(payload: dict[str, Any]) -> str:
    blob = json.dumps(payload, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def audit(
    conn,
    principal: Principal,
    event: str,
    *,
    project_id: str | None = None,
    case_id: str | None = None,
    detail: dict[str, Any] | None = None,
) -> None:
    safe = dict(detail or {})
    for key in ("rationale", "evidence", "body", "answer", "code", "gold"):
        safe.pop(key, None)
    conn.execute(
        """
        INSERT INTO human_validation_audit_logs
            (at, actor_user_id, actor_role, event, project_id, case_id, detail_json)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            utc_now(),
            actor_id(principal),
            principal.role,
            event,
            project_id,
            case_id,
            json.dumps(safe, ensure_ascii=False),
        ),
    )


def ensure_imported() -> None:
    with store.session() as conn:
        existing = conn.execute("SELECT COUNT(*) AS n FROM human_validation_projects").fetchone()["n"]
        if existing:
            return
        packages = importer.load_all_packages()
        now = utc_now()
        conn.execute("BEGIN")
        try:
            for package in packages:
                project_id = uuid.uuid4().hex
                conn.execute(
                    """
                    INSERT INTO human_validation_projects
                    (id, slug, name, description, dataset_version, dataset_manifest_hash,
                     protocol_version, status, source_kind, n_source_cases, import_hash,
                     export_status, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'none', ?, ?)
                    """,
                    (
                        project_id,
                        package["slug"],
                        package["name"],
                        package["description"],
                        package["dataset_version"],
                        package["dataset_manifest_hash"],
                        PROTOCOL_VERSION,
                        package["status"],
                        package["source_kind"],
                        package["n_source_cases"],
                        package["import_hash"],
                        now,
                        now,
                    ),
                )
                for item in package["cases"]:
                    case_id = uuid.uuid4().hex
                    conn.execute(
                        """
                        INSERT INTO human_validation_cases
                        (id, project_id, blinded_id, case_version, content_hash, title,
                         description, instructions, context_json, status)
                        VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?, 'unreviewed')
                        """,
                        (
                            case_id,
                            project_id,
                            item["blinded_id"],
                            item["content_hash"],
                            item["title"],
                            item["description"],
                            item["instructions"],
                            json.dumps(item["context"], ensure_ascii=False),
                        ),
                    )
                    for evidence in item["evidence"]:
                        body = evidence["body"]
                        conn.execute(
                            """
                            INSERT INTO human_validation_evidence
                            (id, case_id, kind, label, body, content_hash)
                            VALUES (?, ?, ?, ?, ?, ?)
                            """,
                            (
                                uuid.uuid4().hex,
                                case_id,
                                evidence["kind"],
                                evidence["label"],
                                body,
                                importer.sha256_text(body),
                            ),
                        )
                    hidden = package["hidden"].get(item["blinded_id"]) or {}
                    conn.execute(
                        "INSERT INTO human_validation_hidden_maps(case_id, map_json) VALUES (?, ?)",
                        (case_id, json.dumps(hidden, ensure_ascii=False)),
                    )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise


def _project(conn, project_id: str) -> dict[str, Any]:
    row = store.row_dict(conn.execute("SELECT * FROM human_validation_projects WHERE id = ?", (project_id,)).fetchone())
    if not row:
        raise HVError("not_found", "Project not found.", 404)
    return row


def _case(conn, case_id: str) -> dict[str, Any]:
    row = store.row_dict(conn.execute("SELECT * FROM human_validation_cases WHERE id = ?", (case_id,)).fetchone())
    if not row:
        raise HVError("not_found", "Case not found.", 404)
    return row


def _assignment_for(conn, case_id: str, user_id: str) -> dict[str, Any] | None:
    return store.row_dict(
        conn.execute(
            """
            SELECT * FROM human_validation_assignments
            WHERE case_id = ? AND reviewer_user_id = ? AND active = 1
            """,
            (case_id, user_id),
        ).fetchone()
    )


def _locked_review(conn, case_id: str, user_id: str) -> dict[str, Any] | None:
    return store.row_dict(
        conn.execute(
            """
            SELECT * FROM human_validation_reviews
            WHERE case_id = ? AND reviewer_user_id = ? AND locked = 1
            ORDER BY review_version DESC LIMIT 1
            """,
            (case_id, user_id),
        ).fetchone()
    )


def _draft_review(conn, case_id: str, user_id: str) -> dict[str, Any] | None:
    return store.row_dict(
        conn.execute(
            """
            SELECT * FROM human_validation_reviews
            WHERE case_id = ? AND reviewer_user_id = ? AND locked = 0
            ORDER BY review_version DESC LIMIT 1
            """,
            (case_id, user_id),
        ).fetchone()
    )


def _slot_review(conn, case_id: str, slot: str) -> dict[str, Any] | None:
    assignment = store.row_dict(
        conn.execute(
            "SELECT * FROM human_validation_assignments WHERE case_id = ? AND slot = ? AND active = 1",
            (case_id, slot),
        ).fetchone()
    )
    if not assignment:
        return None
    return _locked_review(conn, case_id, assignment["reviewer_user_id"])


def _both_locked(conn, case_id: str) -> bool:
    return _slot_review(conn, case_id, "A") is not None and _slot_review(conn, case_id, "B") is not None


def _review_started(conn, case_id: str) -> bool:
    row = conn.execute(
        "SELECT COUNT(*) AS n FROM human_validation_reviews WHERE case_id = ?",
        (case_id,),
    ).fetchone()
    return int(row["n"]) > 0


def _paginate(rows: list[Any], page: int, page_size: int) -> dict[str, Any]:
    page = max(1, page)
    page_size = min(100, max(1, page_size))
    start = (page - 1) * page_size
    return {
        "page": page,
        "page_size": page_size,
        "total": len(rows),
        "items": rows[start : start + page_size],
    }


def public_case(conn, case: dict[str, Any], principal: Principal, *, include_hidden: bool = False) -> dict[str, Any]:
    evidence = [
        store.row_dict(row)
        for row in conn.execute(
            "SELECT id, kind, label, body, content_hash FROM human_validation_evidence WHERE case_id = ? ORDER BY kind, label",
            (case["id"],),
        )
    ]
    context = json.loads(case["context_json"])
    payload = {
        "id": case["id"],
        "project_id": case["project_id"],
        "case_id": case["blinded_id"],
        "blinded_id": case["blinded_id"],
        "case_version": case["case_version"],
        "content_hash": case["content_hash"],
        "title": case["title"],
        "description": case["description"],
        "instructions": case["instructions"],
        "context": context,
        "evidence": evidence,
        "status": case["status"],
    }
    assignment = _assignment_for(conn, case["id"], actor_id(principal))
    if assignment:
        payload["my_assignment"] = {"slot": assignment["slot"], "status": assignment["status"]}
        draft = _draft_review(conn, case["id"], actor_id(principal))
        locked = _locked_review(conn, case["id"], actor_id(principal))
        payload["my_draft"] = _public_review(draft) if draft else None
        payload["my_review"] = _public_review(locked) if locked else None
    if include_hidden and is_manager(principal) and _both_locked(conn, case["id"]):
        hidden = store.row_dict(
            conn.execute("SELECT map_json FROM human_validation_hidden_maps WHERE case_id = ?", (case["id"],)).fetchone()
        )
        # Hidden maps stay off reviewer payloads. Managers still do not receive gold or arm
        # labels through the default case endpoint.
        _ = hidden
    return payload


def _public_review(row: dict[str, Any] | None) -> dict[str, Any] | None:
    if not row:
        return None
    return {
        "id": row["id"],
        "project_id": row["project_id"],
        "case_id": row["case_id"],
        "reviewer_user_id": row["reviewer_user_id"],
        "decision": row["decision"],
        "confidence": row["confidence"],
        "rationale": row["rationale"],
        "evidence_references": row["evidence_references"],
        "submitted_at": row["submitted_at"],
        "review_version": row["review_version"],
        "content_hash": row["content_hash"],
        "case_hash": row["case_hash"],
        "protocol_version": row["protocol_version"],
        "locked": bool(row["locked"]),
        "is_draft": bool(row["is_draft"]),
    }


def project_statistics(conn, project_id: str) -> dict[str, Any]:
    cases = conn.execute(
        "SELECT id FROM human_validation_cases WHERE project_id = ?", (project_id,)
    ).fetchall()
    total = len(cases)
    assigned = conn.execute(
        """
        SELECT COUNT(DISTINCT case_id) AS n FROM human_validation_assignments
        WHERE project_id = ? AND active = 1 AND slot IN ('A', 'B')
        """,
        (project_id,),
    ).fetchone()["n"]
    locked = conn.execute(
        "SELECT COUNT(*) AS n FROM human_validation_reviews WHERE project_id = ? AND locked = 1",
        (project_id,),
    ).fetchone()["n"]
    pending = max(0, (total * 2) - locked)
    a_done = 0
    b_done = 0
    disagreements = 0
    adjudication_pending = 0
    both = 0
    for case in cases:
        review_a = _slot_review(conn, case["id"], "A")
        review_b = _slot_review(conn, case["id"], "B")
        if review_a:
            a_done += 1
        if review_b:
            b_done += 1
        if review_a and review_b:
            both += 1
            if review_a["decision"] != review_b["decision"]:
                disagreements += 1
                adj = conn.execute(
                    "SELECT id FROM human_validation_adjudications WHERE case_id = ?",
                    (case["id"],),
                ).fetchone()
                if adj is None:
                    adjudication_pending += 1
    progress = round(100.0 * both / total, 2) if total else 0.0
    return {
        "total_cases": total,
        "assigned_cases": assigned,
        "pending_reviews": pending,
        "completed_reviews": locked,
        "reviewer_a_completion": a_done,
        "reviewer_b_completion": b_done,
        "disagreement_count": disagreements,
        "adjudication_pending": adjudication_pending,
        "paired_complete": both,
        "validation_progress": progress,
    }


def list_projects(principal: Principal) -> list[dict[str, Any]]:
    ensure_imported()
    with store.session() as conn:
        rows = [store.row_dict(r) for r in conn.execute("SELECT * FROM human_validation_projects ORDER BY name")]
        out = []
        for project in rows:
            stats = project_statistics(conn, project["id"])
            item = {**project, "statistics": stats}
            if not is_manager(principal):
                assigned = conn.execute(
                    """
                    SELECT COUNT(*) AS n FROM human_validation_assignments
                    WHERE project_id = ? AND reviewer_user_id = ? AND active = 1
                    """,
                    (project["id"], actor_id(principal)),
                ).fetchone()["n"]
                if assigned == 0 and principal.role in {"viewer", "analyst"}:
                    continue
                item["assigned_to_me"] = assigned
            out.append(item)
        return out


def create_project(principal: Principal, payload: dict[str, Any]) -> dict[str, Any]:
    if not is_manager(principal):
        raise HVError("forbidden", "Only researchers and admins can create projects.", 403)
    name = sanitize_text(payload.get("name"), field="name", required=True, limit=200)
    slug = sanitize_text(payload.get("slug") or name.lower().replace(" ", "-"), field="slug", required=True, limit=80)
    description = sanitize_text(payload.get("description") or "", field="description", limit=2000)
    with store.session() as conn:
        project_id = uuid.uuid4().hex
        now = utc_now()
        conn.execute("BEGIN")
        try:
            conn.execute(
                """
                INSERT INTO human_validation_projects
                (id, slug, name, description, dataset_version, dataset_manifest_hash,
                 protocol_version, status, source_kind, n_source_cases, import_hash,
                 export_status, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'empty', 'custom', 0, NULL, 'none', ?, ?)
                """,
                (
                    project_id,
                    slug,
                    name,
                    description,
                    sanitize_text(payload.get("dataset_version") or "custom", field="dataset_version", limit=80),
                    sanitize_text(payload.get("dataset_manifest_hash") or "none", field="dataset_manifest_hash", limit=128),
                    PROTOCOL_VERSION,
                    now,
                    now,
                ),
            )
            audit(conn, principal, "project_created", project_id=project_id, detail={"slug": slug})
            conn.execute("COMMIT")
        except Exception as exc:
            conn.execute("ROLLBACK")
            if "UNIQUE" in str(exc):
                raise HVError("conflict", "Project slug already exists.", 409) from exc
            raise
        return _project(conn, project_id)


def get_project(principal: Principal, project_id: str) -> dict[str, Any]:
    ensure_imported()
    with store.session() as conn:
        project = _project(conn, project_id)
        if not is_manager(principal):
            assigned = conn.execute(
                """
                SELECT COUNT(*) AS n FROM human_validation_assignments
                WHERE project_id = ? AND reviewer_user_id = ? AND active = 1
                """,
                (project_id, actor_id(principal)),
            ).fetchone()["n"]
            if assigned == 0:
                audit(conn, principal, "access_denied", project_id=project_id, detail={"reason": "unassigned"})
                raise HVError("forbidden", "You are not assigned to this project.", 403)
        stats = project_statistics(conn, project_id)
        assignments = [
            store.row_dict(r)
            for r in conn.execute(
                """
                SELECT slot, COUNT(*) AS n FROM human_validation_assignments
                WHERE project_id = ? AND active = 1 GROUP BY slot
                """,
                (project_id,),
            )
        ]
        return {
            **project,
            "review_protocol": {
                "version": project["protocol_version"],
                "decisions": list(DECISIONS),
                "confidence": list(CONFIDENCE),
                "rationale_required": True,
                "independent_reviewers": 2,
            },
            "assignment_status": {row["slot"]: row["n"] for row in assignments},
            "statistics": stats,
            "review_progress": stats["validation_progress"],
        }


def get_statistics(principal: Principal, project_id: str) -> dict[str, Any]:
    get_project(principal, project_id)
    with store.session() as conn:
        return project_statistics(conn, project_id)


def list_cases(
    principal: Principal,
    project_id: str,
    *,
    page: int = 1,
    page_size: int = 25,
    query: str = "",
    status: str = "",
) -> dict[str, Any]:
    ensure_imported()
    with store.session() as conn:
        _project(conn, project_id)
        rows = [
            store.row_dict(r)
            for r in conn.execute(
                "SELECT * FROM human_validation_cases WHERE project_id = ? ORDER BY blinded_id",
                (project_id,),
            )
        ]
        visible = []
        for case in rows:
            if is_manager(principal):
                visible.append(case)
                continue
            if _assignment_for(conn, case["id"], actor_id(principal)):
                visible.append(case)
        if query:
            q = query.lower()
            visible = [c for c in visible if q in c["blinded_id"].lower() or q in c["description"].lower()]
        if status:
            visible = [c for c in visible if c["status"] == status]
        items = [
            {
                "id": c["id"],
                "blinded_id": c["blinded_id"],
                "title": c["title"],
                "status": c["status"],
                "content_hash": c["content_hash"],
            }
            for c in visible
        ]
        if not is_manager(principal) and not items:
            audit(conn, principal, "access_denied", project_id=project_id, detail={"reason": "no_assigned_cases"})
        return _paginate(items, page, page_size)


def get_case(principal: Principal, case_id: str) -> dict[str, Any]:
    ensure_imported()
    with store.session() as conn:
        case = _case(conn, case_id)
        assignment = _assignment_for(conn, case_id, actor_id(principal))
        if not is_manager(principal) and assignment is None:
            audit(conn, principal, "access_denied", project_id=case["project_id"], case_id=case_id, detail={"reason": "unassigned_case"})
            raise HVError("forbidden", "You cannot access this case.", 403)
        return public_case(conn, case, principal)


def register_reviewer(principal: Principal, payload: dict[str, Any]) -> dict[str, Any]:
    if principal.role != "admin" and not is_manager(principal):
        raise HVError("forbidden", "Only researchers and admins can register reviewers.", 403)
    user_id = sanitize_text(payload.get("user_id"), field="user_id", required=True, limit=64)
    display_name = sanitize_text(payload.get("display_name") or user_id, field="display_name", required=True, limit=120)
    role = sanitize_text(payload.get("role") or "reviewer", field="role", limit=40)
    with store.session() as conn:
        conn.execute("BEGIN")
        try:
            conn.execute(
                """
                INSERT INTO human_validation_reviewers(user_id, display_name, role, created_at, created_by)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET display_name = excluded.display_name, role = excluded.role
                """,
                (user_id, display_name, role, utc_now(), actor_id(principal)),
            )
            audit(conn, principal, "reviewer_registered", detail={"user_id": user_id})
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        return store.row_dict(
            conn.execute("SELECT * FROM human_validation_reviewers WHERE user_id = ?", (user_id,)).fetchone()
        )


def create_assignment(principal: Principal, payload: dict[str, Any]) -> dict[str, Any]:
    if not is_manager(principal):
        raise HVError("forbidden", "Only researchers and admins can assign reviewers.", 403)
    project_id = sanitize_text(payload.get("project_id"), field="project_id", required=True, limit=64)
    case_id = sanitize_text(payload.get("case_id"), field="case_id", required=True, limit=64)
    reviewer_user_id = sanitize_text(payload.get("reviewer_user_id"), field="reviewer_user_id", required=True, limit=64)
    slot = sanitize_text(payload.get("slot"), field="slot", required=True, limit=16).upper()
    reason = sanitize_text(payload.get("reason") or "", field="reason", limit=500)
    if slot not in {"A", "B", "ADJUDICATOR"}:
        raise HVError("validation_error", "slot must be A, B, or ADJUDICATOR.")
    with store.session() as conn:
        _project(conn, project_id)
        case = _case(conn, case_id)
        if case["project_id"] != project_id:
            raise HVError("validation_error", "Case does not belong to the project.")
        other = conn.execute(
            """
            SELECT reviewer_user_id, slot FROM human_validation_assignments
            WHERE case_id = ? AND active = 1 AND slot IN ('A', 'B')
            """,
            (case_id,),
        ).fetchall()
        for row in other:
            if row["slot"] != slot and row["reviewer_user_id"] == reviewer_user_id:
                raise HVError("conflict", "Reviewer A and Reviewer B must be different users.", 409)
            if row["reviewer_user_id"] == reviewer_user_id and row["slot"] != slot:
                raise HVError("conflict", "A reviewer cannot hold both identities on the same case.", 409)
        existing = store.row_dict(
            conn.execute(
                "SELECT * FROM human_validation_assignments WHERE case_id = ? AND slot = ? AND active = 1",
                (case_id, slot),
            ).fetchone()
        )
        started = _review_started(conn, case_id)
        if existing and existing["reviewer_user_id"] != reviewer_user_id:
            if started and not reason:
                raise HVError(
                    "validation_error",
                    "Reassignment after review starts requires an administrative reason.",
                )
            if started and principal.role != "admin":
                raise HVError("forbidden", "Only an admin can reassign after review starts.", 403)
        conn.execute("BEGIN")
        try:
            if existing:
                conn.execute(
                    "UPDATE human_validation_assignments SET active = 0, status = 'reassigned' WHERE id = ?",
                    (existing["id"],),
                )
            assignment_id = uuid.uuid4().hex
            conn.execute(
                """
                INSERT INTO human_validation_assignments
                (id, project_id, case_id, reviewer_user_id, slot, status, assigned_at, assigned_by, reassignment_reason, active)
                VALUES (?, ?, ?, ?, ?, 'assigned', ?, ?, ?, 1)
                """,
                (
                    assignment_id,
                    project_id,
                    case_id,
                    reviewer_user_id,
                    slot,
                    utc_now(),
                    actor_id(principal),
                    reason or None,
                ),
            )
            event = "assignment_reassigned" if existing else "assignment_created"
            audit(
                conn,
                principal,
                event,
                project_id=project_id,
                case_id=case_id,
                detail={"slot": slot, "reviewer_user_id": reviewer_user_id, "reason": reason or None},
            )
            conn.execute("COMMIT")
        except Exception as exc:
            conn.execute("ROLLBACK")
            if "UNIQUE" in str(exc):
                raise HVError("conflict", "Assignment constraint failed.", 409) from exc
            raise
        return store.row_dict(
            conn.execute("SELECT * FROM human_validation_assignments WHERE id = ?", (assignment_id,)).fetchone()
        )


def assign_project_slots(principal: Principal, project_id: str, reviewer_a: str, reviewer_b: str) -> dict[str, Any]:
    if reviewer_a == reviewer_b:
        raise HVError("conflict", "Reviewer A and Reviewer B must be different users.", 409)
    with store.session() as conn:
        cases = [row["id"] for row in conn.execute("SELECT id FROM human_validation_cases WHERE project_id = ?", (project_id,))]
    created = []
    for case_id in cases:
        created.append(create_assignment(principal, {"project_id": project_id, "case_id": case_id, "reviewer_user_id": reviewer_a, "slot": "A"}))
        created.append(create_assignment(principal, {"project_id": project_id, "case_id": case_id, "reviewer_user_id": reviewer_b, "slot": "B"}))
    return {"assigned": len(created), "cases": len(cases)}


def my_assignments(principal: Principal) -> list[dict[str, Any]]:
    ensure_imported()
    with store.session() as conn:
        rows = conn.execute(
            """
            SELECT a.*, c.blinded_id, c.title, p.name AS project_name
            FROM human_validation_assignments a
            JOIN human_validation_cases c ON c.id = a.case_id
            JOIN human_validation_projects p ON p.id = a.project_id
            WHERE a.reviewer_user_id = ? AND a.active = 1
            ORDER BY p.name, c.blinded_id
            """,
            (actor_id(principal),),
        ).fetchall()
        return [store.row_dict(r) for r in rows]


def project_assignments(principal: Principal, project_id: str) -> dict[str, Any]:
    if not is_manager(principal):
        raise HVError("forbidden", "Assignment management requires researcher or admin.", 403)
    with store.session() as conn:
        _project(conn, project_id)
        rows = [
            store.row_dict(r)
            for r in conn.execute(
                """
                SELECT a.*, c.blinded_id FROM human_validation_assignments a
                JOIN human_validation_cases c ON c.id = a.case_id
                WHERE a.project_id = ? AND a.active = 1
                ORDER BY c.blinded_id, a.slot
                """,
                (project_id,),
            )
        ]
        stats = project_statistics(conn, project_id)
        reviewers = [
            store.row_dict(r) for r in conn.execute("SELECT * FROM human_validation_reviewers ORDER BY display_name")
        ]
        return {"assignments": rows, "statistics": stats, "reviewers": reviewers}


def _validate_decision_fields(payload: dict[str, Any], *, submitting: bool) -> dict[str, str]:
    decision = sanitize_text(payload.get("decision") or "", field="decision", required=submitting, limit=32).upper()
    confidence = sanitize_text(payload.get("confidence") or "", field="confidence", required=submitting, limit=16).upper()
    rationale = sanitize_text(payload.get("rationale") or "", field="rationale", required=submitting)
    evidence = sanitize_text(payload.get("evidence_references") or "", field="evidence_references", required=False)
    if submitting:
        if decision not in DECISIONS:
            raise HVError("validation_error", "decision must be SUPPORTED, NOT_SUPPORTED, or UNDETERMINED.")
        if confidence not in CONFIDENCE:
            raise HVError("validation_error", "confidence must be HIGH, MEDIUM, or LOW.")
    return {
        "decision": decision,
        "confidence": confidence,
        "rationale": rationale,
        "evidence_references": evidence,
    }


def submit_review(principal: Principal, payload: dict[str, Any]) -> dict[str, Any]:
    if actor_id(principal) == "open":
        raise HVError(
            "forbidden",
            "Review submission requires a distinct authenticated reviewer token.",
            403,
        )
    case_id = sanitize_text(payload.get("case_id"), field="case_id", required=True, limit=64)
    submitting = bool(payload.get("submit", True))
    fields = _validate_decision_fields(payload, submitting=submitting)
    expected_hash = sanitize_text(payload.get("case_hash") or "", field="case_hash", required=submitting, limit=128)
    with store.session() as conn:
        case = _case(conn, case_id)
        assignment = _assignment_for(conn, case_id, actor_id(principal))
        if assignment is None or assignment["slot"] not in {"A", "B"}:
            audit(conn, principal, "access_denied", project_id=case["project_id"], case_id=case_id, detail={"reason": "not_assigned_reviewer"})
            raise HVError("forbidden", "You are not assigned to review this case.", 403)
        if expected_hash and expected_hash != case["content_hash"]:
            raise HVError("conflict", "Case hash does not match the imported case version.", 409)
        locked = _locked_review(conn, case_id, actor_id(principal))
        if locked:
            raise HVError("conflict", "Submitted reviews are immutable.", 409)
        draft = _draft_review(conn, case_id, actor_id(principal))
        review_id = draft["id"] if draft else uuid.uuid4().hex
        version = draft["review_version"] if draft else 1
        now = utc_now() if submitting else None
        digest = content_hash(
            {
                "case_id": case_id,
                "reviewer_user_id": actor_id(principal),
                "decision": fields["decision"],
                "confidence": fields["confidence"],
                "rationale": fields["rationale"],
                "evidence_references": fields["evidence_references"],
                "case_hash": case["content_hash"],
                "protocol_version": PROTOCOL_VERSION,
            }
        )
        conn.execute("BEGIN IMMEDIATE")
        try:
            if draft:
                conn.execute(
                    """
                    UPDATE human_validation_reviews
                    SET decision = ?, confidence = ?, rationale = ?, evidence_references = ?,
                        submitted_at = ?, content_hash = ?, locked = ?, is_draft = ?
                    WHERE id = ? AND locked = 0
                    """,
                    (
                        fields["decision"] or None,
                        fields["confidence"] or None,
                        fields["rationale"] or None,
                        fields["evidence_references"] or None,
                        now,
                        digest,
                        1 if submitting else 0,
                        0 if submitting else 1,
                        review_id,
                    ),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO human_validation_reviews
                    (id, project_id, case_id, reviewer_user_id, decision, confidence, rationale,
                     evidence_references, submitted_at, review_version, content_hash, case_hash,
                     protocol_version, locked, is_draft)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        review_id,
                        case["project_id"],
                        case_id,
                        actor_id(principal),
                        fields["decision"] or None,
                        fields["confidence"] or None,
                        fields["rationale"] or None,
                        fields["evidence_references"] or None,
                        now,
                        version,
                        digest,
                        case["content_hash"],
                        PROTOCOL_VERSION,
                        1 if submitting else 0,
                        0 if submitting else 1,
                    ),
                )
            if submitting:
                conn.execute(
                    "UPDATE human_validation_assignments SET status = 'submitted' WHERE id = ?",
                    (assignment["id"],),
                )
                if _both_locked(conn, case_id):
                    review_a = _slot_review(conn, case_id, "A")
                    review_b = _slot_review(conn, case_id, "B")
                    status = "agreed" if review_a["decision"] == review_b["decision"] else "disagreement"
                    conn.execute("UPDATE human_validation_cases SET status = ? WHERE id = ?", (status, case_id))
                else:
                    conn.execute("UPDATE human_validation_cases SET status = 'in_review' WHERE id = ?", (case_id,))
                audit(
                    conn,
                    principal,
                    "review_submitted",
                    project_id=case["project_id"],
                    case_id=case_id,
                    detail={
                        "review_id": review_id,
                        "decision": fields["decision"],
                        "case_hash": case["content_hash"],
                        "content_hash": digest,
                        "protocol_version": PROTOCOL_VERSION,
                    },
                )
            else:
                audit(conn, principal, "review_draft_saved", project_id=case["project_id"], case_id=case_id, detail={"review_id": review_id})
            conn.execute("COMMIT")
        except Exception as exc:
            conn.execute("ROLLBACK")
            if "UNIQUE" in str(exc):
                raise HVError("conflict", "Duplicate review submission prevented.", 409) from exc
            raise
        return _public_review(
            store.row_dict(conn.execute("SELECT * FROM human_validation_reviews WHERE id = ?", (review_id,)).fetchone())
        )


def my_reviews(principal: Principal) -> list[dict[str, Any]]:
    with store.session() as conn:
        rows = conn.execute(
            """
            SELECT * FROM human_validation_reviews
            WHERE reviewer_user_id = ?
            ORDER BY submitted_at DESC, review_version DESC
            """,
            (actor_id(principal),),
        ).fetchall()
        return [_public_review(store.row_dict(r)) for r in rows]


def get_review(principal: Principal, review_id: str) -> dict[str, Any]:
    with store.session() as conn:
        row = store.row_dict(conn.execute("SELECT * FROM human_validation_reviews WHERE id = ?", (review_id,)).fetchone())
        if not row:
            raise HVError("not_found", "Review not found.", 404)
        if row["reviewer_user_id"] == actor_id(principal):
            return _public_review(row)
        if is_manager(principal) and _both_locked(conn, row["case_id"]) and row["locked"]:
            return _public_review(row)
        audit(conn, principal, "access_denied", project_id=row["project_id"], case_id=row["case_id"], detail={"reason": "cross_reviewer"})
        raise HVError("forbidden", "You cannot access another reviewer's submission.", 403)


def _paired_locked(conn, project_id: str) -> tuple[list[tuple[str, str]], int, int, int]:
    cases = conn.execute("SELECT id FROM human_validation_cases WHERE project_id = ?", (project_id,)).fetchall()
    pairs = []
    a_done = 0
    b_done = 0
    for case in cases:
        review_a = _slot_review(conn, case["id"], "A")
        review_b = _slot_review(conn, case["id"], "B")
        if review_a:
            a_done += 1
        if review_b:
            b_done += 1
        if review_a and review_b:
            pairs.append((review_a["decision"], review_b["decision"]))
    return pairs, a_done, b_done, len(cases)


def project_agreement(principal: Principal, project_id: str) -> dict[str, Any]:
    if not is_manager(principal):
        raise HVError("forbidden", "Agreement analysis requires researcher or admin.", 403)
    with store.session() as conn:
        _project(conn, project_id)
        pairs, a_done, b_done, total = _paired_locked(conn, project_id)
        return metrics.agreement_report(
            pairs,
            required_pairs=total,
            reviewer_a_complete=a_done,
            reviewer_b_complete=b_done,
            total_cases=total,
        )


def project_disagreements(principal: Principal, project_id: str) -> dict[str, Any]:
    if not is_manager(principal):
        raise HVError("forbidden", "Disagreement analysis requires researcher or admin.", 403)
    with store.session() as conn:
        _project(conn, project_id)
        items = []
        for case in conn.execute("SELECT * FROM human_validation_cases WHERE project_id = ? ORDER BY blinded_id", (project_id,)):
            if not _both_locked(conn, case["id"]):
                continue
            review_a = _slot_review(conn, case["id"], "A")
            review_b = _slot_review(conn, case["id"], "B")
            if review_a["decision"] == review_b["decision"]:
                continue
            adj = store.row_dict(
                conn.execute("SELECT * FROM human_validation_adjudications WHERE case_id = ?", (case["id"],)).fetchone()
            )
            items.append(
                {
                    "case_id": case["id"],
                    "blinded_id": case["blinded_id"],
                    "review_a": _public_review(review_a),
                    "review_b": _public_review(review_b),
                    "adjudication": adj,
                }
            )
        return {"items": items, "count": len(items)}


def list_adjudications(principal: Principal, project_id: str | None = None) -> list[dict[str, Any]]:
    ensure_imported()
    with store.session() as conn:
        tasks = []
        query = "SELECT * FROM human_validation_cases"
        params: tuple[Any, ...] = ()
        if project_id:
            query += " WHERE project_id = ?"
            params = (project_id,)
        for case in conn.execute(query, params):
            if not _both_locked(conn, case["id"]):
                continue
            review_a = _slot_review(conn, case["id"], "A")
            review_b = _slot_review(conn, case["id"], "B")
            if review_a["decision"] == review_b["decision"]:
                continue
            assignment = _assignment_for(conn, case["id"], actor_id(principal))
            adj = store.row_dict(
                conn.execute("SELECT * FROM human_validation_adjudications WHERE case_id = ?", (case["id"],)).fetchone()
            )
            if not is_manager(principal):
                if assignment is None or assignment["slot"] != "ADJUDICATOR":
                    continue
            evidence = public_case(conn, store.row_dict(case), principal)
            tasks.append(
                {
                    "case": {
                        "id": evidence["id"],
                        "blinded_id": evidence["blinded_id"],
                        "description": evidence["description"],
                        "instructions": evidence["instructions"],
                        "evidence": evidence["evidence"],
                        "context": evidence["context"],
                    },
                    "review_a": {
                        "decision": review_a["decision"],
                        "confidence": review_a["confidence"],
                        "rationale": review_a["rationale"],
                        "evidence_references": review_a["evidence_references"],
                    },
                    "review_b": {
                        "decision": review_b["decision"],
                        "confidence": review_b["confidence"],
                        "rationale": review_b["rationale"],
                        "evidence_references": review_b["evidence_references"],
                    },
                    "adjudication": adj,
                    "status": "complete" if adj else "pending",
                }
            )
        return tasks


def submit_adjudication(principal: Principal, payload: dict[str, Any]) -> dict[str, Any]:
    case_id = sanitize_text(payload.get("case_id"), field="case_id", required=True, limit=64)
    decision = sanitize_text(payload.get("decision"), field="decision", required=True, limit=32).upper()
    rationale = sanitize_text(payload.get("rationale"), field="rationale", required=True)
    evidence = sanitize_text(payload.get("evidence_references") or "", field="evidence_references")
    if decision not in DECISIONS:
        raise HVError("validation_error", "decision must be SUPPORTED, NOT_SUPPORTED, or UNDETERMINED.")
    with store.session() as conn:
        case = _case(conn, case_id)
        if not _both_locked(conn, case_id):
            raise HVError("conflict", "Adjudication requires both independent reviews to be locked.", 409)
        review_a = _slot_review(conn, case_id, "A")
        review_b = _slot_review(conn, case_id, "B")
        if review_a["decision"] == review_b["decision"]:
            raise HVError("conflict", "Adjudication is only created when reviewers disagree.", 409)
        assignment = _assignment_for(conn, case_id, actor_id(principal))
        if not is_manager(principal) and (assignment is None or assignment["slot"] != "ADJUDICATOR"):
            audit(conn, principal, "access_denied", project_id=case["project_id"], case_id=case_id, detail={"reason": "not_adjudicator"})
            raise HVError("forbidden", "You are not authorized to adjudicate this case.", 403)
        existing = conn.execute("SELECT id FROM human_validation_adjudications WHERE case_id = ?", (case_id,)).fetchone()
        if existing:
            raise HVError("conflict", "This case already has an adjudication.", 409)
        adj_id = uuid.uuid4().hex
        digest = content_hash({"case_id": case_id, "decision": decision, "rationale": rationale, "actor": actor_id(principal)})
        conn.execute("BEGIN")
        try:
            conn.execute(
                """
                INSERT INTO human_validation_adjudications
                (id, project_id, case_id, adjudicator_user_id, decision, rationale, evidence_references,
                 submitted_at, content_hash, protocol_version, review_a_id, review_b_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    adj_id,
                    case["project_id"],
                    case_id,
                    actor_id(principal),
                    decision,
                    rationale,
                    evidence,
                    utc_now(),
                    digest,
                    PROTOCOL_VERSION,
                    review_a["id"],
                    review_b["id"],
                ),
            )
            conn.execute("UPDATE human_validation_cases SET status = 'adjudicated' WHERE id = ?", (case_id,))
            audit(
                conn,
                principal,
                "adjudication_submitted",
                project_id=case["project_id"],
                case_id=case_id,
                detail={"adjudication_id": adj_id, "decision": decision},
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        # Original reviews remain unchanged.
        still_a = _locked_review(conn, case_id, review_a["reviewer_user_id"])
        still_b = _locked_review(conn, case_id, review_b["reviewer_user_id"])
        if still_a["decision"] != review_a["decision"] or still_b["decision"] != review_b["decision"]:
            raise HVError("integrity_error", "Original reviews were altered.", 500)
        return store.row_dict(conn.execute("SELECT * FROM human_validation_adjudications WHERE id = ?", (adj_id,)).fetchone())


def _export_rows(conn, project_id: str) -> dict[str, Any]:
    project = _project(conn, project_id)
    raw = []
    adjudicated = []
    unreviewed = []
    undetermined = []
    for case in conn.execute("SELECT * FROM human_validation_cases WHERE project_id = ? ORDER BY blinded_id", (project_id,)):
        reviews = [
            store.row_dict(r)
            for r in conn.execute(
                "SELECT * FROM human_validation_reviews WHERE case_id = ? AND locked = 1 ORDER BY reviewer_user_id",
                (case["id"],),
            )
        ]
        if not reviews:
            unreviewed.append({"blinded_id": case["blinded_id"], "case_hash": case["content_hash"], "status": "unreviewed"})
            continue
        for review in reviews:
            raw.append(
                {
                    "project_id": project_id,
                    "case_id": case["blinded_id"],
                    "reviewer_id": review["reviewer_user_id"],
                    "decision": review["decision"],
                    "confidence": review["confidence"],
                    "rationale": review["rationale"],
                    "evidence_references": review["evidence_references"],
                    "review_timestamp": review["submitted_at"],
                    "review_protocol_version": review["protocol_version"],
                    "case_hash": review["case_hash"],
                    "label_kind": "raw_independent_human_decision",
                }
            )
            if review["decision"] == "UNDETERMINED":
                undetermined.append({"blinded_id": case["blinded_id"], "reviewer_id": review["reviewer_user_id"]})
        adj = store.row_dict(
            conn.execute("SELECT * FROM human_validation_adjudications WHERE case_id = ?", (case["id"],)).fetchone()
        )
        review_a = _slot_review(conn, case["id"], "A")
        review_b = _slot_review(conn, case["id"], "B")
        final = None
        if review_a and review_b and review_a["decision"] == review_b["decision"]:
            final = review_a["decision"]
        elif adj:
            final = adj["decision"]
        if final:
            adjudicated.append(
                {
                    "project_id": project_id,
                    "case_id": case["blinded_id"],
                    "final_label": final,
                    "source": "agreement" if not adj else "adjudication",
                    "label_kind": "final_adjudicated_or_agreed_label",
                    "case_hash": case["content_hash"],
                }
            )
    pairs, a_done, b_done, total = _paired_locked(conn, project_id)
    agreement = metrics.agreement_report(
        pairs, required_pairs=total, reviewer_a_complete=a_done, reviewer_b_complete=b_done, total_cases=total
    )
    return {
        "project": {
            "id": project["id"],
            "name": project["name"],
            "dataset_version": project["dataset_version"],
            "dataset_manifest_hash": project["dataset_manifest_hash"],
            "protocol_version": project["protocol_version"],
        },
        "raw_independent_human_decisions": raw,
        "final_adjudicated_labels": adjudicated,
        "unreviewed_cases": unreviewed,
        "undetermined_cases": undetermined,
        "agreement_report": agreement,
        "completeness_report": project_statistics(conn, project_id),
        "note": "Model predictions are excluded from human ground-truth exports.",
    }


def create_export(principal: Principal, project_id: str, fmt: str = "json") -> dict[str, Any]:
    if not is_manager(principal):
        raise HVError("forbidden", "Exports require researcher or admin.", 403)
    fmt = fmt.lower()
    if fmt not in {"json", "csv"}:
        raise HVError("validation_error", "format must be json or csv.")
    with store.session() as conn:
        payload = _export_rows(conn, project_id)
        export_id = uuid.uuid4().hex
        directory = store.export_dir()
        directory.mkdir(parents=True, exist_ok=True)
        if fmt == "json":
            path = directory / f"{export_id}.json"
            text = json.dumps(payload, indent=2, ensure_ascii=False)
            path.write_text(text, encoding="utf-8")
        else:
            path = directory / f"{export_id}.csv"
            buffer = io.StringIO()
            writer = csv.DictWriter(
                buffer,
                fieldnames=[
                    "project_id",
                    "case_id",
                    "reviewer_id",
                    "decision",
                    "confidence",
                    "rationale",
                    "evidence_references",
                    "review_timestamp",
                    "review_protocol_version",
                    "case_hash",
                    "label_kind",
                ],
            )
            writer.writeheader()
            for row in payload["raw_independent_human_decisions"]:
                writer.writerow(row)
            text = buffer.getvalue()
            path.write_text(text, encoding="utf-8")
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        conn.execute("BEGIN")
        try:
            conn.execute(
                """
                INSERT INTO human_validation_exports
                (id, project_id, format, created_at, created_by, path, content_hash, includes_pseudonyms)
                VALUES (?, ?, ?, ?, ?, ?, ?, 1)
                """,
                (export_id, project_id, fmt, utc_now(), actor_id(principal), str(path), digest),
            )
            conn.execute(
                "UPDATE human_validation_projects SET export_status = ?, updated_at = ? WHERE id = ?",
                (f"exported_{fmt}", utc_now(), project_id),
            )
            audit(conn, principal, "export_created", project_id=project_id, detail={"export_id": export_id, "format": fmt})
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        return store.row_dict(conn.execute("SELECT * FROM human_validation_exports WHERE id = ?", (export_id,)).fetchone())


def get_export(principal: Principal, export_id: str) -> dict[str, Any]:
    if not is_manager(principal):
        raise HVError("forbidden", "Exports require researcher or admin.", 403)
    with store.session() as conn:
        row = store.row_dict(conn.execute("SELECT * FROM human_validation_exports WHERE id = ?", (export_id,)).fetchone())
        if not row:
            raise HVError("not_found", "Export not found.", 404)
        path = row["path"]
        from pathlib import Path

        file_path = Path(path)
        if not file_path.is_file():
            raise HVError("not_found", "Export file is missing.", 404)
        content = file_path.read_text(encoding="utf-8")
        return {**row, "content": content}


def dashboard(principal: Principal) -> dict[str, Any]:
    projects = list_projects(principal)
    totals = {
        "total_validation_projects": len(projects),
        "total_cases": 0,
        "assigned_cases": 0,
        "pending_reviews": 0,
        "completed_reviews": 0,
        "reviewer_a_completion": 0,
        "reviewer_b_completion": 0,
        "disagreement_count": 0,
        "adjudication_pending": 0,
    }
    for project in projects:
        stats = project["statistics"]
        totals["total_cases"] += stats["total_cases"]
        totals["assigned_cases"] += stats["assigned_cases"]
        totals["pending_reviews"] += stats["pending_reviews"]
        totals["completed_reviews"] += stats["completed_reviews"]
        totals["reviewer_a_completion"] += stats["reviewer_a_completion"]
        totals["reviewer_b_completion"] += stats["reviewer_b_completion"]
        totals["disagreement_count"] += stats["disagreement_count"]
        totals["adjudication_pending"] += stats["adjudication_pending"]
    required = totals["total_cases"]
    totals["validation_progress"] = (
        round(100.0 * (totals["completed_reviews"] / 2) / required, 2) if required else 0.0
    )
    return {
        "identity": {"user_id": actor_id(principal), "role": principal.role, "manager": is_manager(principal)},
        "totals": totals,
        "projects": projects,
        "my_assignments": my_assignments(principal) if actor_id(principal) != "open" else [],
    }


def deny_gold() -> None:
    raise HVError("forbidden", "Sealed gold is not available through the Human Validation API.", 403)
