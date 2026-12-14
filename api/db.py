"""SQLite persistence layer for Lock In auth, email verification, sessions, and courses."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator, Optional

BASE_DIR = Path(__file__).resolve().parent.parent


def get_db_path() -> Path:
    """Resolve the SQLite file path, honoring DATABASE_PATH or serverless tmp fallback."""
    env_path = os.getenv("DATABASE_PATH")
    if env_path:
        return Path(env_path)
    if os.getenv("VERCEL"):
        return Path("/tmp/lockin.db")
    return BASE_DIR / "lockin.db"


@contextmanager
def get_connection() -> Iterator[sqlite3.Connection]:
    """Open a SQLite connection with row access by column name and foreign keys enabled."""
    db_path = get_db_path()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    """Create database tables if they do not already exist."""
    with get_connection() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                personal_email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'student',
                is_email_verified INTEGER NOT NULL DEFAULT 0,
                school_email TEXT,
                is_edu_verified INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS email_verifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                email TEXT NOT NULL,
                purpose TEXT NOT NULL DEFAULT 'primary',
                code_hash TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                used INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_email_verifications_lookup
                ON email_verifications (email, purpose, used);

            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                expires_at TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS courses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                code TEXT NOT NULL,
                title TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS slides (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                course_id INTEGER NOT NULL,
                filename TEXT NOT NULL,
                text_preview TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (course_id) REFERENCES courses(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS assignments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                course_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                due TEXT NOT NULL,
                weight TEXT NOT NULL,
                done INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                FOREIGN KEY (course_id) REFERENCES courses(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS exam_scores (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                course_id INTEGER NOT NULL,
                course_code TEXT NOT NULL,
                title TEXT NOT NULL,
                score INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
                FOREIGN KEY (course_id) REFERENCES courses(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS projects (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                company TEXT NOT NULL,
                logo_text TEXT NOT NULL,
                logo_bg TEXT NOT NULL DEFAULT 'bg-indigo-600',
                department TEXT NOT NULL,
                category TEXT NOT NULL,
                title TEXT NOT NULL,
                matched_course TEXT NOT NULL,
                matched_label TEXT NOT NULL,
                skills_json TEXT NOT NULL,
                est_time TEXT NOT NULL,
                reward TEXT NOT NULL,
                reward_type TEXT NOT NULL DEFAULT 'Stipend',
                difficulty TEXT NOT NULL DEFAULT 'Intermediate',
                deadline TEXT NOT NULL,
                edu_only INTEGER NOT NULL DEFAULT 0,
                hired_count INTEGER NOT NULL DEFAULT 0,
                description TEXT NOT NULL,
                rubric_json TEXT NOT NULL,
                created_by_user_id INTEGER,
                created_at TEXT NOT NULL,
                FOREIGN KEY (created_by_user_id) REFERENCES users(id) ON DELETE SET NULL
            );

            CREATE TABLE IF NOT EXISTS submissions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                url TEXT NOT NULL,
                notes TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'Under Review',
                score TEXT NOT NULL DEFAULT 'Pending',
                feedback TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                evaluated_at TEXT,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE UNIQUE INDEX IF NOT EXISTS idx_submissions_project_user
                ON submissions (project_id, user_id);
            """
        )
        seed_marketplace_projects(conn)


def utc_now() -> datetime:
    """Return the current UTC timestamp."""
    return datetime.now(timezone.utc)


def hash_password(password: str) -> str:
    """Hash a password using PBKDF2-HMAC-SHA256 with a random 16-byte salt."""
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 200_000)
    return f"pbkdf2_sha256${salt}${digest.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored PBKDF2 hash."""
    try:
        algorithm, salt, expected_hex = stored_hash.split("$", 2)
    except ValueError:
        return False
    if algorithm != "pbkdf2_sha256":
        return False
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 200_000)
    return hmac.compare_digest(digest.hex(), expected_hex)


def hash_otp(code: str) -> str:
    """Hash a 6-digit verification code with SHA-256."""
    return hashlib.sha256(code.strip().encode("utf-8")).hexdigest()


def serialize_user(row: sqlite3.Row) -> dict:
    """Convert a SQLite user row into a safe public dictionary (excluding password_hash)."""
    return {
        "id": row["id"],
        "name": row["name"],
        "personal_email": row["personal_email"],
        "role": row["role"],
        "is_email_verified": bool(row["is_email_verified"]),
        "school_email": row["school_email"],
        "is_edu_verified": bool(row["is_edu_verified"]),
        "created_at": row["created_at"],
    }


def create_verification_code(
    conn: sqlite3.Connection,
    user_id: int,
    email: str,
    purpose: str = "primary",
    ttl_minutes: int = 15,
) -> str:
    """Invalidate prior unused codes for this email/purpose and issue a new 6-digit OTP."""
    now = utc_now()
    expires = now + timedelta(minutes=ttl_minutes)
    code = f"{secrets.randbelow(1_000_000):06d}"

    conn.execute(
        "UPDATE email_verifications SET used = 1 WHERE email = ? AND purpose = ? AND used = 0",
        (email.lower(), purpose),
    )
    conn.execute(
        """
        INSERT INTO email_verifications (user_id, email, purpose, code_hash, expires_at, used, created_at)
        VALUES (?, ?, ?, ?, ?, 0, ?)
        """,
        (user_id, email.lower(), purpose, hash_otp(code), expires.isoformat(), now.isoformat()),
    )
    return code


def verify_code(conn: sqlite3.Connection, email: str, code: str, purpose: str = "primary") -> Optional[int]:
    """Validate an OTP code for email/purpose. Returns user_id and marks code used if valid."""
    row = conn.execute(
        """
        SELECT id, user_id, code_hash, expires_at
        FROM email_verifications
        WHERE email = ? AND purpose = ? AND used = 0
        ORDER BY id DESC
        LIMIT 1
        """,
        (email.lower(), purpose),
    ).fetchone()
    if not row:
        return None

    expires_at = datetime.fromisoformat(row["expires_at"])
    if utc_now() > expires_at:
        return None

    if not hmac.compare_digest(row["code_hash"], hash_otp(code)):
        return None

    conn.execute("UPDATE email_verifications SET used = 1 WHERE id = ?", (row["id"],))
    return int(row["user_id"])


def create_session(conn: sqlite3.Connection, user_id: int, ttl_days: int = 7) -> str:
    """Create and persist a bearer session token for an authenticated user."""
    now = utc_now()
    expires = now + timedelta(days=ttl_days)
    token = secrets.token_urlsafe(32)
    conn.execute(
        "INSERT INTO sessions (token, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)",
        (token, user_id, expires.isoformat(), now.isoformat()),
    )
    return token


def get_user_by_token(conn: sqlite3.Connection, token: str) -> Optional[dict]:
    """Return serialized user for a valid, non-expired session token."""
    row = conn.execute(
        """
        SELECT u.*, s.expires_at
        FROM sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.token = ?
        """,
        (token,),
    ).fetchone()
    if not row:
        return None

    if utc_now() > datetime.fromisoformat(row["expires_at"]):
        conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
        return None

    return serialize_user(row)


def seed_marketplace_projects(conn: sqlite3.Connection) -> None:
    """Seed initial company micro-projects once when the projects table is empty."""
    existing = conn.execute("SELECT COUNT(*) AS cnt FROM projects").fetchone()
    if existing and existing["cnt"] > 0:
        return

    now = utc_now().isoformat()
    starter_projects = [
        (
            "Stripe",
            "S",
            "bg-indigo-600",
            "Software Engineering",
            "Software Engineering",
            "Build a Multi-Currency Subscription Checkout Flow",
            "CS / Software Engineering",
            "Relevant to: Data Structures & Web Systems",
            json.dumps(["Python", "REST APIs", "JSON Parsing"]),
            "10-12 hrs",
            "Stipend: $250 + Fast-Track Interview",
            "Stipend",
            "Intermediate",
            "Dec 30, 2026",
            0,
            5,
            "Implement a mock checkout integration parsing dynamic currencies, caching FX rates using efficient hash maps, and handling edge cases for subscription tiers.",
            json.dumps([
                "O(1) currency conversion lookup with clean fallback handling (40%)",
                "Idempotent webhook state transitions & unit test coverage (35%)",
                "Clear API documentation & edge-case notes (25%)",
            ]),
        ),
        (
            "Google Cloud",
            "G",
            "bg-blue-600",
            "Cloud & Infrastructure",
            "Data Science & Analytics",
            "Analyze and Optimize Large Scale Graph Datasets",
            "Algorithms & Linear Algebra",
            "Relevant to: Graphs & Matrix Methods",
            json.dumps(["Graph Algorithms", "BigQuery", "Python"]),
            "15 hrs",
            "Hiring Fast-Track: 2027 Summer Internship",
            "Fast-Track",
            "Advanced",
            "Jan 15, 2027",
            1,
            3,
            "Optimize traversal algorithms on a 1M+ node sparse matrix dataset to identify network bottlenecks. Top 5% evaluated submissions are invited directly to technical interviews.",
            json.dumps([
                "Memory footprint reduction using sparse adjacency structures (45%)",
                "Execution benchmark improvement over baseline BFS/DFS (35%)",
                "Clarity of complexity analysis report (20%)",
            ]),
        ),
        (
            "Atlassian",
            "A",
            "bg-sky-600",
            "Associate Product Manager",
            "Product Management",
            "Design a Feature Spec for Asynchronous Team Collaboration",
            "Product & Business",
            "Relevant to: Product Management & UX",
            json.dumps(["PRD Writing", "User Research", "Wireframing"]),
            "8 hrs",
            "Stipend: $150 + Recruiter Review",
            "Stipend",
            "Beginner",
            "Jan 05, 2027",
            0,
            2,
            "Develop a Product Requirement Document (PRD) and feature roadmap solving notification fatigue in distributed software engineering teams.",
            json.dumps([
                "Problem framing backed by concrete user personas (35%)",
                "Measurable north-star KPIs and A/B test plan (35%)",
                "Scope prioritization and MVP trade-offs (30%)",
            ]),
        ),
        (
            "HSBC Hong Kong",
            "H",
            "bg-rose-600",
            "Quantitative Risk & FinTech",
            "Data Science & Analytics",
            "Real-Time Transaction Fraud Sub-Graph Analyzer",
            "Algorithms & Probability",
            "Relevant to: Graph Theory & Statistics",
            json.dumps(["Python", "Graph Analysis", "Anomaly Detection"]),
            "12 hrs",
            "HKD $3,000 Stipend + Co-op Fast-Track",
            "Stipend",
            "Intermediate",
            "Jan 20, 2027",
            1,
            4,
            "Detect suspicious cyclic transfer clusters in streaming financial ledgers with bounded latency and explainable alert scoring.",
            json.dumps([
                "Cycle detection accuracy and false-positive control (40%)",
                "Streaming throughput & memory efficiency (35%)",
                "Clear risk analyst summary report (25%)",
            ]),
        ),
    ]

    conn.executemany(
        """
        INSERT INTO projects (
            company, logo_text, logo_bg, department, category, title,
            matched_course, matched_label, skills_json, est_time, reward,
            reward_type, difficulty, deadline, edu_only, hired_count,
            description, rubric_json, created_by_user_id, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)
        """,
        [(*p, now) for p in starter_projects],
    )


def _course_icon(code: str) -> str:
    upper = code.upper()
    if upper.startswith("CS") or upper.startswith("COMP"):
        return "box"
    if upper.startswith("MATH") or upper.startswith("STAT") or upper.startswith("AMA"):
        return "percent"
    if upper.startswith("BUS") or upper.startswith("FIN") or upper.startswith("ECON"):
        return "briefcase"
    return "book-open"


def detect_slide_type(filename: str) -> str:
    lower = filename.lower()
    if lower.endswith(".pptx"):
        return "PPTX"
    if lower.endswith(".docx"):
        return "DOCX"
    if lower.endswith(".txt") or lower.endswith(".md") or lower.endswith(".csv"):
        return "NOTES"
    if lower.endswith(".pdf"):
        return "PDF"
    return "NOTES"


def fetch_user_courses(conn: sqlite3.Connection, user_id: int) -> list[dict]:
    """Return all courses for a user with slides, assignments, and computed progress."""
    course_rows = conn.execute(
        "SELECT * FROM courses WHERE user_id = ? ORDER BY id ASC",
        (user_id,),
    ).fetchall()

    result = []
    for c in course_rows:
        slide_rows = conn.execute(
            "SELECT id, filename, text_preview FROM slides WHERE course_id = ? ORDER BY id ASC",
            (c["id"],),
        ).fetchall()
        assign_rows = conn.execute(
            "SELECT id, title, due, weight, done FROM assignments WHERE course_id = ? ORDER BY id ASC",
            (c["id"],),
        ).fetchall()

        slides = [
            {
                "id": f"sl-{s['id']}",
                "filename": s["filename"],
                "title": s["filename"],
                "type": detect_slide_type(s["filename"]),
                "summary": s["text_preview"][:180] + ("..." if len(s["text_preview"]) > 180 else ""),
                "text_preview": s["text_preview"],
            }
            for s in slide_rows
        ]
        assignments = [
            {
                "id": f"as-{a['id']}",
                "title": a["title"],
                "due": a["due"],
                "weight": a["weight"],
                "done": bool(a["done"]),
            }
            for a in assign_rows
        ]

        done_count = sum(1 for a in assignments if a["done"])
        total_items = max(1, len(assignments) + 2)
        progress = min(100, int(((done_count + min(2, len(slides))) / total_items) * 100)) if (slides or assignments) else 0
        slide_status = f"{len(slides)} slide deck{'s' if len(slides) != 1 else ''} • {len(assignments)} task{'s' if len(assignments) != 1 else ''}"

        result.append(
            {
                "id": f"c-{c['id']}",
                "code": c["code"],
                "title": c["title"],
                "progress": progress,
                "icon": _course_icon(c["code"]),
                "color": "indigo",
                "matchedProjectLabel": slide_status,
                "slides": slides,
                "assignments": assignments,
            }
        )
    return result


def fetch_projects(conn: sqlite3.Connection, is_edu_verified: bool = False) -> list[dict]:
    """Return all company micro-projects with live participant counts and edu lock status."""
    rows = conn.execute("SELECT * FROM projects ORDER BY id DESC").fetchall()
    counts = {
        r["project_id"]: r["cnt"]
        for r in conn.execute("SELECT project_id, COUNT(*) AS cnt FROM submissions GROUP BY project_id").fetchall()
    }
    projects = []
    for p in rows:
        edu_only = bool(p["edu_only"])
        projects.append(
            {
                "id": f"p-{p['id']}",
                "company": p["company"],
                "logoText": p["logo_text"],
                "logoBg": p["logo_bg"],
                "department": p["department"],
                "category": p["category"],
                "title": p["title"],
                "matchedCourse": p["matched_course"],
                "matchedLabel": p["matched_label"],
                "skills": json.loads(p["skills_json"]),
                "estTime": p["est_time"],
                "reward": p["reward"],
                "rewardType": p["reward_type"],
                "difficulty": p["difficulty"],
                "deadline": p["deadline"],
                "eduOnly": edu_only,
                "locked": edu_only and not is_edu_verified,
                "participants": counts.get(p["id"], 0),
                "hiredCount": p["hired_count"],
                "description": p["description"],
                "rubric": json.loads(p["rubric_json"]),
            }
        )
    return projects


def fetch_submissions(
    conn: sqlite3.Connection,
    user_id: Optional[int] = None,
    for_recruiter: bool = False,
) -> list[dict]:
    """Return project submissions either for one student or across all students for recruiters."""
    query = """
        SELECT s.*, p.title AS project_title, p.company AS company,
               u.name AS student_name, u.is_edu_verified AS student_edu_verified
        FROM submissions s
        JOIN projects p ON p.id = s.project_id
        JOIN users u ON u.id = s.user_id
    """
    params: tuple = ()
    if for_recruiter and user_id is not None:
        query += " WHERE p.created_by_user_id = ?"
        params = (user_id,)
    elif not for_recruiter and user_id is not None:
        query += " WHERE s.user_id = ?"
        params = (user_id,)
    query += " ORDER BY s.id DESC"

    rows = conn.execute(query, params).fetchall()
    return [
        {
            "id": f"sub-{r['id']}",
            "projectId": f"p-{r['project_id']}",
            "projectTitle": r["project_title"],
            "company": r["company"],
            "studentName": r["student_name"],
            "studentEduVerified": bool(r["student_edu_verified"]),
            "url": r["url"],
            "notes": r["notes"],
            "status": r["status"],
            "score": r["score"],
            "feedback": r["feedback"],
            "createdAt": r["created_at"],
        }
        for r in rows
    ]
