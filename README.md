# Lock In — Personal Academic Workspace & Micro-Internships

Lock In helps college students organize their own courses, upload lecture slides (PDF/TXT/notes), generate grounded AI mock exams, and submit real-world company micro-projects to build a verified proof-of-work portfolio.

## Local Setup

1. Create and activate a virtual environment, then install dependencies:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```
2. Copy `.env.example` to `.env` and fill in your keys (optional for local testing):
   ```bash
   cp .env.example .env
   ```
   - `GEMINI_API_KEY`: enables live Gemini `gemini-2.5-flash` mock exam generation. Without it, Lock In generates slide-grounded fallback practice questions.
   - `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM`: enables real 6-digit verification & password reset emails. Without them, Lock In shows a local dev-mode code preview box in the UI.
3. Run the app:
   ```bash
   uvicorn api.index:app --reload --port 8000
   ```
   Open `http://localhost:8000` in your browser.

## Deployment Notes

- **Render / Railway / Fly.io (Recommended for SQLite):**
  - Build command: `pip install -r requirements.txt`
  - Start command: `uvicorn api.index:app --host 0.0.0.0 --port $PORT`
  - Attach a persistent disk/volume (e.g., `/data`) and set `DATABASE_PATH=/data/lockin.db` so user accounts, courses, slides, and submissions persist across deploys.
  - Set `GEMINI_API_KEY` and `SMTP_*` environment variables in your host dashboard.
- **Vercel:**
  - `vercel.json` is included for `/api/*` and `/public/index.html` routing. Note that serverless `/tmp/lockin.db` is ephemeral on Vercel, so for production Vercel deployments swap SQLite in `api/db.py` for a managed database (such as PostgreSQL/Supabase).
