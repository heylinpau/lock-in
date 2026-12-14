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
   - `GOOGLE_CLOUD_API_KEY`: preferred; enables Gemini `gemini-3-flash-preview` through Vertex AI Express Mode. A configured cloud key takes precedence over the alternate key below.
   - `GEMINI_API_KEY`: optional Gemini Developer API alternative. Create one at [Google AI Studio](https://aistudio.google.com/app/apikey). Without either key, exams use local fallback questions and study analysis is unavailable.
   - `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM`: enables real 6-digit verification & password reset emails. Without them, Lock In shows a local dev-mode code preview box in the UI.
3. Run the app:
   ```bash
   uvicorn api.index:app --reload --port 8000
   ```
   Open `http://localhost:8000` in your browser.

## Preview on Android with Expo Go

The mobile app in `mobile/` is an Expo Go WebView preview of the existing web dashboard.
Connect your tablet and computer to the same Wi-Fi network, then run these commands in
separate terminals from the project root:

1. Start the backend on your local network:
   ```bash
   uvicorn api.index:app --host 0.0.0.0 --port 8001
   ```
2. Start Expo:
   ```bash
   cd mobile
   npm install
   npx expo start --lan
   ```
3. Open Expo Go on the Redmi Pad Pro and scan the QR code shown in the Expo terminal.
   In the preview screen, use your computer's LAN address, for example
   `http://192.168.1.20:8001`. On macOS, get the address with `ipconfig getifaddr en0`.

Keep both devices on the same trusted Wi-Fi network. The backend is exposed to that
network while it is running; stop it with Ctrl+C when finished.

## Deployment Notes

- **Render / Railway / Fly.io (Recommended for SQLite):**
  - Build command: `pip install -r requirements.txt`
  - Start command: `uvicorn api.index:app --host 0.0.0.0 --port $PORT`
  - Attach a persistent disk/volume (e.g., `/data`) and set `DATABASE_PATH=/data/lockin.db` so user accounts, courses, slides, and submissions persist across deploys.
  - Set `GEMINI_API_KEY` and `SMTP_*` environment variables in your host dashboard.
- **Vercel:**
  - `vercel.json` is included for `/api/*` and `/public/index.html` routing. Note that serverless `/tmp/lockin.db` is ephemeral on Vercel, so for production Vercel deployments swap SQLite in `api/db.py` for a managed database (such as PostgreSQL/Supabase).
