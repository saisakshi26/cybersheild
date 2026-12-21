# CyberShield — Think Before You Click

CyberShield is a full-stack personal cybersecurity and digital safety platform built to help everyday users **prevent, detect, understand, and respond** to online threats before they become victims.

---

## Architecture

1. **Web Application (`frontend/` + `backend/`)**
   - **Frontend**: Next.js 16, React 19, TypeScript, Tailwind CSS v4, Recharts, Lucide Icons.
   - **Backend**: FastAPI, SQLAlchemy, PostgreSQL 18 (`psycopg`), Argon2 password hashing (`pwdlib`), JWT authentication (HttpOnly cookies for web + Bearer tokens for extension/Android).
2. **Chrome Extension (`chrome-extension/`)**
   - Manifest V3 popup extension with local URL risk checks, independent live DOM/script/hidden-iframe/form inspection, Chrome `contentSettings` permission detection, and authenticated deep scans via the FastAPI backend.
3. **Android Companion (`android/`)**
   - Kotlin + Jetpack Compose + Material 3 app featuring installed-app permission auditing (respecting Android 11+ package visibility), Android Settings deep-links, 50 MB `.apk` upload to the backend, and shared CyberShield scan reports.

---

## Core Security Modules

1. **Website Safety Scanner** (`/api/scans/website`): SSRF-safe HTTP/HTTPS inspection, live TLS certificate inspection (protocol version, issuer, expiry countdown), security headers (`HSTS`, `CSP`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`), redirect chain tracing, URL shortener detection, Punycode/homoglyph/typosquatting heuristics, deterministic risk scoring, and optional Google Safe Browsing + VirusTotal lookups.
2. **Download Guardian** (`/api/files/scan`): Magic-byte verification, extension mismatch & double-extension detection, SHA-256 hashing, Shannon entropy calculation, YARA malware rule scanning (`app/rules/malware_indicators.yar`, including inside ZIP/APK archives), ZIP/APK traversal & encryption checks, PDF active-content indicators, PE/EXE static checks, 4-tier classification (`confirmed_malicious`, `suspicious`, `no_known_detections`, `could_not_analyze`), and optional VirusTotal hash lookup.
3. **Phishing Message & Link Analyzer** (`/api/phishing/analyze-message`): Inspects pasted emails/SMS in memory for sender/Reply-To mismatches, urgency pressure tactics, credential solicitation, and extracts embedded links with one-click deep-scan handoff.
3. **Permission Guardian** (`/api/permissions/scan`, `/api/permissions/scan-apk`): Manual Android/browser permission risk analysis plus server-side `AndroidManifest.xml` extraction using `androguard`.
4. **Login & OAuth Security Checker** (`/api/oauth/scan`): Detects fake login URLs, lookalike domains, unencrypted HTTP login links, missing OAuth `state`, broad scopes, and suspicious `redirect_uri` targets without ever collecting passwords.
5. **Personal Data Protection** (`/api/data-protection/*`): Explicit-consent email check (MX/SPF/DMARC DNS posture via `dnspython` + optional Have I Been Pwned lookup) and in-memory PII/API-key scanner that stores only masked identifiers.
6. **Digital Cleanup Assistant** (`/api/cleanup/audit`, `DELETE /api/cleanup/scans/{id}?confirm=true`): Real scan-history hygiene prioritization and browser/device checklists with explicit confirmation for destructive actions.
7. **RAG AI Security Advisor** (`/api/advisor/*`): Grounded explanations powered by a verified 8-topic cybersecurity knowledge base (`knowledge_chunks`), Gemini embeddings/generation (`GEMINI_API_KEY`), strict user-level scan authorization, and honest fallback when keys are not configured.
8. **Central Security Dashboard & PDF Reports** (`/api/dashboard/overview`, `/api/scans/{id}/pdf`): Real PostgreSQL statistics, severity distribution chart, security alerts bell, searchable reports, and downloadable PDF 1.4 reports.

---

## Setup & Running Locally

### 1. Environment Variables
Copy `backend/.env.example` to `backend/.env` and set your PostgreSQL credentials and `JWT_SECRET_KEY`:
```env
DB_HOST=localhost
DB_PORT=5432
DB_NAME=cybershield_db
DB_USER=postgres
DB_PASSWORD=your_password
JWT_SECRET_KEY=replace_with_a_long_random_secret
JWT_ALGORITHM=HS256
ACCESS_TOKEN_EXPIRE_MINUTES=30

# Optional integrations (leave blank if unused)
GOOGLE_SAFE_BROWSING_API_KEY=
VIRUSTOTAL_API_KEY=
HIBP_API_KEY=
GEMINI_API_KEY=
```
Ensure `frontend/.env` contains:
```env
NEXT_PUBLIC_API_URL=http://127.0.0.1:8000
```

### 2. One-Click Startup (Windows)
Double-click `start-cybershield.bat` in the project root to launch both the FastAPI backend (`8000`) and Next.js frontend (`3000`).

### 3. Database Migrations (Alembic) & Manual Backend Start
```cmd
cd backend
venv\Scripts\python.exe -m alembic upgrade head
venv\Scripts\python.exe -m uvicorn app.main:app --reload --port 8000
```

### 4. Manual Frontend Start
```cmd
cd frontend
npm install
npm run dev
```
Open `http://localhost:3000`.

### 5. Docker Deployment (Optional)
```cmd
docker compose up --build
```

### 4. Load Chrome Extension
1. Open `chrome://extensions` and enable **Developer mode**.
2. Click **Load unpacked** and select the `chrome-extension/` folder.

### 5. Open Android App
1. Open the `android/` folder in **Android Studio**.
2. Sync Gradle and run on an Android Emulator (`API 26+`); default backend URL is `http://10.0.2.2:8000`.

---

## Running Tests

### Backend Unit & Integration Tests
```cmd
cd backend
venv\Scripts\python.exe -m unittest discover -s tests -v
```

### Frontend Type Check
```cmd
cd frontend
npx tsc --noEmit
```
