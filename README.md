# ScamShield AI V8 — V7 UI + Advanced Contact Detection

This combined release retains the V7 responsive interface and existing features, and adds phone-number and email-address analysis.

## Included features
- Account registration, login, logout, and private scan history.
- Message scanner powered by the configured Groq model.
- Screenshot OCR scanner using Tesseract.
- URL pattern checks and optional VirusTotal reputation lookup. The backend does not open or crawl submitted URLs.
- Personal analytics dashboard and scan history.
- V7 responsive UI refresh.
- New Phone & Email Scanner with syntax/format checks and optional contextual LLM assessment.

## Setup (Windows PowerShell)
1. Extract this ZIP into a new folder. Keep V7/V6 as backups.
2. Copy your working `.env` file into this folder. Preserve `GROQ_API_KEY`, `GROQ_MODEL`, optional `VIRUSTOTAL_API_KEY`, and `TESSERACT_CMD`.
3. If you want existing accounts and history, copy `scamshield_history.db` from V7 into this folder before the first run. Back it up first.
4. Create and activate a virtual environment, then install dependencies:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

5. Start the app:

```powershell
uvicorn app:app --reload
```

6. Visit http://127.0.0.1:8000 and sign in.

## Contact scanner limitations
- Phone checks validate only basic digit count and formatting; they do not validate allocation, identify the owner, confirm current subscriber or carrier status, or check spam reports.
- Email checks validate basic syntax and a few domain patterns; they do not verify mailbox existence, sender identity, or domain reputation.
- A contact without surrounding context is returned as INCONCLUSIVE. The app must not treat a valid-looking number/email as safe.
- Contextual assessment sends the supplied contact and context to the configured Groq API. Do not submit OTPs, passwords, UPI PINs, CVVs, or other secrets.
- Contact values are masked in the response and are not saved in scan history.

## Environment example
```env
GROQ_API_KEY=your_groq_api_key
GROQ_MODEL=openai/gpt-oss-120b
VIRUSTOTAL_API_KEY=
TESSERACT_CMD=C:\Program Files\Tesseract-OCR\tesseract.exe
COOKIE_SECURE=false
```

## Before public deployment
This is a local development project, not a production security service. Add HTTPS, CSRF protection, authentication rate limiting, secure secret management, database backups, logging controls, privacy disclosures, and security testing before exposing it publicly. Use `COOKIE_SECURE=true` behind HTTPS. A LOW result is never a guarantee of safety.
