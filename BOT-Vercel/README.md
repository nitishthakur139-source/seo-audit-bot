# Google SEO Audit Studio (Vercel-Ready Edition)

This folder (`BOT-Vercel`) is structured natively for **Vercel** using:
- `public/index.html` — Static SaaS dashboard served from Vercel's CDN.
- `api/*.py` — Lightweight Python Serverless Functions (`status.py`, `audit.py`, `ai.py`, `feeds.py`) sharing `api/_seo_engine.py`.
- `vercel.json` — Configures Python function timeout (`maxDuration: 60`), excludes `public/**` from Python bundles, and routes static requests cleanly.
- `requirements.txt` — Minimal Python dependencies (`requests`, `beautifulsoup4`, `lxml`, `python-dotenv`, `google-genai`).

## Deploy to Vercel in 3 Steps

1. **Push `BOT-Vercel` to GitHub:**
   ```powershell
   cd C:\Users\nitis\OneDrive\Desktop\BOT-Vercel
   git init
   git add .
   git commit -m "Deployable Vercel SEO Audit Studio"
   git branch -M main
   git remote add origin https://github.com/<YOUR_USERNAME>/<YOUR_REPO>.git
   git push -u origin main
   ```
2. **Import on Vercel:**
   - Go to https://vercel.com/new and select your GitHub repository.
   - Framework Preset: **Other** (leave Build Command empty, Output Directory `public`).
   - Add optional Environment Variables under **Project Settings → Environment Variables**:
     - `GEMINI_API_KEY`
     - `PAGESPEED_API_KEY`
     - `OPEN_PAGERANK_API_KEY`
     - `APP_PASSCODE`
3. **Click Deploy!**

## Run Locally (Optional)
```powershell
C:\Users\nitis\OneDrive\Desktop\BOT\.venv\Scripts\python.exe local_dev.py
```
Then open `http://127.0.0.1:8000` in your browser.
