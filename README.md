# SAATHI – A Friend When You Need Support.
Team HavenHub · Domain: University Self-Service Support Portal

A student innovation **prototype**. Students pick a support category, send a request, get a reference
number (e.g. `SAA-2041`) and track progress. Staff sign in at `/admin` to review and update requests.
Everything is stored in a real database file (SQLite), so requests survive refreshes and restarts.

> Prototype only. Use **fictional** details. SAATHI is not an emergency or medical service
> (a notice on every page tells students to contact emergency services if in danger).

## Run it on your computer
1. Install Python 3.10 or newer.
2. In this folder:
   ```
   pip install -r requirements.txt
   copy .env.example .env        (Mac/Linux: cp .env.example .env)
   ```
   Open `.env` and set `ADMIN_PASSWORD` to your own password.
3. Start it: `python app.py` and open http://127.0.0.1:5000

Demo reference numbers (fictional, added automatically on first start): `SAA-2041`, `SAA-3178`, `SAA-4410`,
`SAA-5823`, `SAA-6307`, `SAA-7152`. Staff sign-in: `/admin` (link in the page footer), username `admin`.

## Tests
`pip install pytest` then `python -m pytest -q` (14 tests: validation, student journey, saved data,
admin login, search/filter/update, security checks).

## Publish it with a shareable public URL
I could not publish it from my workspace (no hosting account), so here are two routes you can follow.

### Option A – Render (recommended; keeps data safely, about $7/month)
1. Put this folder in a GitHub repository (github.com → New repository → upload the files, **not** `.env`).
2. On render.com sign up → **New → Blueprint** → choose your repository. Render reads `render.yaml`.
3. When asked, type a strong `ADMIN_PASSWORD`. Click **Apply**.
4. After a few minutes you get a public link like `https://saathi-xxxx.onrender.com`. Share it.
5. Check: open the link, submit a request, sign in at `/admin`, change its status, track it again.

*Free version for a one-day demo:* in `render.yaml` change `plan: starter` to `plan: free`, delete the `disk:`
block and the `SAATHI_DATA_DIR` lines. It works, but Render's free plan sleeps after ~15 minutes
and wipes the database when it restarts (the six demo requests come back automatically; new requests do not).
The first visit after sleeping takes about a minute.

### Option B – PythonAnywhere (free, files and database stay saved)
1. Create a free account at pythonanywhere.com (your link will be `https://YOURNAME.pythonanywhere.com`).
2. **Files** tab → upload this folder's contents into `/home/YOURNAME/saathi/` (zip + "Upload" then unzip in a **Bash console**: `unzip saathi.zip`).
3. Open a **Bash console**: `cd saathi && pip install --user -r requirements.txt`.
4. **Web** tab → *Add a new web app* → *Manual configuration* → pick Python 3.10+ . Under *WSGI configuration file* replace everything with:
   ```python
   import os, sys
   sys.path.insert(0, "/home/YOURNAME/saathi")
   os.environ["ADMIN_PASSWORD"] = "choose-a-strong-password"
   os.environ["SECRET_KEY"] = "paste-a-long-random-text-here"
   os.environ["TRUST_PROXY"] = "1"
   from app import app as application
   ```
5. Click **Reload**. Free accounts must press "Run until 3 months from today" now and then to keep the site alive.

## What is protected
- Staff area needs a sign-in; every admin page and action checks it on the server. Students never see admin controls.
- Admin password is read from a setting (never stored in the code) and kept as a hash; 5 wrong tries locks sign-in for 15 minutes.
- All forms use CSRF tokens; database queries are parameterised; output is escaped (no script injection).
- Secure, HttpOnly, SameSite cookies; strict Content-Security-Policy and other safety headers.
- Rate limits on submitting (10/hour) and tracking (30 per 10 min) per visitor.
- Tracking by reference number shows only status, category and dates, never the name, email or message.
- Only the minimum data is collected, with a consent tick-box and "use fictional details" warnings.

## Known limits (honest notes)
- One shared staff login (a real system would have individual staff accounts and audit trails).
- No email/SMS notifications; students check status on the Track page.
- Reference numbers are random 4-digit codes, so the data is only suitable for demonstration, not real student information.
- Runs as a single process with SQLite – fine for a competition demo, not for a whole university.

## Suggested 2-minute demo
1. Home → **Get Support** → Academic Support → fill the form (fictional name) → Submit.
2. Copy the reference number → **Track My Request** → "Request Received".
3. `/admin` → sign in → search the reference → **View description** → change to "Connected to Support".
4. Back on the student page, refresh Track → new status.
