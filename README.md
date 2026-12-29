# Trust Box — *Speak up, safely*

Trust Box is a college-only complaint, suggestion, and campus-problem website built with **HTML, CSS, Python Flask, and SQLite**. It keeps the code simple and commented so students learning Python, SQL, and HTML can read and extend every file.

---

## Features

- **College-only accounts** (no outsiders): first page lets members choose **Student**, **Parent**, or **Teacher**, then Register or Login.
  - Students & teachers are verified against official `college_records` and the yearly `college_codes` access code + **Email OTP**.
  - Parents have a separate login linked to their child's roll number and need **approval** before login.
  - Log in with **email or phone number**; renew yearly with the new college code.
  - Students and teachers can join multiple **committees** (Anti-Ragging, Internal Complaints, Grievance, Discipline, NCC, NSS, Sports, Hostel, Cultural, etc.) as **Head** or **Member** after approval.
  - Separate **Admin panel** (`/admin`) manages college records, codes, committees, HOD/Principal accounts, and audit logs.
  - **Only the Principal** approves password resets (`/approvals/password-resets`) and never sees any password.
- **Safe, anonymous submissions**
  - Dashboard with **Complaint**, **Suggestion**, **College problem**, **Sent**, and **Inbox**.
  - Choose receiver (**HOD**, **Principal**, or **Committee Head**), type or **speak** in **English, Telugu, or Hindi** (editable before submitting), and attach an optional photo.
  - Sender's name and ID are never shown to receivers or the accused.
  - A complaint **never goes directly to the accused** (or a committee they head).
  - The accused sees a complaint only after **authority review** and can reply.
  - **Sexual harassment** complaints go **only** to the **Internal Complaints Committee (ICC)** with a clear notice that the formal inquiry process may require the complainant's identity.
  - **"Me too"** board for college problems shows items **only** after an authority removes identifying details. Suggestions stay private to the receiver.
- **Follow-up & Insights**
  - Status workflow (`Submitted` -> `Under review` -> `Action taken` -> `Closed`) with a progress bar.
  - Deadlines: **3 days urgent**, **7 days normal**. Automatic **Overdue** marking and escalation to the **Principal (never the accused)**, plus **1 reminder per day**.
  - Sender can **rate** a closed case (`1–5`) and **reopen it once**.
  - Replies (**Principal's messages are highlighted**), search, filter, and in-app notifications.
  - **Insights charts** (`/insights`) and a privacy-safe **CSV export for Power BI** (`/insights/export.csv`) with zero names, IDs, or complaint text.
- **Security & Privacy**
  - PBKDF2-SHA256 hashed passwords with random salt, hashed OTPs & reset tokens, CSRF protection on every POST form, 5-attempt login lockout, idle session timeout, strict security headers (CSP, `X-Frame-Options`, `nosniff`), role/permission checks on every route and photo download, **3 submissions/day** limit, Pillow EXIF metadata removal + random photo filenames outside `static/`, secrets in environment variables, and audit logging.
  - Honest notice on the site (`/privacy`, footer, and submission form) stating that **whoever manages the database directly could technically trace a sender**.

---

## Quick Start (Windows PowerShell)

1. Open a terminal inside the `trust_box` folder.
2. Install Flask (Pillow is used for photo metadata stripping):
   ```powershell
   python -m pip install flask pillow
   ```
3. *(Optional)* Copy `.env.example` to `.env` and set your own `TRUST_BOX_SECRET_KEY` and optional SMTP email settings.
   - If email (`SMTP_*`) settings are left blank, **OTPs and password reset links are printed in the terminal** for testing.
4. Load the database and made-up sample data:
   ```powershell
   python seed_data.py
   ```
5. Start the website:
   ```powershell
   python app.py
   ```
6. Open `http://127.0.0.1:5000` in your browser.

---

## Made-Up Sample Logins (for Testing)

- **Active college code:** `SCE-2026-TRUST` (expired code to test renewal: `SCE-2025-OLD`)
- **Password for all sample accounts:** `TrustBox@2026`

| Role | Email | Phone | Notes |
| :--- | :--- | :--- | :--- |
| Admin | `admin@sunrisecollege.edu` | `9000000001` | Log in via **Admin Login** link in the footer |
| Principal | `principal@sunrisecollege.edu` | `9000000002` | Log in via **Teacher** portal; approves password resets |
| HOD (CSE) | `hod.cse@sunrisecollege.edu` | `9000000003` | Log in via **Teacher** portal |
| ICC Head | `lakshmi.icc@sunrisecollege.edu` | `9000000006` | Views sexual harassment complaints |
| Teacher (Accused in sample #1) | `rajesh.cse@sunrisecollege.edu` | `9000000005` | Anti-Ragging Head |
| Student | `ananya.23cse001@sunrisecollege.edu` | `9100000001` | Roll `23CSE001` (NSS Head) |
| Student | `rahul.23ece002@sunrisecollege.edu` | `9100000002` | Roll `23ECE002` |
| Parent (approved) | `sunita.parent@example.com` | `9200000001` | Linked to `23CSE001` |
| Parent (pending) | `ramesh.parent@example.com` | `9200000002` | Needs approval before login |

**Unregistered official records ready for testing signup:**
- Student: Roll `25CSE005`, Email `vikram.new@sunrisecollege.edu`
- Teacher: Employee ID `EMP204`, Email `priya.new@sunrisecollege.edu`

---

## Using the Power BI CSV Export

1. Log in as **Principal**, **HOD**, or **Admin**.
2. Open **Insights** (`/insights`) and click **Export Power BI CSV** (`/insights/export.csv`).
3. Import `trust_box_insights.csv` into Power BI Desktop via **Get Data -> Text/CSV**.
4. The exported file includes only anonymous metadata (`submission_id`, `category`, `urgency`, `language`, `receiver_type`, `committee_or_office`, `department`, `is_harassment`, `status`, `is_overdue`, `escalated_to_principal`, `reopen_count`, `rating`, `me_too_count`, `created_date`, `deadline_date`, `closed_date`) — **no names, IDs, or message text**.

---

## Running All Automated Tests

Each stage has its own test script that uses a separate test database inside `instance/`:

```powershell
python tests/test_stage1_db.py
python tests/test_stage2_auth.py
python tests/test_stage3_submissions.py
python tests/test_stage4_followup.py
python tests/test_stage5_security.py
python tests/test_stage6_insights.py
```

---

## Folder Guide

```text
trust_box/
├── app.py                  # Flask app factory, security headers, timeout & CSRF checks
├── config.py               # Reads environment variables and optional .env file
├── db.py                   # Simple SQLite query helpers
├── schema.sql              # All 12 database tables with learning comments
├── seed_data.py            # Made-up Sunrise College sample data
├── security.py             # Password hashing, CSRF, audit log, EXIF stripping
├── utils.py                # Email OTP (terminal fallback), deadline/escalation checker
├── routes/
│   ├── auth.py             # Register, OTP, Login, Renew, Password reset, Logout
│   ├── submissions.py      # Dashboard, Submit, Sent, Inbox, Me Too, Protected photos
│   ├── authority.py        # Replies, Review, Accused release, Reminders, Insights & CSV
│   ├── committees.py       # Committee joins, Parent/Committee/Password-reset approvals
│   └── admin.py            # Admin panel (records, codes, committees, accounts, audit log)
├── templates/              # Clean Jinja2 HTML templates
├── static/
│   ├── css/style.css       # Calm coral & peach theme (Inter font, mobile-friendly)
│   └── js/main.js          # Voice typing (English/Telugu/Hindi) & form helpers
├── uploads/                # Random-named photos (served only after permission check)
├── instance/trust_box.db   # SQLite database file
└── tests/                  # Automated tests for Stages 1-6
```
