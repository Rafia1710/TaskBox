-- ============================================================================
-- Trust Box ("Speak up, safely") - SQLite Database Schema
-- Stage 1: Database
--
-- Tip for learners:
-- - INTEGER PRIMARY KEY AUTOINCREMENT gives each row a unique number ID.
-- - UNIQUE stops two rows from having the same value (like duplicate emails).
-- - CHECK (...) makes SQLite reject invalid values automatically.
-- - FOREIGN KEY (...) links one table to another table's ID.
-- ============================================================================

PRAGMA foreign_keys = ON;

-- ----------------------------------------------------------------------------
-- 1. college_records
-- Official list maintained by the Admin (students and teachers).
-- Used during registration to block outsiders from joining.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS college_records (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    record_type     TEXT NOT NULL CHECK (record_type IN ('student', 'teacher')),
    official_id     TEXT NOT NULL,          -- Roll number or Employee ID
    full_name       TEXT NOT NULL,
    email           TEXT NOT NULL UNIQUE,   -- Official email checked with OTP
    phone           TEXT,
    department      TEXT NOT NULL,
    year_of_study   INTEGER CHECK (year_of_study IS NULL OR year_of_study BETWEEN 1 AND 4),
    is_active       INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    created_at      TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE (record_type, official_id)
);

-- ----------------------------------------------------------------------------
-- 2. college_codes
-- Yearly access codes shared by the college for registration & yearly renewal.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS college_codes (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    code            TEXT NOT NULL UNIQUE,
    academic_year   INTEGER NOT NULL,       -- Example: 2026
    description     TEXT,
    is_active       INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    expires_at      TEXT NOT NULL,          -- ISO date/time, e.g. '2027-05-31 23:59:59'
    created_at      TEXT NOT NULL DEFAULT (datetime('now'))
);

-- ----------------------------------------------------------------------------
-- 3. users
-- Everyone who can log into Trust Box.
-- Passwords are NEVER stored in plain text — only password_hash is stored.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name               TEXT NOT NULL,
    email                   TEXT NOT NULL UNIQUE,
    phone                   TEXT NOT NULL UNIQUE,
    password_hash           TEXT NOT NULL,
    role                    TEXT NOT NULL CHECK (
                                role IN ('student', 'parent', 'teacher', 'hod', 'principal', 'admin')
                            ),
    official_id             TEXT UNIQUE,    -- Roll no. / Employee ID (NULL for parents & admin)
    department              TEXT,           -- e.g. 'CSE', 'ECE', 'Mechanical'
    year_of_study           INTEGER CHECK (year_of_study IS NULL OR year_of_study BETWEEN 1 AND 4),
    child_roll_number       TEXT,           -- Used only by parents
    is_email_verified       INTEGER NOT NULL DEFAULT 0 CHECK (is_email_verified IN (0, 1)),
    is_approved             INTEGER NOT NULL DEFAULT 0 CHECK (is_approved IN (0, 1)),
    approved_by             INTEGER,
    college_code_used       TEXT,
    valid_until_year        INTEGER,        -- Renewal checks this against current college code year
    is_active               INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    failed_login_attempts   INTEGER NOT NULL DEFAULT 0,
    locked_until            TEXT,           -- Set temporarily after too many failed logins
    created_at              TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (approved_by) REFERENCES users(id) ON DELETE SET NULL
);

-- ----------------------------------------------------------------------------
-- 4. committees
-- College committees that members can join and send submissions to.
-- is_icc = 1 marks the Internal Complaints Committee for sexual harassment.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS committees (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    name            TEXT NOT NULL UNIQUE,
    description     TEXT,
    is_icc          INTEGER NOT NULL DEFAULT 0 CHECK (is_icc IN (0, 1)),
    is_active       INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    created_at      TEXT NOT NULL DEFAULT (datetime('now'))
);

-- ----------------------------------------------------------------------------
-- 5. committee_members
-- Links students and teachers to one or more committees as 'head' or 'member'.
-- Needs approval before the membership becomes active.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS committee_members (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    committee_id    INTEGER NOT NULL,
    user_id         INTEGER NOT NULL,
    member_role     TEXT NOT NULL CHECK (member_role IN ('head', 'member')),
    status          TEXT NOT NULL DEFAULT 'pending'
                        CHECK (status IN ('pending', 'approved', 'rejected')),
    approved_by     INTEGER,
    requested_at    TEXT NOT NULL DEFAULT (datetime('now')),
    decided_at      TEXT,
    UNIQUE (committee_id, user_id),
    FOREIGN KEY (committee_id) REFERENCES committees(id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (approved_by) REFERENCES users(id) ON DELETE SET NULL
);

-- ----------------------------------------------------------------------------
-- 6. otps
-- One-Time Passwords sent to email for verification (or printed in terminal).
-- We store a hash of the OTP so even reading the DB doesn't show live codes.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS otps (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id         INTEGER,                -- Can be NULL before account row is finalized
    email           TEXT NOT NULL,
    purpose         TEXT NOT NULL CHECK (purpose IN ('register', 'renew', 'login')),
    code_hash       TEXT NOT NULL,
    expires_at      TEXT NOT NULL,
    is_used         INTEGER NOT NULL DEFAULT 0 CHECK (is_used IN (0, 1)),
    created_at      TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

-- ----------------------------------------------------------------------------
-- 7. password_resets
-- Reset requests approved ONLY by the Principal.
-- The Principal never sees any password — they only approve issuing a reset link.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS password_resets (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id             INTEGER NOT NULL,
    reason              TEXT,
    status              TEXT NOT NULL DEFAULT 'pending'
                            CHECK (status IN ('pending', 'approved', 'rejected', 'used')),
    reset_token_hash    TEXT,               -- Filled only after Principal approves
    token_expires_at    TEXT,
    reviewed_by         INTEGER,            -- Principal user ID
    requested_at        TEXT NOT NULL DEFAULT (datetime('now')),
    reviewed_at         TEXT,
    used_at             TEXT,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (reviewed_by) REFERENCES users(id) ON DELETE SET NULL
);

-- ----------------------------------------------------------------------------
-- 8. submissions
-- Stores complaints, suggestions, and college problems.
--
-- IMPORTANT PRIVACY NOTE:
-- sender_id is kept here ONLY so the sender can view their Sent box, enforce
-- daily limits (3/day, 1 reminder/day), rate/reopen once, and receive replies.
-- Application queries and HTML pages NEVER show sender_id, name, or ID to
-- receivers or the accused. Whoever manages this database file directly
-- could technically trace a sender.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS submissions (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    sender_id               INTEGER NOT NULL,
    category                TEXT NOT NULL CHECK (category IN ('complaint', 'suggestion', 'problem')),
    title                   TEXT NOT NULL,
    body                    TEXT NOT NULL,
    language                TEXT NOT NULL DEFAULT 'en' CHECK (language IN ('en', 'te', 'hi')),
    receiver_type           TEXT NOT NULL CHECK (receiver_type IN ('hod', 'principal', 'committee')),
    receiver_user_id        INTEGER,        -- Used when sent to HOD or Principal
    receiver_committee_id   INTEGER,        -- Used when sent to a committee
    accused_user_id         INTEGER,        -- Optional; complaint NEVER goes directly to this person
    is_harassment           INTEGER NOT NULL DEFAULT 0 CHECK (is_harassment IN (0, 1)),
    urgency                 TEXT NOT NULL DEFAULT 'normal' CHECK (urgency IN ('normal', 'urgent')),
    deadline_at             TEXT NOT NULL,  -- 3 days (urgent) or 7 days (normal)
    status                  TEXT NOT NULL DEFAULT 'submitted'
                                CHECK (status IN ('submitted', 'under_review', 'action_taken', 'closed')),
    is_overdue              INTEGER NOT NULL DEFAULT 0 CHECK (is_overdue IN (0, 1)),
    escalated_to_principal  INTEGER NOT NULL DEFAULT 0 CHECK (escalated_to_principal IN (0, 1)),
    escalated_at            TEXT,
    accused_can_view        INTEGER NOT NULL DEFAULT 0 CHECK (accused_can_view IN (0, 1)),
    accused_released_at     TEXT,
    public_redacted_text    TEXT,           -- Cleaned text for college problem "Me too" board
    is_published_for_metoo  INTEGER NOT NULL DEFAULT 0 CHECK (is_published_for_metoo IN (0, 1)),
    photo_filename          TEXT,           -- Random UUID filename stored inside uploads/
    last_reminder_at        TEXT,           -- Enforces max 1 reminder per day
    reopen_count            INTEGER NOT NULL DEFAULT 0 CHECK (reopen_count IN (0, 1)),
    reopened_at             TEXT,
    rating                  INTEGER CHECK (rating IS NULL OR rating BETWEEN 1 AND 5),
    rating_comment          TEXT,
    closed_at               TEXT,
    created_at              TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at              TEXT NOT NULL DEFAULT (datetime('now')),

    -- Database-level safety net: a submission can never go directly to the accused.
    CHECK (accused_user_id IS NULL OR receiver_user_id IS NULL OR accused_user_id != receiver_user_id),

    FOREIGN KEY (sender_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (receiver_user_id) REFERENCES users(id) ON DELETE SET NULL,
    FOREIGN KEY (receiver_committee_id) REFERENCES committees(id) ON DELETE SET NULL,
    FOREIGN KEY (accused_user_id) REFERENCES users(id) ON DELETE SET NULL
);

-- ----------------------------------------------------------------------------
-- 9. replies
-- Back-and-forth conversation on a submission.
-- author_label controls what is displayed (never exposes the sender's name).
-- is_principal = 1 lets the UI highlight the Principal's messages.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS replies (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    submission_id   INTEGER NOT NULL,
    author_user_id  INTEGER NOT NULL,
    author_label    TEXT NOT NULL CHECK (
                        author_label IN ('sender', 'receiver', 'authority', 'principal', 'accused', 'committee_head')
                    ),
    is_principal    INTEGER NOT NULL DEFAULT 0 CHECK (is_principal IN (0, 1)),
    message         TEXT NOT NULL,
    created_at      TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (submission_id) REFERENCES submissions(id) ON DELETE CASCADE,
    FOREIGN KEY (author_user_id) REFERENCES users(id) ON DELETE CASCADE
);

-- ----------------------------------------------------------------------------
-- 10. me_too_votes
-- Counts how many users also face a published college problem.
-- UNIQUE(submission_id, user_id) stops anyone from voting twice.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS me_too_votes (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    submission_id   INTEGER NOT NULL,
    user_id         INTEGER NOT NULL,
    created_at      TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE (submission_id, user_id),
    FOREIGN KEY (submission_id) REFERENCES submissions(id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

-- ----------------------------------------------------------------------------
-- 11. notifications
-- In-app alerts for replies, status changes, reminders, escalations, approvals.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS notifications (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id         INTEGER NOT NULL,
    submission_id   INTEGER,                -- Optional link to a submission
    title           TEXT NOT NULL,
    message         TEXT NOT NULL,
    is_read         INTEGER NOT NULL DEFAULT 0 CHECK (is_read IN (0, 1)),
    created_at      TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (submission_id) REFERENCES submissions(id) ON DELETE CASCADE
);

-- ----------------------------------------------------------------------------
-- 12. audit_logs
-- Security log of important actions (never stores passwords or OTP values).
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_logs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_user_id   INTEGER,                -- NULL if action happened before login
    action          TEXT NOT NULL,          -- e.g. 'LOGIN_SUCCESS', 'CSV_EXPORT', 'FILE_VIEW'
    target_type     TEXT,                   -- e.g. 'submission', 'user', 'college_code'
    target_id       INTEGER,
    details         TEXT,
    ip_address      TEXT,
    created_at      TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (actor_user_id) REFERENCES users(id) ON DELETE SET NULL
);

-- ----------------------------------------------------------------------------
-- Helpful indexes to keep searches and filters fast
-- ----------------------------------------------------------------------------
CREATE INDEX IF NOT EXISTS idx_users_role ON users(role);
CREATE INDEX IF NOT EXISTS idx_submissions_sender ON submissions(sender_id);
CREATE INDEX IF NOT EXISTS idx_submissions_status ON submissions(status);
CREATE INDEX IF NOT EXISTS idx_submissions_category ON submissions(category);
CREATE INDEX IF NOT EXISTS idx_submissions_deadline ON submissions(deadline_at);
CREATE INDEX IF NOT EXISTS idx_replies_submission ON replies(submission_id);
CREATE INDEX IF NOT EXISTS idx_notifications_user ON notifications(user_id, is_read);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at);
