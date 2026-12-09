-- ============================================================
--  ScamShield India v5 — MySQL Schema
--  Run: mysql -u root -p < schema.sql
-- ============================================================

CREATE DATABASE IF NOT EXISTS scamshield_india
  DEFAULT CHARACTER SET utf8mb4
  DEFAULT COLLATE utf8mb4_unicode_ci;

USE scamshield_india;

-- ── Users ────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS users (
    id            INT AUTO_INCREMENT PRIMARY KEY,
    full_name     VARCHAR(100)  NOT NULL,
    email         VARCHAR(100)  UNIQUE NOT NULL,
    password_hash VARCHAR(255)  NOT NULL,
    phone         VARCHAR(20),
    is_active     TINYINT(1)    DEFAULT 1,
    created_at    DATETIME      DEFAULT CURRENT_TIMESTAMP
);

-- ── Admins (optional: for DB-stored admins) ──────────────────────────────────
CREATE TABLE IF NOT EXISTS admins (
    id            INT AUTO_INCREMENT PRIMARY KEY,
    username      VARCHAR(50)   UNIQUE NOT NULL,
    password_hash VARCHAR(255)  NOT NULL,
    created_at    DATETIME      DEFAULT CURRENT_TIMESTAMP
);

-- ── Individual Fraud Reports (one row per submission) ────────────────────────
CREATE TABLE IF NOT EXISTS fraud_reports (
    id              INT AUTO_INCREMENT PRIMARY KEY,
    reported_number VARCHAR(20)  NOT NULL,
    reason          VARCHAR(100) NOT NULL,
    description     TEXT,
    user_id         INT,
    user_name       VARCHAR(100),
    user_email      VARCHAR(150),
    reporter_ip     VARCHAR(50),
    status          ENUM('PENDING','CONFIRMED_FRAUD','SAFE','REJECTED') DEFAULT 'PENDING',
    reported_at     DATETIME     DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
);

-- ── Reported Numbers (aggregated view, one row per number) ──────────────────
CREATE TABLE IF NOT EXISTS reported_numbers (
    id               INT AUTO_INCREMENT PRIMARY KEY,
    phone_number     VARCHAR(20)  UNIQUE NOT NULL,
    report_count     INT          DEFAULT 0,
    unique_reporters INT          DEFAULT 0,
    risk_score       INT          DEFAULT 0,
    status           ENUM('UNVERIFIED','CONFIRMED_FRAUD','SAFE') DEFAULT 'UNVERIFIED',
    admin_verified   TINYINT(1)   DEFAULT 0,
    last_reported    DATETIME
);

-- ── Scam Check Logs ──────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS check_logs (
    id             INT AUTO_INCREMENT PRIMARY KEY,
    user_id        INT,
    user_name      VARCHAR(100),
    user_email     VARCHAR(150),
    query          VARCHAR(500)  NOT NULL,
    query_type     VARCHAR(50),
    risk_score     INT           DEFAULT 0,
    risk_level     VARCHAR(20),
    result_summary VARCHAR(200),
    checked_at     DATETIME      DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
);

-- ── Activity Logs ────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS activity_logs (
    id         INT AUTO_INCREMENT PRIMARY KEY,
    user_id    INT,
    admin_id   INT,
    action     VARCHAR(100),
    details    TEXT,
    ip_address VARCHAR(50),
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- ── No seed data — all reports and numbers are added by real users ───────────
-- To pre-populate test data, manually insert records via MySQL after setup.
