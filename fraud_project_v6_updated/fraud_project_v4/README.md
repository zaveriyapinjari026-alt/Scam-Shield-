# ScamShield India v4 🛡️
Fraud Detection & Reporting System with Admin Dashboard

---

## 🚀 Setup Instructions

### 1. Install Python Dependencies
```bash
pip install -r requirements.txt
```

### 2. Setup MySQL Database
```bash
mysql -u root -p < schema.sql
```

### 3. Configure Database Password
Edit `app.py` line:
```python
"password": "your_password",   # ← apna MySQL password yahan daalo
```

### 4. Set Your Anthropic API Key (for ScamBot)
ScamBot requires an Anthropic API key. Set it as an environment variable before running:

**Windows (Command Prompt):**
```cmd
set ANTHROPIC_API_KEY=sk-ant-your-key-here
```

**Windows (PowerShell):**
```powershell
$env:ANTHROPIC_API_KEY = "sk-ant-your-key-here"
```

**Linux / macOS:**
```bash
export ANTHROPIC_API_KEY=sk-ant-your-key-here
```

Get your key at: https://console.anthropic.com/

### 5. Run the App
```bash
python app.py
```

App will start at: **http://localhost:5000**

---

## 🔐 Admin Panel

| URL | Description |
|-----|-------------|
| `http://localhost:5000/admin` | Admin panel (redirects to login) |
| `http://localhost:5000/admin/login` | Admin login page |
| `http://localhost:5000/admin/dashboard` | Admin dashboard |

### Default Admin Credentials
| Field | Value |
|-------|-------|
| **Username** | `admin` |
| **Password** | `Admin@1234` |

> ⚠️ **Change the password** in `app.py` before deploying to production!
> Update `ADMIN_PASSWORD_HASH = generate_password_hash("your_new_password")`

---

## ✨ Features

### User Side
- ✅ Login/Register required before reporting
- ✅ Check phone number, URL, or message text for scam risk
- ✅ Report fraud numbers (only logged-in users)
- ✅ Dispute wrong reports
- ✅ ScamBot chatbot (English, Hindi, Marathi)
- ✅ Trending scams display
- ✅ Duplicate report prevention (by IP)

### Admin Dashboard
- ✅ Secure admin login (username + password)
- ✅ Overview dashboard with stats & charts
- ✅ View all fraud reports with search & pagination
- ✅ See who reported each number (IP + username)
- ✅ Delete fake/incorrect reports
- ✅ Manage reported numbers (mark Confirmed Fraud / Safe / Reset)
- ✅ View & deactivate users
- ✅ View recent check logs with risk scores
- ✅ Export reports & users as CSV

---

## 📁 File Structure
```
fraud_project_v4/
├── app.py                          ← Main Flask application
├── schema.sql                      ← MySQL database schema
├── requirements.txt                ← Python dependencies
├── README.md                       ← This file
└── templates/
    ├── landing.html                ← Public landing page
    ├── user_login.html             ← User login page
    ├── user_register.html          ← User registration page
    ├── user_dashboard.html         ← User dashboard (check / report)
    ├── admin_login.html            ← Admin login page
    └── admin_dashboard.html        ← Admin dashboard
```

---

## 🛡️ Security Features
- IP-based duplicate report prevention
- Reporters count threshold (risk score only increases after 3+ unique reporters)
- Login required to submit reports
- Admin session protected with Flask sessions
- Password hashing with Werkzeug

---

## 🆘 Cybercrime Resources
- **National Helpline:** 1930
- **Online Portal:** cybercrime.gov.in
