# Secure Login System

A beginner-friendly Flask web application demonstrating secure registration, login, and logout.

## Features

- User registration and login using username or email.
- Passwords hashed with **bcrypt** (12 work-factor rounds); plaintext passwords are never stored.
- SQLite database with parameterized SQL queries.
- Basic username, email, and password validation.
- Flask-WTF CSRF protection for form submissions.
- Login-required dashboard.
- Session clearing on login and logout; HTTP-only and SameSite cookie settings.
- 30-minute session lifetime.

## Requirements

- Python 3.9+
- VS Code

## Run on Windows / VS Code

1. Extract the ZIP and open the `Secure_Login_System` folder in VS Code.
2. Open **Terminal → New Terminal**.
3. Create a virtual environment:

   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

4. Install packages:

   ```powershell
   python -m pip install -r requirements.txt
   ```

5. Start the application:

   ```powershell
   python app.py
   ```

6. Open `http://127.0.0.1:5000` in your browser.
7. Register an account, log in, view the dashboard, and test logout.

The SQLite database is created automatically at `instance/users.db`.

## Important security notes

- The fallback `SECRET_KEY` is for local demonstration only. Before deployment, set a long random `SECRET_KEY` environment variable. Never commit a production secret.
- Set `COOKIE_SECURE=1` only when serving the app over HTTPS. For local HTTP development, leave it at `0`.
- The built-in Flask development server is for local testing only. Use a production WSGI server and HTTPS for deployment.
- This educational example does not implement 2FA, email verification, password reset, account lockout, or robust distributed rate limiting. Add these before real-world use.
- Do not reuse real passwords in a classroom demo. Use a unique test password.

## Suggested GitHub repository

**Title:** Secure-Login-System-using-Flask

**Description:** A secure login web application built with Python Flask, bcrypt password hashing, SQLite, CSRF protection, input validation, and session management.
