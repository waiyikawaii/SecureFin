# SecureFin Authentication Prototype

## Overview
SecureFin is a fintech startup that provides a secure customer portal for handling authentication and financial transactions. This prototype demonstrates the User Authentication and Authorization Module.

## Technology Stack
- Backend: Python Flask
- Database: SQLite
- Frontend: HTML
- Libraries:
  - Flask
  - argon2-cffi

## Security Controls Implemented
1. Input validation using regular expressions
2. Argon2 password hashing
3. Parameterized SQL queries
4. OTP verification page (MFA simulation)
5. Flask session management
6. Role-Based Access Control (RBAC)
7. Secure logging of authentication events

## Installation

Install dependencies:

```bash
pip install -r requirements.txt
```

Run the application:

```bash
python securefin_authentication.py
```

Open:

```text
http://127.0.0.1:8888
```

## Files

- securefin_authentication.py
- users.db
- security.log
- requirements.txt
- templates/