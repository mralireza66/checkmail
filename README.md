# checkmail

A lightweight bulk email verification CLI (works with `dnspython` or fallback `nslookup`).

## What it checks

- Email syntax validity
- Domain MX records
- Optional SMTP `RCPT TO` probe (heuristic, may be blocked by some providers)

> Important: No verifier can guarantee inbox existence with 100% certainty. Many providers use catch-all domains, tarpits, or anti-abuse behavior.

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

> اگر نصب پکیج ممکن نبود، ابزار با `nslookup` هم تلاش می‌کند MX را پیدا کند.

## Usage

Create an input file:

```txt
alice@example.com
bob@gmail.com
invalid-email
```

Run checker:

```bash
python3 checkmail.py --input emails.txt --output report.csv
```

Enable SMTP probe:

```bash
python3 checkmail.py --input emails.txt --output report.csv --smtp --helo myhost.example --sender verifier@myhost.example
```

## Output CSV columns

- `email`
- `syntax_valid`
- `domain`
- `has_mx`
- `smtp_status` (`invalid`, `undeliverable`, `unknown`, `deliverable`)
- `details`
