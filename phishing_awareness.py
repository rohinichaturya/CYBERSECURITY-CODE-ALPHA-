#!/usr/bin/env python3
# CodeAlpha Task 2 - Phishing Awareness Training (Console App)
# Author: Your Name
# No external dependencies required (Python 3.8+)

import json, os, random, csv, datetime, textwrap, re
from pathlib import Path

DATA_FILE = "emails.json"
REPORT_FILE = "phishing_quiz_report.csv"

BANNER = r"""
██████╗ ██╗  ██╗██╗███████╗██╗  ██╗██╗███╗   ██╗ ██████╗ 
██╔══██╗██║  ██║██║██╔════╝██║  ██║██║████╗  ██║██╔════╝ 
██████╔╝███████║██║███████╗███████║██║██╔██╗ ██║██║  ███╗
██╔══██╗██╔══██║██║╚════██║██╔══██║██║██║╚██╗██║██║   ██║
██████╔╝██║  ██║██║███████║██║  ██║██║██║ ╚████║╚██████╔╝
╚═════╝ ╚═╝  ╚═╝╚═╝╚══════╝╚═╝  ╚═╝╚═╝╚═╝  ╚═══╝ ╚═════╝ 
  Phishing Awareness Training • CodeAlpha Task 2
"""

def load_emails(path: str):
    if not os.path.exists(path):
        raise FileNotFoundError(f"Dataset not found: {path}")
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)

def looks_like_lookalike_domain(domain: str) -> bool:
    # Simple heuristic: replace common letter-number swaps
    swaps = [('0','o'), ('1','l'), ('l','I'), ('I','l'), ('5','s'), ('@','a')]
    domain_lower = domain.lower()
    for a,b in swaps:
        if a in domain_lower and domain_lower.replace(a,b) != domain_lower:
            return True
    # suspicious TLDs or hyphen segments
    if domain_lower.endswith((".biz",".top",".ru",".cm",".info")) or "-secure" in domain_lower:
        return True
    return False

def extract_domain(email_or_url: str) -> str:
    # crude extraction
    if "@" in email_or_url:
        return email_or_url.split("@",1)[1]
    # url
    m = re.search(r"https?://([^/]+)/?", email_or_url, flags=re.I)
    if m:
        return m.group(1)
    return email_or_url

def heuristic_red_flags(sample):
    flags = []
    # urgent phrases
    urgent_terms = ["urgent", "immediately", "suspend", "action required", "verify within", "limited time"]
    text = f"{sample.get('subject','')} {sample.get('body','')}".lower()
    if any(term in text for term in urgent_terms):
        flags.append("Urgent/pressure language")
    # http links
    for url in sample.get("links", []):
        if url.lower().startswith("http://"):
            flags.append("Insecure HTTP link")
        dom = extract_domain(url)
        if looks_like_lookalike_domain(dom):
            flags.append(f"Suspicious domain: {dom}")
    # lookalike sender domain
    sdom = extract_domain(sample.get("sender_email",""))
    if looks_like_lookalike_domain(sdom):
        flags.append(f"Sender domain suspicious: {sdom}")
    # risky attachments
    attach = (sample.get("attachment") or "").lower()
    if attach.endswith((".zip",".exe",".bat",".js",".vbs",".jar",".xlsm",".docm",".scr")):
        flags.append(f"Risky attachment: {attach}")
    # sensitive data requests
    sensitive_terms = ["bank details", "otp", "password", "pan", "aadhar", "social security"]
    if any(term in text for term in sensitive_terms):
        flags.append("Requests sensitive information")
    return list(dict.fromkeys(flags))  # de-duplicate

def print_wrapped(text, width=92):
    for line in textwrap.wrap(text, width=width):
        print(line)

def run_quiz(dataset_path=DATA_FILE, out_report=REPORT_FILE, sample_size=10):
    print(BANNER)
    emails = load_emails(dataset_path)
    random.shuffle(emails)
    picks = emails[:sample_size]

    results = []
    score = 0

    print("You will see sample emails. Classify as [P]hishing or [L]egitimate.\n")

    for idx, e in enumerate(picks, start=1):
        print("="*92)
        print(f"Sample {idx}/{sample_size}")
        print(f"From: {e['sender_name']} <{e['sender_email']}>")
        print(f"Subject: {e['subject']}")
        print("Body:")
        print_wrapped(e['body'])
        if e['links']:
            print("Links:")
            for url in e['links']:
                print(f"  - {url}")
        if e['attachment']:
            print(f"Attachment: {e['attachment']}")

        auto_flags = heuristic_red_flags(e)
        if auto_flags:
            print("\nAI Hints / Possible Red Flags:")
            for f in auto_flags:
                print(f"  • {f}")

        # get user choice
        while True:
            choice = input("\nYour classification [P/L]: ").strip().lower()
            if choice in ("p","l"):
                break
            print("Please enter P or L.")

        user_label = "phishing" if choice == "p" else "legitimate"
        correct = (user_label == e['expected'])
        if correct:
            score += 1
            print("✅ Correct!")
        else:
            print("❌ Incorrect.")

        print(f"Expected: {e['expected'].upper()}")
        print_wrapped(f"Why: {e['explanation']}")
        if e['red_flags']:
            print("Known Red Flags:")
            for rf in e['red_flags']:
                print(f"  - {rf}")
        print()

        results.append({
            "id": e["id"],
            "subject": e["subject"],
            "sender": e["sender_email"],
            "user_label": user_label,
            "expected": e["expected"],
            "correct": "yes" if correct else "no"
        })

    print("="*92)
    print(f"Final Score: {score}/{sample_size}")
    print("Great job! Review the report for details.\n")

    # write CSV report
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    write_header = not os.path.exists(out_report)
    with open(out_report, "a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["timestamp","id","subject","sender","user_label","expected","correct"])
        if write_header:
            w.writeheader()
        for r in results:
            r["timestamp"] = now
            w.writerow(r)

    print(f"Report saved to: {out_report}")
    print("Tip: Never click unknown links, verify sender domains, and use MFA.\n")

if __name__ == "__main__":
    try:
        run_quiz()
    except KeyboardInterrupt:
        print("\nExiting... Stay safe!")
