# CodeAlpha Task 2 – Phishing Awareness Training (Console App)

A simple, dependency-free Python training app that shows email examples and asks the user to classify each as **Phishing** or **Legitimate**. The app gives instant feedback, lists red flags, and saves a CSV report.

## Features
- 12 curated email scenarios (mix of phishing & legitimate)
- Heuristic hints (urgent language, lookalike domains, risky attachments, HTTP links, etc.)
- Score & detailed feedback
- CSV report: `phishing_quiz_report.csv`
- Pure standard library (no external packages)

## How to Run
```bash
# Option 1: Double-click (Windows)
# Right-click phishing_awareness.py -> Open with Python

# Option 2: Terminal / PowerShell / CMD
cd CodeAlpha_Task2_Phishing_Awareness
python phishing_awareness.py
# or python3 phishing_awareness.py
```

## Files
- `phishing_awareness.py` – main app
- `emails.json` – dataset with scenarios
- `phishing_quiz_report.csv` – created after first run

## Tips to Detect Phishing
- Verify sender domain (watch for lookalikes: paypaI vs paypal)
- Hover links to preview actual destination
- Avoid downloading macro-enabled files (.xlsm, .docm)
- Do not share sensitive info via email
- Enable MFA on all accounts
