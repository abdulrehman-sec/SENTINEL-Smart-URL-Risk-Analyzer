# SENTINEL — Smart URL Risk Analyzer

SENTINEL is a Python-based web application that analyzes URLs and identifies potentially suspicious characteristics using security rules.

## Features
- Detects suspicious keywords in URLs.
- Identifies IP-based URLs.
- Detects possible brand impersonation.
- Checks HTTPS usage and URL encoding.
- Assigns risk scores from 0 to 100.
- Classifies URLs as Safe, Suspicious, or Dangerous.
- Stores scan history using SQLite.
- Provides an interactive web dashboard.

## Technologies
- Python
- Flask
- SQLite
- HTML and CSS
- tldextract
- confusable_homoglyphs

## Installation

1. Clone the repository:

```bash
git clone https://github.com/abdulrehman-sec/SENTINEL-Smart-URL-Risk-Analyzer.git
```

2. Open the project folder:

```bash
cd SENTINEL-Smart-URL-Risk-Analyzer
```

3. Install dependencies:

```bash
pip install -r requirements.txt
```

4. Run the application:

```bash
python app.py
```

5. Open `http://127.0.0.1:5000/` in your browser.

## Run Tests

```bash
python -m unittest test_analyzer -v
```

## Risk Levels

- 0–19: Safe
- 20–59: Suspicious
- 60–100: Dangerous

**Note:** SENTINEL uses heuristic rules. Its results are risk assessments, not guarantees that a website is safe or malicious.

## Author

**Abdul Rahman Muhammad Saeed**

GitHub: https://github.com/abdulrehman-sec
