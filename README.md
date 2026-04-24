# Multi-Layer Phishing Detection System

A Python-based cybersecurity project that detects phishing using two layers:

- URL classification with a trained machine learning model (Random Forest)
- Email content heuristic analysis for social engineering indicators

The app provides an interactive Streamlit UI for scanning a single URL or full email body text.

## Project Structure

```text
Cyber_Project/
|-- app.py
|-- requirements.txt
|-- README.md
|-- .gitignore
|-- data/
|   `-- raw/
|       `-- phishing_data.csv
|-- models/
|   `-- optimized_rf.pkl
`-- src/
    |-- feature_extraction.py
    `-- model_training.py
```

## Features

- URL feature extraction and phishing prediction
- Email body scanning with:
  - NLP-style keyword heuristics (urgency, financial, credential language)
  - URL extraction from plain text and HTML content
  - Per-link ML classification with summary counts
- Hyperparameter tuning using `GridSearchCV`

## Requirements

- Python 3.10+ recommended
- Pip

Install dependencies:

```powershell
pip install -r requirements.txt
```

## How To Train The Model

Train and save the optimized model:

```powershell
py .\src\model_training.py
```

This generates:

- `models/optimized_rf.pkl`

## How To Run The App

Start the Streamlit interface:

```powershell
streamlit run app.py
```

Then open the local URL shown in your terminal (typically `http://localhost:8501`).

## Data Expectations

Training expects the dataset at:

- `data/raw/phishing_data.csv`

Supported target column names in the CSV:

- `Result` (preferred)
- `class` (fallback)

The training script uses the following core feature columns (if present):

- `having_IP_Address`
- `URL_Length`
- `Shortining_Service`
- `having_At_Symbol`
- `double_slash_redirecting`
- `Prefix_Suffix`
- `having_Sub_Domain`
- `HTTPS_token`

## Notes

- If the app reports "Model not found", run training first.
- The Streamlit app loads `models/optimized_rf.pkl` at startup.

## Team

- Harsh Pratap Singh
- Vaishnavi Mishra
- Theresa Francis
- Tanisha Gupta
