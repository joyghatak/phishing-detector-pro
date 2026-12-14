# AI Phishing Detector Pro

A Streamlit-based URL inspection prototype that combines known-domain list checks, handcrafted URL features, and a trained Random Forest classifier to flag potentially suspicious links.

> **Security note:** This project is an educational and demonstration aid. It cannot guarantee that a URL is safe or malicious. Do not rely on it as the only security control; verify important links independently and use established security tooling.

## Detection Flow

1. **Blacklist lookup:** checks a URL against the project's known-threat list.
2. **Trusted-domain lookup:** checks the parsed hostname against a configured list of trusted domains.
3. **Feature-based model:** extracts 13 URL characteristics, scales the feature vector, and obtains a Random Forest prediction.

The application also applies a simple brand-name and suspicious-word rule before producing its final decision.

## Feature Engineering

The current feature extractor uses indicators including:

- URL, hostname, and path lengths
- Dot, hyphen, and slash counts
- HTTPS usage and IP-address hostnames
- Suspicious words and brand-related strings
- Abnormal subdomain patterns
- `@` and repeated protocol-separator indicators

These are handcrafted indicators. Their usefulness depends on the training data and the threat patterns represented there.

## Tech Stack

- Python
- Streamlit
- pandas
- scikit-learn
- joblib
- requests

## Repository Contents

```text
.
├── app.py
├── blacklist_check.py
├── feature_extraction_improved.py
├── model_phishing_noleak.pkl
├── scaler_phishing_noleak.pkl
└── requirements.txt
```

The serialized model and scaler are loaded by the application with joblib. Only load serialized artifacts from sources you trust.

## Run Locally

```bash
git clone https://github.com/joyghatak/phishing-detector-pro.git
cd phishing-detector-pro
python -m venv .venv
```

Activate the environment:

**Windows PowerShell**
```powershell
.venv\Scripts\Activate.ps1
```

**Linux / macOS**
```bash
source .venv/bin/activate
```

Install dependencies and launch:

```bash
pip install -r requirements.txt
streamlit run app.py
```

## Configuration

The Streamlit interface exposes a phishing decision threshold. A lower threshold makes the classifier more sensitive but may increase false positives; a higher threshold may reduce false positives while missing more threats.

The trusted-domain and blacklist sources are code-level lists in the current implementation. They should not be treated as comprehensive or continuously updated threat intelligence.

## Evaluation

Add reproducible evaluation results before making performance claims. A strong evaluation should document:

- Dataset source, license, and collection period
- Class counts and deduplication
- Train/validation/test split methodology
- Checks for URL/domain overlap and data leakage
- Precision, recall, F1-score, ROC-AUC, and confusion matrix
- False-positive and false-negative analysis
- Evaluation against previously unseen domains and time-separated samples

Do not interpret a high accuracy value alone as proof of real-world phishing protection.

## Limitations

- Trusted-domain and blacklist lists can become stale.
- A trusted-domain match is not a safety guarantee; legitimate services can be compromised and lookalike domains can evade simple checks.
- URL heuristics are vulnerable to obfuscation and changing attacker techniques.
- The classifier's output is dependent on its training data and evaluation design.
- The current prototype does not replace browser protections, endpoint security, DNS filtering, or expert investigation.

## Responsible Use

Use only on URLs you are authorized to inspect. Do not submit private tokens, credentials, or sensitive URLs to public instances. Treat all outputs as risk signals requiring independent verification.
