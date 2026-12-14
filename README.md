# AI Phishing Detector Pro 🔐

**A Streamlit URL-inspection prototype combining URL heuristics, configured domain lists, and a trained Random Forest classifier.**

> **Security notice:** This tool is an educational risk-screening aid. It cannot guarantee that a URL is safe or malicious and must not be used as the only security control. Do not open suspicious links just to test them. Use established browser, endpoint, DNS, and security tools as appropriate.

## How detection works

The current application combines three kinds of signals:

1. **Configured blacklist check** — exact hostname matches against a small hard-coded set and additional hostname-pattern checks.
2. **Trusted-domain check** — compares hostnames with a configured allowlist.
3. **Machine-learning classifier** — extracts handcrafted URL features, applies the saved scaler, and obtains a Random Forest prediction.

The app also uses brand-name and suspicious-word heuristics before displaying its result. These sources are rule-based signals, not a live threat-intelligence feed.

## Feature engineering

The feature extractor in `feature_extraction_improved.py` uses 13 handcrafted indicators. They include URL/hostname/path lengths, punctuation counts, HTTPS usage, IP-address hosts, suspicious words, brand strings, subdomain patterns, and URL delimiter patterns.

The usefulness of these features depends on the training dataset and on how well its examples represent current attacker behaviour.

## Architecture

```text
URL entered in Streamlit
          |
          v
Hostname parsing and normalisation
          |
          +----> Configured blacklist checks
          |
          +----> Trusted-domain checks
          |
          v
13 handcrafted URL features
          |
          v
Saved feature scaler
          |
          v
Random Forest classifier
          |
          +----> Brand / suspicious-word rules
          |
          v
Risk indication in Streamlit
```

## Repository structure

```text
phishing-detector-pro/
├── app.py
├── blacklist_check.py
├── feature_extraction_improved.py
├── model_phishing_noleak.pkl
├── scaler_phishing_noleak.pkl
├── requirements.txt
└── README.md
```

The application loads the serialized model and scaler with joblib. Only load pickle/joblib artefacts from sources you trust, and keep the model/scaler versions paired with the feature-extraction code used to train them.

## Requirements

The committed `requirements.txt` lists Python packages for Streamlit, scikit-learn, pandas, joblib, and requests. Use a compatible Python environment; exact version locking is not currently provided.

## Installation

```bash
git clone https://github.com/joyghatak/phishing-detector-pro.git
cd phishing-detector-pro
python -m venv .venv
```

**Windows PowerShell**

```powershell
.\.venv\Scripts\Activate.ps1
```

**Linux / macOS**

```bash
source .venv/bin/activate
```

Install dependencies:

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

## Run locally

```bash
streamlit run app.py
```

Open the local URL printed by Streamlit, usually `http://localhost:8501`.

## Configuration and threshold behaviour

The Streamlit interface exposes a classifier decision threshold. Lowering the threshold can increase sensitivity while also increasing false positives; raising it can reduce false positives while missing more malicious links. The trusted-domain and blacklist entries are code-level lists in the current implementation.

These lists are small and static. They are not comprehensive, do not update automatically, and must not be described as real-time threat intelligence.

## Evaluation status

The repository currently contains the trained model and scaler but does not include a reproducible evaluation report with dataset provenance, class counts, split methodology, leakage checks, confusion matrix, precision/recall, or false-positive analysis.

Do not claim a headline accuracy or security detection rate until those measurements are reproducibly documented. Recommended future evaluation:

- Dataset source, licence, collection dates, and class counts.
- Train/validation/test separation by domain and time.
- Duplicate URL and registrable-domain overlap checks.
- Precision, recall, F1, ROC-AUC, PR-AUC, and confusion matrix.
- False-positive review on legitimate redirects, URL shorteners, and internationalised domains.
- Time-separated testing on previously unseen domains.

## Screenshots

No committed application screenshot was identified in the inspected repository root. Add genuine screenshots under `docs/images/` when available. Do not use generated mockups as evidence of the running interface.

## Limitations

- The configured blacklist is small and static; it will become stale.
- A trusted-domain match is not a safety guarantee. Legitimate services can be compromised, and lookalike domains can evade simple allowlists.
- String heuristics can be bypassed by encoding, redirects, homoglyphs, and new attack patterns.
- The classifier depends on the data and feature distribution used during training.
- A model prediction is not a verdict; false positives and false negatives are possible.
- The app is not a browser extension, DNS filter, endpoint protection product, or real-time threat-intelligence service.

## Responsible use

Inspect only URLs you are authorised to assess. Avoid submitting URLs containing private tokens, session identifiers, or personal information to public instances. Treat the output as one risk signal and independently verify important links.

## License

No top-level `LICENSE` file was present in the inspected repository. Confirm the source-code and model-artifact rights before adding a licence.
