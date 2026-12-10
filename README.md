# PhishGuard v5.5.0
### Intelligent Multi-Layer Phishing Website Detection System

PhishGuard is a Chrome Extension built using **Manifest V3** that detects and helps protect users from potentially malicious phishing websites through Machine Learning, URL analysis, webpage/DOM analysis, and domain/DNS intelligence.

It combines multiple security signals into an explainable risk-scoring system to classify websites into three categories: **Safe, Suspicious, and High Risk**.

The system uses a **Gradient Boosting Machine Learning model** alongside an evidence-based risk engine to provide more reliable phishing detection while reducing false-positive warnings on legitimate websites.

---

## 1. Project Overview

Phishing websites often imitate legitimate websites to steal sensitive information such as login credentials, passwords, and financial details.

PhishGuard aims to identify these threats by analyzing website URLs, webpage characteristics, domain information, and other security indicators.

Unlike systems that rely on a single detection method, PhishGuard combines multiple independent sources of evidence to calculate a final risk score.

**Core Principle:** A high Machine Learning prediction alone is not sufficient to classify a website as High Risk. Additional supporting evidence is required.

## 2. Key Features

- **Machine Learning Detection:** Uses a real Gradient Boosting classifier to identify suspicious URL patterns.
- **URL Analysis:** Examines URL length, hostname structure, special characters, entropy, suspicious keywords, IP addresses, and other features.
- **Webpage Analysis:** Examines password fields, form submission destinations, hidden iframes, and other DOM characteristics.
- **Domain Intelligence:** Uses RDAP to obtain domain registration age when available.
- **DNS Analysis:** Uses Google DNS-over-HTTPS for supporting domain intelligence.
- **Typosquatting Detection:** Identifies suspicious domain-name similarities and brand impersonation patterns.
- **IDN/Homoglyph Detection:** Detects potentially deceptive internationalized domain names.
- **Redirect Tracking:** Tracks redirect chains to help identify suspicious navigation.
- **Risk Scoring:** Calculates an explainable risk score from 0 to 100.
- **Security Warning Page:** Displays a warning when a website meets the High Risk blocking policy.
- **Detailed Security Dashboard:** Provides additional information about risk scores and detection evidence.

## 3. Technologies Used

| Category | Technologies |
|---|---|
| Programming | Python, JavaScript |
| Machine Learning | Scikit-learn, Gradient Boosting |
| Frontend | HTML5, CSS3, JavaScript |
| Browser Platform | Chrome Extension APIs, Manifest V3 |
| Domain Intelligence | RDAP |
| DNS Intelligence | Google DNS-over-HTTPS |
| Data Processing | Python, JSON |
| Testing | Node.js |

## 4. System Architecture

PhishGuard follows a multi-layer detection architecture.

```text
                 BROWSER TAB
                      |
          +-----------+-----------+
          |                       |
          v                       v
      URL ANALYSIS            DOM ANALYSIS
          |                       |
          v                       v
    FEATURE EXTRACTOR       PAGE FEATURES
          |                       |
          v                       |
   GRADIENT BOOSTING MODEL        |
          |                       |
          +-----------+-----------+
                      |
                      v
                 RISK ENGINE
                      |
          +-----------+-----------+
          |                       |
          v                       v
     DOMAIN ANALYSIS          DNS ANALYSIS
          |                       |
          +-----------+-----------+
                      |
                      v
             EVIDENCE FUSION
                      |
                      v
              RISK SCORING
                      |
                      v
           CORROBORATION POLICY
                      |
          +-----------+-----------+
          |           |           |
          v           v           v
         SAFE     SUSPICIOUS   HIGH RISK
```

The background service worker coordinates the detection process and manages evidence collected from different analysis layers.

## 5. Machine Learning Model

PhishGuard uses a **Gradient Boosting Classifier** implemented using Scikit-learn.

The model analyzes engineered URL features to estimate the likelihood of a URL belonging to a phishing or malicious category.

**Model Details:**
- Algorithm: Gradient Boosting Classifier
- Number of Estimators: 120 trees
- Feature Engineering: 36 URL features
- Evaluation: Domain-aware train, validation, and test splitting
- Probability Calibration: Platt Scaling

The dataset contains 127,725 unique domains, with zero domain overlap between training, validation, and testing splits.

### Reported Model Evaluation

| Metric | Result |
|---|---:|
| Accuracy | 86.6% |
| Precision | 90.5% |
| Recall | 81.9% |
| F1 Score | 0.860 |
| ROC-AUC | 0.939 |
| False Positive Rate | 8.6% |
| False Negative Rate | 18.1% |

These metrics describe the standalone Machine Learning model, not the complete extension's detection performance.

## 6. Risk Scoring and Detection

PhishGuard combines multiple evidence categories to calculate the final risk score.

The detection process considers:

1. Machine Learning prediction.
2. URL-based suspicious characteristics.
3. Webpage and DOM evidence.
4. Domain registration information.
5. DNS-related information.

### Risk Classification

| Risk Score | Classification |
|---|---|
| 0–29 | Safe |
| 30–59 | Suspicious |
| 60–100 | High Risk, subject to corroboration |

Crossing the 60-point threshold alone is not sufficient for a High Risk verdict.

The risk engine requires supporting evidence combinations, such as:

- Password field submitting to a cross-origin destination.
- Brand impersonation combined with elevated ML evidence.
- New domain combined with elevated ML and suspicious URL structure.
- Two or more independently elevated evidence categories.

The system uses fixed evidence-weight limits without renormalizing scores when some evidence sources are unavailable.

## 7. Testing and Evaluation

PhishGuard includes regression tests and targeted safety checks to evaluate its risk engine, Machine Learning integration, and feature extraction.

### Legitimate Website Testing

The legitimate regression suite contains 107 real URLs across categories such as:

- Banking
- E-commerce
- Authentication
- Social media
- Education
- News
- Developer platforms
- Government websites
- Payment services

**Reported Result: 107/107 classified as SAFE, with 0 false positives in this regression suite.**

### Phishing Website Testing

The phishing regression suite contains 120 confirmed phishing URLs from domains absent from the training, validation, and testing datasets.

| Test Scenario | High Risk | Suspicious | Safe |
|---|---:|---:|---:|
| URL + ML only | 0 | 53 | 67 |
| URL + ML + DOM | 120 | 0 | 0 |

The results demonstrate the importance of combining URL and Machine Learning analysis with webpage-level evidence.

### Additional Validation

- Python and JavaScript feature extraction parity checks.
- Machine Learning model export parity checks.
- Public Suffix List parsing validation.
- Navigation safety tests.
- Risk-engine regression tests.

**Note:** Automated testing was performed using Node.js and mocked Chrome APIs. Live Chrome visual testing has not yet been independently verified in the documented test environment.

## 8. User Interface

PhishGuard provides a browser-based security interface to communicate website risk information.

### Main Components

**1. Extension Popup**
- Displays the website's risk score.
- Shows the website's security classification.
- Provides access to additional security details.

**2. Security Warning Page**
- Displays a warning for websites classified as High Risk.
- Communicates the detected security concern.
- Provides a controlled option to proceed when supported by the warning flow.

**3. Detailed Security Dashboard**
- Displays additional risk information.
- Explains the evidence contributing to the risk assessment.
- Provides a more detailed view of the detection result.

## 9. Installation Guide

Follow these steps to install PhishGuard manually in Google Chrome.

1. Download or clone the PhishGuard repository.
2. Extract the downloaded ZIP file if necessary.
3. Open Google Chrome.
4. Navigate to `chrome://extensions/`.
5. Enable **Developer mode**.
6. Click **Load unpacked**.
7. Select the extracted PhishGuard project folder containing `manifest.json`.
8. The PhishGuard extension will appear in your Chrome toolbar.

**No build step or locally running Flask server is required.**

## 10. Chrome Permissions

PhishGuard uses the following Chrome permissions:

| Permission | Purpose |
|---|---|
| `tabs` | Access the active tab URL and monitor navigation. |
| Host permissions | Support content-script analysis on visited HTTP and HTTPS pages and required domain/DNS lookups. |

The extension does not require a separate localhost backend.

## 11. Security and Privacy

Security and privacy are important considerations in PhishGuard's design.

- Core URL analysis, Machine Learning prediction, DOM analysis, and risk scoring are performed locally in the browser.
- Passwords and submitted form values are not sent to a PhishGuard-operated server.
- No VirusTotal or PhishTank reputation API is used at runtime.
- No hardcoded API keys or secrets are required.
- No `eval()` or `new Function()` is used.
- Untrusted webpage content is not inserted through unsafe HTML rendering.
- RDAP and Google DNS-over-HTTPS are used for additional domain intelligence when available.

PhishGuard does not operate a backend server or upload full webpage contents to a PhishGuard-operated backend.

## 12. Known Limitations

PhishGuard is an ongoing security project, and some limitations remain:

- URL-only phishing detection has limited recall when webpage, domain, and DNS evidence are unavailable.
- The malicious training dataset includes phishing as well as other malicious categories.
- Domain registration and DNS information may be unavailable depending on network or registry conditions.
- Newly introduced or uncommon domain suffixes may not be represented in the bundled Public Suffix List.
- Single-page application route changes using `pushState` may not automatically retrigger analysis.
- Live browser UI testing remains necessary to validate the extension in a real Chrome environment.

## 13. Future Scope

Potential future improvements include:

- Improving phishing detection recall while maintaining low false-positive rates.
- Expanding and updating the training dataset.
- Improving detection of advanced phishing and impersonation techniques.
- Enhancing browser compatibility and real-world testing.
- Improving the security dashboard and user experience.
- Adding further evaluation using larger and more diverse phishing datasets.

## 14. Project Structure

```text
PhishGuard/
│
├── manifest.json
├── background.js
├── content.js
│
├── warning.html
├── warning.js
├── warning.css
│
├── details.html
├── details.js
├── details.css
│
├── popup/
│   ├── popup.html
│   ├── popup.js
│   ├── popup.css
│   ├── options.html
│   └── options.css
│
├── js/
│   ├── featureExtractor.js
│   ├── psl.js
│   ├── mlModel.js
│   ├── riskEngine.js
│   ├── domainService.js
│   ├── utils.js
│   └── config.js
│
├── model/
│   ├── model.json
│   ├── metadata.json
│   ├── eval_report.json
│   └── feature_schema.json
│
├── training/
│   ├── prepare_dataset.py
│   ├── feature_extractor.py
│   ├── train_model_gb.py
│   ├── evaluate_model.py
│   └── README.md
│
├── icons/
│
└── README.md
```

*This is a representative project structure. Refer to the repository for the complete file list.*

## 15. Project Information

**Project Name:** PhishGuard – Intelligent Phishing Website Detection System

**Version:** 5.5.0

**Project Type:** Final-Year B.Tech IT Project

**Platform:** Google Chrome Extension (Manifest V3)

**Primary Technologies:** Python, Machine Learning, JavaScript, HTML, CSS

**ML Algorithm:** Gradient Boosting Classifier

---

### Developed as an academic project

PhishGuard demonstrates the practical application of Machine Learning, browser extension development, feature engineering, and cybersecurity concepts to address the problem of phishing website detection.

**GitHub Repository:** https://github.com/paulanushkaa/PhishGuard
  
---

## 📸 Project Screenshots

### 1. PhishGuard Extension Popup
![PhishGuard Popup](PopUp.png.png)

### 2. High-Risk Warning Page
![PhishGuard Warning](warning.png.png)

### 3. Security Analysis Details Dashboard
![PhishGuard Details Dashboard](details_dashboard.png.png)
