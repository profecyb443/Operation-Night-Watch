# Operation Night Watch

### Authentication Threat Detection & Mini Security Operations Centre

![Python](https://img.shields.io/badge/Python-3776AB?logo=python&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-FF4B4B?logo=streamlit&logoColor=white)
![Pandas](https://img.shields.io/badge/Pandas-150458?logo=pandas&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-red)

## Overview

Operation Night Watch is an educational Mini Security Operations Centre (SOC) designed to analyse authentication logs, identify suspicious activities, correlate security events and generate actionable incident reports.

Originally developed for the GDG OAU Cybersecurity Community Builder's Jam, the project combines detection engineering, security analytics and interactive visualisation in a Python-based platform.
## Dashboard Preview

### Security Overview
![Overview](screenshots/overview.png)

### Alert Centre
![Alert Centre](screenshots/alert-centre.png)

### Authentication Logs
![Authentication Logs](screenshots/authentication-logs.png)

### Incident Reporting
![Incident Report](screenshots/incident-report.png)

### Detection Rules
![Detection Rules](screenshots/detection-rules.png)

## Key Features

- Authentication log ingestion and analysis
- Five configurable threat detection rules
- Severity-based alert prioritisation
- Interactive security analytics dashboard
- Threat activity timeline
- MITRE ATT&CK technique mapping
- Authentication log exploration
- Alert investigation and filtering
- Automated incident reporting
- Downloadable security reports
- Synthetic CSV upload and validation

## Detection Rules

| ID | Detection | MITRE ATT&CK |
|---|---|---|
| D1 | Brute Force | T1110 |
| D2 | Password Spraying | T1110.003 |
| D3 | Likely Account Compromise | T1078 |
| D4 | Impossible Travel | T1078 |
| D5 | Off-hours Privileged Access | T1078 |

## Architecture

```mermaid
flowchart TD
    A[Authentication Logs] --> B[Log Ingestion]
    B --> C[Data Validation]
    C --> D[Detection Engine]
    D --> E[Alert Management]
    E --> F[Security Dashboard]
    E --> G[Incident Reporting]
    E --> H[Threat Investigation]
```

## Demonstration Results

The synthetic demonstration dataset contains:

| Metric | Result |
|---|---:|
| Authentication events | 5,072 |
| User accounts | 41 |
| Detected threats | 5 |
| Critical alerts | 1 |
| High-severity alerts | 4 |
| Planted detection scenarios identified | 5/5 |

The project also includes a false-positive control scenario to evaluate detection accuracy.

## Technology Stack

- Python
- Pandas
- Streamlit
- Plotly
- Google Colab
- MITRE ATT&CK Framework

## Installation

Clone the repository and navigate into the project directory.

Create a Python virtual environment:

```bash
python3 -m venv venv
source venv/bin/activate
```

Install the dependencies:

```bash
pip install -r requirements.txt
```

Launch the application:

```bash
python -m streamlit run app.py
```

Open http://localhost:8501 in your browser.

## Project Structure

```text
Operation-Night-Watch/
├── .streamlit/
├── data/
├── notebooks/
├── reports/
├── app.py
├── detection_engine.py
├── requirements.txt
└── README.md
```

## Security and Privacy

This project is designed for educational purposes and uses synthetic authentication data.

Do not upload real credentials, confidential organisational logs or personally identifiable information.

## Limitations

- Performs batch analysis rather than real-time monitoring.
- Uses rule-based detection rather than behavioural machine learning.
- Impossible travel detection uses simplified city-based comparisons.
- Alerts represent suspicious activity requiring investigation, not definitive proof of compromise.
- Does not automatically block IP addresses or disable accounts.

## Future Improvements

- Real-time log ingestion
- Multi-source event correlation
- Geographic distance-based travel detection
- Behavioural anomaly detection
- Threat intelligence integration
- Expanded detection rule coverage

## Acknowledgements

GDG OAU Cybersecurity Community — Builder's Jam.

Built as a practical exploration of detection engineering, defensive cybersecurity and security automation.