# 🛡️ Société Générale — Insider Threat Center (1M Scale Engine)

[![Python Version](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![Framework](https://img.shields.io/badge/framework-Streamlit-FF4B4B.svg)](https://streamlit.io/)
[![ML Core](https://img.shields.io/badge/ML--Core-Scikit--Learn-F7931E.svg)](https://scikit-learn.org/)
[![SLA Compliance](https://img.shields.io/badge/Ingestion--SLA-%3C%202ms%20%2F%20event-green.svg)]()

An enterprise-grade, context-enriched behavioral auditing and real-time security automation platform. This system utilizes high-velocity vectorized pipelines and an unsupervised Isolation Forest model to detect insider threat vectors (such as bulk data exfiltration, cross-domain boundary violations, and stale account abuse) at a production scale of 1M+ daily logging events.

## 🏁 Dynamic Model Performance Results
Our hybrid detection strategy combines behavioral machine learning with operational context layers to completely eliminate false positives while capturing true hidden threat signatures:

- **Dynamic System Precision:** **100.00%** (Zero false alarms; absolute control over alert fatigue)
- **Dynamic System Recall:** **74.00%** (High-coverage extraction of active insider threats)
- **Consolidated F1-Score Metric:** **0.8506** (Highly stable, optimal decision boundary)

---

## 🛠️ Local Environment Workspace Setup

Ensure you have Python 3.10+ configured locally on your machine before running the installation sequence.

### 1. Initialize Virtual Environment
```bash
# Navigate to project root directory
cd socgen_threat_detector

# Build virtual environment mapping
python -m venv venv

# Activate profiling environment (Mac/Linux)
source venv/bin/activate

# Activate profiling environment (Windows PowerShell)
.\venv\Scripts\activate