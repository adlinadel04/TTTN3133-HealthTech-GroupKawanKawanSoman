# TTTN3133-HealthTech-GroupKawanKawanSoman
# HealthTech Global Telehealth Platform — Security Audit & Remediation
**Course:** TTTN3133 Secure Programming  
**University:** Universiti Kebangsaan Malaysia (UKM) — Faculty of Information Science and Technology (FTSM)  
**Group Name:** Kawan Kawan Soman  
**Instructor:** Ts. Dr. Nur Hanis Sabrina Binti Suhaimi  

---

## 📋 Project Overview
**HealthTech Global** is a Node.js and Express telehealth web application designed to manage patient profiles, clinical diagnosis searches, prescription notes, laboratory report uploads, and external pharmacy partner API integrations.

During our white-box security audit of the baseline prototype (`vulnerable-app/`), **six critical OWASP Web & API vulnerabilities** exposing Personally Identifiable Information (PII) and Protected Health Information (PHI) were identified via Level 1 Data Flow Diagram (DFD) and STRIDE threat modeling, exploited, and systematically remediated in the hardened build (`secure-app/`).

---

## 👥 Group Members & Task Allocation

| Role | Name | Matric No. | Assigned Responsibilities |
| :--- | :--- | :--- | :--- |
| **Member 1 (Lead)** | SITI NUR ADLINA BINTI ABDUL AZIZ | A216479 | Level 1 DFD & STRIDE Threat Modeling, unified `secure-app/` setup, **Flaw 1 (BOLA / IDOR)** remediation, e-Portfolio & GitHub repo management |
| **Member 2** | MUHAMMAD NUQMAN HAKIM BIN MOHD AINI | A216383 | **Flaw 2 (SQL Injection)** & **Flaw 3 (Stored XSS)** exploit verification and secure code remediation |
| **Member 3** | MUHAMMAD DINIY BIN ZAMANI | A216664 | **Flaw 4 (Unrestricted File Upload)** & **Flaw 5A (Verbose Stack Trace Leaks)** remediation |
| **Member 4** | SOMAN A/L KANNALAN | A216773 | **Flaw 5B (Hardcoded Secrets)** & **Flaw 6 (External Pharmacy API Auth & CORS)** remediation |

---

## 📁 Repository Structure

```text
TTTN3133-HealthTech-GroupKawanKawanSoman/
├── vulnerable-app/               # Baseline vulnerable prototype (for exploit demonstration)
│   ├── public/
│   │   └── index.html
│   ├── configdb.js
│   ├── package.json
│   └── server.js
├── secure-app/                   # Hardened application with all 6 flaws remediated
│   ├── public/
│   │   └── index.html
│   ├── configdb.js
│   ├── package.json
│   └── server.js
└── README.md                     # Project documentation & setup guide
