# AI-Enhanced Threat Hunting & Automated DFIR Pipeline

## Executive Summary
This project demonstrates a modern, automated Security Operations Center (SOC) and Digital Forensics and Incident Response (DFIR) pipeline. It integrates **Wazuh SIEM**, **Sysmon**, and **Generative AI (Gemini)** to detect advanced evasion techniques (e.g., OS Credential Dumping - T1003.001) that traditional static rules often miss. 

Instead of generating false positives, the system uses AI to analyze low-level API call traces, alerts analysts via **Discord Webhooks** in real-time, and automatically generates comprehensive **Markdown Incident Reports**.

## Architecture & Data Flow
1. **Log Ingestion:** Sysmon captures low-level endpoint activities and forwards them to Wazuh Manager.
2. **Data Parsing (`log_parser.py`):** A custom Python script extracts and normalizes critical fields (SourceImage, GrantedAccess, CallTrace) from raw Wazuh NDJSON logs.
3. **AI Triage (`llm_analyzer.py`):** The extracted context is fed into an LLM (Gemini). The AI distinguishes between legitimate system behavior (e.g., Windows Defender) and malicious intent (e.g., Mimikatz/Taskhostw injection).
4. **Automated Response (SOAR):** - 🚨 **Alerting:** Sends a formatted alert to a Discord SOC channel.
   -  **Reporting:** Automatically generates a structured DFIR Markdown report with IOCs, Technical Analysis, and Mitigation recommendations.

## Technology Stack
* **SIEM / EDR:** Wazuh, Sysmon
* **Scripting / Automation:** Python (JSON manipulation, Requests)
* **AI / LLM:** Google Gemini API
* **ChatOps:** Discord Webhooks

## How to Run
1. Clone the repository.
2. Install dependencies: `pip install google-generativeai requests`
3. Add your Gemini API Key and Discord Webhook URL in `llm_analyzer.py`.
4. Run the parser to clean raw logs:
   ```bash
   python3 log_parser.py
   ```
5. Run the AI Threat Hunter to analyze and generate reports:
   ```bash
   python3 llm_analyzer.py
   ```

## Sample Output

![alt text](./images/image3.png)

![alt text](./images/image.png)

![alt text](./images/image-1.png)

![alt text](./images/image-2.png)

And check the DFIR_Reports/ folder for AI-generated incident reports.