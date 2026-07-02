**# Splunk Basics: HTTP Log Analysis HomeLab**

A practical hands-on lab for learning Splunk Search Processing Language (SPL) using HTTP traffic logs in a home lab environment.

---

## 🎯 Objective

This lab helps you practice core Splunk querying techniques by analyzing real-world HTTP web server logs. You'll learn how to:

- Identify top traffic sources
- Detect server errors
- Spot potential scripted/scanning activity
- Find large file transfers

---

## ⚙️ Steps to Upload HTTP Logs into Splunk
1. **Add Data**
   - Go to **Settings > Add Data > Upload**
   - Select your JSON log file(s)
   - Set **Source Type** to `json` (or create a custom sourcetype)
   - Set **Index** to `http_lab`
   - Review and submit


## 🔍 Lab Tasks


## Task 1: Top 10 Endpoints Generating Web Traffic**
**Goal**: Identify the most active client IP addresses.

``splindex=http_lab sourcetype="json"
| stats count by "id.orig_h"
| sort -count
| head 10``

**Screenshot**:-<img width="1920" height="885" alt="task1" src="https://github.com/user-attachments/assets/4a993c55-9545-46ba-900d-2c899193b76b" />


## Task 2: Count Server Errors (5xx)
**Goal:** Measure the number of server-side errors observed.

``splindex=http_lab sourcetype="json" 
| where status_code >= 500 AND status_code < 600
| stats count as server_errors``

**Screenshot**:-<img width="1920" height="617" alt="task2" src="https://github.com/user-attachments/assets/7236f135-a8ab-46e3-a11c-adbd00ddb00f" />


## Task 3: Identify Suspicious User-Agents (Scripted Attacks)
**Goal:** Detect automated tools and potential reconnaissance/scanning activity.

``splindex=http_lab sourcetype="json"
| where user_agent IN ("sqlmap/1.5.1", "curl/7.68.0", "python-requests/2.25.1", "botnet-checker/1.0")
| stats count by user_agent
| sort -count``

**Screenshot**:-<img width="1911" height="661" alt="task3" src="https://github.com/user-attachments/assets/bfbd11b8-fcfb-4f67-b83b-c46679d6a06c" />


## Task 4: Large File Transfers (> 500 KB)
**Goal:** Find significant data exfiltration or large downloads.

``splindex=http_lab sourcetype="json" 
| where resp_body_len > 500000
| table ts "id.orig_h" "id.resp_h" uri resp_body_len
| sort -resp_body_len``

**Screenshot**:-<img width="1913" height="902" alt="task4" src="https://github.com/user-attachments/assets/232bba60-d5b2-40e4-9be7-2736cba55607" />
