# Structured Attack Payload Dataset

## Overview
This dataset contains **4,619 unique attack payloads** extracted and generated from the following GitHub repositories:
- https://github.com/swisskyrepo/PayloadsAllTheThings
- https://github.com/swisskyrepo/InternalAllTheThings  
- https://github.com/swisskyrepo/HardwareAllTheThings

## Dataset Structure

### Columns
- **Payload**: The raw attack payload (API endpoints removed, only malicious strings retained)
- **Signature**: Short standardized name (SQLi, XSS, SSRF, Traversal, CMDi, etc.)
- **AttackType**: Descriptive attack name (SQL Injection, Cross-Site Scripting, etc.)
- **Severity**: Risk level assigned based on security impact
- **MITRE_Technique**: MITRE ATT&CK framework technique ID
- **Label**: Malicious or Legit classification
- **Description**: Brief explanation of the attack attempt

### Severity Assignment Rules
- **Critical**: SQL Injection, Command Injection, Brute Force, Authentication Bypass
- **High**: SSRF, Path Traversal, XXE, SSTI, File Inclusion, Upload Insecure Files
- **Medium**: XSS, CSRF, Open Redirect, CRLF Injection, CSV Injection, API Abuse, Race Conditions
- **Low**: IDOR, Duplicate Transactions
- **Legit**: Normal/legitimate requests

### MITRE ATT&CK Mapping
- T1190: SQL Injection, XXE, NoSQL Injection, Deserialization
- T1059: Command Injection, SSTI
- T1059.007: XSS
- T1189: SSRF, CSRF, Open Redirect
- T1083: Path Traversal, File Inclusion
- T1110: Brute Force
- T1078: IDOR, Authentication Bypass
- T1106: API Abuse
- T0000: Legitimate requests

## Dataset Statistics

### Total Distribution
- **Total Payloads**: 4,619
- **Malicious**: 4,573 (99.0%)
- **Legitimate**: 46 (1.0%)

### Attack Type Distribution
1. Server Side Request Forgery: 930 (20.1%)
2. Brute Force: 916 (19.8%)
3. Directory Traversal: 630 (13.6%)
4. Cross-Site Scripting: 562 (12.2%)
5. SQL Injection: 460 (10.0%)
6. Server Side Template Injection: 317 (6.9%)
7. Command Injection: 250 (5.4%)
8. Authentication Bypass: 219 (4.7%)
9. Other attack types: 325 (7.0%)

### Severity Distribution
- **High**: 2,117 (45.8%)
- **Critical**: 1,856 (40.2%)
- **Medium**: 600 (13.0%)
- **Legit**: 46 (1.0%)

### Signature Distribution
- SQLi: 1,713 (37.1%)
- SSRF: 859 (18.6%)
- Traversal: 712 (15.4%)
- XSS: 470 (10.2%)
- CMDi: 440 (9.5%)
- Other signatures: 425 (9.2%)

## Sample Payloads

### SQL Injection (Critical)
```
' OR 1=1--
' UNION SELECT null,null,null--
admin'--
'; DROP TABLE users;--
1' OR '1'='1'--
```

### Cross-Site Scripting (Medium)
```
<script>alert('XSS')</script>
<img src=x onerror=alert('XSS')>
javascript:alert('XSS')
<svg onload=alert('XSS')>
```

### Server Side Request Forgery (High)
```
file:///etc/passwd
http://localhost:22
http://127.0.0.1:80
http://169.254.169.254/
ftp://internal.server.com
```

### Directory Traversal (High)
```
../../../etc/passwd
..\..\..\..\windows\system32\config\sam
....//....//etc/passwd
..%2f..%2f..%2fetc%2fpasswd
```

### Command Injection (Critical)
```
; cat /etc/passwd
| whoami
&& id
|| uname -a
`id`
$(whoami)
```

### Server Side Template Injection (High)
```
{{7*7}}
${7*7}
<%=7*7%>
{{config.items()}}
```

### Brute Force (Critical)
```
admin:admin
admin:password
root:toor
administrator:password
```

### Legitimate Requests (Legit)
```
john_doe
user@example.com
page=1
product_id=123
search=laptop
```

## Use Cases

This dataset is suitable for:
- Training machine learning models for web application security
- Testing intrusion detection systems
- Developing payload detection algorithms
- Security research and analysis
- Penetration testing tool development
- Educational purposes for cybersecurity training

## Data Quality

- All payloads have been cleaned to remove API endpoints and retain only malicious strings
- Duplicates have been removed based on case-insensitive matching
- Payloads are filtered for reasonable length (2-1000 characters)
- Dataset is shuffled for better distribution
- Manual review has been conducted for accuracy

## File Format

The dataset is provided as a CSV file with proper escaping for special characters and consistent formatting across all entries.
