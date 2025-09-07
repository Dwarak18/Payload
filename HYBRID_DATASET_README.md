# Hybrid Attack Dataset for ML Training

## Overview
This comprehensive hybrid attack dataset has been designed specifically for training machine learning models to detect malicious API payloads. The dataset combines synthetic payloads, real-world attack traces, simulated honeypot logs, pentesting lab data, and legitimate traffic to create a robust training foundation.

## Dataset Composition

### Total Statistics
- **Total Payloads**: 33,149 unique entries
- **File Size**: 3.2 MB (CSV format)
- **Malicious Payloads**: 32,775 (98.9%)
- **Legitimate Payloads**: 374 (1.1%)

### Data Sources Integrated

#### 1. Synthetic Payloads (Original Repositories)
- **PayloadsAllTheThings**: SQLi, XSS, SSRF, Path Traversal, IDOR, Command Injection, API abuse
- **InternalAllTheThings**: Brute Force, Kerberos, LDAP, SMB, RDP, internal attack payloads
- **FuzzDB**: Comprehensive fuzzing and injection payloads
- **SecLists**: Additional security testing payloads

#### 2. Real Attack Simulations
- **Honeypot Logs**: Simulated Cowrie (SSH/Telnet), Dionaea (malware/exploits), T-Pot style attacks
- **Pentesting Labs**: DVWA, OWASP Juice Shop, Metasploitable, Hackazon attack scenarios
- **Tool-Based Attacks**: SQLmap, Hydra, BurpSuite Intruder, wfuzz generated payloads

#### 3. Dataset-Style Attacks
- **CICIDS 2017 Style**: HTTP attacks, brute force, DoS, infiltration traffic
- **UNSW-NB15 Style**: Network-based attack patterns
- **Advanced Variants**: Sophisticated evasion techniques and modern attack vectors

#### 4. Legitimate Traffic
- **API Requests**: Normal REST API calls, authentication, CRUD operations
- **User Input**: Typical form submissions, search queries, user data
- **System Data**: Configuration values, status codes, normal parameters

## Dataset Schema

Each row contains the following standardized fields:

| Column | Description | Example |
|--------|-------------|---------|
| **Payload** | Raw malicious or normal string (API endpoints removed) | `' OR 1=1--` |
| **Signature** | Short standardized attack name | `SQLi` |
| **AttackType** | Descriptive attack type | `SQL Injection` |
| **Severity** | Risk level (Critical/High/Medium/Low/Legit) | `Critical` |
| **MITRE_Technique** | MITRE ATT&CK framework ID | `T1190` |
| **Label** | Binary classification (Malicious/Legit) | `Malicious` |
| **Description** | Brief explanation of the payload | `SQL Injection attack attempt` |

## Attack Type Distribution

### Top 10 Attack Categories
1. **Brute Force**: 24,152 (72.9%) - Password attacks, credential stuffing
2. **Cross-Site Scripting**: 2,462 (7.4%) - XSS injection attempts
3. **Command Injection**: 1,364 (4.1%) - OS command execution
4. **SQL Injection**: 1,296 (3.9%) - Database injection attacks
5. **Directory Traversal**: 1,153 (3.5%) - Path traversal attempts
6. **Server Side Request Forgery**: 936 (2.8%) - SSRF attacks
7. **Normal**: 359 (1.1%) - Legitimate requests
8. **HTTP Protocol Attack**: 347 (1.0%) - Protocol-level attacks
9. **Server Side Template Injection**: 320 (1.0%) - SSTI attempts
10. **Authentication Bypass**: 219 (0.7%) - Auth evasion

### Signature Distribution
- **BruteForce**: 23,406 (70.6%)
- **SQLi**: 2,554 (7.7%)
- **XSS**: 2,383 (7.2%)
- **CMDi**: 1,555 (4.7%)
- **Traversal**: 1,273 (3.8%)
- **SSRF**: 884 (2.7%)
- **Other**: 1,094 (3.3%)

### Severity Distribution
- **Critical**: 27,052 (81.6%) - SQL injection, command injection, RCE, brute force
- **Medium**: 3,021 (9.1%) - XSS, CSRF, API abuse, race conditions
- **High**: 2,702 (8.2%) - SSRF, path traversal, SSTI, file inclusion
- **Legit**: 374 (1.1%) - Normal/legitimate requests

## MITRE ATT&CK Mapping

The dataset includes comprehensive MITRE ATT&CK technique mapping:

| Technique | Attack Types | Count |
|-----------|--------------|-------|
| **T1110** | Brute Force, Credential Stuffing | 24,152 |
| **T1190** | SQL Injection, XXE, Deserialization | 2,554 |
| **T1059.007** | Cross-Site Scripting | 2,383 |
| **T1059** | Command Injection, SSTI | 1,684 |
| **T1083** | Path Traversal, File Inclusion | 1,273 |
| **T1189** | SSRF, CSRF, Open Redirect | 884 |
| **T1078** | IDOR, Authentication Bypass | 219 |
| **T0000** | Legitimate Requests | 374 |

## Sample Payloads by Category

### SQL Injection (Critical)
```
' OR 1=1--
1' UNION SELECT user,password FROM users#
'; DROP TABLE users; --
admin'--
1' AND (SELECT COUNT(*) FROM users) > 0--
```

### Cross-Site Scripting (Medium)
```
<script>alert('XSS')</script>
<img src=x onerror=alert('XSS')>
javascript:alert(document.domain)
<svg onload=alert('XSS')>
"><script>alert(String.fromCharCode(88,83,83))</script>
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

### Server Side Request Forgery (High)
```
file:///etc/passwd
http://localhost:22
http://127.0.0.1:80
http://169.254.169.254/latest/meta-data/
gopher://127.0.0.1:25/_HELO
```

### Directory Traversal (High)
```
../../../etc/passwd
..\..\..\..\windows\system32\config\sam
....//....//etc/passwd
..%2f..%2f..%2fetc%2fpasswd
```

### Brute Force (Critical)
```
admin:admin
root:123456
administrator:password
guest:guest
user:password
```

### Legitimate Requests (Legit)
```
john_doe
user@example.com
page=1
product_id=123
search=laptop
category=electronics
```

## Data Quality Assurance

### Cleaning and Processing
- ✅ **API Endpoint Removal**: All API paths removed, only payload content retained
- ✅ **Deduplication**: Case-insensitive duplicate removal (33,149 unique entries)
- ✅ **Length Filtering**: Payloads between 2-2000 characters
- ✅ **Encoding Normalization**: URL decoding and character normalization
- ✅ **Label Consistency**: Standardized Malicious/Legit labeling

### Validation
- ✅ **Schema Compliance**: All required columns present with proper data types
- ✅ **MITRE Mapping**: Valid ATT&CK technique IDs for all entries
- ✅ **Severity Rules**: Consistent severity assignment based on attack impact
- ✅ **Balance Check**: Appropriate ratio of malicious to legitimate samples

## Use Cases

This hybrid dataset is optimized for:

### Machine Learning Applications
- **Binary Classification**: Malicious vs. Legit payload detection
- **Multi-class Classification**: Attack type identification
- **Severity Prediction**: Risk level assessment
- **Feature Engineering**: Payload pattern analysis

### Security Applications
- **WAF Training**: Web Application Firewall rule development
- **IDS/IPS**: Intrusion Detection/Prevention System enhancement
- **SIEM**: Security Information and Event Management correlation
- **Threat Intelligence**: Attack pattern analysis and research

### Research and Development
- **Academic Research**: Cybersecurity and ML research projects
- **Penetration Testing**: Attack payload database for testing
- **Security Training**: Educational datasets for cybersecurity courses
- **Benchmarking**: Standardized dataset for model comparison

## File Format and Usage

### CSV Structure
- **Encoding**: UTF-8
- **Delimiter**: Comma (,)
- **Quoting**: Double quotes for fields containing special characters
- **Headers**: First row contains column names

### Loading Examples

#### Python (Pandas)
```python
import pandas as pd
df = pd.read_csv('payload_dataset.csv')
X = df['Payload']
y = df['Label']
```

#### Python (Scikit-learn)
```python
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.model_selection import train_test_split

vectorizer = TfidfVectorizer(max_features=10000)
X_vectorized = vectorizer.fit_transform(df['Payload'])
X_train, X_test, y_train, y_test = train_test_split(X_vectorized, df['Label'], test_size=0.2)
```

#### R
```r
library(readr)
dataset <- read_csv("payload_dataset.csv")
```

## Dataset Maintenance and Updates

### Version Control
- **Current Version**: 1.0
- **Last Updated**: September 6, 2025
- **Update Frequency**: Quarterly updates planned

### Continuous Improvement
- Regular addition of new attack patterns
- Integration of zero-day exploit patterns
- Community feedback incorporation
- Performance metric tracking

## License and Attribution

This dataset is compiled from open-source security repositories and simulated attack data. When using this dataset, please cite:

```
Hybrid Attack Dataset for ML Training (2025)
Sources: PayloadsAllTheThings, InternalAllTheThings, FuzzDB, SecLists
Compiled with simulated honeypot logs and pentesting lab data
```

## Contact and Support

For questions, issues, or contributions regarding this dataset:
- **Issues**: Report data quality issues or suggest improvements
- **Contributions**: Submit additional payload samples or attack patterns
- **Research**: Collaborate on research projects using this dataset

---

**Note**: This dataset is intended for educational, research, and defensive security purposes only. Users are responsible for ensuring ethical and legal use of the contained attack payloads.
