#!/usr/bin/env python3
"""
Final Dataset Validation
Comprehensive validation of the cleaned payload dataset
"""

import pandas as pd
import re

def final_dataset_validation():
    """Perform comprehensive final validation"""
    
    print("=== FINAL DATASET VALIDATION ===")
    
    # Load dataset
    df = pd.read_csv('/workspaces/codespaces-blank/payload_dataset.csv')
    
    print(f"Dataset size: {len(df)} entries")
    print(f"Columns: {list(df.columns)}")
    print()
    
    # Define validation checks
    validations = []
    
    # 1. Required columns check
    required_columns = ['Payload', 'Signature', 'AttackType', 'Severity', 'MITRE', 'Label', 'Description']
    missing_columns = [col for col in required_columns if col not in df.columns]
    validations.append(("Required columns present", len(missing_columns) == 0, f"Missing: {missing_columns}"))
    
    # 2. No null values check
    null_counts = df[required_columns].isnull().sum()
    has_nulls = null_counts.sum() > 0
    null_details = dict(null_counts[null_counts > 0])
    validations.append(("No null values", not has_nulls, f"Null counts: {null_details}"))
    
    # 3. MITRE technique format validation
    valid_mitre_pattern = r'^T\d{4}(\.\d{3})?(\.\d{3})?$|^T0000$'  # Allow T0000 for legitimate traffic
    valid_mitre_mask = df['MITRE'].apply(lambda x: bool(re.match(valid_mitre_pattern, str(x))) if pd.notna(x) else False)
    invalid_mitre_count = (~valid_mitre_mask).sum()
    
    if invalid_mitre_count > 0:
        invalid_examples = df[~valid_mitre_mask]['MITRE'].value_counts().head(5)
        mitre_details = f"Invalid examples: {dict(invalid_examples)}"
    else:
        mitre_details = "All valid"
    
    validations.append(("Valid MITRE format", invalid_mitre_count == 0, mitre_details))
    
    # 4. Severity levels validation
    valid_severities = ['Critical', 'High', 'Medium', 'Low', 'Legit']
    invalid_severity_mask = ~df['Severity'].isin(valid_severities)
    invalid_severity_count = invalid_severity_mask.sum()
    
    if invalid_severity_count > 0:
        invalid_sev_examples = df[invalid_severity_mask]['Severity'].value_counts().head(5)
        severity_details = f"Invalid examples: {dict(invalid_sev_examples)}"
    else:
        severity_details = "All valid"
    
    validations.append(("Valid severity levels", invalid_severity_count == 0, severity_details))
    
    # 5. Labels validation
    valid_labels = ['Malicious', 'Legit']
    invalid_label_mask = ~df['Label'].isin(valid_labels)
    invalid_label_count = invalid_label_mask.sum()
    
    if invalid_label_count > 0:
        invalid_label_examples = df[invalid_label_mask]['Label'].value_counts().head(5)
        label_details = f"Invalid examples: {dict(invalid_label_examples)}"
    else:
        label_details = "All valid"
    
    validations.append(("Valid labels", invalid_label_count == 0, label_details))
    
    # 6. Empty payloads check
    empty_payload_mask = df['Payload'].astype(str).str.strip().eq('')
    empty_payload_count = empty_payload_mask.sum()
    validations.append(("No empty payloads", empty_payload_count == 0, f"Empty payloads: {empty_payload_count}"))
    
    # 7. Consistency checks
    # Check if T0000 entries are properly labeled as legitimate
    t0000_mask = df['MITRE'] == 'T0000'
    t0000_malicious = (t0000_mask & (df['Label'] == 'Malicious')).sum()
    validations.append(("T0000 consistency", t0000_malicious == 0, f"T0000 entries marked as malicious: {t0000_malicious}"))
    
    # 8. Data type consistency
    string_columns = ['Payload', 'Signature', 'AttackType', 'Severity', 'MITRE', 'Label', 'Description']
    type_issues = 0
    for col in string_columns:
        if df[col].dtype != 'object':
            type_issues += 1
    
    validations.append(("Correct data types", type_issues == 0, f"Type issues: {type_issues}"))
    
    # Print validation results
    print("=== VALIDATION RESULTS ===")
    all_valid = True
    for check_name, is_valid, details in validations:
        status = "✅" if is_valid else "❌"
        print(f"{status} {check_name}: {details}")
        if not is_valid:
            all_valid = False
    
    print("\n=== DATASET STATISTICS ===")
    
    # Attack type distribution
    print("Attack Type Distribution (Top 10):")
    attack_counts = df['AttackType'].value_counts()
    for attack_type, count in attack_counts.head(10).items():
        percentage = (count / len(df)) * 100
        print(f"  {attack_type}: {count} ({percentage:.1f}%)")
    
    print(f"\nSeverity Distribution:")
    severity_counts = df['Severity'].value_counts()
    for severity, count in severity_counts.items():
        percentage = (count / len(df)) * 100
        print(f"  {severity}: {count} ({percentage:.1f}%)")
    
    print(f"\nLabel Distribution:")
    label_counts = df['Label'].value_counts()
    for label, count in label_counts.items():
        percentage = (count / len(df)) * 100
        print(f"  {label}: {count} ({percentage:.1f}%)")
    
    print(f"\nTop 15 MITRE Techniques:")
    mitre_counts = df['MITRE'].value_counts()
    for mitre, count in mitre_counts.head(15).items():
        percentage = (count / len(df)) * 100
        print(f"  {mitre}: {count} ({percentage:.1f}%)")
    
    print(f"\nTop 15 Signatures:")
    sig_counts = df['Signature'].value_counts()
    for sig, count in sig_counts.head(15).items():
        percentage = (count / len(df)) * 100
        print(f"  {sig}: {count} ({percentage:.1f}%)")
    
    # Quality metrics
    print(f"\n=== QUALITY METRICS ===")
    print(f"Total unique payloads: {df['Payload'].nunique()}")
    print(f"Duplicate payloads: {len(df) - df['Payload'].nunique()}")
    print(f"Attack types covered: {df['AttackType'].nunique()}")
    print(f"MITRE techniques covered: {df['MITRE'].nunique()}")
    print(f"Signatures covered: {df['Signature'].nunique()}")
    
    # Sample data quality
    print(f"\n=== SAMPLE ENTRIES ===")
    sample_entries = df.sample(5, random_state=42)
    for idx, row in sample_entries.iterrows():
        print(f"Entry {idx}:")
        print(f"  Payload: {row['Payload'][:60]}...")
        print(f"  Attack Type: {row['AttackType']}")
        print(f"  MITRE: {row['MITRE']}")
        print(f"  Severity: {row['Severity']}")
        print(f"  Label: {row['Label']}")
        print()
    
    if all_valid:
        print("🎉 ALL VALIDATIONS PASSED!")
        print("🎉 Dataset is accurate and ready for machine learning training")
        print("🎉 Schema correctly represents: Payload,Signature,AttackType,Severity,MITRE,Label,Description")
        return True
    else:
        print("❌ SOME VALIDATIONS FAILED")
        print("❌ Please review the issues above")
        return False

if __name__ == "__main__":
    success = final_dataset_validation()
    if success:
        print(f"\n✅ DATASET VALIDATION COMPLETED SUCCESSFULLY")
    else:
        print(f"\n❌ DATASET VALIDATION FAILED")
