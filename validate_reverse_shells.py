#!/usr/bin/env python3
"""
Reverse Shell Dataset Validation
Validates that all reverse shell payloads follow the required schema
"""

import pandas as pd

def validate_reverse_shell_dataset():
    """Validate the reverse shell dataset additions"""
    
    # Load dataset
    df = pd.read_csv('/workspaces/codespaces-blank/payload_dataset.csv')
    
    # Filter reverse shell entries
    reverse_shells = df[df['AttackType'] == 'Reverse Shell Execution'].copy()
    
    print("=== REVERSE SHELL DATASET VALIDATION ===")
    print(f"Total dataset entries: {len(df)}")
    print(f"Reverse shell entries: {len(reverse_shells)}")
    print()
    
    # Check required columns
    required_columns = ['Payload', 'Signature', 'AttackType', 'Severity', 'MITRE', 'Label', 'Description']
    missing_columns = [col for col in required_columns if col not in reverse_shells.columns]
    
    if missing_columns:
        print(f"❌ Missing columns: {missing_columns}")
        return False
    else:
        print("✅ All required columns present")
    
    # Validate schema compliance
    validations = []
    
    # Check Signature values
    valid_signatures = reverse_shells['Signature'].isin(['Remote Shell', 'Reverse Shell']).all()
    validations.append(("Signature values", valid_signatures, 
                       "Should be 'Remote Shell' or 'Reverse Shell'"))
    
    # Check AttackType values
    valid_attack_type = (reverse_shells['AttackType'] == 'Reverse Shell Execution').all()
    validations.append(("AttackType values", valid_attack_type,
                       "Should be 'Reverse Shell Execution'"))
    
    # Check Severity values
    valid_severity = (reverse_shells['Severity'] == 'Critical').all()
    validations.append(("Severity values", valid_severity,
                       "Should be 'Critical'"))
    
    # Check Label values
    valid_label = (reverse_shells['Label'] == 'Malicious').all()
    validations.append(("Label values", valid_label,
                       "Should be 'Malicious'"))
    
    # Check MITRE techniques
    valid_mitre_techniques = [
        'T1059.001',  # PowerShell
        'T1059.003',  # Windows Command Shell
        'T1059.004',  # Unix Shell
        'T1059.005',  # Visual Basic
        'T1059.006',  # Python
        'T1059.007'   # JavaScript
    ]
    valid_mitre = reverse_shells['MITRE'].isin(valid_mitre_techniques).all()
    validations.append(("MITRE techniques", valid_mitre,
                       f"Should be one of: {valid_mitre_techniques}"))
    
    # Check for null values
    no_nulls = not reverse_shells[required_columns].isnull().any().any()
    validations.append(("No null values", no_nulls,
                       "No null values should be present"))
    
    # Check payload variety
    unique_payloads = len(reverse_shells['Payload'].unique())
    payload_variety = unique_payloads == len(reverse_shells)
    validations.append(("Payload uniqueness", payload_variety,
                       f"All payloads should be unique ({unique_payloads}/{len(reverse_shells)})"))
    
    # Print validation results
    print("\n=== VALIDATION RESULTS ===")
    all_valid = True
    for check_name, is_valid, description in validations:
        status = "✅" if is_valid else "❌"
        print(f"{status} {check_name}: {description}")
        if not is_valid:
            all_valid = False
    
    print("\n=== DISTRIBUTION ANALYSIS ===")
    
    # MITRE technique distribution
    print("MITRE Technique Distribution:")
    mitre_counts = reverse_shells['MITRE'].value_counts()
    technique_names = {
        'T1059.001': 'PowerShell',
        'T1059.003': 'Windows Command Shell',
        'T1059.004': 'Unix Shell',
        'T1059.005': 'Visual Basic',
        'T1059.006': 'Python',
        'T1059.007': 'JavaScript'
    }
    
    for mitre, count in mitre_counts.items():
        name = technique_names.get(mitre, 'Unknown')
        percentage = (count / len(reverse_shells)) * 100
        print(f"  {mitre} ({name}): {count} ({percentage:.1f}%)")
    
    # Signature distribution
    print("\nSignature Distribution:")
    sig_counts = reverse_shells['Signature'].value_counts()
    for sig, count in sig_counts.items():
        percentage = (count / len(reverse_shells)) * 100
        print(f"  {sig}: {count} ({percentage:.1f}%)")
    
    # Language/platform analysis
    print("\nPayload Language/Platform Analysis:")
    languages = {
        'Bash/Shell': len(reverse_shells[reverse_shells['Description'].str.contains('Bash|bash', na=False)]),
        'Python': len(reverse_shells[reverse_shells['Description'].str.contains('Python|python', na=False)]),
        'PowerShell': len(reverse_shells[reverse_shells['Description'].str.contains('PowerShell|powershell', na=False)]),
        'PHP': len(reverse_shells[reverse_shells['Description'].str.contains('PHP|php', na=False)]),
        'Netcat': len(reverse_shells[reverse_shells['Description'].str.contains('Netcat|netcat', na=False)]),
        'Perl': len(reverse_shells[reverse_shells['Description'].str.contains('Perl|perl', na=False)]),
        'Ruby': len(reverse_shells[reverse_shells['Description'].str.contains('Ruby|ruby', na=False)]),
        'Node.js': len(reverse_shells[reverse_shells['Description'].str.contains('Node.js|javascript', na=False, case=False)]),
        'Other': len(reverse_shells[~reverse_shells['Description'].str.contains('bash|python|powershell|php|netcat|perl|ruby|node|javascript', na=False, case=False)])
    }
    
    for lang, count in languages.items():
        if count > 0:
            percentage = (count / len(reverse_shells)) * 100
            print(f"  {lang}: {count} ({percentage:.1f}%)")
    
    print("\n=== SAMPLE PAYLOADS BY TECHNIQUE ===")
    for mitre in sorted(mitre_counts.index):
        name = technique_names.get(mitre, 'Unknown')
        example = reverse_shells[reverse_shells['MITRE'] == mitre].iloc[0]
        print(f"\n{mitre} ({name}):")
        print(f"  Payload: {example['Payload'][:100]}...")
        print(f"  Description: {example['Description']}")
    
    if all_valid:
        print(f"\n✅ ALL VALIDATIONS PASSED")
        print(f"✅ {len(reverse_shells)} reverse shell payloads successfully added to dataset")
        print(f"✅ Dataset ready for machine learning training")
    else:
        print(f"\n❌ SOME VALIDATIONS FAILED")
        print(f"❌ Please review and fix the issues above")
    
    return all_valid

if __name__ == "__main__":
    validate_reverse_shell_dataset()
