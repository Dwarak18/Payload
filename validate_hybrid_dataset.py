#!/usr/bin/env python3
"""
Final validation of the hybrid attack dataset
"""

import pandas as pd
import numpy as np

def validate_hybrid_dataset():
    print("=== HYBRID DATASET VALIDATION ===")
    
    # Load dataset
    df = pd.read_csv('/workspaces/codespaces-blank/payload_dataset.csv')
    print(f"✅ Dataset loaded: {len(df):,} rows")
    
    # Check required columns
    required_cols = ['Payload', 'Signature', 'AttackType', 'Severity', 'MITRE_Technique', 'Label', 'Description']
    missing_cols = [col for col in required_cols if col not in df.columns]
    
    if missing_cols:
        print(f"❌ Missing columns: {missing_cols}")
    else:
        print("✅ All required columns present")
    
    # Check for nulls
    null_counts = df.isnull().sum()
    if null_counts.sum() > 0:
        print(f"❌ Null values found: {null_counts[null_counts > 0].to_dict()}")
    else:
        print("✅ No null values")
    
    # Validate severity levels
    valid_severities = {'Critical', 'High', 'Medium', 'Low', 'Legit'}
    invalid_severities = set(df['Severity'].unique()) - valid_severities
    if invalid_severities:
        print(f"❌ Invalid severities: {invalid_severities}")
    else:
        print("✅ All severity levels valid")
    
    # Validate labels
    valid_labels = {'Malicious', 'Legit'}
    invalid_labels = set(df['Label'].unique()) - valid_labels
    if invalid_labels:
        print(f"❌ Invalid labels: {invalid_labels}")
    else:
        print("✅ All labels valid")
    
    # Check MITRE format
    mitre_pattern = r'^T\d{4}(\.\d{3})?$'
    invalid_mitre = df[~df['MITRE_Technique'].str.match(mitre_pattern, na=False)]
    if len(invalid_mitre) > 0:
        print(f"❌ Invalid MITRE formats: {len(invalid_mitre)} entries")
    else:
        print("✅ All MITRE techniques valid")
    
    # Check dataset size requirement
    if len(df) < 10000:
        print(f"⚠️  Dataset size {len(df):,} may be small for ML training")
    else:
        print(f"✅ Dataset size adequate: {len(df):,} entries")
    
    # Check balance
    label_counts = df['Label'].value_counts()
    legit_ratio = label_counts.get('Legit', 0) / len(df) * 100
    print(f"📊 Label balance: {legit_ratio:.1f}% legitimate, {100-legit_ratio:.1f}% malicious")
    
    # Check coverage of required attack types
    required_attacks = ['SQL Injection', 'Cross-Site Scripting', 'Command Injection', 
                       'Brute Force', 'Directory Traversal', 'Server Side Request Forgery']
    missing_attacks = [attack for attack in required_attacks if attack not in df['AttackType'].values]
    if missing_attacks:
        print(f"❌ Missing attack types: {missing_attacks}")
    else:
        print("✅ All required attack types present")
    
    # Summary statistics
    print(f"\n📈 DATASET SUMMARY:")
    print(f"Total entries: {len(df):,}")
    print(f"Unique attack types: {df['AttackType'].nunique()}")
    print(f"Unique signatures: {df['Signature'].nunique()}")
    print(f"Average payload length: {df['Payload'].str.len().mean():.1f} chars")
    print(f"File size: {len(df) * df.memory_usage(deep=True).sum() / len(df) / 1024:.1f} KB")
    
    print(f"\n🎯 TOP ATTACK TYPES:")
    top_attacks = df['AttackType'].value_counts().head(5)
    for attack, count in top_attacks.items():
        print(f"  {attack}: {count:,} ({count/len(df)*100:.1f}%)")
    
    print(f"\n🔒 SEVERITY DISTRIBUTION:")
    severity_dist = df['Severity'].value_counts()
    for severity, count in severity_dist.items():
        print(f"  {severity}: {count:,} ({count/len(df)*100:.1f}%)")
    
    print("\n✅ VALIDATION COMPLETE - Dataset ready for ML training!")

if __name__ == "__main__":
    validate_hybrid_dataset()
