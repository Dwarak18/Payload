#!/usr/bin/env python3
"""
MITRE Technique Fixer
Specifically fixes missing MITRE techniques in the dataset
"""

import pandas as pd

def fix_missing_mitre_techniques():
    """Fix all missing MITRE technique assignments"""
    
    print("=== FIXING MISSING MITRE TECHNIQUES ===")
    
    # Load the dataset
    df = pd.read_csv('/workspaces/codespaces-blank/payload_dataset.csv')
    
    print(f"Total entries: {len(df)}")
    missing_mitre = df['MITRE'].isna().sum()
    print(f"Missing MITRE techniques: {missing_mitre}")
    
    if missing_mitre == 0:
        print("✅ No missing MITRE techniques found!")
        return
    
    # Comprehensive MITRE technique mappings
    attack_type_to_mitre = {
        'Brute Force Attack': 'T1110',
        'Brute Force': 'T1110',
        'Cross-Site Scripting (XSS)': 'T1059.007',
        'Cross-Site Scripting': 'T1059.007',
        'Server-Side Request Forgery (SSRF)': 'T1190',
        'Server Side Request Forgery': 'T1190',
        'Command Injection': 'T1059',
        'SQL Injection': 'T1190',
        'Directory Traversal': 'T1083',
        'Remote File Inclusion (RFI)': 'T1190',
        'Local File Inclusion (LFI)': 'T1083',
        'Web Shell Upload': 'T1505.003',
        'Reverse Shell Execution': 'T1059.004',
        'HTTP Protocol Attack': 'T1190',
        'Server Side Template Injection': 'T1090',
        'Authentication Bypass': 'T1078',
        'Normal': 'T0000',  # Legitimate traffic
        'Upload Insecure Files': 'T1505.003',
        'Server Side Include': 'T1090',
        'File Inclusion': 'T1083',
        'XML External Entity': 'T1059.007',
        'IDOR': 'T1548',
        'LDAP Injection': 'T1087',
        'SSRF': 'T1190',
        'Deserialization': 'T1559',
        'Normal Query': 'T0000',
        'XSS': 'T1059.007',
        'NoSQL Injection': 'T1190',
        'Prototype Pollution': 'T1059.007',
        'Path Traversal': 'T1083',
        'Cross-Site Request Forgery': 'T1659',
        'Open Redirect': 'T1190',
        'CRLF Injection': 'T1190',
        'XPATH Injection': 'T1090',
        'Race Condition': 'T1564',
        'LaTeX Injection': 'T1059',
        'Infiltration': 'T1190',
        'Healthcare IDOR': 'T1548',
        'SSH Brute Force': 'T1110',
        'Healthcare XSS': 'T1059.007',
        'Healthcare Path Traversal': 'T1083',
        'Exploit': 'T1190',
        'DoS': 'T1499',
        'Malware': 'T1059',
        'CSV Injection': 'T1221',
        'Healthcare SQL Injection': 'T1190',
        'SMB Attack': 'T1021.002',
    }
    
    # Signature-based fallback mappings
    signature_to_mitre = {
        'BruteForce': 'T1110',
        'Brute Force': 'T1110',
        'SQLi': 'T1190',
        'SQL Injection': 'T1190',
        'XSS': 'T1059.007',
        'Cross-Site Scripting': 'T1059.007',
        'CMDi': 'T1059',
        'Command Injection': 'T1059',
        'Traversal': 'T1083',
        'Directory Traversal': 'T1083',
        'SSRF': 'T1190',
        'Server-Side Request Forgery': 'T1190',
        'HTTP': 'T1190',
        'Legit': 'T0000',
        'SSTI': 'T1090',
        'SSI': 'T1090',
        'Unknown': 'T1190',
        'IDOR': 'T1548',
        'FileUpload': 'T1505.003',
        'Web Shell': 'T1505.003',
        'LDAPi': 'T1087',
        'XXE': 'T1059.007',
        'XPATHi': 'T1090',
        'Exploit': 'T1190',
        'FileInc': 'T1083',
        'DoS': 'T1499',
        'Malware': 'T1059',
        'SMB': 'T1021.002',
        'OpenRedir': 'T1190',
        'Reverse Shell': 'T1059.004',
        'Remote Shell': 'T1059.004',
    }
    
    # Apply attack type mappings first
    missing_mask = df['MITRE'].isna()
    assignments_made = 0
    
    print("\nApplying attack type mappings...")
    for attack_type, mitre in attack_type_to_mitre.items():
        mask = missing_mask & (df['AttackType'] == attack_type)
        count = mask.sum()
        if count > 0:
            df.loc[mask, 'MITRE'] = mitre
            assignments_made += count
            print(f"  {attack_type} -> {mitre}: {count} entries")
    
    # Update missing mask
    missing_mask = df['MITRE'].isna()
    
    print(f"\nAfter attack type mappings: {missing_mask.sum()} still missing")
    
    # Apply signature mappings as fallback
    print("\nApplying signature mappings...")
    for signature, mitre in signature_to_mitre.items():
        mask = missing_mask & (df['Signature'] == signature)
        count = mask.sum()
        if count > 0:
            df.loc[mask, 'MITRE'] = mitre
            assignments_made += count
            print(f"  {signature} -> {mitre}: {count} entries")
    
    # Update missing mask
    missing_mask = df['MITRE'].isna()
    
    print(f"\nAfter signature mappings: {missing_mask.sum()} still missing")
    
    # Handle any remaining missing values based on payload content
    if missing_mask.sum() > 0:
        print("\nHandling remaining entries based on payload content...")
        
        def assign_mitre_by_payload(row):
            if pd.isna(row['MITRE']):
                payload = str(row['Payload']).lower()
                
                # SQL injection patterns
                if any(keyword in payload for keyword in ['select', 'union', 'insert', 'update', 'delete', 'drop', 'or 1=1', "'", '"']):
                    return 'T1190'
                
                # XSS patterns
                elif any(keyword in payload for keyword in ['<script', 'javascript:', 'onerror', 'onload', 'alert', '<iframe']):
                    return 'T1059.007'
                
                # Command injection patterns
                elif any(keyword in payload for keyword in ['|', ';', '&&', '||', 'system(', 'exec(', '/bin/', 'cmd.exe']):
                    return 'T1059'
                
                # Directory traversal patterns
                elif any(keyword in payload for keyword in ['../', '..\\']):
                    return 'T1083'
                
                # Default to general exploitation
                else:
                    return 'T1190'
            
            return row['MITRE']
        
        # Apply payload-based analysis
        df['MITRE'] = df.apply(assign_mitre_by_payload, axis=1)
        
        final_missing = df['MITRE'].isna().sum()
        print(f"After payload analysis: {final_missing} still missing")
    
    # Final check and summary
    final_missing = df['MITRE'].isna().sum()
    total_fixed = missing_mitre - final_missing
    
    print(f"\n=== RESULTS ===")
    print(f"✅ Fixed {total_fixed} missing MITRE techniques")
    print(f"Remaining missing: {final_missing}")
    
    if final_missing == 0:
        print("🎉 All MITRE techniques successfully assigned!")
    
    # Clean up T0000 entries (should be legitimate traffic)
    t0000_mask = df['MITRE'] == 'T0000'
    t0000_count = t0000_mask.sum()
    
    if t0000_count > 0:
        print(f"\nFound {t0000_count} entries with T0000 (invalid technique)")
        # Change T0000 to T1190 for unknown attacks, or remove if truly legitimate
        print("Converting T0000 to appropriate techniques...")
        
        # For legitimate traffic, we'll keep T0000 but change label/severity
        legit_mask = t0000_mask & (df['Label'] == 'Legit')
        attack_mask = t0000_mask & (df['Label'] == 'Malicious')
        
        # Keep T0000 for legitimate traffic but ensure it's properly labeled
        df.loc[legit_mask, 'Severity'] = 'Legit'
        
        # Convert T0000 to T1190 for malicious traffic
        if attack_mask.sum() > 0:
            df.loc[attack_mask, 'MITRE'] = 'T1190'
            print(f"  Converted {attack_mask.sum()} malicious T0000 entries to T1190")
    
    # Save the fixed dataset
    df.to_csv('/workspaces/codespaces-blank/payload_dataset.csv', index=False)
    print(f"\n✅ Dataset saved with all MITRE techniques assigned")
    
    # Final validation
    print(f"\n=== FINAL VALIDATION ===")
    final_missing = df['MITRE'].isna().sum()
    print(f"Missing MITRE techniques: {final_missing}")
    
    if final_missing == 0:
        print("✅ All MITRE techniques are now assigned")
        
        # Show distribution
        print(f"\nTop 10 MITRE techniques:")
        mitre_counts = df['MITRE'].value_counts()
        for mitre, count in mitre_counts.head(10).items():
            percentage = (count / len(df)) * 100
            print(f"  {mitre}: {count} ({percentage:.1f}%)")
        
        return True
    else:
        print("❌ Some MITRE techniques are still missing")
        return False

if __name__ == "__main__":
    success = fix_missing_mitre_techniques()
    if success:
        print("\n🎉 MITRE technique fixing completed successfully!")
    else:
        print("\n💥 MITRE technique fixing failed")
