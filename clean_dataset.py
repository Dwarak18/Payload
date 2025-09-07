#!/usr/bin/env python3
"""
Payload Dataset Cleaner and Validator
Fixes data inconsistencies and ensures maximum accuracy
"""

import pandas as pd
import numpy as np
import re

class PayloadDatasetCleaner:
    def __init__(self, csv_path):
        self.csv_path = csv_path
        self.df = pd.read_csv(csv_path)
        self.original_count = len(self.df)
        
    def analyze_current_state(self):
        """Analyze the current state of the dataset"""
        print("=== DATASET ANALYSIS ===")
        print(f"Dataset shape: {self.df.shape}")
        print(f"Columns: {list(self.df.columns)}")
        print()
        
        print("Missing values per column:")
        missing = self.df.isnull().sum()
        for col, count in missing.items():
            if count > 0:
                percentage = (count / len(self.df)) * 100
                print(f"  {col}: {count} ({percentage:.1f}%)")
        print()
        
        # Check MITRE columns
        if 'MITRE_Technique' in self.df.columns:
            print("MITRE_Technique distribution (top 10):")
            mitre_tech_counts = self.df['MITRE_Technique'].value_counts().head(10)
            for technique, count in mitre_tech_counts.items():
                print(f"  {technique}: {count}")
        print()
        
        if 'MITRE' in self.df.columns:
            print("MITRE distribution (top 10):")
            mitre_counts = self.df['MITRE'].value_counts().head(10)
            for technique, count in mitre_counts.items():
                print(f"  {technique}: {count}")
        print()

    def consolidate_mitre_columns(self):
        """Consolidate MITRE_Technique and MITRE columns into a single accurate column"""
        print("=== CONSOLIDATING MITRE COLUMNS ===")
        
        # Create a new consolidated MITRE column
        if 'MITRE_Technique' in self.df.columns and 'MITRE' in self.df.columns:
            # Use MITRE_Technique as primary, fill with MITRE where missing
            self.df['MITRE_Consolidated'] = self.df['MITRE_Technique'].fillna(self.df['MITRE'])
            
            # Drop the original columns
            self.df = self.df.drop(['MITRE_Technique', 'MITRE'], axis=1)
            
            # Rename to standard MITRE
            self.df = self.df.rename(columns={'MITRE_Consolidated': 'MITRE'})
            
        elif 'MITRE_Technique' in self.df.columns:
            self.df = self.df.rename(columns={'MITRE_Technique': 'MITRE'})
            
        print(f"✅ MITRE columns consolidated")
        print(f"Remaining missing MITRE values: {self.df['MITRE'].isnull().sum()}")

    def validate_and_fix_mitre_techniques(self):
        """Validate and fix MITRE technique formats"""
        print("\n=== VALIDATING MITRE TECHNIQUES ===")
        
        # Valid MITRE technique patterns
        valid_patterns = [
            r'^T\d{4}$',           # T1234
            r'^T\d{4}\.\d{3}$',    # T1234.567
            r'^T\d{4}\.\d{3}\.\d{3}$'  # T1234.567.890
        ]
        
        def is_valid_mitre(technique):
            if pd.isna(technique):
                return False
            technique = str(technique).strip()
            return any(re.match(pattern, technique) for pattern in valid_patterns)
        
        # Check current validity
        valid_mask = self.df['MITRE'].apply(is_valid_mitre)
        invalid_count = (~valid_mask).sum()
        
        print(f"Invalid MITRE techniques found: {invalid_count}")
        
        if invalid_count > 0:
            print("Examples of invalid MITRE techniques:")
            invalid_examples = self.df[~valid_mask]['MITRE'].value_counts().head(10)
            for technique, count in invalid_examples.items():
                print(f"  {technique}: {count} occurrences")
        
        # Fix common issues
        def fix_mitre_technique(technique):
            if pd.isna(technique):
                return None
                
            technique = str(technique).strip()
            
            # Handle common formatting issues
            if technique == 'T0000' or technique == '':
                return None
                
            # Ensure proper T prefix
            if technique.startswith('T') and len(technique) >= 5:
                return technique
                
            return None
        
        # Apply fixes
        self.df['MITRE'] = self.df['MITRE'].apply(fix_mitre_technique)
        
        # Recheck validity
        valid_mask = self.df['MITRE'].apply(is_valid_mitre)
        still_invalid = (~valid_mask & ~self.df['MITRE'].isna()).sum()
        
        print(f"✅ MITRE techniques processed")
        print(f"Remaining invalid techniques: {still_invalid}")
        print(f"Missing MITRE values: {self.df['MITRE'].isnull().sum()}")

    def standardize_attack_types_and_signatures(self):
        """Standardize attack types and signatures for consistency"""
        print("\n=== STANDARDIZING ATTACK TYPES AND SIGNATURES ===")
        
        # Attack type mappings
        attack_type_mappings = {
            'Cross-Site Scripting': 'Cross-Site Scripting (XSS)',
            'Server Side Request Forgery': 'Server-Side Request Forgery (SSRF)',
            'Brute Force': 'Brute Force Attack',
            'Command Injection': 'Command Injection',
            'Directory Traversal': 'Directory Traversal',
            'Remote File Inclusion': 'Remote File Inclusion (RFI)',
            'Local File Inclusion': 'Local File Inclusion (LFI)',
            'Web Shell Upload': 'Web Shell Upload',
            'Reverse Shell Execution': 'Reverse Shell Execution',
            'SQL Injection': 'SQL Injection',
        }
        
        # Signature mappings
        signature_mappings = {
            'XSS': 'Cross-Site Scripting',
            'SSRF': 'Server-Side Request Forgery',
            'BruteForce': 'Brute Force',
            'CMDi': 'Command Injection',
            'SQLi': 'SQL Injection',
            'RFI': 'Remote File Inclusion',
            'LFI': 'Local File Inclusion',
            'DirTraversal': 'Directory Traversal',
            'WebShell': 'Web Shell',
            'Reverse Shell': 'Reverse Shell',
            'Remote Shell': 'Reverse Shell',
        }
        
        # Apply mappings
        for old_type, new_type in attack_type_mappings.items():
            self.df.loc[self.df['AttackType'] == old_type, 'AttackType'] = new_type
        
        for old_sig, new_sig in signature_mappings.items():
            self.df.loc[self.df['Signature'] == old_sig, 'Signature'] = new_sig
        
        print("✅ Attack types and signatures standardized")
        print(f"Unique attack types: {self.df['AttackType'].nunique()}")
        print(f"Unique signatures: {self.df['Signature'].nunique()}")

    def assign_missing_mitre_techniques(self):
        """Assign appropriate MITRE techniques for entries missing them"""
        print("\n=== ASSIGNING MISSING MITRE TECHNIQUES ===")
        
        # MITRE technique mappings based on attack types and signatures
        mitre_mappings = {
            # Attack Type based mappings
            'Brute Force Attack': 'T1110',
            'Cross-Site Scripting (XSS)': 'T1059.007',
            'Server-Side Request Forgery (SSRF)': 'T1190',
            'Command Injection': 'T1059',
            'SQL Injection': 'T1190',
            'Directory Traversal': 'T1083',
            'Remote File Inclusion (RFI)': 'T1190',
            'Local File Inclusion (LFI)': 'T1083',
            'Web Shell Upload': 'T1505.003',
            'Reverse Shell Execution': 'T1059.004',  # Default for reverse shells
            
            # Signature based mappings (fallback)
            'Cross-Site Scripting': 'T1059.007',
            'Server-Side Request Forgery': 'T1190',
            'Brute Force': 'T1110',
            'Command Injection': 'T1059',
            'SQL Injection': 'T1190',
            'Directory Traversal': 'T1083',
            'Remote File Inclusion': 'T1190',
            'Local File Inclusion': 'T1083',
            'Web Shell': 'T1505.003',
            'Reverse Shell': 'T1059.004',
        }
        
        # More specific MITRE assignments for reverse shells
        def assign_reverse_shell_mitre(row):
            if pd.isna(row['MITRE']) and row['AttackType'] == 'Reverse Shell Execution':
                payload = str(row['Payload']).lower()
                
                if any(keyword in payload for keyword in ['powershell', 'ps1', 'iex']):
                    return 'T1059.001'  # PowerShell
                elif any(keyword in payload for keyword in ['python', 'python3']):
                    return 'T1059.006'  # Python
                elif any(keyword in payload for keyword in ['cmd.exe', 'cmd', 'windows']):
                    return 'T1059.003'  # Windows Command Shell
                elif any(keyword in payload for keyword in ['node', 'javascript', 'js']):
                    return 'T1059.007'  # JavaScript
                elif any(keyword in payload for keyword in ['bash', 'sh', '/bin/', 'unix', 'linux']):
                    return 'T1059.004'  # Unix Shell
                else:
                    return 'T1059.004'  # Default Unix Shell
            return row['MITRE']
        
        # Apply reverse shell specific mappings first
        self.df['MITRE'] = self.df.apply(assign_reverse_shell_mitre, axis=1)
        
        # Apply general mappings for remaining missing values
        missing_mask = self.df['MITRE'].isna()
        
        for attack_type, mitre in mitre_mappings.items():
            mask = missing_mask & (self.df['AttackType'] == attack_type)
            self.df.loc[mask, 'MITRE'] = mitre
        
        # Fallback to signature-based mapping
        for signature, mitre in mitre_mappings.items():
            mask = missing_mask & (self.df['Signature'] == signature)
            self.df.loc[mask, 'MITRE'] = mitre
        
        remaining_missing = self.df['MITRE'].isna().sum()
        print(f"✅ MITRE techniques assigned")
        print(f"Remaining missing MITRE values: {remaining_missing}")

    def validate_severity_levels(self):
        """Validate and standardize severity levels"""
        print("\n=== VALIDATING SEVERITY LEVELS ===")
        
        valid_severities = ['Critical', 'High', 'Medium', 'Low', 'Legit']
        
        # Check current severity distribution
        severity_counts = self.df['Severity'].value_counts()
        print("Current severity distribution:")
        for severity, count in severity_counts.items():
            status = "✅" if severity in valid_severities else "❌"
            print(f"  {status} {severity}: {count}")
        
        # Fix common severity issues
        severity_mappings = {
            'CRITICAL': 'Critical',
            'critical': 'Critical',
            'HIGH': 'High',
            'high': 'High',
            'MEDIUM': 'Medium',
            'medium': 'Medium',
            'LOW': 'Low',
            'low': 'Low',
            'Info': 'Low',
            'Information': 'Low',
        }
        
        for old_severity, new_severity in severity_mappings.items():
            self.df.loc[self.df['Severity'] == old_severity, 'Severity'] = new_severity
        
        # Check for invalid severities
        invalid_mask = ~self.df['Severity'].isin(valid_severities)
        invalid_count = invalid_mask.sum()
        
        if invalid_count > 0:
            print(f"❌ Found {invalid_count} entries with invalid severity levels")
            invalid_severities = self.df[invalid_mask]['Severity'].value_counts()
            print("Invalid severities:")
            for severity, count in invalid_severities.items():
                print(f"  {severity}: {count}")
        else:
            print("✅ All severity levels are valid")

    def validate_labels(self):
        """Validate and standardize labels"""
        print("\n=== VALIDATING LABELS ===")
        
        valid_labels = ['Malicious', 'Legit']
        
        # Check current label distribution
        label_counts = self.df['Label'].value_counts()
        print("Current label distribution:")
        for label, count in label_counts.items():
            status = "✅" if label in valid_labels else "❌"
            print(f"  {status} {label}: {count}")
        
        # Fix common label issues
        label_mappings = {
            'MALICIOUS': 'Malicious',
            'malicious': 'Malicious',
            'Malware': 'Malicious',
            'Attack': 'Malicious',
            'LEGIT': 'Legit',
            'legit': 'Legit',
            'Legitimate': 'Legit',
            'Clean': 'Legit',
            'Benign': 'Legit',
        }
        
        for old_label, new_label in label_mappings.items():
            self.df.loc[self.df['Label'] == old_label, 'Label'] = new_label
        
        # Check for invalid labels
        invalid_mask = ~self.df['Label'].isin(valid_labels)
        invalid_count = invalid_mask.sum()
        
        if invalid_count > 0:
            print(f"❌ Found {invalid_count} entries with invalid labels")
            invalid_labels = self.df[invalid_mask]['Label'].value_counts()
            print("Invalid labels:")
            for label, count in invalid_labels.items():
                print(f"  {label}: {count}")
        else:
            print("✅ All labels are valid")

    def remove_duplicates_and_clean_payloads(self):
        """Remove duplicates and clean payload content"""
        print("\n=== REMOVING DUPLICATES AND CLEANING PAYLOADS ===")
        
        initial_count = len(self.df)
        
        # Clean payload strings
        self.df['Payload'] = self.df['Payload'].astype(str).str.strip()
        
        # Remove entries with empty or invalid payloads
        invalid_payloads = self.df['Payload'].isin(['', 'nan', 'None', 'null'])
        invalid_count = invalid_payloads.sum()
        
        if invalid_count > 0:
            print(f"Removing {invalid_count} entries with invalid payloads")
            self.df = self.df[~invalid_payloads]
        
        # Remove duplicates based on payload content (case-insensitive)
        self.df['payload_lower'] = self.df['Payload'].str.lower()
        duplicate_count = self.df.duplicated(subset=['payload_lower']).sum()
        
        if duplicate_count > 0:
            print(f"Removing {duplicate_count} duplicate payloads")
            self.df = self.df.drop_duplicates(subset=['payload_lower'], keep='first')
        
        # Clean up temporary column
        self.df = self.df.drop('payload_lower', axis=1)
        
        final_count = len(self.df)
        removed_count = initial_count - final_count
        
        print(f"✅ Cleaned dataset")
        print(f"Entries removed: {removed_count}")
        print(f"Final dataset size: {final_count}")

    def reorder_columns(self):
        """Reorder columns to match the specified schema"""
        print("\n=== REORDERING COLUMNS ===")
        
        # Specified column order
        column_order = ['Payload', 'Signature', 'AttackType', 'Severity', 'MITRE', 'Label', 'Description']
        
        # Ensure all columns exist
        missing_columns = [col for col in column_order if col not in self.df.columns]
        if missing_columns:
            print(f"❌ Missing required columns: {missing_columns}")
            return False
        
        # Reorder columns
        self.df = self.df[column_order]
        
        print("✅ Columns reordered to match schema:")
        print(f"  {', '.join(column_order)}")
        return True

    def final_validation(self):
        """Perform final validation of the cleaned dataset"""
        print("\n=== FINAL VALIDATION ===")
        
        validations = []
        
        # Check required columns
        required_columns = ['Payload', 'Signature', 'AttackType', 'Severity', 'MITRE', 'Label', 'Description']
        missing_columns = [col for col in required_columns if col not in self.df.columns]
        validations.append(("Required columns", len(missing_columns) == 0, f"Missing: {missing_columns}"))
        
        # Check for null values
        null_counts = self.df[required_columns].isnull().sum()
        has_nulls = null_counts.sum() > 0
        validations.append(("No null values", not has_nulls, f"Null counts: {dict(null_counts[null_counts > 0])}"))
        
        # Check MITRE technique format
        valid_mitre_pattern = r'^T\d{4}(\.\d{3})?(\.\d{3})?$'
        valid_mitre = self.df['MITRE'].apply(lambda x: bool(re.match(valid_mitre_pattern, str(x))) if pd.notna(x) else False)
        all_mitre_valid = valid_mitre.all()
        invalid_mitre_count = (~valid_mitre).sum()
        validations.append(("Valid MITRE format", all_mitre_valid, f"Invalid entries: {invalid_mitre_count}"))
        
        # Check severity levels
        valid_severities = ['Critical', 'High', 'Medium', 'Low', 'Legit']
        valid_severity = self.df['Severity'].isin(valid_severities).all()
        invalid_severity_count = (~self.df['Severity'].isin(valid_severities)).sum()
        validations.append(("Valid severity levels", valid_severity, f"Invalid entries: {invalid_severity_count}"))
        
        # Check labels
        valid_labels = ['Malicious', 'Legit']
        valid_label = self.df['Label'].isin(valid_labels).all()
        invalid_label_count = (~self.df['Label'].isin(valid_labels)).sum()
        validations.append(("Valid labels", valid_label, f"Invalid entries: {invalid_label_count}"))
        
        # Check for empty payloads
        empty_payloads = self.df['Payload'].str.strip().eq('').sum()
        no_empty_payloads = empty_payloads == 0
        validations.append(("No empty payloads", no_empty_payloads, f"Empty payloads: {empty_payloads}"))
        
        # Print validation results
        all_valid = True
        for check_name, is_valid, details in validations:
            status = "✅" if is_valid else "❌"
            print(f"{status} {check_name}: {details}")
            if not is_valid:
                all_valid = False
        
        if all_valid:
            print(f"\n✅ ALL VALIDATIONS PASSED")
            print(f"✅ Dataset is clean and accurate with {len(self.df)} entries")
        else:
            print(f"\n❌ SOME VALIDATIONS FAILED")
            print(f"❌ Please review the issues above")
        
        return all_valid

    def save_cleaned_dataset(self):
        """Save the cleaned dataset"""
        print(f"\n=== SAVING CLEANED DATASET ===")
        
        # Create backup of original
        backup_path = self.csv_path.replace('.csv', '_backup.csv')
        original_df = pd.read_csv(self.csv_path)
        original_df.to_csv(backup_path, index=False)
        print(f"✅ Original dataset backed up to: {backup_path}")
        
        # Save cleaned dataset
        self.df.to_csv(self.csv_path, index=False)
        print(f"✅ Cleaned dataset saved to: {self.csv_path}")
        print(f"Dataset size: {len(self.df)} entries ({self.original_count - len(self.df)} removed)")

    def generate_summary_report(self):
        """Generate a summary report of the cleaned dataset"""
        print(f"\n=== DATASET SUMMARY REPORT ===")
        print(f"Total entries: {len(self.df)}")
        print()
        
        print("Attack Type Distribution:")
        attack_type_counts = self.df['AttackType'].value_counts()
        for attack_type, count in attack_type_counts.head(10).items():
            percentage = (count / len(self.df)) * 100
            print(f"  {attack_type}: {count} ({percentage:.1f}%)")
        
        print(f"\nSeverity Distribution:")
        severity_counts = self.df['Severity'].value_counts()
        for severity, count in severity_counts.items():
            percentage = (count / len(self.df)) * 100
            print(f"  {severity}: {count} ({percentage:.1f}%)")
        
        print(f"\nLabel Distribution:")
        label_counts = self.df['Label'].value_counts()
        for label, count in label_counts.items():
            percentage = (count / len(self.df)) * 100
            print(f"  {label}: {count} ({percentage:.1f}%)")
        
        print(f"\nTop 10 MITRE Techniques:")
        mitre_counts = self.df['MITRE'].value_counts()
        for mitre, count in mitre_counts.head(10).items():
            percentage = (count / len(self.df)) * 100
            print(f"  {mitre}: {count} ({percentage:.1f}%)")

    def clean_dataset(self):
        """Main method to clean the entire dataset"""
        print("Starting comprehensive dataset cleaning and validation...\n")
        
        self.analyze_current_state()
        self.consolidate_mitre_columns()
        self.validate_and_fix_mitre_techniques()
        self.standardize_attack_types_and_signatures()
        self.assign_missing_mitre_techniques()
        self.validate_severity_levels()
        self.validate_labels()
        self.remove_duplicates_and_clean_payloads()
        
        if self.reorder_columns():
            if self.final_validation():
                self.save_cleaned_dataset()
                self.generate_summary_report()
                return True
            else:
                print("\n❌ Dataset failed final validation")
                return False
        else:
            print("\n❌ Failed to reorder columns")
            return False

if __name__ == "__main__":
    cleaner = PayloadDatasetCleaner('/workspaces/codespaces-blank/payload_dataset.csv')
    success = cleaner.clean_dataset()
    
    if success:
        print(f"\n🎉 Dataset cleaning completed successfully!")
        print(f"🎉 Dataset is now accurate and ready for machine learning training")
    else:
        print(f"\n💥 Dataset cleaning failed - please review the issues above")
