#!/usr/bin/env python3
"""
Script to convert individual brute force entries to proper username=<value>&password=<value> format
"""

import re
import random

def convert_bruteforce_entries():
    # Common passwords to use
    common_passwords = [
        'password', '123456', 'admin', 'root', 'qwerty', 'abc123', 
        'password123', 'changeme', 'letmein', 'welcome', 'monkey', 
        'dragon', 'master', 'shadow', 'login', 'secret'
    ]
    
    # Read the dataset
    with open('payload_dataset.csv', 'r', encoding='utf-8') as f:
        lines = f.readlines()
    
    converted_lines = []
    converted_count = 0
    
    for line in lines:
        # Check if this is an individual brute force entry
        pattern = r'^([^,]+),BruteForce,Brute Force,Critical,T1110,Malicious,Brute Force payload from SecLists$'
        match = re.match(pattern, line.strip())
        
        if match:
            payload = match.group(1)
            
            # Determine if payload looks like a password (numeric or contains common password patterns)
            if payload.isdigit() or any(pwd in payload.lower() for pwd in ['pass', '123', 'admin', 'root']):
                # Use as password with admin username
                new_line = f'username=admin&password={payload},BruteForce,Brute Force,Critical,T1110,Malicious,Brute force attempt using weak credentials from SecLists\n'
            else:
                # Use as username with a random common password
                password = random.choice(common_passwords)
                new_line = f'username={payload}&password={password},BruteForce,Brute Force,Critical,T1110,Malicious,Brute force attempt using weak credentials from SecLists\n'
            
            converted_lines.append(new_line)
            converted_count += 1
            
            if converted_count % 1000 == 0:
                print(f"Converted {converted_count} entries...")
        else:
            converted_lines.append(line)
    
    # Write the converted dataset
    with open('payload_dataset.csv', 'w', encoding='utf-8') as f:
        f.writelines(converted_lines)
    
    print(f"Conversion complete! Converted {converted_count} individual brute force entries.")

if __name__ == "__main__":
    convert_bruteforce_entries()
