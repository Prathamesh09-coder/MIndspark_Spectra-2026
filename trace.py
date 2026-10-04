import sqlite3
import json
import os

scan_id = '1d019611-eea0-4ff9-8d89-c8ad05f4b638'
purl = 'pkg:pypi/flask@2.0.0'
vuln_id = 'CVE-2023-30861'

print(f"--- Trace for {vuln_id} in {purl} ---")

# --- M2 ---
db2_path = 'member2-intelligence/data/member2.db'
if os.path.exists(db2_path):
    db2 = sqlite3.connect(db2_path)
    c2 = db2.cursor()
    c2.execute('SELECT finding_id, attack_path_count, jev_score, remediation_tier FROM findings WHERE scan_id = ? AND purl = ?', (scan_id, purl))
    row = c2.fetchone()
    if row:
        print('\n--- Member 2 (Intelligence) ---')
        print(f'Finding ID: {row[0]}')
        print(f'Attack Paths: {row[1]}, JEV Score: {row[2]}, Tier: {row[3]}')
    else:
        print('\n--- Member 2: Finding not yet processed ---')
        c2.execute('SELECT finding_id, purl, vulnerability_id FROM findings WHERE scan_id = ? AND vulnerability_id = ?', (scan_id, vuln_id))
        print("Alternatives found by Vuln ID:", c2.fetchall())
else:
    print('\n--- Member 2 DB not found ---')

# --- M3 ---
db3_path = 'chainguard_remediation.db'
if os.path.exists(db3_path):
    db3 = sqlite3.connect(db3_path)
    c3 = db3.cursor()
    c3.execute('SELECT fix_id, target_vulnerability_id, status FROM fixes WHERE scan_id = ? AND target_vulnerability_id = ?', (scan_id, vuln_id))
    row = c3.fetchone()
    if row:
        print('\n--- Member 3 (Remediation) ---')
        print(f'Fix ID: {row[0]}')
        print(f'Target: {row[1]}, Status: {row[2]}')
        
        fix_id = row[0]
        c3.execute('SELECT patch_data FROM patches WHERE fix_id = ?', (fix_id,))
        patch = c3.fetchone()
        if patch:
            print(f'Patch generated: Yes (length: {len(patch[0])})')
    else:
        print('\n--- Member 3: Fix not found ---')
else:
    print('\n--- Member 3 DB not found ---')

# --- M4 ---
db4_path = 'mem-4/backend/data/chainguard.db'
if os.path.exists(db4_path):
    db4 = sqlite3.connect(db4_path)
    c4 = db4.cursor()
    c4.execute('SELECT verification_id, project_id, fix_id, status FROM verification_runs WHERE verification_result_json LIKE ?', (f'%{vuln_id}%',))
    row = c4.fetchone()
    if row:
        print('\n--- Member 4 (Verification) ---')
        print(f'Verification ID: {row[0]}')
        print(f'Project ID: {row[1]}')
        print(f'Fix ID: {row[2]}')
        print(f'Status: {row[3]}')
    else:
        print('\n--- Member 4: Verification not found for this vulnerability ---')
else:
    print('\n--- Member 4 DB not found ---')
