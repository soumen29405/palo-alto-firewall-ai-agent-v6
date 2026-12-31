"""Offline normalized firewall policy baseline review. No network access."""
import argparse
import csv
import json

CONTROLS = {
    'logging': ('log_end', {'yes', 'true', '1'}),
    'security_profile': ('security_profile', None),
}

def review(rows):
    findings = []
    seen = set()
    for row in rows:
        name = (row.get('name') or '').strip()
        if not name or name in seen:
            findings.append({'rule': name or '<unnamed>', 'control': 'RULE_ID', 'status': 'UNKNOWN'})
        seen.add(name)
        if (row.get('action') or '').strip().lower() != 'allow':
            continue
        for control, (field, accepted) in CONTROLS.items():
            value = (row.get(field) or '').strip().lower()
            if not value or (control == 'logging' and value not in {'yes','true','1','no','false','0'}):
                status = 'UNKNOWN'
            elif (accepted is not None and value not in accepted) or (accepted is None and value in {'none','no','false','0'}):
                status = 'FAIL'
            else:
                status = 'PASS'
            findings.append({'rule': name or '<unnamed>', 'control': control, 'status': status})
    return findings

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('policy', help='Normalized CSV input')
    args = parser.parse_args()
    with open(args.policy, encoding='utf-8-sig', newline='') as source:
        rows = list(csv.DictReader(source))
    findings = review(rows)
    print(json.dumps({'scope': 'illustrative internal baseline', 'rules': len(rows), 'findings': findings}, indent=2))

if __name__ == '__main__':
    main()
