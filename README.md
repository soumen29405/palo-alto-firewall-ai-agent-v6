# Palo Alto Firewall AI Agent V6

## Offline Firewall Compliance Baseline & Security Reporting

An educational Python prototype that evaluates normalized firewall policy data against two illustrative internal security baseline checks. It does not claim regulatory compliance or perform a complete audit.

### Controls
| Control | Applies to | Evidence | Status |
|---|---|---|---|
| End-of-session logging | Allow rules | Normalized `log_end` | PASS / FAIL / UNKNOWN |
| Security profile presence | Allow rules | Normalized `security_profile` | PASS / FAIL / UNKNOWN |
| Rule identifier quality | All rules | Missing or duplicate name | UNKNOWN |

A PASS means the supplied value meets the illustrative check, not that the rule is compliant with a standard. Unknown evidence is not counted as a pass. Deny rules are outside the two configuration checks.

### Architecture
Normalized CSV → Python CLI → Baseline evaluation → JSON findings → External human review.

### Quick start
```bash
python agent.py sample_policy.csv
python -m unittest discover -s tests -v
```

Python 3.9+, standard library only. Input fields: `name,action,log_end,security_profile`. Use `allow` or `deny`, `yes`/`no` for logging and `none` for explicit absence of a profile. Use synthetic or authorized data only.

### Scope and limitations
- No device access, API calls, LLM, credentials, configuration writes or deployment.
- No native PAN-OS XML, Panorama, object expansion, actual profile content inspection, traffic analysis or audit evidence collection.
- Not a CIS benchmark, PCI DSS, NIST, ISO or regulatory certification tool. Mapping to standards requires independent validation.
- No automated approval or remediation. Review findings manually against your organization's baseline and vendor guidance.
- Prototype tested offline only; not production-ready.

Independent project, not affiliated with Palo Alto Networks.
