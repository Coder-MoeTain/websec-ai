# Relationship Mapping Methodology

## CVE → CWE

- Source: NVD weakness fields only
- Method: `direct_source_extraction`
- Confidence: `null` (provenance, not model score)
- Output: `datasets/processed/cve_cwe_attack/cve_cwe_mapping.jsonl`

## CVE → ATT&CK

- Only explicit references (MITRE external CVE refs; NVD refs/descriptions with ATT&CK technique IDs near ATT&CK evidence)
- No keyword-only mapping
- Unmapped CVEs remain without a verified relationship
- Output: `datasets/processed/cve_cwe_attack/cve_attack_mapping.jsonl`
