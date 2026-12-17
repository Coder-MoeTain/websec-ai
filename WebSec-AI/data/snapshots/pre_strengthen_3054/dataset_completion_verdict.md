# Dataset completion verdict

**READY FOR INITIAL FINE-TUNING**

This verdict is for the existing binary CodeBERT fine-tuning path. It is not a claim of multilingual generalization.

- Validated records: 3054
- Supervised before conflict filter: 2754
- Supervised after conflict filter: 2703
- Conflicts withheld from supervised splits: 55
- Conflicts found inside train/validation/test: 0
- CSV matches validated JSONL: True
- Train languages: {'python': 90, 'javascript': 46, 'php': 270, 'java': 1272}
- Train CWEs: {'CWE-78': 239, 'CWE-862': 78, 'CWE-79': 414, 'CWE-798': 16, 'CWE-22': 214, 'CWE-89': 455, 'CWE-918': 26, 'CWE-502': 30, 'CWE-327': 186, 'CWE-287': 20}
- Train non-synthetic by language: {'php': 232, 'python': 46, 'javascript': 16, 'java': 1238}
- Split counts: {'train': 1678, 'validation': 385, 'test': 381, 'external_juliet': 259, 'held': 351}
- Multilingual claim ready: True

## WSA-000071 / WSA-000074

{'status': 'reviewed', 'tracked_by': 'sard_identifier', 'sample_ids': {'182811-v1.0.0': 'WSA-000211', '182857-v1.0.0': 'WSA-000218'}, 'same_exact_hash': False, 'same_structural_cluster': False, 'structural_cluster_ids': {'WSA-000211': 'WSA-000211', 'WSA-000218': 'WSA-000218'}, 'labels': {'WSA-000211': 1, 'WSA-000218': 1}, 'opposite_label_conflict': False, 'label_conflict_flags': {'WSA-000211': False, 'WSA-000218': False}, 'splits': {'WSA-000211': 'validation', 'WSA-000218': 'test'}, 'same_split': False, 'sard_identifiers': {'left': '182811-v1.0.0', 'right': '182857-v1.0.0'}, 'decision': 'Both are PHP CWE-78 vulnerable NIST SARD cases (identifiers 182811-v1.0.0 and 182857-v1.0.0). They share the same vulnerable label and are not an opposite-label conflict.  They do not share a structural cluster after the current normalize/dedupe pass. No label was forced and no record was deleted.'}

## Remaining gaps

- php/CWE-287: no non-synthetic training rows (validated records=8, supervised=8).
- javascript/CWE-287: no non-synthetic training rows (validated records=8, supervised=8).
- javascript/CWE-327: no non-synthetic training rows (validated records=4, supervised=4).
- All four languages have non-synthetic training examples (benchmark and/or SARD). Authored synthetic pairs remain marked synthetic.
