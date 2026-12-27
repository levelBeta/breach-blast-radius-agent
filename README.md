# Breach Blast Radius Agent (builderAnts)

**If this account or system is compromised, what can the attacker reach, and which fix reduces that most?**

Code decides, AI explains. Reachability, findings and fix ranking are plain Python. An optional local
model words the summary. Synthetic data only. Output is triage evidence, not assurance, compliance
certification or a penetration test.

## Setup
Python 3.12 and no third-party packages. Optional: Ollama with `qwen2.5:7b` for model wording.
Connection sampling works on Windows only.

Tested locally on a Windows 11 computer with Python 3.12.10, Ollama 0.40.22 and qwen2.5:7b.

## Use
    python -m unittest
    python -m blast --start ACC-SUPPLIER
    python -m blast --start SYS-WEB
    python -m blast --start ACC-SUPPLIER --model qwen2.5:7b --report reports/supplier.html
    python -m blast verify --expect <latest hash you kept>

## Example result (synthetic)
`python -m blast --start ACC-SUPPLIER`: 765,000 personal records reachable; 85,000 after the top
three fixes. FIX-05 alone removes 680,000. Record counts may include the same person more than once.

## Inputs (data/)
Each file is `{"schema_version": "1.0", "items": [...]}`; systems.json also has `as_of` (YYYY-MM-DD).
IDs look like `SYS-WEB` and are unique across all files.

| File | Fields besides id |
|---|---|
| systems | name, role (application, database, warehouse, identity_provider, file_share, backup, support_desk), environment (production, test), internet_exposed, patch_status (patched, unpatched), advisory_id (FICT-ADV-0000 form or null), owner, supplier_managed |
| data_stores | system (required), data_categories (list), record_count, contains_personal_information, encrypted, masked, retention_limit_days, oldest_record_age_days |
| accounts | type (person, service, supplier), mfa_enabled, last_used (date) |
| access_edges | from, to (both required), permission (read, write, admin), path (network, identity) |
| fixes | description, effort (low, medium, high), changes (all required) |

Flags are true or false; counts and days are whole numbers from 0. Missing or "unknown" values are
treated as risk and listed. Invalid values, extra fields, duplicate IDs and broken links stop the run.

Fix changes: `{"op":"set","target":ID,"field":F,"value":V}`, `{"op":"remove_edge","edge":ID}`,
`{"op":"set_permission","edge":ID,"value":P}`, `{"op":"disable_account","account":ID}`.

## Movement assumptions
1. The starting account or system is fully controlled.
2. Admin on a system gives control of it; read and write do not.
3. A network path to a system not confirmed patched gives control.
4. A controlled system can take over a linked account, unless it is a person or supplier account with
   MFA and the source is not the identity provider.
5. A data store is reached by direct permission or by controlling its host.
6. Encryption at rest does not stop an attacker who has access.

## Findings
| Rule | Triggers when |
|---|---|
| R01 | Personal data not masked outside production |
| R02 | Oldest record exceeds the retention limit |
| R03 | Person or supplier account without MFA |
| R04 | Account with admin access unused for over 90 days |
| R05 | Internet-facing system not patched |
| R06 | Sensitive data not encrypted |
| R07 | Supplier account can reach unmasked personal data |

Fixes are ranked by fewest reachable stores of unknown size, then records removed, then effort, then ID.
The top three are recalculated together, not added.

## Model, audit and network
The model is off unless `--model` is given and is called at 127.0.0.1 only. Code writes the headline
figures and chooses the actions. Model output that fails the checks is retried once, then replaced by a
labelled template.

Each run appends to a SHA-256 hash chain. It shows tampering only when the latest hash is kept
separately. TCP sampling reports what it observed; it can miss short connections and does not cover
UDP or DNS.

## Limits
- A simplified model; results are only as good as the inputs.
- Each run looks from one starting point, so a fix showing zero may matter from another.
- Model checks cannot prove a sentence is true. A person must review model text.
- Only for synthetic data. Real data would need a separate security review.
