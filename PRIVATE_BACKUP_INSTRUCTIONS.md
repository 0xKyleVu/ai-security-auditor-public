## Private backup instructions (do not publish)

This repository is the **redacted public release**. If you want to keep the **original/unredacted** materials as a backup:

### Recommended approach

- Create one of these folders at the repo root:
  - `private_backup/` (preferred), or
  - `original_unredacted/`

Both folders are excluded by `.gitignore` and **will not be pushed to GitHub**.

### What to copy into the private backup

From your original/private copy of the project, copy (at minimum):

- `thread_vectors/` (unredacted)
- `prompts.csv` (unredacted)
- Any generated artifacts you want to keep privately (e.g. `reports/`, `*audit_data_export*.json`, `*enhanced_audit_report*.html`)

### Notes

- Do **not** store secrets (tokens/keys) in the repo even inside these folders.
- Keep your private backup **outside** the public GitHub repo if you want maximum safety (e.g. separate folder or encrypted archive).

