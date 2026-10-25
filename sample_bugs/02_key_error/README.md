# Demo 02: KeyError

## Overview
This demonstration scenario illustrates a `KeyError` arising from direct dictionary key subscripting (`user_data["email"]`) when the target key is not present in the dictionary.

- **Source File**: `sample_bugs/02_key_error/user_profile.py`
- **Failing Line**: Line 6
- **Expected Exception**: `KeyError: 'email'`
- **Traceback File**: `sample_bugs/02_key_error/traceback.txt` (recorded illustrative traceback)

## Analysis Command

Run TraceLens AI via the CLI from the project root:

```powershell
.\.venv\Scripts\python.exe backend/cli.py --file sample_bugs/02_key_error/traceback.txt --root . --format text
```

For JSON output:

```powershell
.\.venv\Scripts\python.exe backend/cli.py --file sample_bugs/02_key_error/traceback.txt --root . --format json
```
