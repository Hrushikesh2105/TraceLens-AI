# Demo 03: FileNotFoundError

## Overview
This demonstration scenario illustrates a `FileNotFoundError` occurring when attempting to open and read a non-existent configuration file (`config/production_settings.json`) without verifying file presence or handling the exception.

- **Source File**: `sample_bugs/03_file_not_found/load_config.py`
- **Failing Line**: Line 9
- **Expected Exception**: `FileNotFoundError: [Errno 2] No such file or directory: 'config/production_settings.json'`
- **Traceback File**: `sample_bugs/03_file_not_found/traceback.txt` (recorded illustrative traceback)

## Analysis Command

Run TraceLens AI via the CLI from the project root:

```powershell
.\.venv\Scripts\python.exe backend/cli.py --file sample_bugs/03_file_not_found/traceback.txt --root . --format text
```

For JSON output:

```powershell
.\.venv\Scripts\python.exe backend/cli.py --file sample_bugs/03_file_not_found/traceback.txt --root . --format json
```
