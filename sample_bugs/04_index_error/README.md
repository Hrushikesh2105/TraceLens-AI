# Demo 04: IndexError

## Overview
This demonstration scenario illustrates an `IndexError` caused by subscripting a 1-element list at index 1 (`items[1]`). In Python, lists are 0-indexed; when a list contains only a single item, accessing index 1 exceeds the list length and raises `IndexError: list index out of range`.

- **Source File**: `sample_bugs/04_index_error/queue_manager.py`
- **Failing Line**: Line 7
- **Expected Exception**: `IndexError: list index out of range`
- **Traceback File**: `sample_bugs/04_index_error/traceback.txt` (recorded illustrative traceback)

## Analysis Command

Run TraceLens AI via the CLI from the project root:

```powershell
.\.venv\Scripts\python.exe backend/cli.py --file sample_bugs/04_index_error/traceback.txt --root . --format text
```

For JSON output:

```powershell
.\.venv\Scripts\python.exe backend/cli.py --file sample_bugs/04_index_error/traceback.txt --root . --format json
```
