# Demo 05: TypeError

## Overview
This demonstration scenario illustrates a `TypeError` when attempting to add a floating-point number and a string (`price + tax_rate_str`) without explicit type casting.

- **Source File**: `sample_bugs/05_type_error/format_price.py`
- **Failing Line**: Line 6
- **Expected Exception**: `TypeError: unsupported operand type(s) for +: 'float' and 'str'`
- **Traceback File**: `sample_bugs/05_type_error/traceback.txt` (recorded illustrative traceback)

## Analysis Command

Run TraceLens AI via the CLI from the project root:

```powershell
.\.venv\Scripts\python.exe backend/cli.py --file sample_bugs/05_type_error/traceback.txt --root . --format text
```

For JSON output:

```powershell
.\.venv\Scripts\python.exe backend/cli.py --file sample_bugs/05_type_error/traceback.txt --root . --format json
```
