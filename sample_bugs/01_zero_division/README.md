# Demo 01: ZeroDivisionError

## Overview
This demonstration scenario illustrates a `ZeroDivisionError` occurring when calculating the arithmetic mean of an empty list (`scores = []`). Because `len(scores)` evaluates to `0`, line 8 attempts to divide by zero: `return total / count`.

- **Source File**: `sample_bugs/01_zero_division/calculate_average.py`
- **Failing Line**: Line 8
- **Expected Exception**: `ZeroDivisionError: division by zero`
- **Traceback File**: `sample_bugs/01_zero_division/traceback.txt` (recorded illustrative traceback)

## Analysis Command

Run TraceLens AI via the CLI from the project root:

```powershell
.\.venv\Scripts\python.exe backend/cli.py --file sample_bugs/01_zero_division/traceback.txt --root . --format text
```

For JSON output:

```powershell
.\.venv\Scripts\python.exe backend/cli.py --file sample_bugs/01_zero_division/traceback.txt --root . --format json
```
