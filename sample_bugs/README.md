# TraceLens AI - Sample Bugs Library

This directory contains a suite of five reproducible bug demonstrations representing common Python runtime defects. Each scenario includes a self-contained Python source file, an illustrative recorded traceback, and a dedicated README with CLI commands to run the diagnosis.

## Demonstration Scenarios

| # | Directory | Defect Type | Failing Location | Trigger Condition |
|---|---|---|---|---|
| **01** | [`01_zero_division/`](./01_zero_division/) | `ZeroDivisionError` | `calculate_average.py:8` | Dividing sum by `len([]) == 0` |
| **02** | [`02_key_error/`](./02_key_error/) | `KeyError` | `user_profile.py:6` | Subscripting missing key `"email"` |
| **03** | [`03_file_not_found/`](./03_file_not_found/) | `FileNotFoundError` | `load_config.py:9` | Opening non-existent config path |
| **04** | [`04_index_error/`](./04_index_error/) | `IndexError` | `queue_manager.py:7` | Indexing 1-element list at index 1 |
| **05** | [`05_type_error/`](./05_type_error/) | `TypeError` | `format_price.py:6` | Adding `float` and `str` operands |

## Running Demonstrations

Diagnose any bug using the TraceLens AI CLI from the project root:

```powershell
# Text formatted report (human-readable)
.\.venv\Scripts\python.exe backend/cli.py --file sample_bugs/01_zero_division/traceback.txt --root . --format text

# JSON formatted report (machine-readable)
.\.venv\Scripts\python.exe backend/cli.py --file sample_bugs/01_zero_division/traceback.txt --root . --format json
```
