"""TraceLens AI - Unit Tests for Traceback Analyzer.

Tests deterministic parsing of Python tracebacks across valid, malformed,
edge-case, and boundary inputs using Python's standard library `unittest`.
"""

import unittest
from backend.analyzer import analyze_traceback


class TestTracebackAnalyzer(unittest.TestCase):
    """Test suite for backend.analyzer.analyze_traceback."""

    # 1. Empty string
    def test_empty_string(self):
        result = analyze_traceback("")
        self.assertFalse(result["is_valid"])
        self.assertIsNone(result["exception_type"])
        self.assertIsNone(result["exception_message"])
        self.assertIsNone(result["file_name"])
        self.assertIsNone(result["line_number"])
        self.assertIsNone(result["function_name"])
        self.assertIsNone(result["code_context"])
        self.assertEqual(result["frames"], [])
        self.assertEqual(result["raw_traceback"], "")

    # 2. Whitespace-only input
    def test_whitespace_only(self):
        result = analyze_traceback("   \n\t  \n  ")
        self.assertFalse(result["is_valid"])
        self.assertIsNone(result["exception_type"])
        self.assertIsNone(result["exception_message"])
        self.assertEqual(result["frames"], [])

    # 3. None input
    def test_none_input(self):
        result = analyze_traceback(None)
        self.assertFalse(result["is_valid"])
        self.assertIsNone(result["exception_type"])
        self.assertEqual(result["frames"], [])
        self.assertEqual(result["raw_traceback"], "")

    # 4. Non-string input
    def test_non_string_input(self):
        for invalid_val in [123, 45.67, True, ["traceback"], {"error": "fail"}]:
            with self.subTest(val=invalid_val):
                result = analyze_traceback(invalid_val)
                self.assertFalse(result["is_valid"])
                self.assertIsNone(result["exception_type"])
                self.assertEqual(result["frames"], [])
                self.assertEqual(result["raw_traceback"], "")

    # 5. Standard Python traceback with multiple frames
    def test_standard_traceback_multiple_frames(self):
        tb = """Traceback (most recent call last):
  File "main.py", line 25, in run
    service.start()
  File "service.py", line 104, in start
    self.connect()
  File "service.py", line 150, in connect
    raise ConnectionRefusedError("Failed to connect to server")
ConnectionRefusedError: Failed to connect to server
"""
        result = analyze_traceback(tb)
        self.assertTrue(result["is_valid"])
        self.assertEqual(len(result["frames"]), 3)

        self.assertEqual(result["frames"][0]["file_name"], "main.py")
        self.assertEqual(result["frames"][0]["line_number"], 25)
        self.assertEqual(result["frames"][0]["function_name"], "run")
        self.assertEqual(result["frames"][0]["code_context"], "service.start()")

        self.assertEqual(result["frames"][1]["file_name"], "service.py")
        self.assertEqual(result["frames"][1]["line_number"], 104)
        self.assertEqual(result["frames"][1]["function_name"], "start")

        self.assertEqual(result["frames"][2]["file_name"], "service.py")
        self.assertEqual(result["frames"][2]["line_number"], 150)
        self.assertEqual(result["frames"][2]["function_name"], "connect")

    # 6. Correct extraction of exception type and message
    def test_exception_type_and_message_extraction(self):
        tb = """Traceback (most recent call last):
  File "calc.py", line 10, in compute
    return 100 / 0
ZeroDivisionError: division by zero
"""
        result = analyze_traceback(tb)
        self.assertTrue(result["is_valid"])
        self.assertEqual(result["exception_type"], "ZeroDivisionError")
        self.assertEqual(result["exception_message"], "division by zero")

    # 7. Correct extraction of the deepest frame
    def test_deepest_frame_extraction(self):
        tb = """Traceback (most recent call last):
  File "outer.py", line 5, in outer_func
    inner_func()
  File "inner.py", line 99, in inner_func
    raise ValueError("invalid value in inner")
ValueError: invalid value in inner
"""
        result = analyze_traceback(tb)
        self.assertTrue(result["is_valid"])
        self.assertEqual(result["file_name"], "inner.py")
        self.assertEqual(result["line_number"], 99)
        self.assertEqual(result["function_name"], "inner_func")
        self.assertEqual(result["code_context"], 'raise ValueError("invalid value in inner")')

    # 8. An exception without a traceback
    def test_exception_without_traceback(self):
        raw_error = "ZeroDivisionError: division by zero"
        result = analyze_traceback(raw_error)
        self.assertTrue(result["is_valid"])
        self.assertEqual(result["exception_type"], "ZeroDivisionError")
        self.assertEqual(result["exception_message"], "division by zero")
        self.assertIsNone(result["file_name"])
        self.assertIsNone(result["line_number"])
        self.assertIsNone(result["function_name"])
        self.assertEqual(result["frames"], [])

    # 9. An exception without a message
    def test_exception_without_message(self):
        tb = """Traceback (most recent call last):
  File "daemon.py", line 50, in loop
    raise KeyboardInterrupt
KeyboardInterrupt
"""
        result = analyze_traceback(tb)
        self.assertTrue(result["is_valid"])
        self.assertEqual(result["exception_type"], "KeyboardInterrupt")
        self.assertIsNone(result["exception_message"])
        self.assertEqual(result["file_name"], "daemon.py")
        self.assertEqual(result["line_number"], 50)
        self.assertEqual(result["function_name"], "loop")

    # 10. Random text that is not a traceback
    def test_random_text_not_a_traceback(self):
        random_log = """[INFO] 2026-10-25 12:00:00 Application booted successfully.
[INFO] Worker pool initialized with 4 workers.
[INFO] Ready to receive incoming connections.
"""
        result = analyze_traceback(random_log)
        self.assertFalse(result["is_valid"])
        self.assertIsNone(result["exception_type"])
        self.assertIsNone(result["exception_message"])
        self.assertEqual(result["frames"], [])

    # 11. Traceback containing frames but ending in ordinary text
    def test_traceback_with_frames_ending_in_ordinary_text(self):
        tb = """Traceback (most recent call last):
  File "script.py", line 12, in execute
    run_step()
Process exited with code 1
"""
        result = analyze_traceback(tb)
        # Frames should still be parsed
        self.assertTrue(result["is_valid"])
        self.assertEqual(len(result["frames"]), 1)
        self.assertEqual(result["file_name"], "script.py")
        self.assertEqual(result["line_number"], 12)
        # "Process exited with code 1" is not a Python exception
        self.assertIsNone(result["exception_type"])
        self.assertIsNone(result["exception_message"])

    # 11b. Traceback ending in ordinary label with colon (defect/limitation check)
    def test_traceback_with_frames_ending_in_label_colon_text(self):
        tb = """Traceback (most recent call last):
  File "script.py", line 12, in execute
    run_step()
Note: process finished unexpectedly
"""
        result = analyze_traceback(tb)
        # We test whether the analyzer incorrectly considers "Note" as an exception
        # or properly leaves exception_type as None
        self.assertIsNone(
            result["exception_type"],
            "Analyzer should not classify non-exception text 'Note' as an exception type",
        )

    # 12. Windows-style and relative filenames
    def test_windows_and_relative_filenames(self):
        tb = r"""Traceback (most recent call last):
  File "C:\Users\hrush\Projects\TraceLensAI\backend\service.py", line 88, in process
    helper.load()
  File "..\shared\utils\loader.py", line 14, in load
    parse_data()
  File ".\parsers\csv.py", line 3, in parse_data
    raise FileNotFoundError("missing data.csv")
FileNotFoundError: missing data.csv
"""
        result = analyze_traceback(tb)
        self.assertTrue(result["is_valid"])
        self.assertEqual(len(result["frames"]), 3)
        self.assertEqual(
            result["frames"][0]["file_name"],
            r"C:\Users\hrush\Projects\TraceLensAI\backend\service.py",
        )
        self.assertEqual(result["frames"][1]["file_name"], r"..\shared\utils\loader.py")
        self.assertEqual(result["frames"][2]["file_name"], r".\parsers\csv.py")
        self.assertEqual(result["file_name"], r".\parsers\csv.py")
        self.assertEqual(result["exception_type"], "FileNotFoundError")
        self.assertEqual(result["exception_message"], "missing data.csv")

    # 13. Python 3.11-style caret indicators
    def test_python311_caret_indicators(self):
        tb = """Traceback (most recent call last):
  File "math_ops.py", line 8, in divide
    return a / b
           ~~^~~
ZeroDivisionError: division by zero
"""
        result = analyze_traceback(tb)
        self.assertTrue(result["is_valid"])
        self.assertEqual(result["code_context"], "return a / b")
        self.assertEqual(result["exception_type"], "ZeroDivisionError")

    # 14. Exception chaining
    def test_exception_chaining(self):
        tb = """Traceback (most recent call last):
  File "pipeline.py", line 10, in extract
    data = fetch_raw()
ValueError: corrupted payload

The above exception was the direct cause of the following exception:

Traceback (most recent call last):
  File "pipeline.py", line 22, in run
    extract()
RuntimeError: pipeline failed
"""
        result = analyze_traceback(tb)
        self.assertTrue(result["is_valid"])
        # In current design, frames from both tracebacks are captured in chronological order
        self.assertEqual(len(result["frames"]), 2)
        # Deepest/failing frame is the final exception frame
        self.assertEqual(result["file_name"], "pipeline.py")
        self.assertEqual(result["line_number"], 22)
        self.assertEqual(result["function_name"], "run")
        # Current analyzer captures the final cause exception
        self.assertEqual(result["exception_type"], "RuntimeError")
        self.assertEqual(result["exception_message"], "pipeline failed")

    # 15. Input that contains unusually long text
    def test_unusually_long_text(self):
        # 10,000 lines of standard logs preceding a real traceback
        log_noise = "\n".join(f"[DEBUG] Step {i}: processing item {i*2}" for i in range(10000))
        tb = f"""{log_noise}
Traceback (most recent call last):
  File "worker.py", line 500, in handle_task
    raise TimeoutError("worker timed out")
TimeoutError: worker timed out
"""
        result = analyze_traceback(tb)
        self.assertTrue(result["is_valid"])
        self.assertEqual(result["exception_type"], "TimeoutError")
        self.assertEqual(result["exception_message"], "worker timed out")
        self.assertEqual(result["file_name"], "worker.py")
        self.assertEqual(result["line_number"], 500)


if __name__ == "__main__":
    unittest.main()
