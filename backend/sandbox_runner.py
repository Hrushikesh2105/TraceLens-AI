"""TraceLens AI - Fix Verification Engine (Stage 5).

Verifies whether an approved code fix resolves existing test failures without
introducing new failures or regressions.

Key Safeguards & Architecture:
- Explicit User Approval: Test execution requires explicit authorization (user_approved=True).
- Untrusted Code Isolation Policy: Untrusted Python code cannot be safely isolated
  by a standard host subprocess alone. Genuinely isolated environments (containers/microVMs)
  are prioritized. If unavailable, execution is REFUSED by default
  (status="refused_insecure_environment"), requiring explicit user confirmation
  (allow_unisolated_host_execution=True) or an explicit sandbox backend.
- Environment Sanitization: Strips all host API keys, secrets, cloud tokens, and sensitive
  variables from the execution environment before running any test processes.
- Before-and-After Differential Verification:
  Captures baseline results, safely applies the candidate fix using Stage 4 atomic application,
  executes postfix tests, and categorizes outcomes into:
  * fixed_tests (previously failing tests that now pass)
  * persistent_failures (previously failing tests that remain failing)
  * new_failures (regressions: previously passing/skipped tests that now fail)
  * skipped_tests
- Configurable Timeouts: Processes are terminated and killed if they exceed timeout limits.
- Preservation & Automatic Rollback: Automatically rolls back applied fixes if regressions
  occur or when pristine baseline preservation is requested (revert_after_verification=True).
- Offline & Deterministic: Operates completely offline without external network or LLM dependencies.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Protocol

try:
    from backend.fix_preview import FixProposal, apply_fix, rollback_fix
except ModuleNotFoundError:
    from fix_preview import FixProposal, apply_fix, rollback_fix  # type: ignore[no-redef]


# Maximum allowed bytes captured from test process stdout/stderr (512 KB)
MAX_OUTPUT_BYTES: int = 512 * 1024

# Safe environment variables allowed during test execution on host
_SAFE_ENV_WHITELIST = {
    "PATH",
    "SYSTEMROOT",
    "COMSPEC",
    "PATHEXT",
    "WINDIR",
    "TMP",
    "TEMP",
    "PYTHONPATH",
    "LANG",
    "LC_ALL",
    "HOMEPATH",
    "USERPROFILE",
    "HOME",
}

# Blacklist substrings: any variable containing these tokens is strictly purged
_SECRET_VAR_SUBSTRINGS = (
    "KEY",
    "SECRET",
    "TOKEN",
    "AUTH",
    "PASS",
    "CREDENTIAL",
    "PRIVATE",
    "GEMINI",
    "OPENAI",
    "AWS",
    "GITHUB",
    "SLACK",
    "DB_",
    "DATABASE",
    "API",
    "CERT",
    "COOKIE",
    "SESSION",
    "ACCESS",
    "SIGNATURE",
    "CONFIG",
    "KUBE",
    "SSH",
    "GCP",
    "AZURE",
    "DOCKER",
)

# Forbidden paths for container mounts to prevent host socket compromise or root takeover
_FORBIDDEN_CONTAINER_MOUNTS = (
    "docker.sock",
    "docker_engine",
    "containerd.sock",
)

_FORBIDDEN_ROOT_DIRS = {
    Path("/").resolve(),
    Path("C:\\").resolve() if os.name == "nt" else Path("/").resolve(),
}


def _cap_output(output: str, max_bytes: int = MAX_OUTPUT_BYTES) -> str:
    """Enforce maximum byte length limit on test output to prevent unbounded memory growth."""
    if not output:
        return ""
    encoded = output.encode("utf-8", errors="replace")
    if len(encoded) > max_bytes:
        truncated = encoded[:max_bytes].decode("utf-8", errors="ignore")
        return truncated + f"\n\n... [Output truncated: exceeded {max_bytes} bytes maximum safety limit] ...\n"
    return output


def _terminate_process_tree(proc: subprocess.Popen[Any], timeout: float = 3.0) -> None:
    """Forcefully terminate a process and all of its spawned child processes."""
    pid = proc.pid
    if os.name == "nt":
        # On Windows, taskkill /F /T terminates the entire process tree (parent and children)
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
                timeout=timeout,
            )
        except Exception:
            pass
        try:
            proc.kill()
        except Exception:
            pass
    else:
        # On POSIX, kill process group if start_new_session=True was used
        try:
            pgid = os.getpgid(pid)
            sig = getattr(signal, "SIGKILL", getattr(signal, "SIGTERM", 15))
            os.killpg(pgid, sig)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass


def _communicate_with_limit(
    proc: subprocess.Popen[bytes],
    timeout: float,
    max_bytes: int = MAX_OUTPUT_BYTES,
) -> tuple[str, str, bool, bool]:
    """Read process stdout and stderr with streaming length limits to prevent memory exhaustion.

    Returns:
        (stdout_str, stderr_str, timed_out, truncated)
    """
    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    stdout_bytes = 0
    stderr_bytes = 0
    truncated = False
    lock = threading.Lock()

    def reader(pipe: Any, chunks: list[bytes], is_stdout: bool) -> None:
        nonlocal stdout_bytes, stderr_bytes, truncated
        if pipe is None:
            return
        try:
            while True:
                chunk = pipe.read(4096)
                if not chunk:
                    break
                with lock:
                    if is_stdout:
                        if stdout_bytes < max_bytes:
                            avail = max_bytes - stdout_bytes
                            chunks.append(chunk[:avail])
                            stdout_bytes += min(len(chunk), avail)
                        else:
                            truncated = True
                    else:
                        if stderr_bytes < max_bytes:
                            avail = max_bytes - stderr_bytes
                            chunks.append(chunk[:avail])
                            stderr_bytes += min(len(chunk), avail)
                        else:
                            truncated = True
        finally:
            try:
                pipe.close()
            except Exception:
                pass

    t_out = threading.Thread(target=reader, args=(proc.stdout, stdout_chunks, True))
    t_err = threading.Thread(target=reader, args=(proc.stderr, stderr_chunks, False))
    t_out.daemon = True
    t_err.daemon = True
    t_out.start()
    t_err.start()

    timed_out = False
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        _terminate_process_tree(proc)

    t_out.join(timeout=1.0)
    t_err.join(timeout=1.0)

    if timed_out:
        _terminate_process_tree(proc)

    stdout_str = b"".join(stdout_chunks).decode("utf-8", errors="replace")
    stderr_str = b"".join(stderr_chunks).decode("utf-8", errors="replace")

    return stdout_str, stderr_str, timed_out, truncated


def _sanitize_environment(
    base_env: dict[str, str] | None = None,
    extra_env: dict[str, str] | None = None,
    project_root: Path | None = None,
) -> dict[str, str]:
    """Build a sanitized environment dictionary stripped of host credentials and API keys."""
    source_env = base_env if base_env is not None else os.environ
    sanitized: dict[str, str] = {}

    for k, v in source_env.items():
        k_upper = k.upper()
        # Must be in whitelist
        if k_upper in _SAFE_ENV_WHITELIST:
            # Must not contain any secret substring
            if not any(sub in k_upper for sub in _SECRET_VAR_SUBSTRINGS):
                sanitized[k] = v

    # Set Python performance and safety flags
    sanitized["PYTHONUNBUFFERED"] = "1"
    sanitized["PYTHONDONTWRITEBYTECODE"] = "1"

    # Confine user directories and temp paths to project sandbox if project_root provided
    if project_root is not None:
        p_str = str(project_root.resolve())
        sanitized["HOME"] = p_str
        sanitized["USERPROFILE"] = p_str
        sanitized["HOMEPATH"] = p_str
        sanitized["PYTHONPATH"] = p_str

    # Merge any extra variables if they pass the secret blacklist
    if extra_env:
        for k, v in extra_env.items():
            k_upper = k.upper()
            if not any(sub in k_upper for sub in _SECRET_VAR_SUBSTRINGS):
                sanitized[k] = v

    return sanitized


@dataclass(frozen=True)
class TestCaseResult:
    """Outcome of an individual test case."""

    test_id: str
    name: str
    classname: str
    status: str  # "passed", "failed", "error", "skipped", "expected_failure", "unexpected_success"
    message: str | None = None
    duration: float | None = None

    def to_dict(self) -> dict[str, Any]:
        """Convert test case result to JSON-compatible dictionary."""
        return asdict(self)


@dataclass
class TestExecutionResult:
    """Aggregate result from executing a test suite."""

    success: bool
    returncode: int
    total_tests: int
    passed_count: int
    failed_count: int
    error_count: int
    skipped_count: int
    duration_seconds: float
    timed_out: bool = False
    test_cases: list[TestCaseResult] = field(default_factory=list)
    raw_output: str = ""
    error_message: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Convert aggregate test execution result to JSON-compatible dictionary."""
        return {
            "success": self.success,
            "returncode": self.returncode,
            "total_tests": self.total_tests,
            "passed_count": self.passed_count,
            "failed_count": self.failed_count,
            "error_count": self.error_count,
            "skipped_count": self.skipped_count,
            "duration_seconds": self.duration_seconds,
            "timed_out": self.timed_out,
            "test_cases": [tc.to_dict() for tc in self.test_cases],
            "raw_output": self.raw_output,
            "error_message": self.error_message,
        }


@dataclass
class VerificationReport:
    """Complete before-and-after fix verification report."""

    proposal_id: str
    status: str
    # "verified", "regression_detected", "unresolved", "inconclusive",
    # "approval_required", "refused_insecure_environment", "execution_failed", "stale_proposal"
    user_approved: bool
    isolation_type: str
    # "isolated_container", "restricted_subprocess_unisolated", "mock", "none"
    baseline_results: TestExecutionResult | None = None
    postfix_results: TestExecutionResult | None = None
    fixed_tests: list[str] = field(default_factory=list)
    persistent_failures: list[str] = field(default_factory=list)
    new_failures: list[str] = field(default_factory=list)
    skipped_tests: list[str] = field(default_factory=list)
    resolution_status: str = "not_executed"
    # "fully_resolved", "partially_resolved", "unresolved", "regression_detected", "no_tests_found", "not_executed", "unchanged"
    rolled_back: bool = False
    rollback_message: str | None = None
    duration_seconds: float = 0.0
    summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize verification report to JSON-compatible dictionary."""
        return {
            "proposal_id": self.proposal_id,
            "status": self.status,
            "user_approved": self.user_approved,
            "isolation_type": self.isolation_type,
            "baseline_results": self.baseline_results.to_dict() if self.baseline_results else None,
            "postfix_results": self.postfix_results.to_dict() if self.postfix_results else None,
            "fixed_tests": list(self.fixed_tests),
            "persistent_failures": list(self.persistent_failures),
            "new_failures": list(self.new_failures),
            "skipped_tests": list(self.skipped_tests),
            "resolution_status": self.resolution_status,
            "rolled_back": self.rolled_back,
            "rollback_message": self.rollback_message,
            "duration_seconds": self.duration_seconds,
            "summary": self.summary,
        }

    def to_json(self, indent: int = 2) -> str:
        """Serialize report to formatted JSON string."""
        return json.dumps(self.to_dict(), indent=indent)


# Regex patterns for unittest verbose output
# Example line 1: test_add (test_calc.TestCalc) ... ok
# Example line 2 (with docstring): test_add (test_calc.TestCalc)\nDocstring ... ok
_UNITTEST_VERBOSE_PATTERN = re.compile(
    r"^([a-zA-Z0-9_]+)\s+\(([^)]+)\)(?:[ \t]*\r?\n[^\r\n]*?)?\s*\.\.\.\s*(ok|FAIL|ERROR|skipped[^\r\n]*|expected failure|unexpected success)",
    re.MULTILINE,
)

_UNITTEST_SUMMARY_LINE_PATTERN = re.compile(
    r"^Ran\s+(\d+)\s+tests?\s+in\s+([\d\.]+)s",
    re.MULTILINE,
)

_UNITTEST_FAIL_BLOCK_PATTERN = re.compile(
    r"=+\r?\n(FAIL|ERROR):\s*([a-zA-Z0-9_]+)\s*\(([^)]+)\)\r?\n-+\r?\n([\s\S]*?)(?=\r?\n={10,}|\r?\n-{10,}|\r?\nRan \d+|\Z)",
    re.MULTILINE,
)


def _parse_unittest_output(output: str, returncode: int, duration: float) -> TestExecutionResult:
    """Parse output from `python -m unittest -v` into a structured TestExecutionResult."""
    output = _cap_output(output)
    test_cases: list[TestCaseResult] = []
    seen_ids: set[str] = set()

    # Extract failure tracebacks mapped by test_id
    error_messages: dict[str, str] = {}
    for match in _UNITTEST_FAIL_BLOCK_PATTERN.finditer(output):
        _, test_name, class_name, tb_text = match.groups()
        test_id = f"{test_name} ({class_name})"
        error_messages[test_id] = tb_text.strip()

    # Parse individual test case lines
    for match in _UNITTEST_VERBOSE_PATTERN.finditer(output):
        test_name, class_name, raw_status = match.groups()
        test_id = f"{test_name} ({class_name})"
        if test_id in seen_ids:
            continue
        seen_ids.add(test_id)

        clean_status = raw_status.strip()
        status: str
        msg: str | None = error_messages.get(test_id)

        if clean_status == "ok":
            status = "passed"
        elif clean_status == "FAIL":
            status = "failed"
        elif clean_status == "ERROR":
            status = "error"
        elif clean_status.startswith("skipped"):
            status = "skipped"
            skip_match = re.search(r"skipped\s*['\"]?(.*?)['\"]?$", clean_status)
            if skip_match and not msg:
                msg = skip_match.group(1).strip()
        elif clean_status == "expected failure":
            status = "expected_failure"
        elif clean_status == "unexpected success":
            status = "unexpected_success"
        else:
            status = clean_status.lower()

        test_cases.append(
            TestCaseResult(
                test_id=test_id,
                name=test_name,
                classname=class_name,
                status=status,
                message=msg,
            )
        )

    # Summary counts
    passed_count = sum(1 for tc in test_cases if tc.status == "passed")
    failed_count = sum(1 for tc in test_cases if tc.status == "failed")
    error_count = sum(1 for tc in test_cases if tc.status == "error")
    skipped_count = sum(1 for tc in test_cases if tc.status == "skipped")
    total_tests = len(test_cases)

    # Fallback parsing if verbose lines were suppressed or formatted differently
    if total_tests == 0:
        summary_match = _UNITTEST_SUMMARY_LINE_PATTERN.search(output)
        if summary_match:
            total_tests = int(summary_match.group(1))
            if returncode == 0:
                passed_count = total_tests
            else:
                failed_count = total_tests

    success = (returncode == 0) and (failed_count == 0) and (error_count == 0)

    return TestExecutionResult(
        success=success,
        returncode=returncode,
        total_tests=total_tests,
        passed_count=passed_count,
        failed_count=failed_count,
        error_count=error_count,
        skipped_count=skipped_count,
        duration_seconds=round(duration, 3),
        timed_out=False,
        test_cases=test_cases,
        raw_output=output,
        error_message=None if success else (f"Test execution exited with code {returncode}." if total_tests > 0 else "No tests detected or test command failed."),
    )


class ExecutionBackend(Protocol):
    """Protocol for test runner backends."""

    is_genuinely_isolated: bool
    backend_type: str

    def run_tests(
        self,
        project_root: Path,
        test_command: list[str] | None = None,
        timeout_seconds: float = 10.0,
    ) -> TestExecutionResult:
        """Run tests and return structured execution results."""
        ...


class IsolatedContainerBackend:
    """Executes tests inside a disposable, network-isolated container (Docker / Podman)."""

    def __init__(self, runtime_bin: str | None = None) -> None:
        self.runtime_bin = runtime_bin or self._find_runtime()
        self.is_genuinely_isolated = True
        self.backend_type = "isolated_container"

    @classmethod
    def _find_runtime(cls) -> str | None:
        for candidate in ("docker", "podman"):
            path = shutil.which(candidate)
            if path:
                return path
        return None

    def is_available(self) -> bool:
        """Check if container runtime is present on host."""
        if not self.runtime_bin:
            return False
        return shutil.which(self.runtime_bin) is not None or Path(self.runtime_bin).is_file()


    def run_tests(
        self,
        project_root: Path,
        test_command: list[str] | None = None,
        timeout_seconds: float = 10.0,
    ) -> TestExecutionResult:
        """Execute tests inside container with dropped capabilities and no network."""
        resolved_root = project_root.resolve()
        root_str = str(resolved_root).lower()

        # Reject mounting root directory or paths referencing host container socket
        if resolved_root in _FORBIDDEN_ROOT_DIRS:
            return TestExecutionResult(
                success=False,
                returncode=-1,
                total_tests=0,
                passed_count=0,
                failed_count=0,
                error_count=0,
                skipped_count=0,
                duration_seconds=0.0,
                timed_out=False,
                raw_output="",
                error_message=f"Security error: project root cannot be system root directory ({resolved_root}).",
            )

        if any(sock in root_str for sock in _FORBIDDEN_CONTAINER_MOUNTS):
            return TestExecutionResult(
                success=False,
                returncode=-1,
                total_tests=0,
                passed_count=0,
                failed_count=0,
                error_count=0,
                skipped_count=0,
                duration_seconds=0.0,
                timed_out=False,
                raw_output="",
                error_message="Security error: project root references host container socket or daemon pipe.",
            )

        if not self.is_available():
            return TestExecutionResult(
                success=False,
                returncode=-1,
                total_tests=0,
                passed_count=0,
                failed_count=0,
                error_count=0,
                skipped_count=0,
                duration_seconds=0.0,
                timed_out=False,
                raw_output="",
                error_message="Container runtime (docker/podman) is not available on host system.",
            )

        cmd = [
            self.runtime_bin,
            "run",
            "--rm",
            "--network=none",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--pids-limit=100",
            "--memory=512m",
            "--cpus=1.0",
            "--read-only",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=64m",
            "-e",
            "TMPDIR=/tmp",
            "-e",
            "TEMP=/tmp",
            "-e",
            "TMP=/tmp",
            "--user=65534:65534",
            "-v",
            f"{resolved_root}:/app:ro",
            "-w",
            "/app",
            "python:3.11-slim",
        ]
        if test_command:
            cmd.extend(test_command)
        else:
            cmd.extend(["python", "-m", "unittest", "discover", "-v"])

        start_time = time.time()
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            stdout_str, stderr_str, timed_out, truncated = _communicate_with_limit(
                proc,
                timeout=timeout_seconds,
                max_bytes=MAX_OUTPUT_BYTES,
            )
            duration = time.time() - start_time
            output = stdout_str + ("\n" + stderr_str if stderr_str else "")
            if truncated:
                output = _cap_output(output, max_bytes=MAX_OUTPUT_BYTES)

            if timed_out:
                return TestExecutionResult(
                    success=False,
                    returncode=-1,
                    total_tests=0,
                    passed_count=0,
                    failed_count=0,
                    error_count=0,
                    skipped_count=0,
                    duration_seconds=round(duration, 3),
                    timed_out=True,
                    raw_output=output,
                    error_message=f"Test execution timed out after {timeout_seconds:.1f}s in container.",
                )

            return _parse_unittest_output(output, proc.returncode or 0, duration)
        except Exception as exc:
            duration = time.time() - start_time
            return TestExecutionResult(
                success=False,
                returncode=-1,
                total_tests=0,
                passed_count=0,
                failed_count=0,
                error_count=0,
                skipped_count=0,
                duration_seconds=round(duration, 3),
                timed_out=False,
                raw_output="",
                error_message=f"Failed launching container test runner: {exc}",
            )


class RestrictedSubprocessBackend:
    """Executes tests via a host subprocess with sanitized environment and timeout enforcement.

    NOTE: An ordinary host subprocess does NOT provide genuine kernel-level or
    filesystem isolation against malicious code. It is provided for trusted
    student environments, local development, or testing when authorized.
    """

    def __init__(self) -> None:
        self.is_genuinely_isolated = False
        self.backend_type = "restricted_subprocess_unisolated"

    def run_tests(
        self,
        project_root: Path,
        test_command: list[str] | None = None,
        timeout_seconds: float = 10.0,
    ) -> TestExecutionResult:
        """Run tests using host subprocess with strict env sanitization, streaming output limits, and safe temp workspace."""
        temp_workspace = tempfile.mkdtemp(prefix="tracelens_safe_tmp_")
        clean_env = _sanitize_environment(project_root=project_root)
        clean_env["TMP"] = temp_workspace
        clean_env["TEMP"] = temp_workspace
        clean_env["TMPDIR"] = temp_workspace

        if test_command:
            cmd = list(test_command)
        else:
            tests_dir = project_root / "tests"
            start_dir = "tests" if tests_dir.is_dir() else "."
            cmd = [sys.executable, "-m", "unittest", "discover", "-s", start_dir, "-v"]

        popen_kwargs: dict[str, Any] = {
            "cwd": str(project_root.resolve()),
            "env": clean_env,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
        }
        if os.name != "nt":
            popen_kwargs["start_new_session"] = True

        start_time = time.time()
        try:
            proc = subprocess.Popen(cmd, **popen_kwargs)
            stdout_str, stderr_str, timed_out, truncated = _communicate_with_limit(
                proc,
                timeout=timeout_seconds,
                max_bytes=MAX_OUTPUT_BYTES,
            )
            duration = time.time() - start_time
            output = stdout_str + ("\n" + stderr_str if stderr_str else "")
            if truncated:
                output = _cap_output(output, max_bytes=MAX_OUTPUT_BYTES)

            if timed_out:
                return TestExecutionResult(
                    success=False,
                    returncode=-1,
                    total_tests=0,
                    passed_count=0,
                    failed_count=0,
                    error_count=0,
                    skipped_count=0,
                    duration_seconds=round(duration, 3),
                    timed_out=True,
                    raw_output=output,
                    error_message=f"Test execution timed out after {timeout_seconds:.1f} seconds. Process tree was terminated.",
                )

            return _parse_unittest_output(output, proc.returncode or 0, duration)
        except Exception as exc:
            duration = time.time() - start_time
            return TestExecutionResult(
                success=False,
                returncode=-1,
                total_tests=0,
                passed_count=0,
                failed_count=0,
                error_count=0,
                skipped_count=0,
                duration_seconds=round(duration, 3),
                timed_out=False,
                raw_output="",
                error_message=f"Failed to execute test process: {exc}",
            )
        finally:
            shutil.rmtree(temp_workspace, ignore_errors=True)


class MockSandboxBackend:
    """Deterministic mock sandbox backend for unit testing and offline development."""

    def __init__(
        self,
        baseline_result: TestExecutionResult | None = None,
        postfix_result: TestExecutionResult | None = None,
        available: bool = True,
    ) -> None:
        self.is_genuinely_isolated = True
        self.backend_type = "mock"
        self._call_count = 0
        self.baseline_result = baseline_result
        self.postfix_result = postfix_result
        self._available = available
        self.runtime_bin = "mock_container" if available else None

    def is_available(self) -> bool:
        """Check if mock container is considered available."""
        if hasattr(self, "available"):
            return bool(self.available)
        return self._available

    def run_tests(
        self,
        project_root: Path,
        test_command: list[str] | None = None,
        timeout_seconds: float = 10.0,
    ) -> TestExecutionResult:
        """Return baseline result on first call, postfix result on second call."""
        self._call_count += 1
        if self._call_count == 1:
            if self.baseline_result is not None:
                return self.baseline_result
            return TestExecutionResult(
                success=True,
                returncode=0,
                total_tests=1,
                passed_count=1,
                failed_count=0,
                error_count=0,
                skipped_count=0,
                duration_seconds=0.01,
                test_cases=[TestCaseResult("test_sample (test_mod.TestSample)", "test_sample", "test_mod.TestSample", "passed")],
            )
        else:
            if self.postfix_result is not None:
                return self.postfix_result
            return TestExecutionResult(
                success=True,
                returncode=0,
                total_tests=1,
                passed_count=1,
                failed_count=0,
                error_count=0,
                skipped_count=0,
                duration_seconds=0.01,
                test_cases=[TestCaseResult("test_sample (test_mod.TestSample)", "test_sample", "test_mod.TestSample", "passed")],
            )


def _compare_test_results(
    baseline: TestExecutionResult,
    postfix: TestExecutionResult,
) -> tuple[list[str], list[str], list[str], list[str], str]:
    """Compare baseline and postfix test outcomes to determine differential effects.

    Returns:
        (fixed_tests, persistent_failures, new_failures, skipped_tests, resolution_status)
    """
    baseline_status = {tc.test_id: tc.status for tc in baseline.test_cases}
    postfix_status = {tc.test_id: tc.status for tc in postfix.test_cases}

    fixed_tests: list[str] = []
    persistent_failures: list[str] = []
    new_failures: list[str] = []
    skipped_tests: list[str] = []

    # Check postfix tests against baseline
    for test_id, p_stat in postfix_status.items():
        if p_stat == "skipped":
            skipped_tests.append(test_id)

        b_stat = baseline_status.get(test_id)

        if p_stat in ("failed", "error"):
            if b_stat in ("failed", "error"):
                persistent_failures.append(test_id)
            else:
                # Previously passed, skipped, or newly added test that failed
                new_failures.append(test_id)
        elif p_stat == "passed":
            if b_stat in ("failed", "error"):
                fixed_tests.append(test_id)

    # Check any tests that were in baseline but missing in postfix (could indicate test crash/error)
    for test_id, b_stat in baseline_status.items():
        if test_id not in postfix_status and b_stat in ("failed", "error"):
            # Test was removed or omitted; cannot verify fix
            pass

    # Determine resolution status
    if len(new_failures) > 0:
        resolution_status = "regression_detected"
    elif len(fixed_tests) > 0 and len(persistent_failures) == 0:
        resolution_status = "fully_resolved"
    elif len(fixed_tests) > 0 and len(persistent_failures) > 0:
        resolution_status = "partially_resolved"
    elif len(fixed_tests) == 0 and len(persistent_failures) > 0:
        resolution_status = "unresolved"
    elif baseline.total_tests == 0 and postfix.total_tests == 0:
        resolution_status = "no_tests_found"
    else:
        resolution_status = "unchanged"

    return fixed_tests, persistent_failures, new_failures, skipped_tests, resolution_status


def verify_fix(
    proposal: FixProposal,
    project_root: str | Path,
    *,
    user_approved: bool = False,
    allow_unisolated_host_execution: bool = False,
    backend: ExecutionBackend | None = None,
    test_command: list[str] | None = None,
    timeout_seconds: float = 10.0,
    auto_rollback_on_regression: bool = True,
    revert_after_verification: bool = False,
) -> VerificationReport:
    """Verify whether a candidate fix resolves test failures without regressions.

    Steps:
    1. Authorization Check: Verifies `user_approved` is True.
    2. Isolation Check: Verifies isolated container or explicit host authorization.
    3. Baseline Execution: Runs pre-fix test suite.
    4. Fix Application: Applies fix atomically with backup creation.
    5. Postfix Execution: Runs post-fix test suite.
    6. Differential Analysis: Compares outcomes (fixed, persistent, regressions).
    7. Rollback: Automatically rolls back if regression occurred (or if revert requested).
    8. Reporting: Returns structured VerificationReport.
    """
    start_time = time.time()
    proposal_id = f"{proposal.file_path}:{proposal.line_number}:{proposal.rule_id}"
    root = Path(project_root).resolve()

    # 1. User Approval Guard
    if not user_approved:
        return VerificationReport(
            proposal_id=proposal_id,
            status="approval_required",
            user_approved=False,
            isolation_type="none",
            duration_seconds=round(time.time() - start_time, 3),
            summary="Test execution refused: fix verification requires explicit user approval (user_approved=True).",
        )

    # 2. Execution Backend Resolution & Isolation Guard
    selected_backend: ExecutionBackend
    if backend is not None:
        selected_backend = backend
    else:
        container_backend = IsolatedContainerBackend()
        if container_backend.is_available():
            selected_backend = container_backend
        elif allow_unisolated_host_execution:
            selected_backend = RestrictedSubprocessBackend()
        else:
            return VerificationReport(
                proposal_id=proposal_id,
                status="refused_insecure_environment",
                user_approved=True,
                isolation_type="none",
                duration_seconds=round(time.time() - start_time, 3),
                summary=(
                    "Execution refused: No genuinely isolated environment (Docker/Podman container or microVM) "
                    "was found. Host subprocess execution is disallowed by default for untrusted student code to "
                    "prevent host compromise. Set allow_unisolated_host_execution=True to authorize running on the host."
                ),
            )

    isolation_type = selected_backend.backend_type

    # 3. Baseline Test Run
    baseline = selected_backend.run_tests(
        project_root=root,
        test_command=test_command,
        timeout_seconds=timeout_seconds,
    )

    if baseline.timed_out:
        return VerificationReport(
            proposal_id=proposal_id,
            status="execution_failed",
            user_approved=True,
            isolation_type=isolation_type,
            baseline_results=baseline,
            duration_seconds=round(time.time() - start_time, 3),
            summary=f"Baseline test suite execution timed out after {timeout_seconds:.1f}s.",
        )

    # 4. Apply Proposed Fix
    apply_result = apply_fix(proposal, root, confirm=True, create_backup=True)
    if not apply_result.get("success", False):
        err = apply_result.get("error", "Unknown error applying fix")
        status = "stale_proposal" if "stale" in err.lower() else "execution_failed"
        return VerificationReport(
            proposal_id=proposal_id,
            status=status,
            user_approved=True,
            isolation_type=isolation_type,
            baseline_results=baseline,
            duration_seconds=round(time.time() - start_time, 3),
            summary=f"Failed to apply candidate fix: {err}",
        )

    backup_path = apply_result.get("backup_path")
    rolled_back = False
    rollback_message: str | None = None

    # 5. Postfix Test Run
    try:
        postfix = selected_backend.run_tests(
            project_root=root,
            test_command=test_command,
            timeout_seconds=timeout_seconds,
        )
    except Exception as exc:
        # Guarantee rollback on execution crash
        rollback_fix(proposal, root, backup_path=backup_path)
        return VerificationReport(
            proposal_id=proposal_id,
            status="execution_failed",
            user_approved=True,
            isolation_type=isolation_type,
            baseline_results=baseline,
            rolled_back=True,
            rollback_message=f"Exception during postfix execution: {exc}",
            duration_seconds=round(time.time() - start_time, 3),
            summary=f"Postfix test run failed with exception: {exc}. Original files restored.",
        )

    # 6. Differential Analysis
    fixed, persistent, regressions, skipped, res_status = _compare_test_results(baseline, postfix)

    # 7. Rollback if Regressions, Timeouts, Execution Failures, or Preservation Requested
    should_rollback = False
    if postfix.timed_out:
        should_rollback = True
        rollback_message = f"Automatically rolled back candidate fix due to postfix test timeout after {timeout_seconds:.1f}s."
    elif not postfix.success and postfix.total_tests == 0:
        should_rollback = True
        rollback_message = f"Automatically rolled back candidate fix due to postfix execution failure: {postfix.error_message or 'unknown error'}."
    elif len(regressions) > 0 and auto_rollback_on_regression:
        should_rollback = True
        rollback_message = f"Automatically rolled back candidate fix due to {len(regressions)} newly introduced test failure(s)."
    elif revert_after_verification:
        should_rollback = True
        rollback_message = "Rolled back candidate fix after verification to preserve original project files."

    if should_rollback:
        rb_res = rollback_fix(proposal, root, backup_path=backup_path)
        if rb_res.get("success", False):
            rolled_back = True
        else:
            rollback_message = (rollback_message or "") + f" [Warning: rollback failed: {rb_res.get('error')}]"

    # 8. Determine Overall Report Status & Summary
    report_status: str
    if postfix.timed_out:
        report_status = "execution_failed"
        summary = (
            f"Postfix test suite execution timed out after {timeout_seconds:.1f}s."
            + (" Changes have been automatically rolled back." if rolled_back else "")
        )
    elif not postfix.success and postfix.total_tests == 0:
        report_status = "execution_failed"
        summary = (
            f"Postfix test execution failed: {postfix.error_message or 'unknown error'}."
            + (" Changes have been automatically rolled back." if rolled_back else "")
        )
    elif len(regressions) > 0:
        report_status = "regression_detected"
        summary = (
            f"Regression detected: {len(regressions)} test(s) failed after applying the fix: {', '.join(regressions)}."
            + (" Changes have been automatically rolled back." if rolled_back else "")
        )
    elif len(fixed) > 0 and len(persistent) == 0:
        report_status = "verified"
        summary = f"Fix successfully verified! All {len(fixed)} failing test(s) resolved with 0 regressions."
    elif len(fixed) > 0 and len(persistent) > 0:
        report_status = "verified"
        summary = f"Fix partially verified: resolved {len(fixed)} test(s), but {len(persistent)} failure(s) persist."
    elif len(persistent) > 0:
        report_status = "unresolved"
        summary = f"Fix unresolved: candidate fix did not resolve any of the {len(persistent)} existing failure(s)."
    else:
        report_status = "inconclusive"
        summary = "Verification inconclusive: no test status changes observed between baseline and postfix runs."

    total_duration = round(time.time() - start_time, 3)

    return VerificationReport(
        proposal_id=proposal_id,
        status=report_status,
        user_approved=True,
        isolation_type=isolation_type,
        baseline_results=baseline,
        postfix_results=postfix,
        fixed_tests=fixed,
        persistent_failures=persistent,
        new_failures=regressions,
        skipped_tests=skipped,
        resolution_status=res_status,
        rolled_back=rolled_back,
        rollback_message=rollback_message,
        duration_seconds=total_duration,
        summary=summary,
    )
