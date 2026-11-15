"""TraceLens AI - Student Learning Mode (Pedagogy Engine).

Translates static code findings into educational explanations tailored for students.
Provides three distinct learning levels:
- Beginner: Plain English and everyday analogies.
- Intermediate: Technical explanations with practical examples.
- Advanced: Deep-dive into CPython interpreter mechanics and runtime implications.

Features:
- Structured pedagogical explanations across all Stage 2 anti-pattern rules.
- Safe corrected code examples for each issue.
- Comprehensive glossary of core Python terms.
- Graceful fallbacks for unknown finding types and missing fields.
- 100% deterministic, offline, and zero-execution (no Gemini or network calls).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import Enum
from typing import Any


class LearningLevel(str, Enum):
    """Supported student learning levels."""

    BEGINNER = "beginner"
    INTERMEDIATE = "intermediate"
    ADVANCED = "advanced"


@dataclass(frozen=True)
class PedagogyExplanation:
    """Educational explanation and actionable learning guide for a static finding."""

    rule_id: str
    level: str
    title: str
    what_it_means: str
    why_it_happens: str
    how_it_affects_program: str
    safe_example: str
    how_to_prevent: str
    learning_takeaway: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize explanation to dictionary format."""
        return asdict(self)


# Glossary of essential Python concepts
_PYTHON_GLOSSARY: dict[str, str] = {
    "scope": "The region of a program where a variable is recognized and accessible (Local, Enclosing, Global, or Built-in).",
    "mutable": "An object whose contents can be modified after creation (such as list, dict, or set).",
    "immutable": "An object whose value cannot be changed after creation (such as int, float, str, or tuple).",
    "namespace": "A system Python uses to ensure all names in a program are unique and map directly to objects in memory.",
    "ast": "Abstract Syntax Tree: A tree representation of Python source code that allows tools to analyze structure without executing code.",
    "identity": "Whether two references point to the exact same object in computer memory (checked with 'is').",
    "equality": "Whether two objects hold equivalent values (checked with '==').",
    "default argument": "A predefined fallback value for a function parameter used when the caller does not provide that argument.",
    "exception": "An event that interrupts normal execution flow when an error or unexpected condition occurs.",
    "legb rule": "Python's name resolution search order: Local -> Enclosing (closure) -> Global -> Built-in.",
    "circular import": "A situation where two or more modules depend on each other directly or indirectly, creating an import loop.",
    "interning": "An internal CPython optimization that reuses single memory addresses for small integers and short strings.",
    "unreachable code": "Statements placed after unconditional exit instructions (return, raise, break, continue) that can never execute.",
    "dunder method": "A double-underscore method (like __init__ or __str__) that Python invokes behind the scenes for language protocols.",
}


# Pedagogical explanations repository: rule_id -> level -> explanation dictionary
_EXPLANATIONS_DB: dict[str, dict[LearningLevel, dict[str, str]]] = {
    "unused-import": {
        LearningLevel.BEGINNER: {
            "title": "Unused Module Import",
            "what_it_means": "Your program loaded a tool from a library (like 'import os'), but never used it anywhere in the file.",
            "why_it_happens": "You might have planned to use a feature or copied an import from a tutorial, but ended up not needing it.",
            "how_it_affects_program": "Everyday Analogy: It's like packing heavy snow boots for a summer trip to the beach. It clutters your suitcase and confuses anyone looking inside.",
            "safe_example": (
                "# ❌ Before: 'math' is imported but never used\n"
                "import math\n"
                "print('Hello, world!')\n\n"
                "# ✅ After: Remove the unused import\n"
                "print('Hello, world!')"
            ),
            "how_to_prevent": "Review your imports before finishing your code and delete any modules that are no longer referenced.",
            "learning_takeaway": "Only import what your code actually uses to keep your project clean and organized.",
        },
        LearningLevel.INTERMEDIATE: {
            "title": "Unused Import Statement",
            "what_it_means": "A module or identifier was bound into the module namespace but is never referenced by any statement in the file.",
            "why_it_happens": "Common during refactoring when functions or classes are moved or removed, leaving obsolete import headers behind.",
            "how_it_affects_program": "Increases module initialization time, consumes unnecessary heap memory, and clutters the file namespace.",
            "safe_example": (
                "# ❌ Before\n"
                "import json\n"
                "def clean_name(name: str) -> str:\n"
                "    return name.strip()\n\n"
                "# ✅ After\n"
                "def clean_name(name: str) -> str:\n"
                "    return name.strip()"
            ),
            "how_to_prevent": "Use automated linters or code analyzers to detect and remove dead imports before committing code.",
            "learning_takeaway": "Clean namespaces make code easier to test, maintain, and understand.",
        },
        LearningLevel.ADVANCED: {
            "title": "Redundant Module Binding in Module Scope",
            "what_it_means": "An ast.Import or ast.ImportFrom node bound a symbol into module globals, but no subsequent AST node loads that symbol.",
            "why_it_happens": "Failure to synchronize top-level module dependencies with exported symbols or public APIs.",
            "how_it_affects_program": "Triggers top-level module execution overhead (populating sys.modules and evaluating side effects) and can induce circular import deadlocks.",
            "safe_example": (
                "# ❌ Before: 'timezone' is bound but never evaluated\n"
                "from datetime import datetime, timezone\n"
                "def get_now() -> str:\n"
                "    return datetime.now().isoformat()\n\n"
                "# ✅ After: Bind only consumed symbols\n"
                "from datetime import datetime\n"
                "def get_now() -> str:\n"
                "    return datetime.now().isoformat()"
            ),
            "how_to_prevent": "Define an explicit '__all__' list for package exports and enforce static checks in CI/CD pipelines.",
            "learning_takeaway": "Top-level imports execute module code at load time and populate globals() with unneeded references.",
        },
    },
    "mutable-default": {
        LearningLevel.BEGINNER: {
            "title": "Shared Mutable Default Argument",
            "what_it_means": "A function uses a mutable container (like an empty list '[]', dict '{}', or 'set()') as its default parameter.",
            "why_it_happens": "Beginners often expect Python to create a brand new, empty list every single time the function is called without arguments.",
            "how_it_affects_program": "Everyday Analogy: It's like a shared whiteboard in a classroom. When Student A writes on it, Student B will see Student A's notes still there! Every call modifies the exact same list.",
            "safe_example": (
                "# ❌ Before: The list is shared across calls!\n"
                "def add_item(item, items=[]):\n"
                "    items.append(item)\n"
                "    return items\n\n"
                "# ✅ After: Use None and create a fresh list inside\n"
                "def add_item(item, items=None):\n"
                "    if items is None:\n"
                "        items = []\n"
                "    items.append(item)\n"
                "    return items"
            ),
            "how_to_prevent": "Always set the default parameter to None and create a new list or dictionary inside the function body.",
            "learning_takeaway": "Default argument values are created only once when the function is defined, not when it is called.",
        },
        LearningLevel.INTERMEDIATE: {
            "title": "Persistent Mutable Default Value",
            "what_it_means": "A mutable object (list, dict, set) was supplied as a default parameter in a function signature.",
            "why_it_happens": "Assumption from other programming languages that default arguments are instantiated anew on every function invocation.",
            "how_it_affects_program": "Creates insidious state leakage where mutations made during earlier calls persist into later calls.",
            "safe_example": (
                "# ❌ Before\n"
                "def append_score(score: int, scores: list = []):\n"
                "    scores.append(score)\n"
                "    return scores\n\n"
                "# ✅ After\n"
                "def append_score(score: int, scores: list | None = None):\n"
                "    if scores is None:\n"
                "        scores = []\n"
                "    scores.append(score)\n"
                "    return scores"
            ),
            "how_to_prevent": "Adopt the sentinel pattern: use 'None' as default and initialize container instances within the function body.",
            "learning_takeaway": "Functions store default parameters across invocations; use immutable sentinels like None.",
        },
        LearningLevel.ADVANCED: {
            "title": "Binding Mutable Object in '__defaults__'",
            "what_it_means": "Python evaluates default parameter expressions once at function definition time, storing the object reference in func.__defaults__.",
            "why_it_happens": "Overlooking that 'def' in Python is an executable statement evaluated at runtime, rather than a compile-time declaration.",
            "how_it_affects_program": "In-place mutations (.append(), []=) modify the single instance residing in func.__defaults__, causing concurrency race conditions and non-reentrant behavior.",
            "safe_example": (
                "# ❌ Before: Modifies func.__defaults__[0]\n"
                "def register_handler(event: str, handlers: dict = {}):\n"
                "    handlers[event] = True\n"
                "    return handlers\n\n"
                "# ✅ After: Fresh dictionary per invocation\n"
                "from typing import Optional\n"
                "def register_handler(event: str, handlers: Optional[dict] = None):\n"
                "    if handlers is None:\n"
                "        handlers = {}\n"
                "    handlers[event] = True\n"
                "    return handlers"
            ),
            "how_to_prevent": "Enforce static linting rules (B006) and treat default parameter slots as strictly immutable.",
            "learning_takeaway": "Default parameter objects live in the function's '__defaults__' tuple for the entire lifespan of the process.",
        },
    },
    "bare-except": {
        LearningLevel.BEGINNER: {
            "title": "Bare 'except:' Clause",
            "what_it_means": "A try-except block has an 'except:' line without specifying what kind of error it wants to catch.",
            "why_it_happens": "You want to keep the program from crashing and assume catching 'everything' is the safest approach.",
            "how_it_affects_program": "Everyday Analogy: It's like using an industrial vacuum cleaner with no filter. It sucks up dirt, but also swallows your car keys and phone! It even catches Ctrl+C when you try to stop the program.",
            "safe_example": (
                "# ❌ Before: Catches Ctrl+C, syntax errors, and system signals!\n"
                "try:\n"
                "    num = int(input('Enter a number: '))\n"
                "except:\n"
                "    print('Something went wrong')\n\n"
                "# ✅ After: Catch only the error you anticipate\n"
                "try:\n"
                "    num = int(input('Enter a number: '))\n"
                "except ValueError:\n"
                "    print('Please enter a valid numeric value')"
            ),
            "how_to_prevent": "Always name the exact exception you expect (like 'ValueError' or 'FileNotFoundError').",
            "learning_takeaway": "Never use a naked 'except:'; specify exactly which error you know how to handle.",
        },
        LearningLevel.INTERMEDIATE: {
            "title": "Unqualified Exception Handler",
            "what_it_means": "An 'except:' clause omits an exception type, thereby catching all exceptions derived from BaseException.",
            "why_it_happens": "Used as a quick catch-all during prototyping to prevent unhandled tracebacks without diagnosing underlying failure modes.",
            "how_it_affects_program": "Swallows critical signals like KeyboardInterrupt and SystemExit, making it impossible to stop loops or report real syntax and attribute bugs.",
            "safe_example": (
                "# ❌ Before\n"
                "try:\n"
                "    data = json.loads(payload)\n"
                "except:\n"
                "    data = {}\n\n"
                "# ✅ After\n"
                "try:\n"
                "    data = json.loads(payload)\n"
                "except json.JSONDecodeError:\n"
                "    data = {}"
            ),
            "how_to_prevent": "Target specific exception classes, or use 'except Exception:' if a broad application-level handler is required.",
            "learning_takeaway": "Bare except intercepts system signals and makes code almost impossible to debug.",
        },
        LearningLevel.ADVANCED: {
            "title": "Catching 'BaseException' Hierarchy",
            "what_it_means": "In Python's exception hierarchy, a bare 'except:' is syntactic sugar for 'except BaseException:', catching KeyboardInterrupt, SystemExit, and GeneratorExit.",
            "why_it_happens": "Lack of awareness of Python's dual-level exception hierarchy (BaseException vs Exception).",
            "how_it_affects_program": "Prevents OS signals (SIGINT) from terminating workers, masks memory errors, and suppresses internal generator cleanups.",
            "safe_example": (
                "# ❌ Before: Intercepts process termination\n"
                "try:\n"
                "    run_worker()\n"
                "except:\n"
                "    logger.error('Worker failed')\n\n"
                "# ✅ After: Allows system signals to propagate\n"
                "try:\n"
                "    run_worker()\n"
                "except Exception as exc:\n"
                "    logger.error('Worker failed: %s', exc, exc_info=True)"
            ),
            "how_to_prevent": "Inherit custom exceptions from 'Exception' and restrict 'BaseException' trapping to top-level process runners.",
            "learning_takeaway": "Application code should catch 'Exception', never 'BaseException' or bare 'except:'.",
        },
    },
    "is-literal": {
        LearningLevel.BEGINNER: {
            "title": "Comparing Values with 'is' Instead of '=='",
            "what_it_means": "The code uses 'is' or 'is not' to compare a variable against a number, string, or list (like 'x is 100').",
            "why_it_happens": "In English, we say 'if the score is 100', so beginners naturally type 'if score is 100:'.",
            "how_it_affects_program": "Everyday Analogy: '==' asks: 'Do these two dollar bills have the same $1 value?' (Yes!). But 'is' asks: 'Are these two dollar bills physically the exact same piece of paper in the universe?' (No!). Your comparison will unexpectedly fail for bigger numbers or text.",
            "safe_example": (
                "# ❌ Before: May fail unexpectedly on larger numbers\n"
                "score = 1000\n"
                "if score is 1000:\n"
                "    print('Winner!')\n\n"
                "# ✅ After: Check value equality with '=='\n"
                "if score == 1000:\n"
                "    print('Winner!')"
            ),
            "how_to_prevent": "Always use '==' and '!=' when checking values. Only use 'is' when checking against 'None', 'True', or 'False'.",
            "learning_takeaway": "Use '==' for comparing values; use 'is' only for checking identity against None.",
        },
        LearningLevel.INTERMEDIATE: {
            "title": "Comparing Literal Values by Identity",
            "what_it_means": "Using 'is' checks memory object identity (id(a) == id(b)) rather than value equality (a == b).",
            "why_it_happens": "CPython caches small integers (-5 to 256) and short strings, making 'is' appear to work in trivial tests.",
            "how_it_affects_program": "Produces fragile, bug-prone code that works for small numbers during development but silently fails in production with larger values.",
            "safe_example": (
                "# ❌ Before\n"
                "count = int(user_input)\n"
                "if count is 500:\n"
                "    process_batch()\n\n"
                "# ✅ After\n"
                "if count == 500:\n"
                "    process_batch()"
            ),
            "how_to_prevent": "Reserve identity comparisons exclusively for singletons like 'None'. Use equality operators for all primitives and containers.",
            "learning_takeaway": "Identity ('is') verifies memory address matching; equality ('==') verifies value equivalence.",
        },
        LearningLevel.ADVANCED: {
            "title": "Identity Operator Misuse & CPython Interning Reliance",
            "what_it_means": "The expression emits a 'COMPARE_OP (is)' bytecode instruction which evaluates pointer identity, triggering a SyntaxWarning in Python 3.8+.",
            "why_it_happens": "Confusing CPython implementation details (PyLong small integer cache, string intern table) with language specification guarantees.",
            "how_it_affects_program": "Breaks cross-interpreter compatibility (PyPy, Jython) and causes intermittent test failures depending on constant folding optimizations.",
            "safe_example": (
                "# ❌ Before: Unreliable pointer comparison\n"
                "status_code = get_status()\n"
                "if status_code is 200:\n"
                "    handle_success()\n\n"
                "# ✅ After: Value comparison\n"
                "if status_code == 200:\n"
                "    handle_success()"
            ),
            "how_to_prevent": "Treat compiler SyntaxWarnings as errors and lint for F632 in automated builds.",
            "learning_takeaway": "CPython does not guarantee literal interning outside singletons; never rely on pointer equality for values.",
        },
    },
    "undefined-variable": {
        LearningLevel.BEGINNER: {
            "title": "Undefined Variable",
            "what_it_means": "The code is trying to use a variable name that Python has no record of anywhere in your program.",
            "why_it_happens": "Usually a spelling mistake, forgetting to assign a variable before using it, or defining it inside an 'if' block that didn't run.",
            "how_it_affects_program": "Everyday Analogy: It's like calling out a friend's name in an empty room. Nobody answers, and your program crashes immediately with a NameError.",
            "safe_example": (
                "# ❌ Before: Typo in the variable name\n"
                "total_count = 10\n"
                "print(totl_count)  # Crashes with NameError!\n\n"
                "# ✅ After: Variable name spelled correctly\n"
                "print(total_count)"
            ),
            "how_to_prevent": "Check spelling carefully and ensure every variable is assigned a value above the line where it is used.",
            "learning_takeaway": "Python must always see a variable assigned before it can read its value.",
        },
        LearningLevel.INTERMEDIATE: {
            "title": "Unresolved Identifier in Scope",
            "what_it_means": "An identifier lookup fails across the local, enclosing, global, and built-in namespaces.",
            "why_it_happens": "Assuming variables defined inside one function or block are accessible outside of it, or defining variables only conditionally.",
            "how_it_affects_program": "Triggers runtime NameError or UnboundLocalError when code execution reaches that path.",
            "safe_example": (
                "# ❌ Before: 'discount' only defined if is_vip is True\n"
                "def get_price(base: float, is_vip: bool) -> float:\n"
                "    if is_vip:\n"
                "        discount = 0.2\n"
                "    return base * (1 - discount)  # Crashes if not VIP!\n\n"
                "# ✅ After: Define on all execution paths\n"
                "def get_price(base: float, is_vip: bool) -> float:\n"
                "    discount = 0.2 if is_vip else 0.0\n"
                "    return base * (1 - discount)"
            ),
            "how_to_prevent": "Initialize variables before branching logic so that every branch has access to defined state.",
            "learning_takeaway": "Ensure identifiers are bound across every possible execution path before referencing them.",
        },
        LearningLevel.ADVANCED: {
            "title": "Name Resolution Failure Across LEGB Scope Hierarchy",
            "what_it_means": "CPython's symbol resolution fails across Local -> Enclosing -> Global -> Builtin namespaces, resolving neither LOAD_FAST nor LOAD_GLOBAL.",
            "why_it_happens": "Local scope variable assignment shadowing outer scope variables without 'global' or 'nonlocal' declarations.",
            "how_it_affects_program": "Generates NameError or UnboundLocalError at runtime, aborting function execution.",
            "safe_example": (
                "# ❌ Before: Local binding shadows global, causing UnboundLocalError\n"
                "counter = 0\n"
                "def increment():\n"
                "    counter += 1  # UnboundLocalError: counter assigned in local scope!\n\n"
                "# ✅ After: Explicit state passing or global declaration\n"
                "def increment(current_count: int) -> int:\n"
                "    return current_count + 1"
            ),
            "how_to_prevent": "Prefer functional design patterns passing state explicitly rather than mutating outer-scope globals.",
            "learning_takeaway": "Python determines variable scope at compile time based on whether an assignment appears anywhere in the function.",
        },
    },
    "identical-comparison": {
        LearningLevel.BEGINNER: {
            "title": "Comparing a Variable to Itself",
            "what_it_means": "The code compares a variable directly against itself (like 'x == x' or 'item != item').",
            "why_it_happens": "Usually a typing mistake or copy-paste slip where you intended to compare two different variables (like 'x == target_x').",
            "how_it_affects_program": "Everyday Analogy: It's like asking 'Is this apple equal to this exact same apple?' It is always true! It doesn't actually check any real condition.",
            "safe_example": (
                "# ❌ Before: Compares 'x' to itself\n"
                "if x == x:\n"
                "    print('Target reached')\n\n"
                "# ✅ After: Compare 'x' to the intended target\n"
                "if x == target_x:\n"
                "    print('Target reached')"
            ),
            "how_to_prevent": "Carefully check both sides of comparison operators to make sure you are comparing two distinct variables.",
            "learning_takeaway": "Self-comparisons are redundant and almost always indicate an accidental typo.",
        },
        LearningLevel.INTERMEDIATE: {
            "title": "Redundant Self-Comparison Expression",
            "what_it_means": "A comparison expression contains identical left and right operands.",
            "why_it_happens": "Accidental auto-completion choice or copying a condition without editing the second operand.",
            "how_it_affects_program": "Creates a tautology that always evaluates to True (or False for !=), rendering branching logic completely ineffective.",
            "safe_example": (
                "# ❌ Before\n"
                "def check_bounds(min_val: int, max_val: int) -> bool:\n"
                "    return min_val <= min_val  # Always True!\n\n"
                "# ✅ After\n"
                "def check_bounds(min_val: int, max_val: int) -> bool:\n"
                "    return min_val <= max_val"
            ),
            "how_to_prevent": "Use clear, descriptive variable names to make copy-paste errors visually obvious.",
            "learning_takeaway": "Verify that comparison expressions evaluate relationships between different values.",
        },
        LearningLevel.ADVANCED: {
            "title": "Tautological Comparison Operator",
            "what_it_means": "An ast.Compare node contains symmetric identifiers for both the left expression and comparator list.",
            "why_it_happens": "Flawed attempt to check for IEEE 754 NaN values (x != x) without using the standard math library, or copy-paste oversight.",
            "how_it_affects_program": "Bypasses intended validation logic. If intended for NaN checks, it obfuscates code and should be replaced by math.isnan().",
            "safe_example": (
                "# ❌ Before: Implicit NaN check\n"
                "if score != score:\n"
                "    score = 0.0\n\n"
                "# ✅ After: Explicit standard library check\n"
                "import math\n"
                "if math.isnan(score):\n"
                "    score = 0.0"
            ),
            "how_to_prevent": "Use math.isnan() for floating-point NaN checks and enable static linter rules against identical operands.",
            "learning_takeaway": "Write explicit, self-documenting conditions rather than relying on obscure operator side effects.",
        },
    },
    "unreachable-code": {
        LearningLevel.BEGINNER: {
            "title": "Unreachable Code",
            "what_it_means": "You wrote lines of code directly after an instruction that already finished or stopped the block (like 'return', 'raise', 'break', or 'continue').",
            "why_it_happens": "Beginners often forget that 'return' immediately stops the function and returns to the caller right away.",
            "how_it_affects_program": "Everyday Analogy: It's like locking your front door from the outside, throwing the key away, and then trying to enter the living room. Python will never run those lines.",
            "safe_example": (
                "# ❌ Before: 'print' will never run!\n"
                "def greet(name):\n"
                "    return f'Hello, {name}'\n"
                "    print('Greeting sent!')  # Unreachable\n\n"
                "# ✅ After: Place all statements before the return\n"
                "def greet(name):\n"
                "    print('Greeting sent!')\n"
                "    return f'Hello, {name}'"
            ),
            "how_to_prevent": "Ensure that any actions your function needs to take happen before the 'return' statement.",
            "learning_takeaway": "The 'return' statement stops function execution immediately; code below it will never run.",
        },
        LearningLevel.INTERMEDIATE: {
            "title": "Dead Code Following Control Flow Terminator",
            "what_it_means": "Statements exist in a basic block immediately following an unconditional terminal statement.",
            "why_it_happens": "Leftover debug print statements or improper branch restructuring during refactoring.",
            "how_it_affects_program": "Dead code confuses anyone reading the program, clutters codebases, and wastes review effort.",
            "safe_example": (
                "# ❌ Before\n"
                "def process_order(order: dict) -> bool:\n"
                "    if not order:\n"
                "        return False\n"
                "        logger.warning('Empty order')  # Dead code!\n"
                "    return True\n\n"
                "# ✅ After\n"
                "def process_order(order: dict) -> bool:\n"
                "    if not order:\n"
                "        logger.warning('Empty order')\n"
                "        return False\n"
                "    return True"
            ),
            "how_to_prevent": "Execute logging and cleanup tasks before terminal statements, and prune obsolete lines.",
            "learning_takeaway": "Terminal statements halt block execution; order your statements intentionally.",
        },
        LearningLevel.ADVANCED: {
            "title": "Unreachable AST Statements in Basic Block",
            "what_it_means": "The Control Flow Graph (CFG) contains basic block nodes with zero entry edges due to preceding unconditional jump/return instructions.",
            "why_it_happens": "Obsolete statements retained after refactoring or misunderstanding exception propagation semantics.",
            "how_it_affects_program": "Produces redundant bytecode instructions in compiled .pyc files and indicates incomplete or defective logic.",
            "safe_example": (
                "# ❌ Before: Redundant return after raise\n"
                "def query_db(query: str):\n"
                "    raise ConnectionError('Database offline')\n"
                "    return []  # Bytecode never reached\n\n"
                "# ✅ After: Clean termination\n"
                "def query_db(query: str):\n"
                "    raise ConnectionError('Database offline')"
            ),
            "how_to_prevent": "Use CFG-aware linters and dead code elimination passes to maintain clean call trees.",
            "learning_takeaway": "Remove unreachable statements to prevent dead bytecode and maintain a clean control flow graph.",
        },
    },
}


def _get_fallback_explanation(rule_id: str, level: LearningLevel) -> PedagogyExplanation:
    """Provide a safe, graceful educational fallback for unknown or custom finding types."""
    return PedagogyExplanation(
        rule_id=rule_id,
        level=level.value,
        title=f"Code Diagnostic ({rule_id})",
        what_it_means=f"A code quality or static diagnostic was identified under rule '{rule_id}'.",
        why_it_happens="This pattern was identified by static analysis as a potential bug, defect, or anti-pattern.",
        how_it_affects_program="May lead to unexpected behavior, runtime errors, or maintainability challenges.",
        safe_example="# Inspect the code evidence line and apply standard Python best practices.",
        how_to_prevent="Review the surrounding logic, verify variable scopes, and consult Python documentation.",
        learning_takeaway="Careful code review and testing prevent unexpected bugs and improve maintainability.",
    )


def normalize_level(level: str | LearningLevel | None) -> LearningLevel:
    """Normalize a learning level input into a valid LearningLevel enum value."""
    if isinstance(level, LearningLevel):
        return level
    if isinstance(level, str):
        cleaned = level.strip().lower()
        if cleaned == "beginner":
            return LearningLevel.BEGINNER
        elif cleaned == "intermediate":
            return LearningLevel.INTERMEDIATE
        elif cleaned == "advanced":
            return LearningLevel.ADVANCED
    return LearningLevel.BEGINNER


def explain_finding(
    finding: Any,
    level: str | LearningLevel = LearningLevel.BEGINNER,
) -> PedagogyExplanation:
    """Generate a student-focused educational explanation for a static finding.

    Parameters:
        finding: A StaticFinding instance, a dictionary with 'rule_id', or a rule_id string.
        level: Desired educational level ('beginner', 'intermediate', 'advanced').

    Returns:
        PedagogyExplanation dataclass instance with tailored learning guidance.
    """
    resolved_level = normalize_level(level)

    # Extract rule_id from different supported types
    rule_id = ""
    if isinstance(finding, str):
        rule_id = finding.strip()
    elif isinstance(finding, dict):
        rule_id = str(finding.get("rule_id", "")).strip()
    elif hasattr(finding, "rule_id"):
        rule_id = str(getattr(finding, "rule_id", "")).strip()

    if not rule_id or rule_id not in _EXPLANATIONS_DB:
        return _get_fallback_explanation(rule_id or "unknown", resolved_level)

    level_data = _EXPLANATIONS_DB[rule_id].get(resolved_level)
    if not level_data:
        level_data = _EXPLANATIONS_DB[rule_id][LearningLevel.BEGINNER]

    return PedagogyExplanation(
        rule_id=rule_id,
        level=resolved_level.value,
        title=level_data["title"],
        what_it_means=level_data["what_it_means"],
        why_it_happens=level_data["why_it_happens"],
        how_it_affects_program=level_data["how_it_affects_program"],
        safe_example=level_data["safe_example"],
        how_to_prevent=level_data["how_to_prevent"],
        learning_takeaway=level_data["learning_takeaway"],
    )


def explain_project_findings(
    analysis_result: dict[str, Any],
    level: str | LearningLevel = LearningLevel.BEGINNER,
) -> dict[str, Any]:
    """Enrich a full project analysis result dictionary with educational explanations.

    Returns a new dictionary without mutating the original input.
    """
    if not isinstance(analysis_result, dict):
        return {}

    resolved_level = normalize_level(level)
    enriched = dict(analysis_result)

    findings = analysis_result.get("findings", [])
    enriched_findings: list[dict[str, Any]] = []

    for f in findings:
        f_dict = dict(f) if isinstance(f, dict) else f.to_dict() if hasattr(f, "to_dict") else {}
        explanation = explain_finding(f_dict, resolved_level)
        f_dict["pedagogy"] = explanation.to_dict()
        enriched_findings.append(f_dict)

    enriched["findings"] = enriched_findings
    enriched["learning_level"] = resolved_level.value
    return enriched


def get_glossary() -> dict[str, str]:
    """Return a copy of the Python terminology glossary."""
    return dict(_PYTHON_GLOSSARY)


def lookup_glossary_term(term: str) -> str | None:
    """Look up a concept in the glossary (case-insensitive)."""
    if not term or not isinstance(term, str):
        return None
    return _PYTHON_GLOSSARY.get(term.strip().lower())


def get_supported_rules() -> list[str]:
    """Return a list of rule identifiers supported by the pedagogy engine."""
    return sorted(_EXPLANATIONS_DB.keys())
