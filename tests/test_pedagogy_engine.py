"""TraceLens AI - Unit and Integration Tests for Pedagogy Engine (Stage 3).

Verifies:
- All three educational levels: Beginner, Intermediate, and Advanced.
- All 7 Stage 2 finding types:
  unused-import, mutable-default, bare-except, is-literal, undefined-variable, identical-comparison, unreachable-code.
- Required educational sections for every explanation:
  what_it_means, why_it_happens, how_it_affects_program, safe_example, how_to_prevent, learning_takeaway.
- Python terminology glossary and lookup functionality.
- Graceful fallback handling for unknown finding types, empty strings, and missing fields.
- Compatibility with StaticFinding dataclass instances and dictionary representations.
- Project-wide finding enrichment without mutating input dictionaries.
- 100% deterministic, offline operation and JSON serializability.
"""

from __future__ import annotations

import json
import unittest

from backend.pedagogy_engine import (
    LearningLevel,
    PedagogyExplanation,
    explain_finding,
    explain_project_findings,
    get_glossary,
    get_supported_rules,
    lookup_glossary_term,
    normalize_level,
)
from backend.project_analyzer import StaticFinding


class TestPedagogyEngineLevels(unittest.TestCase):
    """Test educational levels and content differentiation."""

    def test_all_three_levels_supported(self):
        """Verify beginner, intermediate, and advanced levels generate valid explanations."""
        rule = "mutable-default"

        exp_beg = explain_finding(rule, level="beginner")
        exp_int = explain_finding(rule, level="intermediate")
        exp_adv = explain_finding(rule, level="advanced")

        self.assertEqual(exp_beg.level, "beginner")
        self.assertEqual(exp_int.level, "intermediate")
        self.assertEqual(exp_adv.level, "advanced")

        # Verify beginner uses analogies
        self.assertIn("Analogy", exp_beg.how_it_affects_program)

        # Verify intermediate provides practical sentinel advice
        self.assertIn("sentinel", exp_int.how_to_prevent.lower())

        # Verify advanced references CPython internals
        self.assertIn("__defaults__", exp_adv.what_it_means)

    def test_all_explanation_fields_populated(self):
        """Verify that every explanation has all 6 required non-empty fields."""
        rules = get_supported_rules()
        levels = ["beginner", "intermediate", "advanced"]

        for rule in rules:
            for lvl in levels:
                exp = explain_finding(rule, level=lvl)
                self.assertTrue(bool(exp.title), f"Empty title for {rule} at {lvl}")
                self.assertTrue(bool(exp.what_it_means), f"Empty what_it_means for {rule} at {lvl}")
                self.assertTrue(bool(exp.why_it_happens), f"Empty why_it_happens for {rule} at {lvl}")
                self.assertTrue(bool(exp.how_it_affects_program), f"Empty how_it_affects_program for {rule} at {lvl}")
                self.assertTrue(bool(exp.safe_example), f"Empty safe_example for {rule} at {lvl}")
                self.assertTrue(bool(exp.how_to_prevent), f"Empty how_to_prevent for {rule} at {lvl}")
                self.assertTrue(bool(exp.learning_takeaway), f"Empty learning_takeaway for {rule} at {lvl}")

    def test_level_normalization(self):
        """Verify normalization of level strings and enum values."""
        self.assertEqual(normalize_level("BEGINNER"), LearningLevel.BEGINNER)
        self.assertEqual(normalize_level(" intermediate "), LearningLevel.INTERMEDIATE)
        self.assertEqual(normalize_level("ADVANCED"), LearningLevel.ADVANCED)
        self.assertEqual(normalize_level("unknown_level"), LearningLevel.BEGINNER)
        self.assertEqual(normalize_level(None), LearningLevel.BEGINNER)
        self.assertEqual(normalize_level(LearningLevel.ADVANCED), LearningLevel.ADVANCED)


class TestPedagogyEngineRules(unittest.TestCase):
    """Test explanations across all 7 supported finding rules."""

    EXPECTED_RULES = {
        "unused-import",
        "mutable-default",
        "bare-except",
        "is-literal",
        "undefined-variable",
        "identical-comparison",
        "unreachable-code",
    }

    def test_supported_rules_coverage(self):
        """Verify all expected rules are registered in the engine."""
        supported = set(get_supported_rules())
        self.assertEqual(supported, self.EXPECTED_RULES)

    def test_unused_import_explanation(self):
        """Verify explanation for unused-import."""
        exp = explain_finding("unused-import", level="beginner")
        self.assertEqual(exp.rule_id, "unused-import")
        self.assertIn("suitcase", exp.how_it_affects_program.lower())
        self.assertIn("import", exp.safe_example)

    def test_mutable_default_explanation(self):
        """Verify explanation for mutable-default."""
        exp = explain_finding("mutable-default", level="beginner")
        self.assertEqual(exp.rule_id, "mutable-default")
        self.assertIn("whiteboard", exp.how_it_affects_program.lower())
        self.assertIn("None", exp.safe_example)

    def test_bare_except_explanation(self):
        """Verify explanation for bare-except."""
        exp = explain_finding("bare-except", level="beginner")
        self.assertEqual(exp.rule_id, "bare-except")
        self.assertIn("vacuum", exp.how_it_affects_program.lower())
        self.assertIn("ValueError", exp.safe_example)

    def test_is_literal_explanation(self):
        """Verify explanation for is-literal."""
        exp = explain_finding("is-literal", level="beginner")
        self.assertEqual(exp.rule_id, "is-literal")
        self.assertIn("dollar bills", exp.how_it_affects_program.lower())
        self.assertIn("==", exp.safe_example)

    def test_undefined_variable_explanation(self):
        """Verify explanation for undefined-variable."""
        exp = explain_finding("undefined-variable", level="beginner")
        self.assertEqual(exp.rule_id, "undefined-variable")
        self.assertIn("NameError", exp.how_it_affects_program)

    def test_identical_comparison_explanation(self):
        """Verify explanation for identical-comparison."""
        exp = explain_finding("identical-comparison", level="beginner")
        self.assertEqual(exp.rule_id, "identical-comparison")
        self.assertIn("apple", exp.how_it_affects_program.lower())

    def test_unreachable_code_explanation(self):
        """Verify explanation for unreachable-code."""
        exp = explain_finding("unreachable-code", level="beginner")
        self.assertEqual(exp.rule_id, "unreachable-code")
        self.assertIn("door", exp.how_it_affects_program.lower())
        self.assertIn("return", exp.safe_example)


class TestPedagogyEngineInputTypes(unittest.TestCase):
    """Test compatibility with diverse input representations."""

    def test_explain_with_static_finding_instance(self):
        """Verify passing a StaticFinding dataclass instance."""
        finding = StaticFinding(
            file_name="app.py",
            line_number=10,
            column=4,
            rule_id="bare-except",
            category="Exception Handling",
            severity="warning",
            certainty="definite",
            explanation="Bare except used",
            code_evidence="except:",
        )
        exp = explain_finding(finding, level="intermediate")
        self.assertEqual(exp.rule_id, "bare-except")
        self.assertEqual(exp.level, "intermediate")
        self.assertIn("BaseException", exp.what_it_means)

    def test_explain_with_finding_dict(self):
        """Verify passing a raw dictionary representing a finding."""
        f_dict = {
            "rule_id": "is-literal",
            "file_name": "test.py",
            "line_number": 5,
        }
        exp = explain_finding(f_dict, level="advanced")
        self.assertEqual(exp.rule_id, "is-literal")
        self.assertEqual(exp.level, "advanced")
        self.assertIn("COMPARE_OP", exp.what_it_means)

    def test_explain_with_string_rule_id(self):
        """Verify passing a raw string rule ID."""
        exp = explain_finding("unreachable-code", level="beginner")
        self.assertEqual(exp.rule_id, "unreachable-code")
        self.assertEqual(exp.level, "beginner")


class TestPedagogyEngineResilienceAndFallbacks(unittest.TestCase):
    """Test safe fallbacks when encountering unusual or malformed inputs."""

    def test_unknown_rule_id_fallback(self):
        """Verify that an unknown rule_id produces a graceful fallback without crashing."""
        exp = explain_finding("custom-rule-xyz", level="intermediate")
        self.assertIsInstance(exp, PedagogyExplanation)
        self.assertEqual(exp.rule_id, "custom-rule-xyz")
        self.assertEqual(exp.level, "intermediate")
        self.assertIn("custom-rule-xyz", exp.what_it_means)
        self.assertTrue(bool(exp.how_to_prevent))

    def test_empty_and_none_input_fallback(self):
        """Verify handling of empty or None inputs."""
        exp_empty = explain_finding("")
        self.assertEqual(exp_empty.rule_id, "unknown")

        exp_none = explain_finding(None)
        self.assertEqual(exp_none.rule_id, "unknown")

        exp_dict_no_rule = explain_finding({"line_number": 12})
        self.assertEqual(exp_dict_no_rule.rule_id, "unknown")

    def test_invalid_level_falls_back_to_beginner(self):
        """Verify unrecognized learning level string falls back to beginner."""
        exp = explain_finding("unused-import", level="invalid_level_xyz")
        self.assertEqual(exp.level, "beginner")


class TestPedagogyEngineProjectEnrichment(unittest.TestCase):
    """Test enriching full project analysis results with pedagogy."""

    def test_enrich_project_analysis_result(self):
        """Verify explain_project_findings augments findings without mutating original input."""
        original = {
            "success": True,
            "project_root": "C:/project",
            "findings": [
                {
                    "rule_id": "unused-import",
                    "file_name": "app.py",
                    "line_number": 1,
                },
                {
                    "rule_id": "mutable-default",
                    "file_name": "utils.py",
                    "line_number": 15,
                },
            ],
        }

        # Deep copy check
        original_json = json.dumps(original)

        enriched = explain_project_findings(original, level="intermediate")

        # Original is not mutated
        self.assertEqual(json.dumps(original), original_json)

        # Enriched contains pedagogy fields
        self.assertEqual(enriched["learning_level"], "intermediate")
        self.assertEqual(len(enriched["findings"]), 2)
        for item in enriched["findings"]:
            self.assertIn("pedagogy", item)
            self.assertEqual(item["pedagogy"]["level"], "intermediate")

    def test_enrich_non_dict_input(self):
        """Verify handling of invalid analysis result input."""
        self.assertEqual(explain_project_findings(None), {})
        self.assertEqual(explain_project_findings("invalid"), {})


class TestPedagogyEngineGlossary(unittest.TestCase):
    """Test glossary queries and terms."""

    def test_get_glossary(self):
        """Verify retrieval of complete glossary dictionary."""
        glossary = get_glossary()
        self.assertIsInstance(glossary, dict)
        self.assertGreaterEqual(len(glossary), 10)
        self.assertIn("scope", glossary)
        self.assertIn("mutable", glossary)
        self.assertIn("immutable", glossary)
        self.assertIn("legb rule", glossary)

    def test_lookup_glossary_term_case_insensitive(self):
        """Verify case-insensitive lookup of terms."""
        self.assertIsNotNone(lookup_glossary_term("Scope"))
        self.assertIsNotNone(lookup_glossary_term("SCOPE"))
        self.assertIsNotNone(lookup_glossary_term("  scope  "))
        self.assertIsNotNone(lookup_glossary_term("LEGB Rule"))
        self.assertIsNone(lookup_glossary_term("non_existent_term_xyz"))
        self.assertIsNone(lookup_glossary_term(""))
        self.assertIsNone(lookup_glossary_term(None))


class TestPedagogyEngineOfflineAndDeterminism(unittest.TestCase):
    """Test deterministic output and JSON serializability."""

    def test_deterministic_output(self):
        """Verify consecutive calls produce identical output."""
        exp1 = explain_finding("bare-except", level="intermediate").to_dict()
        exp2 = explain_finding("bare-except", level="intermediate").to_dict()
        self.assertEqual(exp1, exp2)

    def test_json_serializability(self):
        """Verify all explanations are completely JSON serializable."""
        for rule in get_supported_rules():
            for lvl in ["beginner", "intermediate", "advanced"]:
                exp = explain_finding(rule, level=lvl)
                json_str = json.dumps(exp.to_dict())
                self.assertIsInstance(json_str, str)
                data = json.loads(json_str)
                self.assertEqual(data["rule_id"], rule)


if __name__ == "__main__":
    unittest.main()
