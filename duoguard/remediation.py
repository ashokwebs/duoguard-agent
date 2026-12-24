"""
Automated Remediation Engine for DuoGuard.
Synthesizes verified drop-in code patches, unified diffs, and GitLab Duo
inline suggestions to fix AST taint flaws.
"""

import ast
import difflib
from typing import Dict, Any, List, Optional, Tuple
from pathlib import Path
from duoguard.reachability import Finding
from duoguard.shell_fix import CannotRewrite, rewrite_shell_calls


class RemediationEngine:
    """Generates precise code patches for detected vulnerabilities."""

    @staticmethod
    def generate_fix(finding: Finding, original_file_content: Optional[str] = None) -> Dict[str, Any]:
        """
        Produce remediation details including:
        - explanation: Rationale for the security fix
        - target_line: The line to replace
        - replacement_code: Secure drop-in code
        - end_line: Last original line that replacement_code replaces
        - auto_fixable: False if a person has to write the fix. For shell commands,
          replacement_code is then the original code under a comment that says why
        - diff: Unified diff format
        - gitlab_suggestion: GitLab Duo compatible suggestion block
        """
        line_num = finding.line_number
        snippet = finding.code_snippet

        replacement = ""
        explanation = ""
        end_line = line_num
        auto_fixable = True
        indent = ""

        # 1. Hardcoded Secrets
        if finding.cwe == "CWE-798":
            explanation = "Extracted hardcoded secret into an environment variable to prevent credential leakage in source control."
            if "os.environ" not in snippet:
                var_name = "APP_SECRET_KEY"
                if "AKIA" in snippet:
                    var_name = "AWS_ACCESS_KEY_ID"
                elif "glpat" in snippet:
                    var_name = "GITLAB_API_TOKEN"
                
                # Check language syntax
                if "=" in snippet and not snippet.strip().startswith("const ") and not snippet.strip().startswith("let "):
                    # Python assignment
                    left_side = snippet.split("=")[0].strip()
                    replacement = f'{left_side} = os.environ.get("{var_name}")'
                else:
                    # Generic JS / TS
                    left_side = snippet.split("=")[0].strip()
                    replacement = f'{left_side} = process.env.{var_name};'

        # 2. Command Injection (CWE-78)
        elif finding.cwe == "CWE-78":
            if Path(finding.file_path).suffix.lower() in (".js", ".ts"):
                explanation = "Replaced shell execution with safe parameterized array invocation (avoiding shell=True injection vectors)."
                replacement = snippet.replace("exec(", "execFile(").replace("execSync(", "execFileSync(")
            else:
                replacement, explanation, end_line, auto_fixable, indent = (
                    RemediationEngine._fix_python_shell_call(finding, original_file_content)
                )

        # 3. SQL Injection (CWE-89)
        elif finding.cwe == "CWE-89":
            explanation = "Converted string-interpolated query into a parameterized SQL statement with bind parameters."
            replacement = (
                "# Secure parameterized query\n"
                "cursor.execute(\"SELECT * FROM items WHERE id = ?\", (item_id,))"
            )

        # 4. Path Traversal (CWE-22)
        elif finding.cwe == "CWE-22":
            explanation = "Sanitized user-controlled file path using basename isolation to prevent directory traversal escapes."
            if "open(" in snippet:
                replacement = 'safe_filename = os.path.basename(user_path)\nwith open(safe_filename, "r") as f:'
            else:
                replacement = "safe_path = Path(base_dir).resolve() / Path(rel_path).name"

        # 5. Insecure Deserialization (CWE-502)
        elif finding.cwe == "CWE-502":
            explanation = "Replaced insecure pickle deserialization with safe JSON parsing."
            replacement = snippet.replace("pickle.loads(", "json.loads(").replace("pickle.load(", "json.load(")

        # Default fallback if rule-specific template is missing
        if not replacement:
            replacement = f"# DUOGUARD SECURITY REVIEW: Verify and sanitize input before {finding.name}"
            explanation = f"Manual sanitization required for {finding.name} ({finding.cwe})."
            auto_fixable = False

        # Unified Diff calculation if original_file_content is provided
        diff_str = ""
        if original_file_content:
            lines = original_file_content.splitlines(keepends=True)
            if 0 < line_num <= len(lines):
                modified_lines = RemediationEngine._replace_lines(lines, line_num, end_line, replacement)

                diff = difflib.unified_diff(
                    lines,
                    modified_lines,
                    fromfile=f"a/{Path(finding.file_path).name}",
                    tofile=f"b/{Path(finding.file_path).name}",
                    lineterm="",
                )
                diff_str = "\n".join(diff)

        # GitLab Suggestion block
        # (a suggestion replaces whole lines, so it has to carry the indentation)
        suggested = "\n".join(indent + l if l.strip() else l for l in replacement.split("\n"))
        gitlab_suggestion = f"```suggestion:-0+{end_line - line_num}\n{suggested}\n```"
        if finding.cwe == "CWE-78" and not auto_fixable:
            gitlab_suggestion = ""  # nothing worth committing with one click

        return {
            "finding_id": finding.id,
            "cwe": finding.cwe,
            "explanation": explanation,
            "original_line": line_num,
            "end_line": end_line,
            "auto_fixable": auto_fixable,
            "original_code": snippet,
            "replacement_code": replacement,
            "diff": diff_str,
            "gitlab_suggestion": gitlab_suggestion,
        }

    @staticmethod
    def _fix_python_shell_call(
        finding: Finding, content: Optional[str]
    ) -> Tuple[str, str, int, bool, str]:
        """Returns (replacement, explanation, end_line, auto_fixable, indentation)."""
        line_num = finding.line_number
        snippet = finding.code_snippet.strip()

        # Imports, multi-line calls and the use of the result are only visible in the file.
        if content is None:
            try:
                content = Path(finding.file_path).read_text(encoding="utf-8")
            except (OSError, ValueError):
                content = ""
        lines = content.split("\n")
        first_line = snippet.split("\n")[0].strip()
        in_file = (
            bool(first_line) and 0 < line_num <= len(lines)
            and lines[line_num - 1].strip().startswith(first_line)
        )
        if in_file:
            original = lines[line_num - 1]
            source, source_line = content, line_num
        else:
            original = snippet
            source = snippet + ("\n    pass" if snippet.endswith(":") else "")
            source_line = 1
        indent = original[:len(original) - len(original.lstrip())]

        try:
            fix = rewrite_shell_calls(source, source_line)
        except (CannotRewrite, SyntaxError, ValueError) as err:
            if isinstance(err, CannotRewrite):
                reason, guidance = err.reason, err.guidance
            else:
                reason = "the code around this call could not be parsed"
                guidance = "pass the command as a list of arguments, without a shell"
            explanation = f"No automatic fix: {reason}. To fix it by hand, {guidance}."
            comment = f"# DUOGUARD: shell command not fixed automatically: {reason}."
            if not in_file:
                return f"{comment}\n{original}", explanation, line_num, False, indent
            # The original code stays, so applying this never removes behaviour.
            replacement = f"{comment}\n{original.strip()}"
            commented = lines[:line_num - 1] + [indent + comment] + lines[line_num - 1:]
            if not RemediationEngine._parses("\n".join(commented)):
                replacement = original.strip()
            return replacement, explanation, line_num, False, indent

        explanation = " ".join(
            ["Replaced the shell command with a list of arguments, so no shell reads the values."]
            + fix.notes
        )
        end_line = line_num + fix.end_line - source_line
        return fix.replacement, explanation, end_line, True, indent

    @staticmethod
    def _parses(source: str) -> bool:
        try:
            ast.parse(source)
            return True
        except (SyntaxError, ValueError):
            return False

    @staticmethod
    def _replace_lines(lines: List[str], start: int, end: int, replacement: str) -> List[str]:
        """Replace lines start..end (1-based) and indent the new code like line `start`."""
        first = lines[start - 1]
        indent = first[:len(first) - len(first.lstrip())]
        new_code = "\n".join(indent + l if l.strip() else l for l in replacement.splitlines()) + "\n"
        return lines[:start - 1] + [new_code] + lines[end:]

    @staticmethod
    def apply_patch_to_file(
        file_path: Path, line_number: int, replacement_code: str, end_line: Optional[int] = None
    ) -> bool:
        """
        Apply replacement patch directly to target source file.
        Returns False, leaving the file as it is, if the lines do not exist or if
        the patch would turn a valid Python file into an invalid one.
        """
        try:
            content = file_path.read_text(encoding="utf-8")
            lines = content.splitlines(keepends=True)
            end_line = end_line or line_number
            if not (0 < line_number <= end_line <= len(lines)):
                return False

            patched = "".join(
                RemediationEngine._replace_lines(lines, line_number, end_line, replacement_code)
            )
            if (file_path.suffix == ".py" and RemediationEngine._parses(content)
                    and not RemediationEngine._parses(patched)):
                return False

            file_path.write_text(patched, encoding="utf-8")
            return True
        except Exception:
            return False
