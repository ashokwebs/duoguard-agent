"""
Automated Remediation Engine for DuoGuard.
Synthesizes verified drop-in code patches, unified diffs, and GitLab Duo
inline suggestions to fix AST taint flaws.
"""

import ast
import difflib
import re
from typing import Dict, Any, List, Optional, Tuple
from pathlib import Path
from duoguard.node_fix import is_code, rewrite_exec_call, rewrite_script_secret, scan
from duoguard.other_fixes import advice_only, rewrite_load_call, rewrite_python_secret
from duoguard.path_fix import rewrite_extract_call, rewrite_open_call
from duoguard.reachability import Finding
from duoguard.shell_fix import rewrite_shell_calls
from duoguard.source_edit import CannotRewrite, Rewrite, indent_of
from duoguard.sql_fix import rewrite_sql_call

SCRIPT_FILES = {".js", ".ts"}
OTHER_FILES = {".json", ".env", ".yaml", ".yml", ".rs", ".go"}

TOPICS = {
    "CWE-798": "hardcoded secret", "CWE-78": "shell command", "CWE-89": "SQL query",
    "CWE-22": "file path", "CWE-502": "data loading", "CWE-94": "code evaluation",
    "CWE-918": "outgoing request",
}
PARSE_ADVICE = {
    "CWE-798": "load the value from an environment variable",
    "CWE-78": "pass the command as a list of arguments, without a shell",
    "CWE-89": "pass the values as query parameters",
    "CWE-22": "check that the resolved path is inside the allowed folder",
    "CWE-502": "use a format that only holds data, such as JSON",
}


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
        - auto_fixable: False if a person has to write the fix. replacement_code is
          then the original code, under a comment that says why where that is possible
        - diff: Unified diff format
        - gitlab_suggestion: GitLab Duo compatible suggestion block
        """
        line_num = finding.line_number
        snippet = finding.code_snippet
        replacement, explanation, end_line, auto_fixable, indent = (
            RemediationEngine._fix(finding, original_file_content)
        )

        # Unified Diff calculation if original_file_content is provided
        diff_str = ""
        if original_file_content:
            lines = RemediationEngine._lines(original_file_content)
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
        if not auto_fixable:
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
    def _rewrite(finding: Finding, source: str, line: int) -> Rewrite:
        """The rewrite for one finding. Raises CannotRewrite if a person has to do it."""
        suffix = Path(finding.file_path).suffix.lower()
        is_script = suffix in SCRIPT_FILES
        if finding.cwe == "CWE-798" and is_script:
            return rewrite_script_secret(source, line, suffix == ".ts")
        if finding.cwe == "CWE-78" and is_script:
            return rewrite_exec_call(source, line)
        if suffix in OTHER_FILES or is_script:
            raise advice_only(finding.cwe, suffix)
        if finding.cwe == "CWE-798":
            return rewrite_python_secret(source, line)
        if finding.cwe == "CWE-78":
            return rewrite_shell_calls(source, line)
        if finding.cwe == "CWE-89":
            return rewrite_sql_call(source, line)
        if finding.cwe == "CWE-22":
            if re.search(r"\.extract(?:all)?\s*\(", source.split("\n")[line - 1]):
                return rewrite_extract_call(source, line)
            return rewrite_open_call(source, line)
        if finding.cwe == "CWE-502":
            return rewrite_load_call(source, line)
        raise advice_only(finding.cwe, suffix)

    @staticmethod
    def _fix(finding: Finding, content: Optional[str]) -> Tuple[str, str, int, bool, str]:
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
        indent = indent_of(original)

        try:
            fix = RemediationEngine._rewrite(finding, source, source_line)
        except (CannotRewrite, SyntaxError, ValueError, RecursionError) as err:
            if isinstance(err, CannotRewrite):
                reason, guidance = err.reason, err.guidance
            else:
                reason = "the code around this line could not be parsed"
                guidance = PARSE_ADVICE.get(finding.cwe, "check the input before it reaches this line")
            explanation = f"No automatic fix: {reason}. To fix it by hand, {guidance}."
            # The original code stays, so applying this never removes behaviour.
            comment = f"DUOGUARD: {TOPICS.get(finding.cwe, 'finding')} not fixed automatically: {reason}."
            replacement = RemediationEngine._with_comment(
                finding.file_path, lines if in_file else [original], line_num if in_file else 1, comment)
            return replacement, explanation, line_num, False, indent

        explanation = " ".join([fix.summary] + fix.notes)
        end_line = line_num + fix.end_line - source_line
        return fix.replacement, explanation, end_line, True, indent

    @staticmethod
    def _with_comment(file_path: str, lines: List[str], line: int, comment: str) -> str:
        """The line with a comment above it, or the line alone where a comment could change the file."""
        original = lines[line - 1]
        suffix = Path(file_path).suffix.lower()
        if suffix in OTHER_FILES:
            return original.strip()
        source = "\n".join(lines)
        if suffix in SCRIPT_FILES:
            try:
                in_code = is_code(scan(source), len("\n".join(lines[:line - 1])) + (line > 1))
            except CannotRewrite:
                in_code = False
            return f"// {comment}\n{original.strip()}" if in_code else original.strip()
        commented = "\n".join(lines[:line - 1] + [indent_of(original) + "# " + comment] + lines[line - 1:])
        try:
            unchanged = ast.dump(ast.parse(commented)) == ast.dump(ast.parse(source))
        except (SyntaxError, ValueError):
            unchanged = len(lines) == 1  # only a snippet, for example the start of a with block
        return f"# {comment}\n{original.strip()}" if unchanged else original.strip()

    @staticmethod
    def _parses(source: str) -> bool:
        try:
            ast.parse(source)
            return True
        except (SyntaxError, ValueError):
            return False

    @staticmethod
    def _lines(text: str) -> List[str]:
        """The lines with their endings. splitlines() would also split at a form feed."""
        return re.findall(r"[^\r\n]*(?:\r\n|\r|\n)|[^\r\n]+", text)

    @staticmethod
    def _replace_lines(lines: List[str], start: int, end: int, replacement: str) -> List[str]:
        """Replace lines start..end (1-based) and indent the new code like line `start`."""
        first = lines[start - 1]
        indent = first[:len(first) - len(first.lstrip())]
        ending = "\r\n" if first.endswith("\r\n") else "\n"
        new_lines = replacement.removesuffix("\n").split("\n")
        new_code = "".join((indent + l if l.strip() else l) + ending for l in new_lines)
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
            with file_path.open(encoding="utf-8", newline="") as f:  # keep Windows line endings
                content = f.read()
            lines = RemediationEngine._lines(content)
            end_line = end_line or line_number
            if not (0 < line_number <= end_line <= len(lines)):
                return False

            patched = "".join(
                RemediationEngine._replace_lines(lines, line_number, end_line, replacement_code)
            )
            if (file_path.suffix == ".py" and RemediationEngine._parses(content)
                    and not RemediationEngine._parses(patched)):
                return False

            file_path.write_text(patched, encoding="utf-8", newline="")
            return True
        except Exception:
            return False
