"""
Tests that run the suggested fixes for shell commands (CWE-78).

Each sample goes through the real path: scan, generate the fix, apply it to the
file, then run the file. Only harmless commands such as echo are used.
"""

import ast
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from duoguard.gitlab_bot import format_mr_security_comment
from duoguard.mcp_server import handle_tool_call
from duoguard.reachability import Finding, ReachabilityAnalyzer
from duoguard.remediation import RemediationEngine

SAMPLE_APP = Path(__file__).parent.parent / "test-fixtures" / "sample_app"
NASTY = "bob; echo INJECTED $(echo SUB) `echo TICK` | cat && echo AND 'q\" *"


def run_file(path):
    result = subprocess.run(
        [sys.executable, str(path)], cwd=path.parent, capture_output=True, text=True, timeout=20
    )
    return result.returncode, result.stdout, result.stderr


def shell_findings(path):
    return [f for f in ReachabilityAnalyzer(str(path.parent)).analyze_file(path) if f.cwe == "CWE-78"]


def write(tmp_path, code):
    path = tmp_path / "sample.py"
    path.write_text(textwrap.dedent(code).lstrip("\n"), encoding="utf-8")
    return path


def fix_first(path):
    finding = shell_findings(path)[0]
    fix = RemediationEngine.generate_fix(finding, path.read_text(encoding="utf-8"))
    assert RemediationEngine.apply_patch_to_file(
        path, fix["original_line"], fix["replacement_code"], fix["end_line"]
    )
    return fix


def fix_all(path):
    """Fix, rescan, repeat: the way the MCP tools are used."""
    fixes = []
    while shell_findings(path):
        fixes.append(fix_first(path))
        assert fixes[-1]["auto_fixable"], fixes[-1]["explanation"]
        assert len(fixes) < 10
    return fixes


SAME_BEHAVIOUR = {
    "system_plain": """
        import os
        os.system("echo hello world")
    """,
    "system_concat": """
        import os
        def f(user_input):
            os.system("echo hi " + user_input)
        f("bob")
    """,
    "system_fstring": """
        import os
        def f(user_input, n):
            os.system(f"echo hi {user_input} --n={n:03d} {n}")
        f("bob", 7)
    """,
    "system_nested_parentheses": """
        import os
        def f(user_input):
            os.system("echo " + str(user_input).upper() + " (done)".strip(" ()"))
        f("bob")
    """,
    "system_percent": """
        import os
        def f(user_input, n):
            os.system("echo %s 100%% %03d" % (user_input, n))
            os.system("echo %s" % user_input)
        f("bob", 7)
    """,
    "system_format": """
        import os
        def f(user_input, n):
            os.system("echo {} {who} {:.1f} \\"{who!r:>8}\\"".format(n, 2.55, who=user_input))
        f("bob", 7)
    """,
    "system_quoted_value_with_spaces": """
        import os
        def f(user_input):
            os.system(f"printf '[%s]' 'a  b' \\"{user_input}\\" pre-'{user_input}'-post")
        f("two  words")
    """,
    "system_shlex_quote": """
        import os, shlex
        def f(user_input):
            os.system("echo " + shlex.quote(user_input))
            os.system(f"echo --name={shlex.quote(user_input)}")
        f("two  words; echo x")
    """,
    "system_imported_quote": """
        import os
        from shlex import quote as q
        def f(user_input):
            os.system("echo " + q(user_input))
        f("two  words")
    """,
    "system_url_quote_is_kept": """
        import os
        from urllib.parse import quote
        def f(user_input):
            os.system("echo http://localhost/" + quote(user_input))
        f("two  words")
    """,
    "system_joined_list": """
        import os
        def f(user_args):
            os.system("echo start " + " ".join(user_args) + " end")
        f(["a", "b"])
    """,
    "system_return_value": """
        import os
        rc = os.system("echo hello")
        print("ok" if rc == 0 else "failed")
        if os.system("false") != 0:
            print("false failed")
        if not os.system("true"):
            print("true worked")
        elif rc:
            print("no")
    """,
    "system_failure_does_not_raise": """
        import os
        os.system("false")
        print("still running")
    """,
    "system_multiline": """
        import os
        def f(user_input):
            if user_input:
                rc = os.system(
                    "echo hi "  # greeting
                    + user_input
                )
                print("done", rc == 0)
        f("bob")
    """,
    "system_two_on_one_line": """
        import os
        os.system("echo a"); os.system("echo b")
    """,
    "system_in_two_branches": """
        import os
        def f(user_input, first):
            if first:
                os.system("echo first " + user_input)
            else:
                os.system("echo second " + user_input)
        f("bob", True)
        f("bob", False)
    """,
    "system_tabs_and_unicode": """
        import os
        def f(user_input):
        \tx = "é"; os.system(f"echo é {user_input} ü")
        \tprint(x)
        f("ñ")
    """,
    "system_subprocess_used_earlier_in_function": """
        import os
        try:
            import subprocess
        except ImportError:
            raise
        def f(user_input):
            subprocess.run(["echo", "before"])
            os.system("echo " + user_input)
        f("bob")
    """,
    "run_plain": """
        import subprocess
        subprocess.run("echo hello world", shell=True)
    """,
    "run_fstring_and_options": """
        import subprocess
        def f(user_input):
            r = subprocess.run(f"echo hi {user_input}", shell=True, capture_output=True, text=True, check=True)
            print(r.returncode, r.stdout)
        f("bob")
    """,
    "run_quotes_and_escapes": """
        import subprocess
        subprocess.run("printf '%s,' 'a  b' \\"c \\\\\\" d\\" e\\\\ f '' x''y", shell=True)
    """,
    "run_multiline": """
        import subprocess
        def f(user_input):
            r = subprocess.run(
                f"echo hi {user_input}",  # say hi
                shell=True,
                stdout=subprocess.PIPE,
            )
            print(r.stdout)
        f("bob")
    """,
    "call": """
        import subprocess
        print(subprocess.call("echo hello world", shell=True))
        print(subprocess.call("false", shell=True))
    """,
    "check_output": """
        import subprocess
        def f(user_input):
            print(subprocess.check_output("echo hi " + user_input, shell=True, text=True))
        f("bob")
    """,
    "popen": """
        import subprocess
        def f(user_input):
            p = subprocess.Popen(f"echo hi {user_input}", shell=True, stdout=subprocess.PIPE, text=True)
            print(p.communicate()[0], p.returncode)
        f("bob")
    """,
    "system_imported_by_name": """
        from os import system
        def f(user_input):
            if system("echo hi " + user_input) == 0:
                print("ok")
        f("bob")
    """,
    "system_imported_as": """
        import os as operating_system
        from os import system as sh
        def f(user_input):
            sh(f"echo one {user_input}")
            operating_system.system(f"echo two {user_input}")
        f("bob")
    """,
    "system_imported_in_function": """
        def f(name):
            from os import system
            system("echo " + name)
        f("bob")
    """,
    "subprocess_imported_below": """
        import os
        def f(user_input):
            subprocess.run(["echo", "one"])
            os.system("echo two " + user_input)
        import subprocess
        f("bob")
    """,
    "run_imported_by_name": """
        from subprocess import run, check_output as out
        def f(user_input):
            run(f"echo hi {user_input}", shell=True)
            print(out("echo hi " + user_input, shell=True))
        f("bob")
    """,
    "subprocess_imported_as": """
        import subprocess as sp
        def f(user_input):
            sp.run(f"echo hi {user_input}", shell=True)
            print(sp.Popen("echo hi", shell=True, stdout=sp.PIPE).communicate())
        f("bob")
    """,
    "check_call": """
        import subprocess
        def f(user_input):
            print(subprocess.check_call(f"echo hi {user_input}", shell=True))
            try:
                subprocess.check_call("false", shell=True)
            except subprocess.CalledProcessError as e:
                print(e.returncode)
        f("bob")
    """,
    "shlex_imported_as": """
        import os
        import shlex as lex
        from shlex import join
        def f(user_input):
            os.system("echo " + lex.quote(user_input))
            os.system("echo " + join([user_input, "x"]))
        f("two  words")
    """,
    "args_keyword": """
        import subprocess
        subprocess.run(shell=True, args="echo hello")
    """,
}


@pytest.mark.parametrize("name", SAME_BEHAVIOUR)
def test_fixed_code_behaves_like_the_original(name, tmp_path):
    path = write(tmp_path, SAME_BEHAVIOUR[name])
    before = run_file(path)
    assert before[0] == 0, before

    assert fix_all(path)

    assert run_file(path) == before
    source = path.read_text(encoding="utf-8")
    assert "os.system" not in source and "shell=True" not in source


@pytest.mark.parametrize("call", [
    'os.system("echo hi " + user_input)',
    'os.system(f"echo hi {user_input}")',
    'os.system("echo hi %s" % user_input)',
    'os.system("echo hi {}".format(user_input))',
    'os.system("echo hi \\"" + user_input + "\\"")',
    'subprocess.run(f"echo hi {user_input}", shell=True)',
    'subprocess.call(f"echo hi {user_input}", shell=True)',
    'print(subprocess.check_output(f"echo hi {user_input}", shell=True, text=True), end="")',
    'subprocess.Popen(f"echo hi {user_input}", shell=True).wait()',
    'subprocess.check_call(f"echo hi {user_input}", shell=True)',
    'from os import system; system(f"echo hi {user_input}")',
    'from subprocess import run; run(f"echo hi {user_input}", shell=True)',
    'import subprocess as sp; sp.run(f"echo hi {user_input}", shell=True)',
])
def test_user_input_stays_one_argument(call, tmp_path):
    path = write(tmp_path, f"import os, subprocess\ndef f(user_input):\n    {call}\nf({NASTY!r})\n")
    fix_all(path)
    assert run_file(path) == (0, f"hi {NASTY}\n", "")


@pytest.mark.parametrize("code", [
    "from platform import system\nif system() == 'Linux': print(1)",
    "def system(user_cmd): return user_cmd\nsystem('echo hi')",
    "from os import system\ndef f(system, user_cmd): return system(user_cmd)",
    "from os import system\ndef system(user_cmd): return user_cmd\nsystem('x')",
    "from .tools import run\ndef f(user_cmd): run(user_cmd, shell=True)",
    "from fabric import run\ndef f(user_cmd): run(user_cmd, shell=True)",
    "class Job:\n    def run(self, user_cmd, shell): pass\nJob().run('x', shell=True)",
    "from subprocess import run\ndef f(user_input): run(['echo', user_input])",
    "from subprocess import run\ndef f(user_input): run(['echo', user_input], shell=False)",
    "from subprocess import run\ndef f(user_args): run(user_args, check=True)",
    "import subprocess as sp\ndef f(user_args): sp.run(user_args)",
    "import subprocess\ndef f(user_args): subprocess.check_call(['echo'] + user_args)",
    "import subprocess\ndef f(cmd): subprocess.check_call(cmd)",
    "import asyncio as os\nos.run(main(), debug=True)",
])
def test_safe_calls_with_similar_names_are_not_reported(code, tmp_path):
    assert shell_findings(write(tmp_path, code + "\n")) == []


def test_spaces_in_user_input_do_not_add_arguments(tmp_path):
    path = write(tmp_path, """
        import os
        def f(user_input):
            os.system(f"printf '[%s]' {user_input}")
        f("a --option b")
    """)
    fix_all(path)
    assert run_file(path) == (0, "[a --option b]", "")


NOT_REWRITTEN = {
    "pipe": ('subprocess.run("echo abc | tr a-z A-Z", shell=True)', "a pipe"),
    "pipe_with_value": ('os.system(f"echo {user_input} | tr a-z A-Z")', "a pipe"),
    "redirect_out": ('subprocess.run("echo abc > out.txt", shell=True); print(open("out.txt").read())', "redirect"),
    "redirect_in": ('os.system("cat < sample.py")', "redirect"),
    "and": ('os.system("echo a && echo b")', "&&"),
    "semicolon": ('os.system("echo a; echo b")', "separated by ;"),
    "newline": ('os.system("echo a\\necho b")', "command lines"),
    "variable": ('os.system("echo $HOME")', "shell variable"),
    "variable_in_quotes": ("os.system('echo \"$HOME\"')", "shell variable"),
    "backtick": ('os.system("echo `echo a`")', "backtick"),
    "wildcard": ('os.system("echo *.py")', "wildcard"),
    "home": ('os.system("echo ~")', "home directory"),
    "builtin": ('os.system("cd .")', "not a program"),
    "environment": ('os.system("A=1 echo hi")', "environment variable"),
    "echo_escape": (r"""os.system("echo 'a\\tb'")""", "backslashes"),
    "whole_command": ('os.system(cmd)', "not written in this call"),
    "program_from_input": ('os.system(f"{program} hi")', "which program runs"),
    "program_behind_env": ('os.system(f"env {program} hi")', "which program runs"),
    "nested_shell": ("os.system(f\"sh -c 'echo {user_input}'\")", "as code"),
    "nested_python": ("os.system(f'python3 -c \"print(1) # {user_input}\"')", "as code"),
    "list_with_nested_shell": ('subprocess.run(["true", "sh", "-c", user_input], shell=True)', "as code"),
    "several_options_in_variable": ('os.system(f"echo {options}")', "more than one argument"),
    "inline_options": ('os.system("echo " + ("-n a" if user_input else "b"))', "not written in this call"),
    "repr_as_quoting": ('os.system(f"echo {user_input!r}")', "quotes or padding"),
    "padding": ('os.system(f"echo {user_input:>9}")', "quotes or padding"),
    "already_quoted_variable": ('os.system(f"echo {quoted}")', "already escaped"),
    "already_quoted_items": (
        'xs = [shlex.quote(user_input)]; os.system("echo " + " ".join(xs))', "already escaped"),
    "inside_fstring": ("""print(f"{os.system('echo hi')}")""", "cannot edit"),
    "decoded_status": ('rc = os.system("false"); print(os.WEXITSTATUS(rc))', "decodes"),
    "shifted_status": ('rc = os.system("false"); print(rc >> 8)', "decodes"),
    "custom_shell": ('subprocess.run("echo hi", shell=True, executable="/bin/sh")', "executable="),
    "elif_needs_import": ('if False: pass\n    elif os.system("echo hi") == 0: print("ok")', "import subprocess"),
}


@pytest.mark.parametrize("name", NOT_REWRITTEN)
def test_unsafe_rewrite_is_refused_and_code_keeps_working(name, tmp_path):
    line, reason = NOT_REWRITTEN[name]
    path = write(tmp_path, (
        ("import os, shlex\n" if name == "elif_needs_import" else "import os, shlex, subprocess\n")
        + "def f(user_input, cmd, program):\n"
        "    options = '-n a'\n"
        "    quoted = shlex.quote(user_input)\n"
        f"    {line}\n"
        "f('bob', 'echo cmd', 'echo')\n"
    ))
    before = run_file(path)
    assert before[0] == 0, before

    fix = fix_first(path)

    assert fix["auto_fixable"] is False
    assert "No automatic fix" in fix["explanation"] and "by hand" in fix["explanation"]
    assert reason in fix["explanation"]
    assert fix["gitlab_suggestion"] == ""
    assert line.split("\n")[-1].strip() in path.read_text(encoding="utf-8")
    assert "# DUOGUARD: shell command not fixed automatically" in path.read_text(encoding="utf-8")
    if name != "redirect_in":  # prints its own source, which now has the comment
        assert run_file(path) == before


def test_advice_for_values_in_a_pipe_works():
    result = subprocess.run(
        ["sh", "-c", 'printf %s "$1" | tr a-z A-Z', "sh", NASTY], capture_output=True, text=True
    )
    assert result.stdout == NASTY.upper()


def test_gitlab_suggestion_can_be_committed_as_is(tmp_path):
    path = write(tmp_path, SAME_BEHAVIOUR["system_multiline"])
    before = run_file(path)
    finding = shell_findings(path)[0]

    comment = format_mr_security_comment([finding], tmp_path)  # does not pass the file content
    header, _, rest = comment.partition("```suggestion:-0+")[2].partition("\n")
    code = rest.split("\n```")[0]

    lines = path.read_text(encoding="utf-8").split("\n")
    start = finding.line_number - 1
    lines[start:start + 1 + int(header)] = code.split("\n")
    path.write_text("\n".join(lines), encoding="utf-8")
    assert run_file(path) == before


def test_mr_comment_has_no_suggestion_for_a_pipe(tmp_path):
    path = write(tmp_path, 'import os\nos.system("echo abc | tr a-z A-Z")\n')
    comment = format_mr_security_comment(shell_findings(path), tmp_path)
    assert "Manual Fix Needed" in comment
    assert "```suggestion" not in comment


def test_mcp_round_trip_on_multiline_call(tmp_path):
    path = write(tmp_path, SAME_BEHAVIOUR["run_multiline"])
    before = run_file(path)
    finding = handle_tool_call("duoguard_scan_path", {"path": str(path)})["findings"][0]
    fix = handle_tool_call("duoguard_generate_remediation", {
        "file_path": str(path), "line_number": finding["line_number"],
        "cwe": finding["cwe"], "code_snippet": finding["code_snippet"],
    })
    request = {
        "file_path": str(path), "line_number": fix["original_line"],
        "replacement_code": fix["replacement_code"],
    }

    # Without end_line only half of the call would be replaced: refused, file untouched.
    source = path.read_text(encoding="utf-8")
    assert handle_tool_call("duoguard_apply_patch", request)["success"] is False
    assert path.read_text(encoding="utf-8") == source

    assert handle_tool_call("duoguard_apply_patch", {**request, "end_line": fix["end_line"]})["success"]
    assert run_file(path) == before


def test_diff_matches_the_applied_patch(tmp_path):
    path = write(tmp_path, SAME_BEHAVIOUR["run_multiline"])
    diff = fix_first(path)["diff"]
    added = [l[1:].rstrip("\n") for l in diff.split("\n") if l.startswith("+") and not l.startswith("+++")]
    assert added and all(l in path.read_text(encoding="utf-8") for l in added)


def test_fix_from_a_snippet_without_the_file(tmp_path):
    finding = Finding(
        id="T", name="t", cwe="CWE-78", severity="CRITICAL", cvss=9.8, confidence="High",
        reachability=1.0, is_exploitable=True, file_path=str(tmp_path / "missing.py"), line_number=5,
        column_offset=0, code_snippet='if os.system("echo hi " + user_input) != 0:', description="",
    )
    fix = RemediationEngine.generate_fix(finding)
    code = "user_input = 'a  b; echo x'\n" + fix["replacement_code"] + "\n    print('bad')\n"
    ast.parse(code)
    path = write(tmp_path, code)
    assert run_file(path) == (0, "hi a  b; echo x\n", "")


def test_sample_app_shell_fixes_run(tmp_path):
    path = tmp_path / "app.py"
    source = (SAMPLE_APP / "vulnerable_app.py").read_text(encoding="utf-8")
    path.write_text(source.replace("ping -c 1 ", "echo ping -c 1 "), encoding="utf-8")
    fix_all(path)
    with path.open("a", encoding="utf-8") as f:
        f.write(f"\nhandle_user_command({NASTY!r})\nhandle_subproc_command({NASTY!r})\n")
    assert run_file(path) == (0, f"ping -c 1 {NASTY}\n{NASTY}\n", "")
