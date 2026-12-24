"""
Tests that run the suggested fixes for every category other than shell commands
in Python: SQL, paths, archives, data loading, secrets, Node.js and the rest.

Each sample is scanned, fixed, and run before and after. Harmless input has to
give the same result as before, and the attack has to stop working.
"""

import os
import shutil
import subprocess
import sys
import textwrap

import pytest

from duoguard.reachability import ReachabilityAnalyzer
from duoguard.remediation import RemediationEngine

# Put together here so that secret scanners do not report this file.
AWS_KEY = "AKIA" + "ABCDEFGHIJKLMNOP"
AWS_KEY_2 = "AKIA" + "QRSTUVWXYZ234567"
GITLAB_TOKEN = "glpat-" + "abcdefghijklmnopqrst"
LONG_TOKEN = "abcdefghijklmnop" + "qrstuvwxyz12"

needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")


def scan(path, cwe=None):
    return [f for f in ReachabilityAnalyzer(str(path.parent)).analyze_file(path) if cwe in (None, f.cwe)]


def write(tmp_path, code, name="sample.py"):
    path = tmp_path / name
    path.write_text(textwrap.dedent(code).lstrip("\n"), encoding="utf-8")
    return path


def run(path, *args, **env):
    program = {".py": sys.executable, ".js": "node"}[path.suffix]
    result = subprocess.run(
        [program, str(path), *args], cwd=path.parent, capture_output=True, text=True, timeout=20,
        env={**os.environ, **env},
    )
    return result.returncode, result.stdout, result.stderr


def fix_first(path, cwe):
    finding = scan(path, cwe)[0]
    fix = RemediationEngine.generate_fix(finding, path.read_text(encoding="utf-8"))
    assert RemediationEngine.apply_patch_to_file(
        path, fix["original_line"], fix["replacement_code"], fix["end_line"])
    return fix


def fix_all(path, cwe):
    fixes = []
    while scan(path, cwe):
        fixes.append(fix_first(path, cwe))
        assert fixes[-1]["auto_fixable"], fixes[-1]["explanation"]
        assert len(fixes) < 10
    assert fixes
    return fixes


def assert_refused(path, cwe, reason, runs=True):
    """No fix is offered, the reason is given, and applying the answer changes nothing."""
    source = path.read_text(encoding="utf-8")
    before = run(path) if runs else None
    fix = fix_first(path, cwe)
    assert fix["auto_fixable"] is False
    assert fix["gitlab_suggestion"] == ""
    assert "No automatic fix" in fix["explanation"] and "by hand" in fix["explanation"]
    assert reason in fix["explanation"]
    kept = [l for l in path.read_text(encoding="utf-8").split("\n") if "DUOGUARD:" not in l]
    assert kept == [l for l in source.split("\n") if "DUOGUARD:" not in l]
    if runs:
        assert before[0] == 0, before
        assert run(path) == before
    return fix


# --------------------------------------------------------------------------
# Loading data (CWE-502)
# --------------------------------------------------------------------------

def test_pickle_is_refused_because_old_data_would_not_load(tmp_path):
    path = write(tmp_path, """
        import pickle
        def f(payload):
            return pickle.loads(payload)
        print(f(pickle.dumps({"a": (1, 2)})))
    """)
    assert_refused(path, "CWE-502", "pickle data can only be read by pickle")


@pytest.mark.parametrize("call", [
    "yaml.load(payload, Loader=yaml.Loader)", "yaml.load(payload, yaml.UnsafeLoader)",
    "yaml.load(\n        payload,\n        Loader=yaml.Loader,\n    )",
])
def test_yaml_fix(call, tmp_path):
    pytest.importorskip("yaml")
    path = write(tmp_path, f"import sys, yaml\ndef f(payload):\n    return {call}\nprint(f(sys.argv[1]))\n")
    harmless, attack = "{a: [1, 2.5, x], d: 2024-01-02}", "!!python/object/apply:os.getcwd []"
    before = run(path, harmless)
    assert before[0] == 0 and str(tmp_path) in run(path, attack)[1]
    fix_all(path, "CWE-502")
    assert run(path, harmless) == before
    assert "ConstructorError" in run(path, attack)[2]


@pytest.mark.parametrize("call, fixed", [
    ("yaml.load(payload, Loader=yaml.FullLoader)", "yaml.safe_load(payload)"),
    ("yaml.load(payload)", "yaml.safe_load(payload)"),
])
def test_yaml_fix_text(call, fixed, tmp_path):
    path = write(tmp_path, f"import yaml\ndef f(payload):\n    return {call}\n")
    fix_all(path, "CWE-502")
    assert path.read_text(encoding="utf-8").endswith(f"    return {fixed}\n")


@pytest.mark.parametrize("code, reason", [
    ("import yaml\ndef f(payload): return yaml.load(payload, Loader=MyLoader)", "its own loader"),
    ("import yaml\nyaml.add_constructor('!x', g)\ndef f(payload): return yaml.load(payload, Loader=yaml.Loader)",
     "custom YAML tags"),
    ("from ruamel import yaml\ndef f(payload): return yaml.load(payload)", "not from PyYAML"),
])
def test_yaml_refused(code, reason, tmp_path):
    assert_refused(write(tmp_path, code + "\n"), "CWE-502", reason, runs=False)


def test_safe_yaml_loader_is_not_reported(tmp_path):
    assert scan(write(tmp_path, "import yaml\ndef f(payload): yaml.load(payload, Loader=yaml.SafeLoader)\n")) == []


# --------------------------------------------------------------------------
# Secrets (CWE-798)
# --------------------------------------------------------------------------

def test_python_secrets_get_different_variables(tmp_path):
    private_key = "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"
    path = write(tmp_path, f"""
        '''Module text.'''
        def main(region="eu"):
            api_key = "{LONG_TOKEN}"
            client_secret = "{LONG_TOKEN[::-1]}"  # note
            config = {{"id": "{AWS_KEY}", "other": '{AWS_KEY_2}', "region": region}}
            config["gitlabToken"] = "{GITLAB_TOKEN}"
            print(api_key, client_secret, config)
        main()
    """)
    with path.open("a", encoding="utf-8") as f:
        f.write(f'KEY = """{private_key}"""\nprint(KEY)\n')
    before = run(path)
    fixes = fix_all(path, "CWE-798")
    source = path.read_text(encoding="utf-8")
    secrets = (LONG_TOKEN, LONG_TOKEN[::-1], AWS_KEY, AWS_KEY_2, GITLAB_TOKEN, "BEGIN")
    assert not any(s in source for s in secrets)
    assert all("git history" in f["explanation"] for f in fixes)
    env = {
        "API_KEY": LONG_TOKEN, "CLIENT_SECRET": LONG_TOKEN[::-1], "AWS_ACCESS_KEY_ID": AWS_KEY,
        "AWS_ACCESS_KEY_ID_2": AWS_KEY_2, "GITLAB_TOKEN": GITLAB_TOKEN, "PRIVATE_KEY": private_key,
    }
    assert run(path, **env) == before


@pytest.mark.parametrize("code, reason", [
    (f'url = "https://x:{GITLAB_TOKEN}@localhost/"', "complete text"),
    (f'token = None\nif token == "{AWS_KEY}": print("in")', "compared"),
    ('text = ""\nif "-----BEGIN PRIVATE KEY-----" in text: print(1)', "complete text"),
    (f'text = """\n{AWS_KEY}\n"""\nprint(text)', "complete text"),
])
def test_python_secret_refused(code, reason, tmp_path):
    assert_refused(write(tmp_path, code + "\n"), "CWE-798", reason)


@needs_node
@pytest.mark.parametrize("code", [
    'const awsKey = "KEY";\nconsole.log(awsKey, process.argv.length);',
    "module.exports = {\n  awsKey: 'KEY',\n};\nconsole.log(module.exports);",
    "let a;\na = `KEY`\nconsole.log(a, process.argv.length);",
])
def test_javascript_secret(code, tmp_path):
    path = write(tmp_path, code.replace("KEY", AWS_KEY) + "\n", "sample.js")
    before = run(path)
    assert before[0] == 0 and AWS_KEY in before[1]
    fix_all(path, "CWE-798")
    assert run(path, AWS_KEY=AWS_KEY, AWS_ACCESS_KEY_ID=AWS_KEY) == before


def test_secret_in_browser_code_is_refused(tmp_path):
    path = write(tmp_path, f'const awsKey = "{AWS_KEY}";\ndocument.title = awsKey;\n', "sample.js")
    assert_refused(path, "CWE-798", "browser", runs=False)


@pytest.mark.parametrize("name, code", [
    ("a.json", '{"key": "SECRET"}'), ("a.yaml", "key: |\n  SECRET"), ("a.env", "KEY=SECRET"),
    ("a.go", 'var k = "glpat-SECRET"'), ("a.js", "const t = `\nSECRET\n`;"),
])
def test_other_files_stay_as_they_are(name, code, tmp_path):
    path = write(tmp_path, code.replace("SECRET", AWS_KEY) + "\n", name)
    source = path.read_text(encoding="utf-8")
    fix = fix_first(path, "CWE-798")
    assert fix["auto_fixable"] is False and fix["gitlab_suggestion"] == ""
    assert path.read_text(encoding="utf-8") == source


# --------------------------------------------------------------------------
# Node.js exec (CWE-78)
# --------------------------------------------------------------------------

CALLBACK = "(error, stdout) => console.log(error ? error.message : stdout)"
NODE = {
    "exec_required_by_name":
        "const { exec } = require('child_process');\nexec(`echo hi ${name}`, " + CALLBACK + ");",
    "exec_module":
        "const cp = require('node:child_process');\n"
        "cp.exec(`echo hi ${name}`, { timeout: 5000 }, " + CALLBACK + ");",
    "execfile_already_there":
        "const { exec, execFile } = require('child_process');\nexec(`echo hi ${name}`, " + CALLBACK + ");",
    "exec_sync":
        "const cp = require('child_process');\nconsole.log(cp.execSync(`echo hi ${name}`).toString());",
    "exec_sync_in_function":
        "const { execSync } = require('child_process');\nfunction f(x) {\n  // it's a comment with ` and '\n"
        "  const re = /[`'/]/;\n  return execSync(`echo hi ${x}`,\n    { encoding: 'utf8' });\n}\n"
        "console.log(f(name));",
}
NODE["exec_sync_words"] = (
    "const { execSync } = require('child_process');\n"
    "console.log(execSync(`printf '[%s]' 'a  b' \"${name}\" --n=${1 + 1} ${{a: 3}.a}`, { encoding: 'utf8' }));")
# Needs no spaces or quotes of its own, so that it works in and out of double quotes.
NODE_ATTACK = "bob$(echo INJECTED)`echo TICK`"


@needs_node
@pytest.mark.parametrize("name", NODE)
def test_node_fix(name, tmp_path):
    path = write(tmp_path, f"const name = process.argv[2];\n{NODE[name]}\n", "sample.js")
    before = run(path, "bob")
    assert before[0] == 0 and "bob" in before[1], before
    assert "bobINJECTEDTICK" in run(path, NODE_ATTACK)[1]
    fix_all(path, "CWE-78")
    assert run(path, "bob") == before
    for attack in (NODE_ATTACK, "bob; echo INJECTED | cat && echo 'AND' \\ \""):
        code, out, err = run(path, attack)
        assert (code, err) == (0, "") and attack in out


@needs_node
def test_node_module_syntax(tmp_path):
    (tmp_path / "package.json").write_text('{"type": "module"}')
    code = "import NAMES from 'child_process';\nconst name = 'bob';\nconsole.log(CALL(`echo hi ${name}`).toString());\n"
    for names, call in (("* as cp", "cp.execSync"), ("{ execSync, execFileSync }", "execSync")):
        path = write(tmp_path, code.replace("NAMES", names).replace("CALL", call), "sample.js")
        before = run(path)
        fix_all(path, "CWE-78")
        assert run(path) == before == (0, "hi bob\n\n", "")

    # The import is on another line, so the answer is the finished call and what to import.
    path = write(tmp_path, code.replace("NAMES", "{ execSync }").replace("CALL", "execSync"), "sample.js")
    fix = assert_refused(path, "CWE-78", "does not import")
    advised = fix["explanation"].partition("use: ")[2].rstrip(".")
    source = path.read_text(encoding="utf-8").replace("{ execSync }", "{ execFileSync }")
    path.write_text(source.replace("execSync(`echo hi ${name}`)", advised), encoding="utf-8")
    assert run(path) == (0, "hi bob\n\n", "")


NODE_REFUSED = {
    "pipe": ("console.log(cp.execSync(`echo ${name} | tr a-z A-Z`).toString());", "a pipe"),
    "redirect": ("cp.execSync(`echo ${name} > out.txt`);", "redirect"),
    "variable": ("console.log(cp.execSync(`echo ${name} $HOME`).toString());", "shell variable"),
    "program": ("console.log(cp.execSync(`${name} hi`).toString());", "which program runs"),
    "nested_shell": ("console.log(cp.execSync(`sh -c 'echo ${name}'`).toString());", "as code"),
    "joined": ("console.log(cp.execSync(`echo ${[name, 'b'].join(' ')}`).toString());", "more than one argument"),
    "options_in_variable": (
        "const o = '-n a'; console.log(cp.execSync(`echo ${o} ${name}`).toString());", "more than one argument"),
    "shell_option": (
        "console.log(cp.execSync(`echo ${name}`, { shell: '/bin/sh' }).toString());", "may choose a shell"),
    "unknown_options": (
        "const opts = {}; console.log(cp.execSync(`echo ${name}`, opts).toString());", "may choose a shell"),
    "more_text": ("console.log(cp.execSync(`echo ${name}` + ' x').toString());", "not written in this call"),
    "regex": ("console.log(/e(c)ho/.exec(`echo ${name}`)[1]);", "not exactly one exec()"),
    "own_function": (
        "const db = { exec: (x) => x }; console.log(db.exec(`echo ${name}`));", "not certainly the child_process"),
    "parameter": ("const g = (exec) => exec(`echo ${name}`); console.log(g(String));", "not certainly the one"),
}


@needs_node
@pytest.mark.parametrize("name", NODE_REFUSED)
def test_node_refused(name, tmp_path):
    line, reason = NODE_REFUSED[name]
    path = write(tmp_path, f"const cp = require('child_process');\nconst name = 'echo';\n{line}\n", "sample.js")
    assert_refused(path, "CWE-78", reason)


# --------------------------------------------------------------------------
# Categories without a rewrite, and the outputs that use the fixes
# --------------------------------------------------------------------------

@pytest.mark.parametrize("name, code, cwe, reason", [
    ("a.py", "def f(user_expr):\n    return eval(user_expr)\nprint(f('1+1'))", "CWE-94", "evaluated code"),
    ("a.py", "def f(target_url):\n    return requests.get(target_url)\nprint(1)", "CWE-918", "which hosts"),
    ("a.js", "const x = eval('1+1');\nconsole.log(x);", "CWE-94", "evaluated code"),
    ("a.js", "const f = (fetch, target_url) => fetch(target_url);\nconsole.log(1);", "CWE-918", "which hosts"),
    ("a.js", "const params = {n: 'a.js'};\nconsole.log(typeof require('fs').readFileSync('./' + params.n));",
     "CWE-22", "which folder"),
    ("a.js", "const db = {query: String}, t = 'x';\nconsole.log(db.query('SELECT 1 ' + t + ' FROM t'));",
     "CWE-89", "database library"),
])
def test_categories_without_a_rewrite_keep_the_code(name, code, cwe, reason, tmp_path):
    if name.endswith(".js") and not shutil.which("node"):
        pytest.skip("node is not installed")
    assert_refused(write(tmp_path, code + "\n", name), cwe, reason)
