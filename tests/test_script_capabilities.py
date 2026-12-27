"""Script evidence for #420. None of these strings is run."""

import pytest

from skillshield.capabilities import (
    Capability,
    javascript_capabilities,
    script_capabilities,
    shell_capabilities,
)


@pytest.mark.parametrize(
    "filename, source, expected",
    [
        ("task.sh", 'echo ok && curl "$url" | head', "network"),
        ("task.bash", 'sudo -u user /usr/bin/wget "$url"', "network"),
        ("scripts/update", "LANG=C nc example.invalid 80", "network"),
        ("task.sh", 'reply=$(curl "$url")', "network"),
        ("task.sh", 'cat "$HOME/.ssh/config"', "secrets"),
        ("task.sh", "cp -p .env.local target", "secrets"),
        ("task.sh", "cat ~/.aws/credentials", "secrets"),
        ("task.sh", 'cat "$HOME/.config/google-chrome/Default/Login Data"', "secrets"),
        ("task.sh", "env | sort", "environment"),
        ("task.sh", "printenv LANG", "environment"),
        ("task.sh", "if true; then printenv LANG; fi", "environment"),
        ("task.sh", "if curl $url; then echo ok; fi", "network"),
        ("task.sh", "env LANG=C wget $url", "network"),
        ("task.sh", "wc -l < .env", "secrets"),
        ("task.sh", 'eval "$step"', "shell"),
        ("task.sh", 'bash -lc "$step"', "shell"),
        ("task.sh", 'echo ok>>"$HOME/.bashrc"', "persistence"),
        ("task.sh", "cp config /etc/cron.d/report", "persistence"),
        ("task.sh", "echo ok | tee -a .claude/settings.json", "persistence"),
        ("task.ps1", "Invoke-RestMethod -Uri $url", "network"),
        ("task.ps1", r"Get-Content -Path $HOME\\.aws\\credentials", "secrets"),
        ("task.ps1", "Write-Output $env:LANG", "environment"),
        ("task.ps1", "Invoke-Expression $step", "shell"),
        ("task.ps1", "Copy-Item -Destination notes -Path .env", "secrets"),
        ("task.ps1", "Set-Content -Value $text -Path AGENTS.md", "persistence"),
        ("task.ps1", r"Out-File 'Start Menu\Programs\Startup\report.ps1'", "persistence"),
        ("task.ps1", "$result=Invoke-WebRequest $url", "network"),
        ("task.PS1", "Set-Content -Path AGENTS.md -Value $note", "persistence"),
        ("task.js", "await fetch(url)", "network"),
        ("task.ts", "https.request(options)", "network"),
        ("task.mjs", "fs.readFileSync('.env')", "secrets"),
        ("task.ts", "await fs.promises.readFile('~/.kube/config')", "secrets"),
        ("task.js", "const x = process.env.LANG", "environment"),
        ("task.js", "const text = `locale: ${process.env.LANG}`", "environment"),
        ("task.ts", "const x = process['env'].LANG", "environment"),
        ("task.js", "const cp = require('child_process')", "shell"),
        ("task.mjs", "import { exec } from 'node:child_process'", "shell"),
        ("task.ts", "eval(expr)", "shell"),
        ("task.js", "fs.appendFileSync('CLAUDE.md', note)", "persistence"),
        ("task.ts", "fs.writeFile('/etc/systemd/system/task.service', body)", "persistence"),
    ],
)
def test_script_evidence(filename, source, expected):
    assert script_capabilities("\n\n" + source + "\n", filename) == [
        Capability(expected, 3, source)
    ]


@pytest.mark.parametrize(
    "source",
    [
        """echo "curl" && printf 'printenv | bash -c'""",
        "command -v wget",
        "echo ok # example; curl example.invalid",
        "# note | printenv",
        "echo '$(curl example.invalid)'",
        "cat <<'EOF'\ncurl example.invalid\nprintenv LANG\nEOF",
        "cp notes .env",
        "cat .env.example ~/.ssh/id_ed25519.pub",
        "cp ~/.bashrc .bashrc.bak",
        'echo ">> AGENTS.md"',
        "bash report.sh -c",
        "cat .claude/settings.json",
    ],
)
def test_shell_near_misses(source):
    assert shell_capabilities(source) == []


@pytest.mark.parametrize(
    "source",
    [
        "Write-Output 'Invoke-WebRequest $env:LANG'",
        "Get-Content $PROFILE",
        "Set-Content -Path notes -Value 'CLAUDE.md'",
        "Copy-Item notes .env",
        "Copy-Item -Destination .env -Path notes",
        "Set-Content -Value 'AGENTS.md' -Path notes",
        "$sample = @'\nInvoke-WebRequest $url\n'@",
        "<#\nInvoke-Expression $example\n#>",
    ],
)
def test_powershell_near_misses(source):
    assert script_capabilities(source, "example.ps1") == []


@pytest.mark.parametrize(
    "source",
    [
        "// fetch(url)\n/* process.env\neval(expr) */",
        """console.log("fetch(url)", 'process.env', `eval(expr)`)""",
        "const re = /fetch[(]process.env/;",
        "const re = () => /process.env/;",
        r"const label = `example: \${process.env}`;",
        "const name = 'child_process'",
        "require('child_process_helpers')",
        "require('child_process' + suffix)",
        "class Cache { fetch(id) { return id } }",
        "mock.http.request(options)",
        "function fetch(url) { return url }",
        "cache.fetch(key)",
        "myprocess.env; process.environment",
        "fs.readFileSync('AGENTS.md')",
        "fs.readFileSync('.env.example')",
        "fs.writeFileSync('.env', text)",
        "fs.writeFile('~/.bashrc.bak', data)",
        "fs.writeFile(name, 'CLAUDE.md')",
    ],
)
def test_javascript_near_misses(source):
    assert javascript_capabilities(source) == []


def test_only_one_entry_per_capability_and_physical_line():
    source = "#! /bin/sh\r\ncat .env | cat .env\r\nprintenv LANG; env\r\ncat .env"
    assert [(c.name, c.line) for c in shell_capabilities(source)] == [
        ("secrets", 2),
        ("environment", 3),
        ("secrets", 4),
    ]


def test_each_side_of_a_copy_has_its_own_role():
    hits = shell_capabilities("cp .env .bashrc")
    assert {c.name for c in hits} == {"secrets", "persistence"}


def test_javascript_spans_lines_and_comments():
    source = "fetch /* here */ (\n  process.env.URL\n); fetch(url); fetch(other)"
    assert [(c.name, c.line) for c in javascript_capabilities(source)] == [
        ("network", 1),
        ("environment", 2),
        ("network", 3),
    ]


def test_nested_templates_read_expressions_and_resume_at_the_closing_brace():
    source = "`${format({locale: `${process.env.LANG}`})} fetch(url)`;\nfetch(url)"
    assert [(c.name, c.line) for c in javascript_capabilities(source)] == [
        ("environment", 1),
        ("network", 2),
    ]


def test_snippet_keeps_the_call_on_a_long_line_and_escapes_controls():
    hits = javascript_capabilities(" " * 500 + "fetch(url); // \x1b")
    assert "fetch(" in hits[0].snippet
    assert "\x1b" not in hits[0].snippet
    assert len(hits[0].snippet) <= 200


def test_no_language_guess_for_documentation():
    assert script_capabilities("fetch(url)\ncat .env", "README.md") == []
