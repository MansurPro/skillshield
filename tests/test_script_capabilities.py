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
        "const re = /[[]process.env/;",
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


@pytest.mark.parametrize(
    "target", ["-t out", "-tout", "--target-directory out", "--target-directory=out"]
)
def test_explicit_copy_destination_leaves_the_last_source_in_place(target):
    source = f"cp {target} notes .env"
    assert shell_capabilities(source) == [Capability("secrets", 1, source)]


def test_copy_target_is_not_read_and_options_end_at_double_dash():
    assert shell_capabilities("cp -t .env notes") == []
    assert shell_capabilities("cp -- -t .env") == []
    source = "cp --target-directory=.claude/hooks report"
    assert shell_capabilities(source) == [Capability("persistence", 1, source)]


@pytest.mark.parametrize("separator", [";", "|", "&&"])
def test_each_stage_in_a_substitution_is_read_once(separator):
    source = f'echo "$(printf ok {separator} printenv LANG)"'
    assert shell_capabilities(source) == [Capability("environment", 1, source)]
    assert shell_capabilities("echo '$(printf ok; printenv LANG)'") == []
    assert shell_capabilities('echo "$(echo $(printenv LANG))"') == []
    assert shell_capabilities(f'echo "$(echo $(echo ok {separator} printenv LANG))"') == []
    assert shell_capabilities(f'echo "$(echo `echo ok {separator} printenv LANG`)"') == []


@pytest.mark.parametrize(
    "filename, source, marker",
    [
        ("example.sh", " " * 200 + "curl $url", "curl"),
        ("example.ps1", " " * 200 + "Invoke-WebRequest $url", "Invoke-WebRequest"),
        ("example.ps1", " " * 200 + r"C:\tools\curl.exe $url", "curl.exe"),
        ("example.sh", "LANG=" + "x" * 210 + " printenv LANG", "printenv"),
        ("example.ps1", "Write-Output " + "x" * 210 + " $env:LANG", "$env:LANG"),
        ("example.sh", "echo " + "x" * 210 + " >> AGENTS.md", "AGENTS.md"),
    ],
)
def test_long_stages_keep_the_matching_operation(filename, source, marker):
    (hit,) = script_capabilities(source, filename)
    assert marker in hit.snippet
    assert len(hit.snippet) <= 200


@pytest.mark.parametrize(
    "filename, opener, body, closer",
    [
        ("example.sh", "cat <<END", "$(echo ok | printenv LANG)", "END"),
        ("example.sh", "cat <<END >notes", "`printenv LANG`", "END"),
        ("example.sh", "cat <<-END", "\t'$(printenv LANG)'", "\tEND"),
        ("example.ps1", '$msg = @"', "$(Write-Output $env:LANG)", '"@'),
    ],
)
def test_expandable_bodies_read_only_substitutions(filename, opener, body, closer):
    source = "\n".join([opener, "curl $url", body, closer])
    assert script_capabilities(source, filename) == [Capability("environment", 3, body.strip())]


@pytest.mark.parametrize(
    "filename, source",
    [
        ("example.sh", "cat <<'END' >out.txt\ncurl $url\n$(printenv LANG)\nEND"),
        ("example.sh", 'cat <<"END">out.txt\nprintenv LANG\nEND'),
        ("example.sh", "cat <<END\n\\$(printenv LANG)\nEND"),
        ("example.sh", "cat <<END\n$((env))\nEND"),
        ("example.sh", "(cat <<'END' >out\nprintenv LANG\nEND\n)"),
        ("example.sh", "cat <<END\n$(echo $(echo ok; printenv LANG))\nEND"),
        ("example.ps1", '$msg = @"\n$(Write-Host x <# ; Invoke-WebRequest $url #>)\n"@'),
        ("example.ps1", "$msg = @'\n$(Invoke-WebRequest $url)\n'@"),
        ("example.ps1", '$msg = @"\n`$(Invoke-WebRequest $url)\n"@'),
    ],
)
def test_literal_bodies_and_escaped_substitutions(filename, source):
    assert script_capabilities(source, filename) == []


@pytest.mark.parametrize("first", ["echo $((a<<b))", "echo '<<END' >out", "cat <<<word"])
def test_only_a_heredoc_operand_can_hide_the_next_command(first):
    assert shell_capabilities(first + "\nprintenv LANG") == [
        Capability("environment", 2, "printenv LANG")
    ]


def test_powershell_block_comments_before_and_after_code():
    assert shell_capabilities("Write-Host ok <# ; curl $url #>", powershell=True) == []
    source = "Write-Host ok <# ; curl $url\n  Invoke-Expression $step\n#> Invoke-WebRequest $url"
    hits = shell_capabilities(source, powershell=True)
    assert [(hit.name, hit.line) for hit in hits] == [("network", 3)]
    assert "Invoke-WebRequest" in hits[0].snippet


@pytest.mark.parametrize("marker", ["'<#'", '"<#"', '"#>"'])
def test_powershell_comment_markers_inside_quotes_are_text(marker):
    source = f"Write-Host {marker}; Invoke-WebRequest $url"
    assert shell_capabilities(source, powershell=True) == [Capability("network", 1, source)]


def test_fetch_method_parameters_and_real_calls():
    assert javascript_capabilities("class C { fetch(url, init) { return url } }") == []
    source = "const c = { fetch(url,\n opts = wrap(')', process.env.LANG)) /* note */ {\n return fetch(url, opts)\n} }"
    assert [(c.name, c.line) for c in javascript_capabilities(source)] == [
        ("environment", 2),
        ("network", 3),
    ]
    source = "fetch(\n process.env.URL,\n fetch(other)); fetch(extra)"
    assert [(c.name, c.line) for c in javascript_capabilities(source)] == [
        ("network", 1),
        ("environment", 2),
        ("network", 3),
    ]


def test_fetch_call_before_a_separate_block():
    source = "const response = await fetch(url, options)\n{ const key = 1 }"
    assert javascript_capabilities(source) == [Capability("network", 1, source.splitlines()[0])]


@pytest.mark.parametrize("filename", ["example.sh", "example.ps1"])
@pytest.mark.parametrize("ending", ["\n", "\r\n", "\r"])
def test_source_lines_preserve_embedded_controls(filename, ending):
    first = "echo 'a\vb\fc\x85d\u2028e'"
    assert script_capabilities(first + ending + "curl $url", filename) == [
        Capability("network", 2, "curl $url")
    ]


def test_control_inside_a_quoted_word_does_not_start_a_command():
    assert shell_capabilities("echo 'note\vcurl example.invalid'") == []
    hits = shell_capabilities("echo 'x\fy'; printenv LANG")
    assert hits == [Capability("environment", 1, r"echo 'x\x0cy'; printenv LANG")]


@pytest.mark.parametrize("join", [" ", " | cat ", "; cat "])
def test_pending_documents_keep_their_own_expansion_flags(join):
    source = (
        "cat <<'ONE'" + join + "<<-TWO\n"
        "$(printenv LANG)\nONE\n"
        "curl $url\n$(printenv LANG)\n\tTWO\n"
        "curl $url"
    )
    assert shell_capabilities(source) == [
        Capability("environment", 5, "$(printenv LANG)"),
        Capability("network", 7, "curl $url"),
    ]


def test_second_literal_document_is_not_code():
    source = "cat <<'A' <<'B'\nfirst\nA\ncurl $url\nB\nprintenv LANG"
    assert shell_capabilities(source) == [Capability("environment", 6, "printenv LANG")]


@pytest.mark.parametrize("quote", ["'", '"'])
@pytest.mark.parametrize("tail", ["", "\n#>"])
def test_powershell_multiline_string_cannot_start_a_block_comment(quote, tail):
    source = f"Write-Host {quote}first\n<# text{quote}\nInvoke-WebRequest $url{tail}"
    assert script_capabilities(source, "example.ps1") == [
        Capability("network", 3, "Invoke-WebRequest $url")
    ]


def test_powershell_comment_after_a_here_string_still_starts():
    source = '$s = @"\n<# text\n"@\n<# comment\nInvoke-WebRequest $url\n#>\nWrite-Host $env:LANG'
    assert shell_capabilities(source, powershell=True) == [
        Capability("environment", 7, "Write-Host $env:LANG")
    ]


@pytest.mark.parametrize(
    "start", ["{", "function run() {", "const run = () => {", "if (ready) {", "label: {"]
)
def test_fetch_at_the_start_of_a_statement_block(start):
    source = start + "\n  fetch(url, opts)\n  { const key = 1 }\n}"
    assert javascript_capabilities(source) == [Capability("network", 2, "fetch(url, opts)")]


@pytest.mark.parametrize("annotation", ["", ": Promise<Response>", ": {a: number}"])
@pytest.mark.parametrize(
    "owner", ["class C", "class C<T extends { id: string }>", "const client ="]
)
def test_typed_method_keeps_real_calls_inside_its_body(owner, annotation):
    source = f"{owner} {{ async fetch(req: Request){annotation}\n{{\nreturn fetch(req)\n}} }}"
    assert script_capabilities(source, "example.ts") == [
        Capability("network", 3, "return fetch(req)")
    ]


@pytest.mark.parametrize(
    "prefix",
    ["if (ok) /`/", "while (ok) /process.env/", "if (ready(x)) /* note */ /[`]/", "if (ok) /[/`]/"],
)
def test_regex_after_a_condition_is_not_a_template_or_code(prefix):
    source = prefix + ".test(text);\nfetch(url)"
    assert javascript_capabilities(source) == [Capability("network", 2, "fetch(url)")]


@pytest.mark.parametrize("expression", ["count()", "object.if(ok)", "(count + 1)"])
def test_division_after_an_expression_still_reads_its_operand(expression):
    source = expression + " / process.env.COUNT / 2"
    assert javascript_capabilities(source) == [Capability("environment", 1, source)]


def test_switch_block_and_nested_object_use_different_colon_contexts():
    source = "switch (n) { case 0: { fetch(url)\n{ const k = 1 } } }\nconst mock = { api: { fetch(url) {} } }"
    assert javascript_capabilities(source) == [Capability("network", 1, source.splitlines()[0])]


@pytest.mark.parametrize(
    "source, expected",
    [
        ("Get-Content -Path:.env", ["secrets"]),
        (r'Get-Content -lItErAlPaTh:"C:\notes\.env"', ["secrets"]),
        ("Set-Content -Path:AGENTS.md -Value:note", ["persistence"]),
        ("Set-Content -Value hi -Path: AGENTS.md", ["persistence"]),
        ("Add-Content -Value:AGENTS.md -Path notes", []),
        ("Out-File -FilePath:'AGENTS.md'", ["persistence"]),
        (r"Copy-Item .env -Destination:$HOME\.bashrc", ["persistence", "secrets"]),
        ("Copy-Item -Destination:.env -Path:notes", []),
        ("Copy-Item -Path:.env -Destination out", ["secrets"]),
        ("Get-Content -Raw .env", ["secrets"]),
    ],
)
def test_powershell_named_operands(source, expected):
    assert script_capabilities(source, "example.ps1") == [
        Capability(name, 1, source) for name in expected
    ]


@pytest.mark.parametrize(
    "filename, redirect, expected",
    [
        ("example.sh", '> AGE"NTS".md', "persistence"),
        ("example.sh", "<.e'n'v", "secrets"),
        ("example.ps1", r'>> C:\notes\AGE"NTS".md', "persistence"),
    ],
)
def test_long_redirect_keeps_original_quoting(filename, redirect, expected):
    source = "echo " + "x" * 210 + " " + redirect
    (hit,) = script_capabilities(source, filename)
    assert (hit.name, hit.line) == (expected, 1)
    assert redirect in hit.snippet
    assert len(hit.snippet) <= 200


@pytest.mark.parametrize("literal", ["/[a[`]/", r"/[a[/\]`]/", "/[a[[[process.env]/"])
def test_regex_classes_can_contain_open_brackets(literal):
    source = f"const pattern = {literal};\nfetch(url)"
    assert javascript_capabilities(source) == [Capability("network", 2, "fetch(url)")]


def test_incomplete_regex_does_not_disable_later_lines():
    source = "if (ok) /[text\nif (ready) /`/.test(s)\nfetch(url)"
    assert javascript_capabilities(source) == [Capability("network", 3, "fetch(url)")]


@pytest.mark.parametrize("keyword", ["if", "while", "for", "with"])
def test_private_member_is_not_a_condition(keyword):
    source = (
        f"class C {{ #{keyword}() {{ return 4 }} run() {{\n"
        f"if (this.#{keyword}()) /process.env/.test(s)\n"
        f"return this.#{keyword}() / process.env.COUNT / 2\n}} }}"
    )
    assert javascript_capabilities(source) == [Capability("environment", 3, source.splitlines()[2])]


@pytest.mark.parametrize(
    "first", ["{}", "{ id: 1 }", "make({ id: 1 })", "inner ? a : b", "{ fetch() {} }"]
)
def test_object_method_in_a_conditional_keeps_calls_in_its_body(first):
    source = f"const client = ready ? {first} : {{ fetch(url) {{\nreturn fetch(url)\n}} }}"
    assert javascript_capabilities(source) == [Capability("network", 2, "return fetch(url)")]


@pytest.mark.parametrize("expression", ["a ?? b", "a ? b : c", "a?.b"])
def test_conditional_and_nullish_operators_do_not_consume_case_colons(expression):
    source = f"switch (x) {{ case {expression}: {{ fetch(url)\n{{}} }} }}"
    assert javascript_capabilities(source) == [Capability("network", 1, source.splitlines()[0])]


def test_regex_failure_still_reads_the_remaining_tokens():
    source = "const incomplete = /[note; fetch(url)"
    assert javascript_capabilities(source) == [Capability("network", 1, source)]


@pytest.mark.parametrize("word", ["pri''ntenv", '"pri"ntenv', r"pri\ntenv"])
def test_shell_hint_leaves_command_position_and_evidence_to_the_splitter(word):
    source = f"{word} LANG"
    assert shell_capabilities(source) == [Capability("environment", 1, source)]
    assert shell_capabilities(f"echo {word} LANG") == []
    assert shell_capabilities(f"# {word} LANG") == []
    assert shell_capabilities(f"echo $(echo $({word} LANG))") == []


def test_escaped_command_on_a_long_line_keeps_its_original_spelling():
    prefix = "LABEL=" + r"a\b" * 100 + " "
    command = r"pri\ntenv LANG"
    (hit,) = shell_capabilities(prefix + command)
    assert (hit.name, hit.line) == ("environment", 1)
    assert command in hit.snippet
    assert len(hit.snippet) <= 200


@pytest.mark.parametrize(
    "left", ["obj.return", "obj?.return", "obj.return!", "obj.typeof", "count!"]
)
def test_division_after_a_member_or_non_null_assertion_preserves_its_operand(left):
    source = left + " / process.env.COUNT / 2"
    assert script_capabilities(source, "example.ts") == [Capability("environment", 1, source)]


def test_private_member_does_not_spend_the_regex_attempt_for_a_later_literal():
    source = (
        "class C { #return = 4; run() {\n"
        "return this.#return / [(/`/.test(text)),\n"
        "fetch(url)].length;\n} }"
    )
    assert javascript_capabilities(source) == [Capability("network", 3, "fetch(url)].length;")]


@pytest.mark.parametrize("prefix", ["!", "!!", "active && !", "~", "typeof ", "void "])
def test_regex_quantifier_after_a_unary_operator_cannot_consume_a_label(prefix):
    source = f"const ok = {prefix}/x?/.test(text);\nlabel: {{ fetch(url)\n{{}} }}"
    assert javascript_capabilities(source) == [Capability("network", 2, "label: { fetch(url)")]


def test_regex_and_conditional_expression_keep_separate_question_marks():
    source = (
        "const client = ok ? !/x?/.test(text) : { fetch() {} };\n"
        "label: { fetch(url)\n{} }\n"
        "function check() { return /process.env/.test(text) }"
    )
    assert javascript_capabilities(source) == [Capability("network", 2, "label: { fetch(url)")]


def test_member_division_before_a_regex_on_the_same_line():
    source = "const n = obj.return / [(/`/.test(s)),\nfetch(url)].length"
    assert javascript_capabilities(source) == [Capability("network", 2, "fetch(url)].length")]
