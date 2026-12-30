"""Lock and verify the servers in MCP client configs."""

import copy
import json
import sys

import pytest

from skillshield.cli import main

CONFIG = {
    "mcpServers": {
        "mail": {
            "command": "npx",
            "args": ["-y", "example-mail@1.0.15", "--api-key", "sk-test-000000"],
            "env": {"MAIL_TOKEN": "sk-test-111111"},
        },
        "docs": {
            "url": "https://user:sk-test-222222@mcp.example.com/s/sk-test-333333?key=sk-test-444444",
            "headers": {"Authorization": "Bearer sk-test-555555"},
        },
    }
}


@pytest.fixture
def cli(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)

    def run(*args, expected=0):
        monkeypatch.setattr(sys, "argv", ["skillshield", *map(str, args)])
        with pytest.raises(SystemExit) as exit_info:
            main()
        out = capsys.readouterr().out
        assert exit_info.value.code == expected, out
        return out

    return run


@pytest.fixture
def locked(cli, tmp_path):
    """Lock CONFIG, then verify it again after a change to its servers."""
    target = tmp_path / ".mcp.json"
    target.write_text(json.dumps(CONFIG))
    assert "Locked 2 MCP server(s) in mcp.lock" in cli("lock", target, "-o", "mcp.lock")

    def verify(change, *args, expected=1):
        config = copy.deepcopy(CONFIG)
        change(config["mcpServers"])
        target.write_text(json.dumps(config))
        return cli("verify", target, "--lock", "mcp.lock", *args, expected=expected)

    return verify


@pytest.mark.parametrize(
    "path, key",
    [
        (".mcp.json", "mcpServers"),
        (".cursor/mcp.json", "mcpServers"),
        (".vscode/mcp.json", "servers"),
        ("claude_desktop_config.json", "mcpServers"),
    ],
)
def test_unchanged_config_verifies_in_every_client(cli, tmp_path, path, key):
    target = tmp_path / path
    target.parent.mkdir(exist_ok=True)
    servers = CONFIG["mcpServers"]
    target.write_text(json.dumps({key: servers}))
    cli("lock", target, "-o", "mcp.lock")
    target.write_text(
        "\ufeff" + json.dumps({key: dict(reversed(servers.items()))}, indent=2), "utf-8"
    )
    assert "No changes since mcp.lock" in cli("verify", target, "--lock", "mcp.lock")


def test_changed_command_is_high(locked):
    out = locked(lambda servers: servers["mail"].update(command="./mail.sh"))
    assert "HIGH  changed server mail (command)" in out
    assert "Changed since mcp.lock: 1 MCP server(s)" in out


def test_bumped_package_version_is_shown(locked):
    out = locked(lambda servers: servers["mail"]["args"].__setitem__(1, "example-mail@1.0.16"))
    assert "HIGH  changed server mail (arguments)" in out
    assert "package  example-mail 1.0.15 -> example-mail 1.0.16" in out


def test_new_server_is_high_and_removed_server_is_medium(locked):
    assert "HIGH  added server extra" in locked(lambda s: s.update(extra={"command": "node"}))
    assert "MEDIUM  removed server docs" in locked(lambda s: s.pop("docs"))


@pytest.mark.parametrize(
    "url",
    [
        "https://sk-test-000000.example.com/",
        "https://sk-test-000000@example.com/",
        "https://example.com/sk-test-000000",
        "https://example.com/?key=sk-test-000000#sk-test-000000",
        "sk-test-000000",
    ],
)
@pytest.mark.parametrize("form", ["text", "json"])
def test_changed_url_is_high_and_no_part_of_it_is_shown(cli, locked, tmp_path, url, form):
    out = locked(lambda s: s["docs"].update(url=url), "--format", form)
    assert "HIGH" in out and "docs" in out and "sk-test" not in out
    cli("lock", ".mcp.json", "-o", "new.lock")
    assert "sk-test" not in (tmp_path / "new.lock").read_text()


def test_new_env_name_and_other_setting_are_medium(locked):
    out = locked(lambda s: s["mail"]["env"].update(NODE_OPTIONS="--require ./x.js"))
    assert "MEDIUM  changed server mail (environment variables)" in out
    assert "env added  NODE_OPTIONS" in out
    out = locked(lambda s: s["mail"].update(autoApprove=["send"]))
    assert "MEDIUM  changed server mail (settings)" in out


def test_rotated_secret_values_are_not_a_change(locked):
    def rotate(servers):
        servers["mail"]["env"]["MAIL_TOKEN"] = "sk-test-999999"
        servers["docs"]["headers"]["Authorization"] = "Bearer sk-test-999999"

    assert "No changes" in locked(rotate, expected=0)


@pytest.mark.parametrize("form", ["text", "json"])
def test_secrets_are_in_neither_the_lock_nor_the_report(locked, tmp_path, form):
    def change(servers):
        servers["mail"]["args"][3] = "sk-test-666666"
        servers["docs"]["url"] = "https://mcp.example.com/s/sk-test-777777"

    out = locked(change, "--format", form)
    assert "mail" in out and "docs" in out
    assert "sk-test" not in out
    lock = (tmp_path / "mcp.lock").read_text()
    assert "sk-test" not in lock
    assert "MAIL_TOKEN" in lock and "Authorization" in lock


def test_json_report_lists_each_change(locked):
    out = locked(
        lambda s: s["mail"]["args"].__setitem__(1, "example-mail@1.0.16"), "--format", "json"
    )
    assert json.loads(out) == {
        "changed": True,
        "servers": {
            "mail": {
                "change": "changed",
                "severity": "HIGH",
                "parts": ["args"],
                "packages": {
                    "locked": ["example-mail 1.0.15"],
                    "current": ["example-mail 1.0.16"],
                },
            }
        },
    }


@pytest.mark.parametrize(
    "command, args, packages",
    [
        ("npx", ["-y", "@example/files@2.1.0", "/tmp"], ["@example/files 2.1.0"]),
        ("npx.cmd", ["example-files"], ["example-files (no version)"]),
        ("uvx", ["--from", "example-git==0.6.2", "example-git"], ["example-git 0.6.2"]),
        ("npx -y example-mail@1.0.15", [], ["example-mail 1.0.15"]),
        ("npx", ["-y", "git+https://sk-test-000000@example.com/a.git"], []),
        ("node", ["example-files@1.0.0"], []),
    ],
)
def test_packages_a_runner_downloads(cli, tmp_path, command, args, packages):
    target = tmp_path / "mcp.json"
    target.write_text(json.dumps({"mcpServers": {"a": {"command": command, "args": args}}}))
    cli("lock", target, "-o", "mcp.lock")
    lock = json.loads((tmp_path / "mcp.lock").read_text())
    assert lock["servers"]["a"]["packages"] == packages


@pytest.mark.parametrize(
    "command, args",
    [
        ("npx", ["--api-key", "sk-test-000000", "example-mail"]),
        ("pnpm", ["dlx", "-y", "--api-key", "sk-test-000000", "example-mail"]),
        ("uvx", ["--token", "sk-test-000000", "example-mail"]),
        ("npx", ["--registry", "--api-key", "sk-test-000000", "example-mail"]),
        ("npx", ["--api-key", "-y", "sk-test-000000", "example-mail"]),
        ("npx", ["--api-key", "-p", "sk-test-000000", "example-mail"]),
        ("npx", ["--api-key", "--registry", "x", "sk-test-000000", "example-mail"]),
        ("npx", ["--api-key=", "sk-test-000000", "example-mail"]),
        ("npx", ["-p", "--api-key", "-p", "sk-test-000000", "example-mail"]),
        ("npx --api-key sk-test-000000 example-mail", []),
        ("npx --api-key=one\\ sk-test-000000 example-mail", []),
        ('npx --api-key="one sk-test-000000" example-mail', []),
    ],
)
def test_option_value_is_never_shown_as_a_package(cli, tmp_path, command, args):
    target = tmp_path / "mcp.json"
    target.write_text(json.dumps({"mcpServers": {"a": {"command": command, "args": args}}}))
    cli("lock", target, "-o", "mcp.lock")
    lock = (tmp_path / "mcp.lock").read_text()
    assert json.loads(lock)["servers"]["a"]["packages"] == []
    assert "sk-test" not in lock


@pytest.mark.parametrize(
    "text, message",
    [
        ('{"mcpServers": {"a": {}, "a": {}}}', "a key is repeated"),
        ('{"mcpServers": {"a": "npx"}}', "invalid entry for server 'a'"),
        ('{"mcpServers": {"a": {"env": ["X"]}}}', "invalid env for 'a'"),
        ('{"mcpServers": {"a": {}}, "servers": {"a": {}}}', "repeated server name: 'a'"),
        ('{\n  // note\n  "servers": {}\n}', "invalid JSON: line 2"),
    ],
)
def test_config_that_cannot_be_trusted_is_refused(cli, tmp_path, text, message):
    target = tmp_path / "mcp.json"
    target.write_text(text)
    assert message in cli("lock", target, "-o", "mcp.lock", expected=2)
    assert not (tmp_path / "mcp.lock").exists()


def test_config_that_also_holds_a_tool_listing_locks_its_servers(cli, tmp_path):
    tools = [{"name": "add", "description": "Adds.", "inputSchema": {"type": "object"}}]
    target = tmp_path / "mcp.json"
    target.write_text(json.dumps({**CONFIG, "tools": tools}))
    assert "Locked 2 MCP server(s)" in cli("lock", target, "-o", "mcp.lock")
    changed = copy.deepcopy(CONFIG)
    changed["mcpServers"]["mail"]["command"] = "./mail.sh"
    target.write_text(json.dumps({**changed, "tools": tools}))
    out = cli("verify", target, "--lock", "mcp.lock", expected=1)
    assert "HIGH  changed server mail (command)" in out


@pytest.mark.parametrize(
    "servers, message",
    [
        ('"mcpServers": {"a": {"command": "node"}}, "mcpServers": null', "a key is repeated"),
        ('"mcpServers": null', "invalid mcpServers"),
        ('"mcpServers": [{"command": "node"}]', "invalid mcpServers"),
        ('"mcpServers": {"a": {"command": "node"}}, "servers": []', "invalid servers"),
    ],
)
def test_unreadable_servers_are_not_hidden_by_a_tool_listing(cli, tmp_path, servers, message):
    target = tmp_path / "mcp.json"
    target.write_text("{" + servers + ', "tools": [{"name": "add", "inputSchema": {}}]}')
    assert message in cli("lock", target, "-o", "mcp.lock", expected=2)
    assert not (tmp_path / "mcp.lock").exists()


def test_broken_config_with_a_tool_listing_is_reported_as_a_config(cli, tmp_path):
    target = tmp_path / "mcp.json"
    target.write_text('{"mcpServers": {"a": {"command": "node"}}, // note\n"tools": []}')
    out = cli("lock", target, "-o", "mcp.lock", expected=2)
    assert "invalid JSON: line 1" in out
    assert "tool listing" not in out


def test_broken_tool_listing_is_still_reported_as_one(cli, tmp_path):
    target = tmp_path / "tools.json"
    target.write_text('{"tools": [{"name": "add", "inputSchema": {}},]')
    assert "could not read tool listing" in cli("lock", target, "-o", "mcp.lock", expected=2)


def test_escaped_key_is_the_same_config(cli, locked, tmp_path):
    target = tmp_path / ".mcp.json"
    target.write_text(json.dumps(CONFIG).replace("mcpServers", "mcp\\u0053ervers"))
    assert "No changes" in cli("verify", target, "--lock", "mcp.lock")


def test_tool_listing_with_a_repeated_key_is_still_a_tool_listing(cli, tmp_path):
    target = tmp_path / "tools.json"
    target.write_text('{"tools": [{"name": "add", "name": "add", "inputSchema": {}}]}')
    assert "MCP server" not in cli("lock", target, "-o", "tools.lock")


def test_edited_lock_is_refused(locked, tmp_path):
    lock = tmp_path / "mcp.lock"
    data = json.loads(lock.read_text())
    data["servers"]["mail"]["packages"] = ["example-mail 1.0.16"]
    lock.write_text(json.dumps(data))
    assert "not a skillshield server lock file" in locked(lambda s: None, expected=2)


def test_rescan_and_other_files_are_refused(cli, locked, tmp_path):
    assert "--rescan reads locked skills" in locked(lambda s: None, "--rescan", expected=2)
    other = tmp_path / "package.json"
    other.write_text('{"name": "example"}')
    out = cli("verify", other, "--lock", "mcp.lock", expected=2)
    assert "is not an MCP client config" in out


def test_server_lock_does_not_replace_a_lock_of_skills(cli, tmp_path):
    skill = tmp_path / "skills" / "a"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text("---\nname: a\ndescription: Adds numbers.\n---\n")
    cli("lock", "skills")
    (tmp_path / ".mcp.json").write_text(json.dumps(CONFIG))
    assert "holds locked skills" in cli("lock", ".mcp.json", expected=2)
