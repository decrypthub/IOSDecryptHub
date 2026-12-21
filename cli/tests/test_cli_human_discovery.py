import json

from test_device_entrypoints import phone, run_cli


def test_tools_default_is_readable_and_full_json_still_preserves_schemas(phone, tmp_path):
    address, _native, _requests = phone
    args = ["--endpoint", address, "--no-saved"]
    short = run_cli(tmp_path, ["tools", *args])
    machine = run_cli(tmp_path, ["tools", "--json", *args])
    detailed = run_cli(tmp_path, ["tools", "--full", *args])
    assert short.returncode == machine.returncode == detailed.returncode == 0
    assert "MCP provider: CLI" in short.stdout and "get_stats" in short.stdout
    assert "inputSchema" not in short.stdout and "--json" in short.stdout
    assert json.loads(machine.stdout) == json.loads(detailed.stdout)
    assert all("inputSchema" in operation for operation in json.loads(machine.stdout)["operations"])


def test_device_inventory_and_connect_describe_phone_api_not_phone_mcp(phone, tmp_path):
    address, _native, _requests = phone
    result = run_cli(tmp_path, ["devices", "--endpoint", address, "--no-saved"])
    assert result.returncode == 0, result.stderr
    assert "Device API:" in result.stdout and "/api/device" in result.stdout
    assert "MCP: provided by CLI" in result.stdout and "MCP: None" not in result.stdout
    connected = run_cli(tmp_path, ["connect", address])
    assert connected.returncode == 0, connected.stderr
    assert "Device API:" in connected.stdout and "MCP: provided by CLI" in connected.stdout
