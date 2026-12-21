"""Enforce the current dependency boundaries, including lazy imports."""
from __future__ import annotations

import ast
from pathlib import Path
import pytest

from idh import application, cli
from idh.device_api import DeviceClient, DeviceError
from idh.models import AppEndpoint

SOURCE = Path(application.__file__).parent


def dependency_graph():
    graph = {}
    for path in SOURCE.glob('*.py'):
        dependencies = set()
        for node in ast.walk(ast.parse(path.read_text(encoding='utf-8-sig'))):
            if isinstance(node, ast.ImportFrom) and node.level == 1:
                dependencies.update([node.module.split('.')[0]] if node.module else [a.name for a in node.names])
        graph[path.stem] = sorted(dependencies)
    return graph


def test_all_python_module_dependencies_are_acyclic_including_lazy_imports():
    graph = dependency_graph()
    complete = set()
    def visit(name, path):
        assert name not in path, ' -> '.join([*path, name])
        if name in complete:
            return
        for child in graph.get(name, []):
            visit(child, [*path, name])
        complete.add(name)
    for name in graph:
        visit(name, [])
    assert 'application' not in graph['archive_export']
    assert 'settings' not in graph['config'] and 'config' not in graph['settings']


def test_application_service_has_no_http_routes_status_selection_or_protocol_adapter():
    tree = ast.parse(Path(application.__file__).read_text(encoding='utf-8'))
    imports = [node.module or '' for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)]
    assert not any(name.startswith(('http', 'urllib', 'panel_', 'device_mcp', 'mcp_protocol')) for name in imports)
    assert not hasattr(application.ApplicationService, 'request_json')
    assert not hasattr(application.ApplicationService, 'observe_dump_reply')
    assert not any(isinstance(node, ast.Constant) and isinstance(node.value, str) and '/api/' in node.value for node in ast.walk(tree))
    assert not any(isinstance(node, ast.keyword) and node.arg == 'status' for node in ast.walk(tree))


def test_cli_is_command_composition_without_relocated_private_aliases():
    for name in ['_run_panel', '_panel_request', '_raw_panel_request', '_panel_blob',
                 '_manual_endpoints', '_probed_endpoints', '_reconnect_endpoint', '_usb_available']:
        assert not hasattr(cli, name), name
    tree = ast.parse(Path(cli.__file__).read_text(encoding='utf-8'))
    imports = [node.module or '' for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)]
    assert 'http.server' not in imports and 'http.client' not in imports
    assert not any(isinstance(node, ast.ClassDef) and node.name == 'Handler' for node in ast.walk(tree))


@pytest.mark.parametrize('path',['/api/mcp','/api/stats','/api/apps','//host/api/device','/api/device?x=1'])
def test_device_client_never_routes_non_current_paths_to_a_requester(path):
    calls = []
    endpoint = AppEndpoint.from_url('http://127.0.0.1:18001').with_kind('device')
    client = DeviceClient(endpoint, requester=lambda *a, **k: calls.append((a, k)))
    with pytest.raises(DeviceError) as error:
        client._request_json(path)
    assert error.value.code == 'invalid_device_path' and calls == []
    assert not hasattr(client, 'request_json')
