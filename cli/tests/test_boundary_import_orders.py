"""Real fresh-interpreter imports, not only a static dependency graph."""
from __future__ import annotations

import itertools
import os
from pathlib import Path
import subprocess
import sys

import pytest


@pytest.mark.parametrize('order', list(itertools.permutations([
    'application', 'archive_export', 'config', 'settings',
])))
def test_domain_and_configuration_imports_are_order_independent(order, tmp_path):
    source = Path(__file__).resolve().parents[1] / 'src'
    environment = os.environ.copy()
    environment.update(PYTHONPATH=str(source), PYTHONDONTWRITEBYTECODE='1',
                       IDH_CONFIG_PATH=str(tmp_path / 'connections.json'),
                       IDH_SETTINGS_PATH=str(tmp_path / 'settings.json'),
                       IDH_ARTIFACT_DIR=str(tmp_path / 'artifacts'))
    program = (
        'import importlib, pathlib, sys; '
        'modules=[importlib.import_module("idh."+name) for name in sys.argv[2:]]; '
        'source=pathlib.Path(sys.argv[1]).resolve(); '
        'assert all(pathlib.Path(module.__file__).resolve().is_relative_to(source) for module in modules); '
        'print("IMPORT_ORDER_OK " + " -> ".join(sys.argv[2:]))'
    )
    result = subprocess.run([sys.executable, '-X', 'utf8', '-B', '-c', program,
                             str(source), *order], env=environment, capture_output=True,
                            text=True, encoding='utf8', timeout=10)
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert result.stdout.strip() == 'IMPORT_ORDER_OK ' + ' -> '.join(order)
    assert result.stderr == ''
    assert not (tmp_path / 'connections.json').exists()
    assert not (tmp_path / 'settings.json').exists()
