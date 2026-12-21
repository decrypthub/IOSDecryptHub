from importlib import resources

import pytest

from idh import cli


def test_desktop_panel_command_is_not_registered():
    assert "panel" not in cli.build_parser().format_help()
    with pytest.raises(SystemExit) as error:
        cli.build_parser().parse_args(["panel"])
    assert error.value.code == 2


def test_package_has_no_desktop_panel_assets_or_server_modules():
    package = resources.files("idh")
    assert not package.joinpath("panel.html").exists()
    assert not package.joinpath("wechat-follow.png").exists()
    for name in ["panel_host.py", "panel_api.py", "panel_resources.py", "panel_routes.py", "panel_http.py", "panel_tools.py"]:
        assert not package.joinpath(name).exists()
