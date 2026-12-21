from idh import connections
import json
from pathlib import Path
import pytest
from idh.models import AppEndpoint
from idh import gateway
from idh.config import save_endpoint,save_selected,load_saved_endpoints,load_selected,rename_endpoint,remove_endpoint
BASE='http://127.0.0.1:58081'

@pytest.fixture(autouse=True)
def isolated_host_profile(monkeypatch,tmp_path):
    for key,name in [('IDH_CONFIG_PATH','connections.json'),('IDH_SETTINGS_PATH','settings.json'),('IDH_ARTIFACT_DIR','artifacts'),('XDG_CONFIG_HOME','xdg')]:
        monkeypatch.setenv(key,str(tmp_path/name))

def test_current_jb_uses_only_device_endpoint_identity():
    e=AppEndpoint.from_url(BASE).with_kind('device')
    assert e.connection_id==e.device_url==BASE+'/api/device'
    assert e.device_url in e.selectors() and e.mcp_url not in e.selectors()
    assert gateway.resolve_target([e],e.device_url)==e
    with pytest.raises(gateway.TargetResolutionError):gateway.resolve_target([e],e.mcp_url)

def test_explicit_old_jb_mcp_path_is_rejected_not_converted():
    with pytest.raises(ValueError,match='/api/device'):
        AppEndpoint.from_url(BASE+'/api/mcp').with_kind('device')

@pytest.mark.parametrize('kind',[None,'app'])
def test_current_unknown_and_trollstore_keep_actual_mcp_semantics(kind):
    e=AppEndpoint.from_url(BASE+'/custom/api/mcp').with_kind(kind)
    assert e.connection_id==e.mcp_url==BASE+'/custom/api/mcp'
    assert e.mcp_url in e.selectors()

@pytest.mark.parametrize('extra',[{'name':'get_stats'},{'arguments':{}},{'tool_name':'get_stats','name':'get_stats'},{'tool_name':'get_stats','arguments':{}}])
def test_legacy_gateway_aliases_rejected_before_resolving_or_calling(monkeypatch,extra):
    def forbidden(*_):raise AssertionError('legacy alias performed remote work')
    monkeypatch.setattr(gateway,'resolve_live_target',forbidden)
    server=gateway.GatewayServer(lambda:[])
    result=server._call_tool('idh_call_tool',{'target':'fixture',**extra})
    assert result['isError'] is True
    assert 'name' not in next(t for t in gateway.GATEWAY_TOOLS if t['name']=='idh_call_tool')['inputSchema']['properties']

def test_current_unknown_base_promotes_to_confirmed_device_without_duplicate(tmp_path):
    p=tmp_path/'fresh.json';u=AppEndpoint.from_url(BASE)
    assert save_endpoint(u,p);save_selected(u.connection_id,p)
    assert json.loads(p.read_text())['endpoints']==[{'url':BASE}]
    assert save_endpoint(u.with_kind('device'),p)
    saved=load_saved_endpoints(p);assert len(saved)==1 and saved[0].kind=='device'
    assert saved[0].connection_id==BASE+'/api/device' and load_selected(p)==BASE+'/api/device'
    assert json.loads(p.read_text())['endpoints'][0]['url']==BASE+'/api/device'
    assert rename_endpoint(saved[0].connection_id,'Current',p)
    assert not remove_endpoint(BASE+'/api/mcp',p)
    assert remove_endpoint(saved[0].connection_id,p)

def test_declared_old_jb_file_is_preserved_and_rejected(tmp_path):
    p=tmp_path/'old.json';raw=json.dumps({'version':2,'endpoints':[{'url':BASE+'/api/mcp','kind':'device'}]}).encode();p.write_bytes(raw)
    with pytest.raises(ValueError,match='/api/device'):load_saved_endpoints(p)
    assert p.read_bytes()==raw

def test_old_selected_jb_id_is_rejected_without_touching_file(tmp_path):
    p=tmp_path/'selected.json';e=AppEndpoint.from_url(BASE).with_kind('device');save_endpoint(e,p);raw=p.read_bytes()
    with pytest.raises(ValueError,match='not current'):save_selected(BASE+'/api/mcp',p)
    assert p.read_bytes()==raw
    data=json.loads(raw);data['selected']=BASE+'/api/mcp';p.write_text(json.dumps(data));old=p.read_bytes()
    with pytest.raises(ValueError,match='not current'):load_saved_endpoints(p)
    assert p.read_bytes()==old


def test_rejected_device_identity_is_a_structured_gateway_error(monkeypatch):
    def reject(_):raise ValueError('jailbreak device requires /api/device')
    monkeypatch.setattr(gateway,'probe_endpoint',reject)
    server=gateway.GatewayServer(lambda:[AppEndpoint.from_url(BASE+'/api/mcp')])
    result=server._call_tool('idh_call_tool',{'target':'1','tool_name':'get_stats'})
    assert result['isError'] is True
    assert result['structuredContent']['error']['code']=='invalid_device_identity'


def test_observed_product_change_never_replaces_declared_device(tmp_path):
    from idh.config import replace_endpoint
    p=tmp_path/'kind.json';e=AppEndpoint.from_url(BASE).with_kind('device');save_endpoint(e,p);raw=p.read_bytes()
    other=AppEndpoint.from_url(BASE).with_kind('app')
    with pytest.raises(ValueError,match='product kind changed'):save_endpoint(other,p)
    assert p.read_bytes()==raw
    with pytest.raises(ValueError,match='product kind changed'):replace_endpoint(e.connection_id,other,p)
    assert p.read_bytes()==raw


def test_reconnect_observed_other_product_is_rejected(monkeypatch,tmp_path):
    e=AppEndpoint.from_url(BASE).with_kind('device');save_endpoint(e);p=Path(__import__('os').environ['IDH_CONFIG_PATH']);raw=p.read_bytes()
    monkeypatch.setattr(connections,'resolve_endpoint',lambda x:x)
    monkeypatch.setattr(connections, "probe_endpoint",lambda *_a,**_kw:AppEndpoint.from_url(BASE).with_kind('app'))
    with pytest.raises(ValueError,match='product kind changed'):connections.reconnect_endpoint(e)
    assert p.read_bytes()==raw


def test_old_connection_schema_is_rejected_without_automatic_conversion(tmp_path):
    p=tmp_path/'schema1.json';raw=json.dumps({'version':1,'endpoints':[BASE]}).encode();p.write_bytes(raw)
    with pytest.raises(ValueError,match='unsupported connection config'):load_saved_endpoints(p)
    with pytest.raises(ValueError,match='unsupported connection config'):save_endpoint(AppEndpoint.from_url(BASE),p)
    assert p.read_bytes()==raw
