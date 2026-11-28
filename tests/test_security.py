import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'backend'))
from app.security import analyze_url, scan_source

def test_http_url_gets_indicator():
    r=analyze_url('http://example.com')
    assert r['risk_score'] >= 25
    assert 'unencrypted_http' in r['indicators']
    assert r['classification']=='heuristic'

def test_clean_https_is_not_claimed_safe():
    r=analyze_url('https://example.com')
    assert r['risk_score']==0
    assert 'not proof' in r['evidence'][0]

def test_sql_injection_pattern():
    f=scan_source('app.py','query = "SELECT * FROM users WHERE id=" + user_id')
    assert any(x['rule_id']=='sql_concat' for x in f)

def test_unsafe_eval_pattern():
    f=scan_source('app.py','result = eval(user_input)')
    assert any(x['rule_id']=='eval_exec' for x in f)

def test_unsupported_file_is_ignored():
    assert scan_source('photo.png','not source') == []


def test_requirements_parser_only_accepts_pinned_versions():
    from app.integrations import parse_requirements
    rows = parse_requirements('requests==2.31.0\nflask>=2.0\n# comment\nurllib3==1.26.18')
    assert [(x['name'], x['version']) for x in rows] == [('requests', '2.31.0'), ('urllib3', '1.26.18')]


def test_package_lock_parser_reads_installed_versions():
    from app.integrations import parse_package_lock
    rows = parse_package_lock({'packages': {'': {}, 'node_modules/react': {'version': '18.2.0'}}})
    assert rows == [{'name': 'react', 'version': '18.2.0', 'ecosystem': 'npm'}]


def test_tool_status_is_explicit():
    from app.integrations import tool_status
    status = tool_status()
    assert {'semgrep', 'bandit', 'osv-scanner', 'tshark'} <= set(status)
    assert all('available' in item for item in status.values())


def test_package_json_parser_collects_direct_dependencies():
    from app.integrations import parse_package_json
    rows = parse_package_json({
        "dependencies": {"react": "^18.2.0", "left-pad": "1.3.0"},
        "devDependencies": {"vite": "~5.0.0"},
        "optionalDependencies": {"ignored": "latest"}
    })
    names = {x["name"] for x in rows}
    assert names == {"react", "left-pad", "vite"}
    assert all(x["ecosystem"] == "npm" for x in rows)


def test_package_lock_parser_supports_nested_dependencies():
    from app.integrations import parse_package_lock
    rows = parse_package_lock({
        "dependencies": {
            "outer": {"version": "1.0.0", "dependencies": {
                "inner": {"version": "2.0.0"}
            }}
        }
    })
    assert {(x["name"], x["version"]) for x in rows} == {
        ("outer", "1.0.0"), ("inner", "2.0.0")
    }


def test_pcap_rejects_wrong_extension_before_optional_dependency():
    from app.integrations import analyze_pcap
    import pytest
    with pytest.raises(ValueError, match="Only .pcap"):
        analyze_pcap(b"not a capture", "capture.txt")


def test_tls_inspection_returns_structured_failure_for_unresolvable_host():
    from app.integrations import inspect_tls
    result = inspect_tls("nexus-this-host-should-not-exist.invalid")
    assert result["status"] == "error"
    assert result["hostname_verified"] is False
