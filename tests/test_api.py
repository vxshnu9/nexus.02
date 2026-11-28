"""API integration tests. All tests use a temporary SQLite database."""
import sys
from pathlib import Path
from fastapi.testclient import TestClient
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
from app import db
from app.main import app, TOKEN

@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "test-nexus.sqlite3")
    with TestClient(app) as test_client:
        yield test_client

@pytest.fixture()
def headers():
    return {"X-NEXUS-Token": TOKEN}

def test_health_is_available_without_pairing(client):
    r = client.get('/api/health')
    assert r.status_code == 200
    assert r.json()['service'] == 'NEXUS'

def test_private_api_rejects_missing_token(client):
    assert client.get('/api/dashboard').status_code == 401

def test_dashboard_and_url_history(client, headers):
    assert client.get('/api/dashboard', headers=headers).json()['websites_analyzed'] == 0
    result = client.post('/api/urls/analyze', headers=headers, json={'url':'http://example.com'})
    assert result.status_code == 200
    assert result.json()['risk_score'] >= 25
    history = client.get('/api/urls/history', headers=headers).json()
    assert len(history) == 1 and history[0]['url'] == 'http://example.com'

def test_code_upload_is_analyzed_not_executed(client, headers):
    files = [('files', ('sample.py', b"password = 'very-secret-value'\nresult = eval(user_input)", 'text/plain'))]
    result = client.post('/api/scans/code', headers=headers, files=files)
    assert result.status_code == 200
    body = result.json()
    assert body['execution'] == 'never executed'
    assert body['finding_count'] >= 2

def test_feedback_creates_human_review_proposal(client, headers):
    result = client.post('/api/feedback', headers=headers, json={'verdict':'false_positive','note':'test review'})
    assert result.status_code == 200
    proposals = client.get('/api/evolution', headers=headers).json()['proposals']
    assert proposals and proposals[0]['status'] == 'proposed'
    reviewed = client.post(f"/api/evolution/{proposals[0]['id']}/review", headers=headers, json={'decision':'reject'})
    assert reviewed.status_code == 200 and reviewed.json()['status'] == 'rejected'

def test_json_and_pdf_reports(client, headers):
    client.post('/api/urls/analyze', headers=headers, json={'url':'https://example.com'})
    data = client.get('/api/reports/json', headers=headers)
    pdf = client.get('/api/reports/pdf', headers=headers)
    assert data.status_code == 200 and data.json()['product'] == 'NEXUS'
    assert pdf.status_code == 200 and pdf.headers['content-type'] == 'application/pdf'
    assert pdf.content.startswith(b'%PDF')

def test_settings_and_rules_are_available_after_pairing(client, headers):
    assert client.get('/api/settings', headers=headers).status_code == 200
    rules = client.get('/api/rules', headers=headers).json()['rules']
    assert len(rules) >= 10

def test_frontend_is_served_from_same_server(client):
    r = client.get('/')
    assert r.status_code == 200
    assert 'NEXUS 3.1' in r.text


def test_extended_workspace_endpoints(client, headers):
    assert client.get('/api/threats', headers=headers).status_code == 200
    assert client.get('/api/scans', headers=headers).status_code == 200
    assert client.get('/api/findings', headers=headers).status_code == 200
    assert client.get('/api/browser', headers=headers).json()['connected'] is False
    assert client.get('/api/reports', headers=headers).json()['formats'] == ['json', 'pdf']
    assert client.get('/api/integrations/status', headers=headers).status_code == 200
    assert client.get('/api/evolution/metrics', headers=headers).json()['feedback_total'] == 0

def test_browser_heartbeat_and_risk_event_flow(client, headers):
    beat = client.post('/api/browser/heartbeat?browser=Chrome', headers=headers)
    assert beat.status_code == 200 and beat.json()['connected'] is True
    assert client.get('/api/browser', headers=headers).json()['browser'] == 'Chrome'
    scan = client.post('/api/urls/analyze', headers=headers, json={'url':'http://example.com'})
    assert scan.status_code == 200
    assert len(client.get('/api/threats', headers=headers).json()) == 1
    assert len(client.get('/api/events', headers=headers).json()) >= 1

def test_dependency_manifest_without_pins_does_not_call_external_service(client, headers):
    result = client.post('/api/dependencies/scan', headers=headers, files=[('files', ('requirements.txt', b'flask>=2.0\n# no pinned dependencies\n', 'text/plain'))])
    assert result.status_code == 200
    assert result.json()['status'] == 'no_pinned_dependencies'

def test_invalid_tls_hostname_is_rejected(client, headers):
    assert client.get('/api/tls/bad_host!', headers=headers).status_code == 400

def test_integrated_tool_scan_uses_builtin_fallback_when_optional_binary_missing(client, headers, monkeypatch):
    from app import integrations
    monkeypatch.setattr(integrations.shutil, 'which', lambda name: None)
    result = client.post('/api/tools/scan?tool=semgrep', headers=headers, files=[('files', ('sample.py', b"password = 'secret123'\n", 'text/plain'))])
    assert result.status_code == 200
    assert result.json()['status'] == 'completed_fallback'
    assert result.json()['engine'] == 'NEXUS built-in static rules'
    assert result.json()['finding_count'] >= 1


def test_security_headers_and_api_schema_are_hardened(client):
    response = client.get('/api/health')
    assert response.headers['x-content-type-options'] == 'nosniff'
    assert response.headers['x-frame-options'] == 'DENY'
    assert response.headers['referrer-policy'] == 'no-referrer'
    assert response.headers['cache-control'] == 'no-store'
    assert client.get('/docs').status_code == 404
    assert client.get('/openapi.json').status_code == 404


def test_code_upload_normalizes_windows_filename_and_rejects_binary(client, headers):
    result = client.post('/api/scans/code', headers=headers, files=[
        ('files', ('C:\\Users\\Public\\sample.py', b"eval(user_input)\n", 'text/plain'))
    ])
    assert result.status_code == 200
    stored = client.get('/api/scans', headers=headers).json()['code_scans']
    assert stored[0]['filename'] == 'sample.py'
    binary = client.post('/api/scans/code', headers=headers, files=[
        ('files', ('binary.py', bytes([255, 254]), 'application/octet-stream'))
    ])
    assert binary.status_code == 400


def test_code_upload_caps_number_of_files(client, headers):
    files = [('files', (f'{i}.py', b'print(1)', 'text/plain')) for i in range(31)]
    response = client.post('/api/scans/code', headers=headers, files=files)
    assert response.status_code == 413


def test_browser_heartbeat_expires_instead_of_staying_online_forever(client, headers, monkeypatch):
    from datetime import datetime, timezone, timedelta
    import app.main as main
    beat = client.post('/api/browser/heartbeat?browser=Chrome', headers=headers)
    assert beat.status_code == 200
    assert client.get('/api/browser', headers=headers).json()['connected'] is True
    stale = (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat()
    with db.connect() as conn:
        conn.execute('update extension_heartbeat set last_seen=? where id=1', (stale,))
    assert client.get('/api/browser', headers=headers).json()['connected'] is False
    assert client.get('/api/dashboard', headers=headers).json()['extension_connected'] is False


def test_ai_fallback_summarizes_dashboard_evidence(client, headers, monkeypatch):
    import os
    monkeypatch.setenv('OLLAMA_URL', 'http://127.0.0.1:1')
    response = client.post('/api/investigator', headers=headers, json={
        'question': 'Explain recent activity',
        'evidence': {'url_history': [{'hostname': 'example.test', 'risk_category': 'Medium', 'risk_score': 25}],
                     'recent_events': [{'severity': 'medium', 'title': 'Test event'}]}
    })
    assert response.status_code == 200
    assert response.json()['provider'] == 'nexus_local_evidence_engine'
    assert 'example.test' in response.json()['answer']
    assert 'Test event' in response.json()['answer']
    assert 'Explain recent activity' in response.json()['answer']

def test_osv_scanner_uses_osv_api_fallback_when_binary_missing(client, headers, monkeypatch):
    from app import integrations, main
    import asyncio
    monkeypatch.setattr(integrations.shutil, 'which', lambda name: None)
    async def fake_osv(packages):
        return {'status':'completed','vulnerabilities':[{'id':'GHSA-test','package':'lodash','version':'4.17.20','severity':'HIGH'}],'checked':len(packages)}
    monkeypatch.setattr(main, 'osv_lookup', fake_osv)
    response = client.post('/api/tools/scan?tool=osv-scanner', headers=headers,
        files=[('files', ('package.json', b'{"dependencies":{"lodash":"4.17.20"}}', 'application/json'))])
    assert response.status_code == 200
    body = response.json()
    assert body['status'] == 'completed_fallback'
    assert body['engine'] == 'OSV API fallback'
    assert body['finding_count'] == 1


def test_investigator_fallback_prioritizes_high_risk_evidence(client, headers, monkeypatch):
    monkeypatch.setenv('OLLAMA_URL', 'http://127.0.0.1:1')
    response = client.post('/api/investigator', headers=headers, json={
        'question': 'What should I fix first?',
        'evidence': {
            'url_history': [{'hostname': 'suspicious.example', 'risk_category': 'High', 'risk_score': 75, 'indicators': ['punycode']}],
            'recent_events': [{'severity': 'critical', 'title': 'Critical source issue'}],
            'code_findings': [{'severity': 'critical', 'title': 'Unsafe evaluation', 'filename': 'app.py', 'line': 12, 'remediation': 'Remove eval'}],
            'dependency_findings': [{'id': 'GHSA-example', 'package': 'demo', 'version': '1.0'}],
            'pcap_findings': [{'severity': 'medium', 'description': 'SYN burst detected'}]
        }
    })
    assert response.status_code == 200
    body = response.json()
    assert body['available'] is False
    assert body['evidence_counts']['dependency_findings'] == 1
    assert body['evidence_counts']['pcap_findings'] == 1
    assert 'suspicious.example' in body['answer']
    assert 'Unsafe evaluation' in body['answer']
    assert 'What should I fix first?' in body['answer']


def test_native_pcap_sample_is_analyzed_without_scapy():
    from app.integrations import analyze_pcap
    sample = ROOT / 'data-pack' / 'network-labs' / 'synthetic-enterprise-traffic.pcap'
    result = analyze_pcap(sample.read_bytes(), sample.name)
    assert result['status'] == 'completed'
    assert result['packets'] == 46000
    assert result['engine'] == 'NEXUS native PCAP parser'
    assert any(f['type'] == 'syn_burst' for f in result['findings'])


def test_integrations_status_reports_native_pcap_and_ollama_state(client, headers):
    result = client.get('/api/integrations/status', headers=headers)
    assert result.status_code == 200
    body = result.json()
    assert body['pcap_parser']['available'] is True
    assert body['pcap_parser']['engine'] in ('NEXUS native PCAP parser', 'Scapy')
    assert 'available' in body['ollama']


def test_tool_scan_rejects_unsupported_only_upload(client, headers):
    response = client.post('/api/tools/scan?tool=semgrep', headers=headers,
        files=[('files', ('archive.bin', b'\x00\x01\x02', 'application/octet-stream'))])
    assert response.status_code == 400


def test_tool_scan_rejects_oversized_combined_upload(client, headers):
    response = client.post('/api/tools/scan?tool=semgrep', headers=headers,
        files=[('files', (f'{i}.py', b'a' * 1_000_000, 'text/plain')) for i in range(11)])
    assert response.status_code == 413


def test_network_pcap_endpoint_accepts_bundled_synthetic_lab(client, headers):
    sample = ROOT / 'data-pack' / 'network-labs' / 'synthetic-enterprise-traffic.pcap'
    response = client.post('/api/network/pcap', headers=headers,
        files={'file': (sample.name, sample.read_bytes(), 'application/vnd.tcpdump.pcap')})
    assert response.status_code == 200
    body = response.json()
    assert body['status'] == 'completed'
    assert body['packets'] == 46000
    assert any(f['type'] == 'syn_burst' for f in body['findings'])


def test_bandit_requires_python_source(client, headers):
    response = client.post('/api/tools/scan?tool=bandit', headers=headers,
        files=[('files', ('sample.js', b'const x = 1;', 'text/plain'))])
    assert response.status_code == 400
    assert 'Bandit accepts Python' in response.json()['detail']
