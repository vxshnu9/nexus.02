from __future__ import annotations
import json, os, secrets, hmac, io, zipfile, re
from pathlib import Path, PureWindowsPath
from contextlib import asynccontextmanager
from typing import Optional
from fastapi import FastAPI, HTTPException, Header, UploadFile, File, Request, Query
from fastapi.responses import FileResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
import httpx
from .db import init_db, connect
from .security import analyze_url, scan_source, RULES

TOKEN_FILE=Path(__file__).resolve().parents[1]/'.nexus_token'
TOKEN=os.getenv('NEXUS_API_TOKEN','').strip()
if not TOKEN:
    if os.getenv('NEXUS_ENV','development').lower() == 'production':
        raise RuntimeError('NEXUS_API_TOKEN must be configured for production deployment')
    if not TOKEN_FILE.exists():
        TOKEN_FILE.write_text(secrets.token_urlsafe(32), encoding='utf-8')
        try: TOKEN_FILE.chmod(0o600)
        except OSError: pass
    TOKEN=TOKEN_FILE.read_text(encoding='utf-8').strip()
@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    yield

app=FastAPI(title='NEXUS Security API', version='0.4.1', lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
_allowed=[x.strip() for x in os.getenv('NEXUS_CORS_ORIGINS','http://127.0.0.1:5173,http://localhost:5173').split(',') if x.strip()]
app.add_middleware(CORSMiddleware, allow_origins=_allowed, allow_origin_regex=r'^(chrome-extension|edge-extension)://[a-p]{32}$', allow_credentials=False, allow_methods=['GET','POST','PATCH','OPTIONS'], allow_headers=['Content-Type','X-NEXUS-Token'])

@app.middleware('http')
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault('X-Content-Type-Options', 'nosniff')
    response.headers.setdefault('X-Frame-Options', 'DENY')
    response.headers.setdefault('Referrer-Policy', 'no-referrer')
    response.headers.setdefault('Permissions-Policy', 'camera=(), microphone=(), geolocation=()')
    if request.url.path.startswith('/api/'):
        response.headers.setdefault('Cache-Control', 'no-store')
    return response

def safe_upload_name(filename: str | None, fallback: str = 'upload.txt') -> str:
    raw = (filename or fallback).replace('\\', '/')
    name = PureWindowsPath(raw).name
    if not name or name in ('.', '..') or any(ord(ch) < 32 for ch in name):
        raise HTTPException(400, 'Invalid upload filename')
    return name[:180]
def auth(x_nexus_token: Optional[str]):
    if not x_nexus_token or not hmac.compare_digest(x_nexus_token,TOKEN): raise HTTPException(401,'Missing or invalid NEXUS pairing token')
class URLInput(BaseModel): url:str=Field(min_length=3,max_length=2048); source:str='dashboard'
class FeedbackInput(BaseModel): event_id:Optional[int]=None; verdict:str=Field(pattern='^(confirmed_threat|false_positive|useful)$'); note:str=Field(default='',max_length=500)
class RuleDecision(BaseModel): decision:str=Field(pattern='^(approve|reject)$')
class InvestigateInput(BaseModel): question:str=Field(min_length=2,max_length=1000); evidence:dict

@app.get('/api/health')
def health(): return {'status':'ok','service':'NEXUS','version':app.version,'mode':os.getenv('NEXUS_ENV','development'),'authenticated_api':True}
@app.get('/api/dashboard')
def dashboard(x_nexus_token:Optional[str]=Header(None)): 
    auth(x_nexus_token)
    from datetime import datetime, timezone
    with connect() as c:
        urls=c.execute('select count(*) n from url_scans').fetchone()['n']; codes=c.execute('select count(*) n from code_scans').fetchone()['n']; events=c.execute('select count(*) n from events').fetchone()['n']; high=c.execute("select count(*) n from url_scans where risk_score>=50").fetchone()['n']; recent=[dict(r) for r in c.execute('select id,kind,severity,title,created_at from events order by id desc limit 8')]; hb=c.execute('select last_seen,browser from extension_heartbeat where id=1').fetchone()
    last_seen=dict(hb) if hb else None
    extension_connected=False
    if last_seen and last_seen.get('last_seen'):
        try:
            seen=datetime.fromisoformat(last_seen['last_seen'].replace('Z','+00:00'))
            extension_connected=(datetime.now(timezone.utc)-seen).total_seconds() <= 150
        except (ValueError, TypeError):
            extension_connected=False
    return {'mode':os.getenv('NEXUS_ENV','development'),'websites_analyzed':urls,'code_scans':codes,'events':events,'high_risk_urls':high,'recent_events':recent,'extension_connected':extension_connected,'extension_last_seen':last_seen}
@app.post('/api/urls/analyze')
def urls_analyze(body:URLInput,x_nexus_token:Optional[str]=Header(None)):
    auth(x_nexus_token); result=analyze_url(body.url)
    with connect() as c:
        cur=c.execute('insert into url_scans(url,hostname,risk_score,risk_category,result_json) values(?,?,?,?,?)',(result['url'],result['hostname'],result['risk_score'],result['risk_category'],json.dumps(result)))
        if result['risk_score']>=25: c.execute('insert into events(kind,severity,title,detail_json) values(?,?,?,?)',('url_scan',result['risk_category'].lower(),f"{result['risk_category']} URL: {result['hostname']}",json.dumps(result)))
        result['scan_id']=cur.lastrowid
    return result
@app.get('/api/threats')
def threats(x_nexus_token:Optional[str]=Header(None)):
    auth(x_nexus_token)
    with connect() as c: rows=c.execute('select id,result_json,created_at from url_scans where risk_score>=25 order by id desc limit 200').fetchall()
    return [dict(json.loads(r['result_json']),scan_id=r['id'],created_at=r['created_at']) for r in rows]
@app.get('/api/scans')
def scans(x_nexus_token:Optional[str]=Header(None)):
    auth(x_nexus_token)
    with connect() as c:
        urls=[dict(r) for r in c.execute('select id,url,risk_score,risk_category,created_at from url_scans order by id desc limit 100')]
        code=[dict(r) for r in c.execute('select id,filename,created_at from code_scans order by id desc limit 100')]
    return {'url_scans':urls,'code_scans':code}
@app.get('/api/rules')
def rules(x_nexus_token:Optional[str]=Header(None)):
    auth(x_nexus_token)
    return {'version':'0.3.0','rules':[{'rule_id':r[0],'title':r[1],'cwe':r[2],'severity':r[3],'remediation':r[5]} for r in RULES], 'changes_require_human_review':True}
@app.get('/api/browser')
def browser_status(x_nexus_token:Optional[str]=Header(None)):
    auth(x_nexus_token)
    from datetime import datetime, timezone
    with connect() as c: row=c.execute('select last_seen,browser from extension_heartbeat where id=1').fetchone()
    last_seen=row['last_seen'] if row else None
    connected=False
    if last_seen:
        try: connected=(datetime.now(timezone.utc)-datetime.fromisoformat(last_seen.replace('Z','+00:00'))).total_seconds() <= 150
        except (ValueError, TypeError): connected=False
    return {'connected':connected,'last_seen':last_seen,'browser':row['browser'] if row else None,'freshness_seconds':150}
@app.get('/api/reports')
def reports_index(x_nexus_token:Optional[str]=Header(None)):
    auth(x_nexus_token)
    return {'formats':['json','pdf'],'json_endpoint':'/api/reports/json','pdf_endpoint':'/api/reports/pdf','scope':'local database records'}

@app.get('/api/urls/history')
def urls_history(limit:int=Query(default=50,ge=1,le=200),x_nexus_token:Optional[str]=Header(None)):
    auth(x_nexus_token)
    with connect() as c: rows=c.execute('select id,result_json,created_at from url_scans order by id desc limit ?',(limit,)).fetchall()
    return [dict(json.loads(r['result_json']),scan_id=r['id'],created_at=r['created_at']) for r in rows]
@app.post('/api/scans/code')
async def code_scan(files:list[UploadFile]=File(...),x_nexus_token:Optional[str]=Header(None)):
    auth(x_nexus_token); results=[]
    if not files or len(files)>30: raise HTTPException(413,'Choose 1–30 source files per scan')
    for f in files:
        name=safe_upload_name(f.filename)
        data=await f.read(1_000_001)
        if len(data)>1_000_000: raise HTTPException(413,f'{name} exceeds 1 MB')
        try: text=data.decode('utf-8-sig')
        except UnicodeDecodeError: raise HTTPException(400,f'{name} is not UTF-8 text')
        findings=scan_source(name,text); results.extend(findings)
        with connect() as c: c.execute('insert into code_scans(filename,findings_json) values(?,?)',(name,json.dumps(findings)))
    with connect() as c:
        for f in results: c.execute('insert into events(kind,severity,title,detail_json) values(?,?,?,?)',('code_finding',f['severity'],f['title'],json.dumps(f)))
    return {'files_received':len(files),'findings':results,'finding_count':len(results),'execution':'never executed'}
@app.get('/api/findings')
def findings(x_nexus_token:Optional[str]=Header(None)):
    auth(x_nexus_token)
    with connect() as c: rows=c.execute('select id,filename,findings_json,created_at from code_scans order by id desc').fetchall()
    return [{'scan_id':r['id'],'filename':r['filename'],'findings':json.loads(r['findings_json']),'created_at':r['created_at']} for r in rows]
@app.get('/api/events')
def events(x_nexus_token:Optional[str]=Header(None)):
    auth(x_nexus_token)
    with connect() as c: rows=c.execute('select * from events order by id desc limit 200').fetchall()
    return [dict(r) for r in rows]
@app.post('/api/feedback')
def feedback(body:FeedbackInput,x_nexus_token:Optional[str]=Header(None)):
    auth(x_nexus_token)
    with connect() as c:
        cur=c.execute('insert into feedback(event_id,verdict,note) values(?,?,?)',(body.event_id,body.verdict,body.note)); c.execute('insert into events(kind,severity,title,detail_json) values(?,?,?,?)',('feedback','info','User feedback recorded',json.dumps(body.model_dump())))
        if body.verdict in ('confirmed_threat','false_positive'):
            proposal={'trigger':'user_feedback','verdict':body.verdict,'note':body.note,'source_feedback_id':cur.lastrowid,'action':'Review matching detection rule; no rule is changed automatically.'}
            c.execute('insert into rules(version,rule_id,proposal_json,status) values((select coalesce(max(version),0)+1 from rules),?,?,?)',('feedback-review',json.dumps(proposal),'proposed'))
    return {'saved':True,'feedback_id':cur.lastrowid,'learning':'proposal created for review; detection rules unchanged'}
@app.get('/api/evolution')
def evolution(x_nexus_token:Optional[str]=Header(None)):
    auth(x_nexus_token)
    with connect() as c:
        feedback=[dict(r) for r in c.execute('select verdict,count(*) count from feedback group by verdict')]; proposals=[dict(r) for r in c.execute('select id,version,rule_id,proposal_json,status,created_at from rules order by id desc')]
    return {'engine_version':'0.3.0','feedback_counts':feedback,'proposals':proposals,'policy':'Human approval required. No self-modifying code or automatic rule execution.'}
@app.post('/api/evolution/{proposal_id}/review')
def review_rule(proposal_id:int,body:RuleDecision,x_nexus_token:Optional[str]=Header(None)):
    auth(x_nexus_token)
    with connect() as c:
        row=c.execute('select id from rules where id=?',(proposal_id,)).fetchone()
        if not row: raise HTTPException(404,'Proposal not found')
        c.execute('update rules set status=?, reviewed_at=CURRENT_TIMESTAMP where id=?',('approved' if body.decision=='approve' else 'rejected',proposal_id))
    return {'proposal_id':proposal_id,'status':'approved' if body.decision=='approve' else 'rejected','note':'Approval records review only; this starter does not dynamically modify detection code.'}
@app.post('/api/investigator')
async def investigator(body:InvestigateInput,x_nexus_token:Optional[str]=Header(None)):
    auth(x_nexus_token)
    # Bound the amount of caller-supplied evidence before passing it to a local model.
    evidence = body.evidence if isinstance(body.evidence, dict) else {}
    history = evidence.get('url_history', []) if isinstance(evidence.get('url_history', []), list) else []
    recent = evidence.get('recent_events', []) if isinstance(evidence.get('recent_events', []), list) else []
    findings = evidence.get('code_findings', []) if isinstance(evidence.get('code_findings', []), list) else []
    dependency_findings = evidence.get('dependency_findings', []) if isinstance(evidence.get('dependency_findings', []), list) else []
    pcap_findings = evidence.get('pcap_findings', []) if isinstance(evidence.get('pcap_findings', []), list) else []
    bounded = {
        'url_history': history[:20], 'recent_events': recent[:20],
        'code_findings': findings[:40], 'dependency_findings': dependency_findings[:30],
        'pcap_findings': pcap_findings[:30],
        'evidence': [str(x)[:300] for x in evidence.get('evidence', [])[:20]] if isinstance(evidence.get('evidence', []), list) else []
    }
    prompt = ('You are NEXUS, a defensive security analyst. Answer the user question directly. '
              'Use only the evidence supplied. Distinguish observations from hypotheses, prioritize by severity, '
              'explain uncertainty, and give practical validation/remediation steps. Never claim a verified malware verdict.\n'
              'EVIDENCE JSON: ' + json.dumps(bounded, ensure_ascii=False)[:12000] + '\nQUESTION: ' + body.question)
    ollama_url = os.getenv('OLLAMA_URL', 'http://127.0.0.1:11434').rstrip('/')
    model = os.getenv('OLLAMA_MODEL', 'llama3.2:3b')
    try:
        timeout = float(os.getenv('NEXUS_OLLAMA_TIMEOUT', '45'))
        async with httpx.AsyncClient(timeout=httpx.Timeout(timeout, connect=2.5)) as client:
            r = await client.post(ollama_url + '/api/generate', json={'model':model,'prompt':prompt,'stream':False})
            r.raise_for_status()
            answer = str(r.json().get('response','')).strip()
            if answer:
                return {'provider':'ollama_local','available':True,'model':model,'answer':answer,
                        'evidence_counts':{'url_scans':len(history),'events':len(recent),'code_findings':len(findings),
                                           'dependency_findings':len(dependency_findings),'pcap_findings':len(pcap_findings)}}
    except Exception as exc:
        ollama_issue = str(exc)[:180] or exc.__class__.__name__
    else:
        ollama_issue = 'The configured local model returned an empty response.'

    context=[]
    high_urls=[]
    for item in history[:12]:
        if not isinstance(item, dict): continue
        score = int(item.get('risk_score') or 0)
        host = item.get('hostname') or item.get('url') or 'unknown host'
        indicators = item.get('indicators') if isinstance(item.get('indicators'), list) else []
        context.append(f"URL {host}: {item.get('risk_category','unclassified')} risk score {score}/100; indicators: {', '.join(map(str,indicators[:5])) or 'none recorded'}")
        if score >= 50: high_urls.append((score, str(host)))
    priority_findings=[]
    for item in findings[:30]:
        if not isinstance(item, dict): continue
        sev=str(item.get('severity','unknown')).lower()
        title=item.get('title') or item.get('rule_id') or 'Source finding'
        location=f"{item.get('filename') or item.get('file') or 'unknown file'}:{item.get('line','?')}"
        context.append(f"Source finding [{sev}]: {title} at {location}; remediation: {item.get('remediation','review the source')}")
        if sev in ('critical','high'): priority_findings.append((sev,str(title),location))
    for item in dependency_findings[:20]:
        if isinstance(item, dict): context.append(f"Dependency advisory: {item.get('id','unknown')} affects {item.get('package','package')} {item.get('version','')}; severity {item.get('severity','unknown')}")
    for item in pcap_findings[:20]:
        if isinstance(item, dict): context.append(f"PCAP indicator [{item.get('severity','unknown')}]: {item.get('description') or item.get('type','network indicator')}")
    for item in recent[:12]:
        if isinstance(item, dict): context.append(f"Event [{item.get('severity','unknown')}]: {item.get('title','untitled')}")
    context.extend(bounded['evidence'])
    unique_context=list(dict.fromkeys(context))
    counts={'url_scans':len(history),'events':len(recent),'code_findings':len(findings),
            'dependency_findings':len(dependency_findings),'pcap_findings':len(pcap_findings)}
    if not unique_context:
        assessment='There is not enough recorded evidence for a case-specific assessment yet. Run a URL, source-code, dependency or PCAP scan and then ask this question again.'
    else:
        assessment='The evidence contains indicators requiring validation; it does not prove compromise.'
        if high_urls: assessment += ' Highest URL heuristic score: ' + str(max(high_urls)[0]) + '/100 for ' + max(high_urls)[1] + '.'
        if priority_findings: assessment += ' Prioritize ' + str(len(priority_findings)) + ' critical/high source-code finding(s), beginning with ' + priority_findings[0][1] + ' at ' + priority_findings[0][2] + '.'
    answer=(f"Question: {body.question}\n\nEvidence reviewed ({sum(counts.values())} records):\n" +
            ('\n'.join('• '+x for x in unique_context[:35]) if unique_context else '• No relevant records were supplied.') +
            f"\n\nAssessment: {assessment}\n\nRecommended next steps:\n"
            "1. Open the original scan result and validate the exact URL, file, dependency or packet evidence.\n"
            "2. Prioritize critical/high findings and confirm whether the affected asset is exposed.\n"
            "3. Preserve relevant logs and evidence before making changes.\n"
            "4. Apply a targeted fix, then re-run the same scan to verify the result.\n\n"
            f"Mode: local deterministic evidence analysis. Ollama was unavailable ({ollama_issue}); no external AI model was used. This is not a malware verdict.")
    return {'provider':'nexus_local_evidence_engine','available':False,'model':None,'answer':answer,
            'fallback_reason':ollama_issue,'evidence_counts':counts}
@app.post('/api/browser/heartbeat')
def heartbeat(request:Request,browser:str='unknown',x_nexus_token:Optional[str]=Header(None)):
    auth(x_nexus_token)
    from datetime import datetime,timezone
    with connect() as c: c.execute('insert into extension_heartbeat(id,last_seen,browser) values(1,?,?) on conflict(id) do update set last_seen=excluded.last_seen,browser=excluded.browser',(datetime.now(timezone.utc).isoformat(),browser))
    return {'connected':True}
@app.post('/api/browser/scan')
def browser_scan(body:URLInput,x_nexus_token:Optional[str]=Header(None)):
    body.source='extension'; return urls_analyze(body,x_nexus_token)
@app.get('/api/reports/json')
def report_json(x_nexus_token:Optional[str]=Header(None)):
    auth(x_nexus_token)
    with connect() as c: scans=[dict(r) for r in c.execute('select * from url_scans order by id desc')]; events_=[dict(r) for r in c.execute('select * from events order by id desc')]
    return {'product':'NEXUS','generated_at':__import__('datetime').datetime.now(__import__('datetime').timezone.utc).isoformat(),'scope':'Local scans recorded in this database','url_scans':[dict(r,result=json.loads(r.pop('result_json'))) for r in scans],'events':events_,'limitations':['Heuristic URL analysis is not a malware probability','No external reputation service is configured','Only uploaded source files are scanned']}
@app.get('/api/reports/pdf')
def report_pdf(x_nexus_token:Optional[str]=Header(None)):
    auth(x_nexus_token)
    from reportlab.lib.pagesizes import letter
    from reportlab.platypus import SimpleDocTemplate,Paragraph,Spacer
    from xml.sax.saxutils import escape
    from reportlab.lib.styles import getSampleStyleSheet
    with connect() as c: urls=c.execute('select url,risk_category,risk_score from url_scans order by id desc limit 30').fetchall(); ev=c.execute('select title,severity from events order by id desc limit 30').fetchall()
    out=io.BytesIO(); doc=SimpleDocTemplate(out,pagesize=letter); st=getSampleStyleSheet(); story=[Paragraph('NEXUS Security Report',st['Title']),Paragraph('Local scan records only. Heuristic scores are not verified malware probabilities.',st['BodyText']),Spacer(1,12),Paragraph('URL scan history',st['Heading2'])]
    for r in urls: story.append(Paragraph(f"{r['risk_category']} ({r['risk_score']}/100) — {escape(r['url'][:180])}",st['BodyText']))
    story.append(Paragraph('Recent events',st['Heading2']))
    for e in ev: story.append(Paragraph(f"{e['severity']} — {escape(e['title'])}",st['BodyText']))
    doc.build(story); from fastapi.responses import Response
    return Response(out.getvalue(),media_type='application/pdf',headers={'Content-Disposition':'attachment; filename=nexus-report.pdf'})
@app.get('/api/settings')
def settings(x_nexus_token:Optional[str]=Header(None)):
    auth(x_nexus_token); return {'ollama_url':os.getenv('OLLAMA_URL','http://127.0.0.1:11434'),'ollama_model':os.getenv('OLLAMA_MODEL','llama3.2:3b'),'external_intelligence':'disabled','privacy':'local-first'}

# Optional integrations added in NEXUS 3.0 completion pass.
from .integrations import (parse_requirements, parse_package_json, parse_package_lock,
    osv_lookup, tool_status, run_static_tool, inspect_tls, analyze_pcap, MAX_UPLOAD)
from fastapi.responses import JSONResponse

@app.get('/api/integrations/status')
async def integrations_status(x_nexus_token:Optional[str]=Header(None)):
    auth(x_nexus_token)
    ollama={'url':os.getenv('OLLAMA_URL','http://127.0.0.1:11434'),'model':os.getenv('OLLAMA_MODEL','llama3.2:3b'),'available':False,'model_installed':False}
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(2.5, connect=1.0)) as client:
            response=await client.get(ollama['url'].rstrip('/')+'/api/tags')
            response.raise_for_status()
            models=response.json().get('models',[])
            ollama['available']=True
            ollama['installed_models']=[m.get('name') for m in models if isinstance(m,dict) and m.get('name')]
            ollama['model_installed']=any((m.get('name') or '')==ollama['model'] or (':' not in ollama['model'] and (m.get('name') or '').split(':')[0]==ollama['model']) for m in models if isinstance(m,dict))
    except Exception as exc:
        ollama['status']='unavailable'; ollama['detail']=str(exc)[:120]
    try:
        import scapy  # noqa: F401
        pcap={'available':True,'engine':'Scapy','pcapng_available':True}
    except ImportError:
        pcap={'available':True,'engine':'NEXUS native PCAP parser','pcapng_available':False,'detail':'Classic Ethernet PCAP supported; PCAPNG requires Scapy'}
    return {'tools':tool_status(),'osv_api':'live_lookup_on_scan','pcap_parser':pcap,'tls_inspection':{'available':True,'engine':'Python SSL'},'external_reputation':'not_configured','ollama':ollama}

@app.post('/api/dependencies/scan')
async def dependency_scan(files:list[UploadFile]=File(...),x_nexus_token:Optional[str]=Header(None)):
    auth(x_nexus_token)
    if len(files)>30: raise HTTPException(413,'Maximum 30 manifest files per scan')
    packages=[]; parsed=[]
    for f in files:
        name=safe_upload_name(f.filename, 'manifest')
        raw=await f.read(2_000_001)
        if len(raw)>2_000_000: raise HTTPException(413,f'{name} exceeds 2 MB')
        try: text_=raw.decode('utf-8-sig')
        except UnicodeDecodeError: raise HTTPException(400,f'{name} is not UTF-8 text')
        try:
            if name.lower()=='requirements.txt': items=parse_requirements(text_)
            elif name.lower() in ('package.json',): items=parse_package_json(json.loads(text_))
            elif name.lower() in ('package-lock.json','npm-shrinkwrap.json'): items=parse_package_lock(json.loads(text_))
            else: continue
        except (ValueError,TypeError,json.JSONDecodeError) as e: raise HTTPException(400,f'Could not parse {name}: {str(e)[:200]}')
        parsed.append({'filename':name,'packages_found':len(items)}); packages.extend(items)
    # De-duplicate package/version/ecosystem tuples.
    unique={(p['name'].lower(),p['version'],p['ecosystem']):p for p in packages}
    try: result=await osv_lookup(list(unique.values()))
    except httpx.HTTPError as e: raise HTTPException(502,f'OSV lookup failed: {str(e)[:250]}')
    result['manifests']=parsed
    result['source']='OSV advisory database; live external lookup'
    with connect() as c:
        for v in result['vulnerabilities']:
            c.execute('insert into events(kind,severity,title,detail_json) values(?,?,?,?)',('dependency_vulnerability','high' if 'HIGH' in str(v['severity']).upper() or 'CRITICAL' in str(v['severity']).upper() else 'medium',f"Dependency advisory: {v['package']} {v['version']} ({v['id']})",json.dumps(v)))
    return result

@app.post('/api/network/pcap')
async def network_pcap(file:UploadFile=File(...),x_nexus_token:Optional[str]=Header(None)):
    auth(x_nexus_token)
    data=await file.read(MAX_UPLOAD+1)
    if len(data)>MAX_UPLOAD: raise HTTPException(413,'PCAP exceeds 20 MB limit')
    filename=safe_upload_name(file.filename, 'capture.pcap')
    try: result=analyze_pcap(data,filename)
    except ValueError as e: raise HTTPException(400,str(e))
    if result.get('status')=='completed':
        with connect() as c:
            c.execute('insert into events(kind,severity,title,detail_json) values(?,?,?,?)',('pcap_analysis','info',f"PCAP analyzed: {result['filename']} ({result['packets']} packets)",json.dumps({'findings':result['findings'],'packets':result['packets']})))
    return result

@app.post('/api/tools/scan')
async def integrated_tool_scan(files:list[UploadFile]=File(...),tool:str=Query(...,pattern='^(semgrep|bandit|osv-scanner)$'),x_nexus_token:Optional[str]=Header(None)):
    auth(x_nexus_token)
    if not files or len(files)>30: raise HTTPException(413,'Choose 1–30 files per scan')
    source=[]; total_bytes=0
    for f in files:
        name=safe_upload_name(f.filename)
        data=await f.read(1_000_001)
        if len(data)>1_000_000: raise HTTPException(413,f'{name} exceeds 1 MB')
        total_bytes += len(data)
        if total_bytes > 10_000_000: raise HTTPException(413,'Combined upload exceeds 10 MB')
        suffix=Path(name).suffix.lower()
        code_types={'.py','.js','.jsx','.ts','.tsx','.sql','.html'}
        manifest_names={'requirements.txt','package.json','package-lock.json','npm-shrinkwrap.json'}
        if tool=='semgrep' and suffix not in code_types: continue
        if tool=='bandit' and suffix!='.py': continue
        if tool=='osv-scanner' and name.lower() not in manifest_names: continue
        try: source.append((name,data.decode('utf-8-sig')))
        except UnicodeDecodeError: continue
    if not source: raise HTTPException(400,'No supported UTF-8 files supplied for '+tool+'. Bandit accepts Python; Semgrep accepts source files; OSV-Scanner accepts supported dependency manifests.')
    result=run_static_tool(tool,source)
    if result.get('status')=='not_installed' and tool in ('semgrep','bandit'):
        # Keep the workspace useful on portable installations without external binaries.
        from .security import scan_source
        local=[]
        for filename,content in source:
            for finding in scan_source(filename,content):
                local.append({'check_id':finding['rule_id'],'test_id':finding['rule_id'],'title':finding['title'],'severity':finding['severity'].upper(),'path':filename,'filename':filename,'start':{'line':finding['line']},'line_number':finding['line'],'message':finding['evidence'],'issue_text':finding['evidence'],'remediation':finding['remediation'],'cwe':finding['cwe'],'engine':'NEXUS built-in rules'})
        result={'tool':tool,'status':'completed_fallback','engine':'NEXUS built-in static rules','external_binary_installed':False,'findings':local,'finding_count':len(local),'message':f'{tool} is not installed; NEXUS ran its built-in static rules instead. Install {tool} for its full rule set.'}
    elif result.get('status')=='not_installed' and tool=='osv-scanner':
        packages=[]; manifests=[]
        for filename,content in source:
            lower=filename.lower()
            try:
                if lower=='requirements.txt': items=parse_requirements(content)
                elif lower=='package.json': items=parse_package_json(json.loads(content))
                elif lower in ('package-lock.json','npm-shrinkwrap.json'): items=parse_package_lock(json.loads(content))
                else: continue
            except (ValueError,TypeError,json.JSONDecodeError): continue
            manifests.append({'filename':filename,'packages_found':len(items)}); packages.extend(items)
        unique={(x['name'].lower(),x['version'],x['ecosystem']):x for x in packages}
        try:
            osv=await osv_lookup(list(unique.values()))
        except httpx.HTTPError as exc:
            raise HTTPException(502,'OSV advisory service could not be reached: '+str(exc)[:180])
        result={'tool':tool,'status':'completed_fallback' if osv['status']=='completed' else osv['status'],'engine':'OSV API fallback','external_binary_installed':False,'findings':osv.get('vulnerabilities',[]),'finding_count':len(osv.get('vulnerabilities',[])),'checked':osv.get('checked',0),'manifests':manifests,'message':'The OSV-Scanner binary is not installed; NEXUS queried the OSV advisory API directly.' if osv['status']=='completed' else 'No pinned dependency versions were found. Use exact pinned versions in requirements.txt or package-lock.json.'}
    result['files_received']=len(source)
    result['execution']='Uploaded source was treated as data and was never executed by NEXUS.'
    if result['status'] in ('completed','completed_fallback'):
        with connect() as c:
            c.execute('insert into events(kind,severity,title,detail_json) values(?,?,?,?)',('integrated_scan','info',f"{tool} scan completed",json.dumps({'finding_count':len(result['findings']),'files':len(source)})))
            for finding in result['findings'][:500]:
                if tool=='semgrep':
                    rule=finding.get('check_id','semgrep'); extra=finding.get('extra',{}); sev=str(extra.get('severity',finding.get('severity','WARNING'))).lower(); loc=finding.get('start',{}); title=finding.get('title') or rule
                    detail={'tool':tool,'rule_id':rule,'severity':sev,'file':finding.get('path'),'line':loc.get('line'),'message':extra.get('message',finding.get('message','')),'remediation':extra.get('fix',finding.get('remediation'))}
                elif tool=='bandit':
                    rule=finding.get('test_id','bandit'); sev=str(finding.get('issue_severity',finding.get('severity','medium'))).lower(); title=finding.get('test_name') or finding.get('title','Bandit finding')
                    detail={'tool':tool,'rule_id':rule,'severity':sev,'file':finding.get('filename'),'line':finding.get('line_number'),'message':finding.get('issue_text',finding.get('message')),'confidence':finding.get('issue_confidence')}
                else:
                    rule=finding.get('id','osv-scanner'); sev=str(finding.get('severity','unknown')).lower(); title=f"OSV finding: {rule}"
                    detail={'tool':tool,'rule_id':rule,'severity':sev,'package':finding.get('package'), 'details':finding}
                c.execute('insert into events(kind,severity,title,detail_json) values(?,?,?,?)',('integrated_finding',sev,title,json.dumps(detail)))
    return result

@app.get('/api/tls/{hostname}')
def tls_check(hostname:str,x_nexus_token:Optional[str]=Header(None)):
    auth(x_nexus_token)
    host=hostname.strip().lower()
    if len(host)>253 or not re.fullmatch(r'[a-z0-9.-]+',host) or '..' in host or host.startswith('.') or host.endswith('.'):
        raise HTTPException(400,'Provide a valid DNS hostname (not a URL or IP address)')
    result=inspect_tls(host)
    return result

@app.get('/api/evolution/metrics')
def evolution_metrics(x_nexus_token:Optional[str]=Header(None)):
    auth(x_nexus_token)
    with connect() as c:
        total=c.execute('select count(*) n from feedback').fetchone()['n']
        confirmed=c.execute("select count(*) n from feedback where verdict='confirmed_threat'").fetchone()['n']
        fp=c.execute("select count(*) n from feedback where verdict='false_positive'").fetchone()['n']
        proposals=c.execute('select status,count(*) n from rules group by status').fetchall()
    return {'feedback_total':total,'confirmed_threats':confirmed,'false_positives':fp,'proposal_statuses':{r['status']:r['n'] for r in proposals},'accuracy':'not statistically estimated; user feedback is not ground truth'}


# Serve the complete single-file NEXUS interface from the same local server.
PROJECT_ROOT = Path(__file__).resolve().parents[2]
@app.get('/', include_in_schema=False)
def nexus_home():
    return FileResponse(PROJECT_ROOT / 'index.html', media_type='text/html')

@app.get('/index.html', include_in_schema=False)
def nexus_index():
    return FileResponse(PROJECT_ROOT / 'index.html', media_type='text/html')
