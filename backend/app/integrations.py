"""Optional, defensive integrations for NEXUS. Uploaded content is never executed."""
from __future__ import annotations
import json, os, re, shutil, socket, ssl, subprocess, tempfile, time
from pathlib import Path
from urllib.parse import urlparse
import httpx

MAX_UPLOAD = 20 * 1024 * 1024

def parse_requirements(text: str):
    out=[]
    for raw in text.splitlines():
        line=raw.strip()
        if not line or line.startswith(('#','-','--')): continue
        m=re.match(r'^([A-Za-z0-9_.-]+)\s*(?:==|===)\s*([A-Za-z0-9_.+-]+)',line)
        if m: out.append({'name':m.group(1),'version':m.group(2),'ecosystem':'PyPI'})
    return out

def parse_package_json(data: dict):
    deps={}
    for key in ('dependencies','devDependencies','optionalDependencies'):
        deps.update(data.get(key,{}) or {})
    return [{'name':n,'version':v.lstrip('^~>=<'),'ecosystem':'npm'} for n,v in deps.items() if isinstance(v,str) and re.match(r'^[\^~]?\d',v)]

def parse_package_lock(data: dict):
    out=[]
    for path,pkg in (data.get('packages') or {}).items():
        name=pkg.get('name') or (path.split('node_modules/')[-1] if 'node_modules/' in path else '')
        version=pkg.get('version')
        if name and version: out.append({'name':name,'version':version,'ecosystem':'npm'})
    if not out:
        def walk(deps):
            for name,pkg in (deps or {}).items():
                if pkg.get('version'): out.append({'name':name,'version':pkg['version'],'ecosystem':'npm'})
                walk(pkg.get('dependencies'))
        walk(data.get('dependencies'))
    return out

async def osv_lookup(packages):
    if not packages: return {'packages':[],'vulnerabilities':[],'checked':0,'provider':'OSV','status':'no_pinned_dependencies'}
    queries=[{'package':{'name':p['name'],'ecosystem':p['ecosystem']},'version':p['version']} for p in packages]
    findings=[]
    async with httpx.AsyncClient(timeout=20, follow_redirects=False) as client:
        for start in range(0,len(queries),100):
            response=await client.post('https://api.osv.dev/v1/querybatch',json={'queries':queries[start:start+100]})
            response.raise_for_status()
            results=response.json().get('results',[])
            for idx,item in enumerate(results):
                pkg=packages[start+idx]
                for vuln in item.get('vulns',[]):
                    aliases=vuln.get('aliases',[])
                    sev='UNKNOWN'
                    for s in vuln.get('severity',[]):
                        if s.get('type') in ('CVSS_V3','CVSS_V4'):
                            sev=s.get('score','UNKNOWN'); break
                    findings.append({'package':pkg['name'],'version':pkg['version'],'ecosystem':pkg['ecosystem'],'id':vuln.get('id'),'aliases':aliases,'summary':vuln.get('summary') or vuln.get('details','')[:500],'severity':sev,'modified':vuln.get('modified'),'references':[x.get('url') for x in vuln.get('references',[])[:5]]})
    return {'packages':packages,'vulnerabilities':findings,'checked':len(packages),'provider':'OSV','status':'completed','note':'A missing advisory is not proof that a package is secure.'}

def tool_status():
    return {name:{'available':bool(shutil.which(name)),'path':shutil.which(name)} for name in ('semgrep','bandit','osv-scanner','tshark')}

def run_static_tool(tool, files):
    exe=shutil.which(tool)
    if not exe: return {'tool':tool,'status':'not_installed','findings':[],'message':f'{tool} is not installed.'}
    with tempfile.TemporaryDirectory(prefix='nexus-scan-') as td:
        root=Path(td)
        for name,content in files:
            safe=Path(name).name
            if not safe or safe in ('.','..'): continue
            target=root/safe
            target.write_text(content,encoding='utf-8')
        if tool=='semgrep': cmd=[exe,'scan','--json','--quiet',str(root)]
        elif tool=='bandit': cmd=[exe,'-r',str(root),'-f','json']
        else: cmd=[exe,'scan','-r',str(root),'--format','json']
        try:
            p=subprocess.run(cmd,capture_output=True,text=True,timeout=90,check=False, shell=False)
            raw=json.loads(p.stdout or '{}')
            if tool=='semgrep': findings=raw.get('results',[])
            elif tool=='bandit': findings=raw.get('results',[])
            else: findings=raw.get('results',raw.get('vulnerabilities',[]))
            return {'tool':tool,'status':'completed' if p.returncode in (0,1) else 'error','exit_code':p.returncode,'findings':findings,'stderr':p.stderr[-1500:]}
        except subprocess.TimeoutExpired: return {'tool':tool,'status':'timeout','findings':[],'message':'Scan exceeded 90 seconds.'}
        except (json.JSONDecodeError, OSError) as e: return {'tool':tool,'status':'error','findings':[],'message':str(e)[:500]}

def inspect_tls(hostname, port=443):
    ctx=ssl.create_default_context()
    try:
        with socket.create_connection((hostname,port),timeout=5) as raw:
            with ctx.wrap_socket(raw,server_hostname=hostname) as sock:
                cert=sock.getpeercert(); cipher=sock.cipher()
                return {'hostname':hostname,'status':'valid' if cert else 'unknown','subject':dict(x[0] for x in cert.get('subject',[])),'issuer':dict(x[0] for x in cert.get('issuer',[])),'not_before':cert.get('notBefore'),'not_after':cert.get('notAfter'),'subject_alt_names':[v for k,v in cert.get('subjectAltName',[]) if k=='DNS'][:30],'tls_version':sock.version(),'cipher':cipher[0] if cipher else None,'hostname_verified':True}
    except Exception as e: return {'hostname':hostname,'status':'error','error':str(e)[:300],'hostname_verified':False}

def _analyze_classic_pcap_native(data: bytes, filename: str):
    """Small standard-library fallback for classic Ethernet PCAP files."""
    if len(data) < 24:
        raise ValueError('PCAP global header is incomplete')
    magic=data[:4]
    formats={b'\xd4\xc3\xb2\xa1':('<','micro'),b'\xa1\xb2\xc3\xd4':('>','micro'),
             b'\x4d\x3c\xb2\xa1':('<','nano'),b'\xa1\xb2\x3c\x4d':('>','nano')}
    if magic not in formats:
        raise ValueError('Unsupported classic PCAP byte order or file format')
    endian,_=formats[magic]
    try: major,minor,_,_,snaplen,network=__import__('struct').unpack(endian+'HHIIII',data[4:24])
    except Exception: raise ValueError('Invalid PCAP global header')
    if major != 2 or minor not in (2,3,4): raise ValueError('Unsupported PCAP version')
    if network != 1: raise ValueError('Native fallback supports Ethernet PCAP only; install Scapy for other link types/PCAPNG')
    import struct, ipaddress
    count=0; protocols={}; ports={}; pairs={}; dns=0; cleartext=0; syns={}; samples=[]; offset=24
    while offset+16 <= len(data) and count < 250000:
        try: _,_,incl,orig=struct.unpack(endian+'IIII',data[offset:offset+16])
        except struct.error: break
        offset += 16
        if incl > snaplen or incl > len(data)-offset: break
        pkt=data[offset:offset+incl]; offset += incl; count += 1
        if len(pkt)<14: continue
        ethertype=struct.unpack('!H',pkt[12:14])[0]; pos=14
        if ethertype==0x0800:
            if len(pkt)<pos+20: continue
            ihl=(pkt[pos]&15)*4
            if ihl<20 or len(pkt)<pos+ihl: continue
            proto=pkt[pos+9]
            src=str(ipaddress.IPv4Address(pkt[pos+12:pos+16])); dst=str(ipaddress.IPv4Address(pkt[pos+16:pos+20])); pos+=ihl
        elif ethertype==0x86DD:
            if len(pkt)<pos+40: continue
            proto=pkt[pos+6]
            src=str(ipaddress.IPv6Address(pkt[pos+8:pos+24])); dst=str(ipaddress.IPv6Address(pkt[pos+24:pos+40])); pos+=40
        else: continue
        pname='TCP' if proto==6 else 'UDP' if proto==17 else str(proto)
        protocols[pname]=protocols.get(pname,0)+1
        if proto not in (6,17) or len(pkt)<pos+4: continue
        sp,dp=struct.unpack('!HH',pkt[pos:pos+4])
        ports[str(dp)]=ports.get(str(dp),0)+1
        pair=f'{src} → {dst}'; pairs[pair]=pairs.get(pair,0)+1
        if proto==6:
            if len(pkt)>=pos+14:
                flags=pkt[pos+13]
                if flags&0x02 and not flags&0x10: syns[src]=syns.get(src,0)+1
        if dp==53 or sp==53:
            dns+=1
        if dp in (21,23,80,110,143,8080) or sp in (21,23,80,110,143,8080): cleartext+=1
        if len(samples)<20: samples.append({'source':src,'destination':dst,'protocol':pname,'source_port':sp,'destination_port':dp})
    if count==0: raise ValueError('No readable Ethernet packets were found in this PCAP')
    findings=[]
    for src,n in syns.items():
        if n>=30: findings.append({'severity':'medium','type':'syn_burst','source':src,'count':n,'description':'Many TCP SYN packets without observed ACK flags; may indicate scanning or an incomplete capture.'})
    for port,n in ports.items():
        if int(port) in (21,23,110,143): findings.append({'severity':'low','type':'legacy_or_cleartext_port','port':int(port),'count':n,'description':'Traffic used a legacy or commonly cleartext service port; payload was not inspected.'})
    if cleartext: findings.append({'severity':'info','type':'cleartext_service_ports','count':cleartext,'description':'Packets used ports commonly associated with cleartext protocols; this is a port-based indicator only.'})
    return {'status':'completed','filename':Path(filename).name,'packets':count,'protocols':protocols,
            'destination_ports':dict(sorted(ports.items(),key=lambda x:x[1],reverse=True)[:20]),
            'top_connections':dict(sorted(pairs.items(),key=lambda x:x[1],reverse=True)[:20]),
            'dns_packet_count':dns,'dns_nxdomain_responses':0,'top_dns_queries':{},
            'cleartext_port_packets':cleartext,'samples':samples,'findings':findings,
            'engine':'NEXUS native PCAP parser','limitations':['Classic Ethernet PCAP only in native fallback; install Scapy for PCAPNG and additional link types.',
            'Offline capture only; no live interception.','Port-based cleartext indicators do not inspect or prove payload contents.','Capture may be incomplete or truncated.']}

def analyze_pcap(data: bytes, filename: str):
    if len(data)>MAX_UPLOAD: raise ValueError('PCAP exceeds 20 MB limit')
    if not filename.lower().endswith(('.pcap','.pcapng')): raise ValueError('Only .pcap and .pcapng files are accepted')
    try:
        from scapy.utils import PcapReader
        from scapy.layers.inet import IP, TCP, UDP
        from scapy.layers.inet6 import IPv6
        from scapy.layers.dns import DNS, DNSQR
    except ImportError:
        if filename.lower().endswith('.pcap'):
            return _analyze_classic_pcap_native(data, filename)
        return {'status':'dependency_missing','message':'PCAPNG parsing requires Scapy. Run INSTALL_WINDOWS.bat to install project dependencies.','packets':0,'findings':[],'engine':'none'}
    import tempfile
    with tempfile.NamedTemporaryFile(suffix=Path(filename).suffix) as f:
        f.write(data); f.flush()
        try: packets=PcapReader(f.name)
        except Exception as e: raise ValueError(f'Invalid capture: {e}')
        count=0; protocols={}; ports={}; pairs={}; dns=0; dns_queries={}; dns_nxdomain=0; cleartext=0; syns={}; samples=[]
        try:
            for pkt in packets:
                count+=1
                if count>250000: break
                try:
                    ip=pkt.getlayer(IP) or pkt.getlayer(IPv6)
                except Exception:
                    continue
                if not ip: continue
                src,dst=ip.src,ip.dst
                proto='TCP' if pkt.haslayer(TCP) else 'UDP' if pkt.haslayer(UDP) else str(ip.nh if hasattr(ip,'nh') else ip.proto)
                protocols[proto]=protocols.get(proto,0)+1
                l4=pkt.getlayer(TCP) or pkt.getlayer(UDP)
                if l4:
                    dp=int(l4.dport); sp=int(l4.sport); ports[str(dp)]=ports.get(str(dp),0)+1
                    pairs[f'{src} → {dst}']=pairs.get(f'{src} → {dst}',0)+1
                    if pkt.haslayer(TCP) and int(l4.flags)&0x02 and not int(l4.flags)&0x10: syns[src]=syns.get(src,0)+1
                    if dp==53 or sp==53: dns+=1
                    if pkt.haslayer(DNS):
                        dns_layer=pkt.getlayer(DNS)
                        if int(dns_layer.qr)==0 and pkt.haslayer(DNSQR):
                            qname=pkt.getlayer(DNSQR).qname.decode('utf-8','replace').rstrip('.')
                            dns_queries[qname]=dns_queries.get(qname,0)+1
                        elif int(dns_layer.qr)==1 and int(dns_layer.rcode)==3: dns_nxdomain+=1
                    if dp in (21,23,80,110,143,8080) or sp in (21,23,80,110,143,8080): cleartext+=1
                    if len(samples)<20: samples.append({'source':src,'destination':dst,'protocol':proto,'source_port':sp,'destination_port':dp})
        except Exception as e:
            raise ValueError(f'Could not parse capture: {str(e)[:250]}')
        finally:
            try: packets.close()
            except Exception: pass
        findings=[]
        for ip,n in syns.items():
            if n>=30: findings.append({'severity':'medium','type':'syn_burst','source':ip,'count':n,'description':'Many SYN packets without observed ACK flags; may indicate scanning or incomplete capture.'})
        for port,n in ports.items():
            if int(port) in (23,21,110,143) and n: findings.append({'severity':'low','type':'legacy_or_cleartext_port','port':int(port),'count':n,'description':'Traffic used a legacy or commonly cleartext service port; payload was not inspected.'})
        if cleartext: findings.append({'severity':'info','type':'cleartext_service_ports','count':cleartext,'description':'Packets used ports commonly associated with cleartext protocols; this is a port-based indicator only.'})
        if len(dns_queries)>=100 and sum(dns_queries.values())>=150: findings.append({'severity':'medium','type':'high_dns_query_variety','unique_domains':len(dns_queries),'description':'The capture contains a high variety of queried DNS names; this may be normal for busy clients and requires context.'})
        if dns_nxdomain>=10 and dns_nxdomain/max(1,dns_nxdomain+len(dns_queries))>=0.25: findings.append({'severity':'medium','type':'dns_nxdomain_burst','responses':dns_nxdomain,'description':'Many DNS NXDOMAIN responses were observed; possible typo, misconfiguration or suspicious algorithmic queries.'})
        return {'status':'completed','filename':Path(filename).name,'packets':count,'protocols':protocols,'destination_ports':dict(sorted(ports.items(),key=lambda x:x[1],reverse=True)[:20]),'top_connections':dict(sorted(pairs.items(),key=lambda x:x[1],reverse=True)[:20]),'dns_packet_count':dns,'dns_nxdomain_responses':dns_nxdomain,'top_dns_queries':dict(sorted(dns_queries.items(),key=lambda x:x[1],reverse=True)[:20]),'cleartext_port_packets':cleartext,'samples':samples,'findings':findings,'limitations':['Offline capture only; no live interception.','Port-based cleartext indicators do not inspect or prove payload contents.','Capture may be incomplete or truncated.']}
