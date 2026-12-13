import json,re,glob,collections
known=set(open('known_ids.txt').read().split())
nvd=json.load(open('nvd_all.json'))
gh={}
for f in glob.glob('ghsa/*.json'):
    try: d=json.load(open(f))
    except Exception: continue
    if not isinstance(d,list): continue
    for a in d: gh[a['ghsa_id']]=a
ghcve={a['cve_id']:a for a in gh.values() if a.get('cve_id')}
hits=[l.split(' | ') for l in open('mcp_hits.txt').read().splitlines()]
NOISE=re.compile(r'Linux kernel|bRPC|mcpack|MCPWM|mcp2200|mcp2221|mcp3911|mcp4821|Microchip',re.I)
recs={}
def add(id_,date,score,cwes,desc,url,eco,fix,ghsa):
    recs[id_]=dict(id=id_,date=date,score=score,cwes=cwes,desc=desc,url=url,eco=eco,fix=fix,ghsa=ghsa)
for k,c in nvd.items():
    d=[x['value'] for x in c['descriptions'] if x['lang']=='en'][0]
    if NOISE.search(d): continue
    m=c.get('metrics',{});sc=None
    for key in ('cvssMetricV40','cvssMetricV31','cvssMetricV30'):
        if m.get(key): sc=m[key][0]['cvssData']['baseScore'];break
    cw=sorted({x['value'] for w in c.get('weaknesses',[]) for x in w['description'] if x['value'].startswith('CWE')})
    a=ghcve.get(k); eco='';fix='';g=''
    if a:
        g=a['ghsa_id']
        vs=a.get('vulnerabilities') or []
        eco=','.join(sorted({(v.get('package') or {}).get('ecosystem') or '' for v in vs}-{''}))
        fix=';'.join(sorted({str(v.get('first_patched_version')) for v in vs if v.get('first_patched_version')}))
    add(k,c['published'][:10],sc,cw,d,f'https://nvd.nist.gov/vuln/detail/{k}',eco,fix,g)
for h in hits:
    date,g,cve=h[0],h[1],h[2]
    a=gh[g]
    if cve!='None' and cve in recs: continue
    d=(a.get('summary') or '')+'. '+(a.get('description') or '')
    if NOISE.search(d): continue
    vs=a.get('vulnerabilities') or []
    eco=','.join(sorted({(v.get('package') or {}).get('ecosystem') or '' for v in vs}-{''}))
    fix=';'.join(sorted({str(v.get('first_patched_version')) for v in vs if v.get('first_patched_version')}))
    sc=h[5] if h[5]!='None' else None
    add(cve if cve!='None' else g,date,sc,[c['cwe_id'] for c in a.get('cwes') or []],d,a['html_url'],eco,fix,g)
# relevance: must mention MCP / model context protocol
rel=re.compile(r'MCP|model context protocol',re.I)
recs={k:v for k,v in recs.items() if rel.search(v['desc']) or 'mcp' in v['eco'].lower()}
def cls(r):
    c=set(r['cwes']); d=r['desc'].lower()
    if 'dns rebinding' in d or 'dns-rebinding' in d and 'ssrf' not in d[:80]:
        if c & {'CWE-918'} and 'ssrf' in d[:120]: return 'SSRF'
        return 'NET'
    if c & {'CWE-78','CWE-77','CWE-88'} or 'command injection' in d or 'argument injection' in d: return 'CMDI'
    if c & {'CWE-94','CWE-95','CWE-96','CWE-470','CWE-1336'} or 'code injection' in d: return 'CODE'
    if c & {'CWE-89'} or 'sql injection' in d: return 'SQLI'
    if c & {'CWE-502'} or 'deserializ' in d: return 'DESER'
    if c & {'CWE-22','CWE-23','CWE-36','CWE-73','CWE-59','CWE-61'} or 'path traversal' in d: return 'PATH'
    if c & {'CWE-918'} or 'server-side request forgery' in d: return 'SSRF'
    if c & {'CWE-306','CWE-346','CWE-350','CWE-1385','CWE-352','CWE-942','CWE-1327','CWE-1188','CWE-305'} : return 'NET'
    if c & {'CWE-862','CWE-863','CWE-639','CWE-284','CWE-285','CWE-269','CWE-266','CWE-288','CWE-290','CWE-287','CWE-436','CWE-184','CWE-693','CWE-1023','CWE-480','CWE-357','CWE-183','CWE-178','CWE-348','CWE-613','CWE-294','CWE-640','CWE-367','CWE-362','CWE-601','CWE-940','CWE-345','CWE-923','CWE-757','CWE-451'}: return 'AUTHZ'
    if c & {'CWE-200','CWE-201','CWE-209','CWE-212','CWE-214','CWE-522','CWE-532','CWE-798','CWE-319','CWE-321','CWE-552','CWE-202','CWE-524'}: return 'SECRETS'
    if c & {'CWE-400','CWE-770','CWE-1333','CWE-674','CWE-409','CWE-754','CWE-248','CWE-476','CWE-772','CWE-190','CWE-191'}: return 'DOS'
    if c & {'CWE-79'}: return 'XSS'
    if c & {'CWE-829','CWE-427','CWE-494','CWE-347','CWE-340'}: return 'SUPPLY'
    return 'OTHER'
def lang(r):
    e=r['eco'].lower(); d=r['desc']
    if 'npm' in e: return 'TS/JS'
    if 'pip' in e: return 'Python'
    if e: return {'go':'Go','rust':'Rust','nuget':'.NET','maven':'Java'}.get(e.split(',')[0],e)
    if re.search(r'WordPress|from n/a through|Royal MCP|WDS MCP',d): return 'PHP'
    if re.search(r'\.tsx?\b|\.m?js\b|npm|Express|Node\.js|TypeScript|Next\.js|n8n|@\w',d): return 'TS/JS'
    if re.search(r'\.py\b|Python|FastMCP|PyPI|Langflow|LiteLLM|Django',d): return 'Python'
    if re.search(r'\.go\b|\bGo\b|mcp-go|Obot|SiYuan|Nginx UI',d): return 'Go'
    if re.search(r'\.rs\b|Rust',d): return 'Rust'
    if re.search(r'\.java\b|Java|Kotlin|Quarkus',d): return 'Java/Kotlin'
    return '?'
def scope(r):
    d=r['desc']
    if re.search(r'\bSDK\b',d) and re.search(r'Model Context Protocol (TypeScript|Python|Java|Kotlin)|MCP (TypeScript|Python|Java|Kotlin) SDK|rmcp|mcp-go|FastMCP|FrontMCP',d): return 'SDK'
    if re.search(r'Cursor|Junie|claw-code|ZCode|Language Servers for AWS|Continue|Windsurf|workspace configuration|project-controlled|untrusted project|LM Studio|Witsy|Opera|Electerm|Claude Agent SDK|Gemini CLI extension',d): return 'client/host'
    if re.search(r'[Gg]ateway|proxy|[Rr]egistry|MCPHub|MetaMCP|MCPJungle|Obot|Supergateway|Pomerium|1MCP|mcp-remote|Helio|Unla',d): return 'gateway/proxy'
    if re.search(r'WordPress|from n/a through|Royal MCP|ByteCoreStack|WDS MCP',d): return 'WP plugin'
    if re.search(r'Langflow|LiteLLM|n8n\b|Dify|SiYuan|Nginx UI|AutoGPT|LibreChat|Flowise|GitLab|Mattermost|NocoDB|Payload|Next\.js|Storybook|Apache|IBM|Postiz|Heym|JeecgBoot|phpMyFAQ|Wanwu|Mendix|Jenkins|Nezha|ArcadeDB|SurrealDB|Vikunja|ByteStash|Homarr|ServiceStack|Chainlit|AgentScope|PraisonAI|Aspire|Kubeshark|Dagu|ezBookkeeping|Sim |DeepTutor|AgentCrew|Pydantic AI|mcp-use|Open-Generative-AI|Prefab|Crawl4AI|Network-AI|NextCRM|Turbo EA|InnoShop|Tabularis|EdgeEver|Mission|Postiz|vLLM|OpenTelemetry|LangBot|Instatic|LaraDashboard|Trawl|ChatCLI|REBUILD|ideon|OpenHuman|ash_ai|pmo-platform|Uni-CLI|Zuke|Functype|Gearboy|Wheels|SimpleChat|Trigger\.dev|UFO|NullHub|Google OSS Agent Mesh|AIDB|FlowIntel|Revit|Filestash|Metorial|BaaRai|Archestra|Joinly|Concord|Nextcloud|OpenLore|deja-vu|LLM Council|pluggedin|GenOffice|Open Computer Use|Trinity|Odoo|Kortix|conductor|elvix|Splunk|Answer|djust|flyto|Flyto2',d) and not re.search(r'^[^.]{0,60}MCP [Ss]erver (is|enables|provides)',d): return 'platform w/ MCP feature'
    return 'MCP server'
out=[]
for r in recs.values():
    d=r['desc']
    fx=r['fix']
    if not fx:
        m=re.search(r'(?:before|[Pp]rior to|[Uu]pgrad\w+ to(?: version)?)\s+(?:version\s+)?v?([0-9][\w.\-+]*)',d)
        if m: fx=m.group(1).rstrip('.')
        elif re.search(r'through|up to|and earlier',d): fx='none stated (affects "through/up to")'
        else: fx='?'
    r.update(cls=cls(r),lang=lang(r),scope=scope(r),fix2=fx,known='YES' if (r['id'] in known or r['ghsa'] in known) else 'no')
    out.append(r)
out.sort(key=lambda r:(r['date'],r['id']))
json.dump(out,open('catalog.json','w'),indent=0)
print(len(out))
C=collections.Counter
print('class',C(r['cls'] for r in out).most_common())
print('lang',C(r['lang'] for r in out).most_common())
print('scope',C(r['scope'] for r in out).most_common())
print('known',C(r['known'] for r in out))
for s in ['MCP server','gateway/proxy','platform w/ MCP feature','SDK','client/host','WP plugin']:
    print(s,C(r['cls'] for r in out if r['scope']==s).most_common())
srv=[r for r in out if r['scope'] in('MCP server',)]
print('server lang',C(r['lang'] for r in srv).most_common())
for mo in ['2026-10','2026-11','2026-12']:
    print(mo,C(r['cls'] for r in out if r['date'].startswith(mo)).most_common())
    print(mo,'server',C(r['cls'] for r in srv if r['date'].startswith(mo)).most_common())
