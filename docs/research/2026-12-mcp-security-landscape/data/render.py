import json,re,collections
C=collections.Counter
out=json.load(open('catalog.json'))
def catch(r):
    d=r['desc'].lower()
    if r['cls'] in ('CMDI','CODE','SQLI','PATH','SSRF','DESER'):
        if r['scope'] in ('MCP server','platform w/ MCP feature','gateway/proxy') and re.search(r'tool|argument|parameter|param|caller|mcp client|prompt',d): return 'T'
        return 't?'
    if r['cls']=='NET': return 'C'
    return 'N'
def fixst(r):
    f=r['fix2']
    if f.startswith('none') : return 'open?'
    if f=='?': return '?'
    if f=='None': return 'open?'
    return 'fixed'
for r in out: r['catch']=catch(r); r['fs']=fixst(r)
print('catch',C(r['catch'] for r in out))
print('catch server',C(r['catch'] for r in out if r['scope']=='MCP server'))
print('fix',C(r['fs'] for r in out))
print('fix by month',[(m,C(r['fs'] for r in out if r['date'].startswith(m))) for m in ('2026-10','2026-11','2026-12')])
print('lang by class (known lang only)')
for c in ['CMDI','PATH','SSRF','SQLI','CODE','NET','AUTHZ']:
    print(c,C(r['lang'] for r in out if r['cls']==c).most_common())
print('month totals',C(r['date'][:7] for r in out))
print('crit>=9',len([r for r in out if r['score'] and float(r['score'])>=9]))
print('lang x scope=server',C(r['lang'] for r in out if r['scope']=='MCP server'))
lines=[]
for m,name in (('2026-10','October 2026'),('2026-11','November 2026'),('2026-12','December 2026 (1-13)')):
    rows=[r for r in out if r['date'].startswith(m)]
    lines.append(f'\n#### {name}: {len(rows)} entries\n')
    lines.append('| Date | ID | Scope | Lang | Class | CVSS | Fixed in | Taint? | In repo? | Root cause (advisory text, truncated) |')
    lines.append('|---|---|---|---|---|---|---|---|---|---|')
    for r in rows:
        d=re.sub(r'\s+',' ',r['desc']).replace('|','/').replace('&#8211;','-').replace('&lt;','<').replace('&gt;','>')
        d=d[:170]+('…' if len(d)>170 else '')
        idl=f"[{r['id']}]({r['url']})"
        if r['ghsa'] and not r['id'].startswith('GHSA'): idl+=f" / [{r['ghsa']}](https://github.com/advisories/{r['ghsa']})"
        fx=r['fix2'] if len(r['fix2'])<28 else r['fix2'][:25]+'…'
        lines.append(f"| {r['date']} | {idl} | {r['scope']} | {r['lang']} | {r['cls']} | {r['score'] or '-'} | {fx} | {r['catch']} | {r['known']} | {d} |")
open('table.md','w').write('\n'.join(lines)+'\n')
