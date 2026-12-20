import re,json,sys,collections
SRC='../wzb/wazuh/public/'
files=['wazuh.chunk.2.js','wazuh.plugin.js','wazuh.chunk.4.js','wazuh.chunk.5.js','wazuh.chunk.6.js','wazuh.chunk.8.js','wazuh.chunk.9.js','wazuh.chunk.10.js','wazuh.chunk.12.js','../../wazuhCore/public/wazuhCore.plugin.js']
KEYS='title|description|label|name|placeholder|children|tooltip|content|buttonLabel|betaBadgeLabel|customLabel|text|header|emptyMessage|helpText|subtitle|prepend|append|noItemsMessage|message|confirmButtonText|cancelButtonText|legend|tooltipContent|"aria-label"|footer|body|hint|info|warning|defaultMessage'
STR=r'"((?:[^"\\\n]|\\.){2,300})"'
pk=re.compile(r'(?<![\w$.])('+KEYS+r'):'+STR)
ce=re.compile(r'createElement\([\w$.\[\]"]{1,120},(?:null|\{[^{}]{0,400}\}),'+STR+r'\)')
def ok(s):
    if not re.search(r'[A-Za-z]{2}',s): return False
    if not re.match(r'[A-Z]',s): 
        return ' ' in s and re.match(r'[a-z]',s) is not None and not re.search(r'[._/]\w',s)
    if re.fullmatch(r'[A-Z0-9_\-.]+',s): return False   # IDs/acronyms
    if re.search(r'https?:|^\w+(\.\w+)+$|\$\{|<\w|[{}]',s): return False
    return True
cnt=collections.Counter(); where=collections.defaultdict(set)
for f in files:
    t=open(SRC+f,encoding='utf-8').read()
    for m in pk.finditer(t):
        if m.group(1)=='defaultMessage': continue
        s=m.group(2)
        if ok(s): cnt[s]+=1; where[s].add(f)
    for m in ce.finditer(t):
        s=m.group(1)
        if ok(s): cnt[s]+=1; where[s].add(f)
json.dump({s:sorted(where[s]) for s in cnt},open('cands.json','w'),ensure_ascii=False,indent=0)
print(len(cnt)); 
for s,c in cnt.most_common(40): print(c,repr(s))
