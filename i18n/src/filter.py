import re,json
c=json.load(open('cands.json'))
SRC='../wzb/wazuh/public/'
allt=''.join(open(SRC+f,encoding='utf-8').read() for f in ['wazuh.chunk.2.js','wazuh.plugin.js','wazuh.chunk.4.js','wazuh.chunk.5.js','wazuh.chunk.6.js','wazuh.chunk.8.js','wazuh.chunk.9.js','wazuh.chunk.10.js','wazuh.chunk.12.js','../../wazuhCore/public/wazuhCore.plugin.js'])
bad={}
lit=re.compile(r'"((?:[^"\\\n]|\\.){2,300})"')
for m in lit.finditer(allt):
    s=m.group(1)
    if s not in c: continue
    pre=allt[max(0,m.start()-25):m.start()]; post=allt[m.end():m.end()+4]
    r=None
    if re.search(r'[!=]==?\s*$',pre) or re.match(r'\s*[!=]==?',post): r='cmp'
    elif re.search(r'case\s*$',pre): r='case'
    elif re.search(r'[{,]\s*$',pre) and post.startswith(':'): r='objkey'
    elif re.search(r'\[\s*$',pre) and post.startswith(']'): r='index'
    elif re.search(r'(includes|indexOf|startsWith|endsWith|match|has|get)\(\s*$',pre): r='call'
    elif re.search(r'(?<![\w$])(id|value|key|field|type|tab|section|module|path|href)\s*:\s*$',pre): r='valuekey'
    if r: bad.setdefault(s,r)
keep={};drop={}
for s in c:
    if ' ' not in s and re.search(r'[a-z][A-Z]|-\d|_',s): drop[s]='id'
    elif s in bad: drop[s]=bad[s]
    else: keep[s]=c[s]
json.dump(sorted(keep),open('keep.json','w'),ensure_ascii=False,indent=0)
json.dump(drop,open('drop.json','w'),ensure_ascii=False,indent=0)
print(len(keep),len(drop))
for s,r in drop.items():
    if r!='id': print(r,repr(s))
