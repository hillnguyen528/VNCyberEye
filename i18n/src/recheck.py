import json
tr=json.load(open('tr.json'))
SRC='../wzb/wazuh/public/'
files=['wazuh.chunk.2.js','wazuh.plugin.js','wazuh.chunk.10.js','wazuh.chunk.12.js','../../wazuhCore/public/wazuhCore.plugin.js']
allt=''.join(open(SRC+f,encoding='utf-8').read() for f in files)
bad={}
for s in tr:
    q=json.dumps(s)  # same escaping as source mostly
    for pat in ['==='+q,'=='+q,q+'===',q+'!==','!=='+q,'case'+q+':','case '+q+':','['+q+']','includes('+q,'indexOf('+q,'startsWith('+q,q+':', 'has('+q,'get('+q,"'"+s+"'"]:
        if pat in allt: bad[s]=pat; break
    if s not in bad and ('`'+s+'`' in allt or '${'+s in allt): bad[s]='tmpl'
print(len(bad))
for s,p in bad.items(): print(repr(s),'<-',p)
json.dump(sorted(bad),open('bad2.json','w'),ensure_ascii=False)
