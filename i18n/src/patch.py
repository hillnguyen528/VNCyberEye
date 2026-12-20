import re,json,os
tr=json.load(open('tr.json'))
for s in json.load(open('bad2.json')): tr.pop(s,None)  # chuỗi bị mã dùng để so sánh (recheck.py)
KEYS='title|description|label|name|placeholder|children|tooltip|content|buttonLabel|betaBadgeLabel|customLabel|text|header|emptyMessage|helpText|subtitle|prepend|append|noItemsMessage|message|confirmButtonText|cancelButtonText|legend|tooltipContent|"aria-label"|footer|body|hint|info|warning'
STR=r'"((?:[^"\\\n]|\\.){2,300})"'
pk=re.compile(r'(?<![\w$.])('+KEYS+r'):'+STR)
ce=re.compile(r'(createElement\([\w$.\[\]"]{1,120},(?:null|\{[^{}]{0,400}\}),)'+STR+r'\)')
enc=lambda s: json.dumps(s)  # ascii-escaped
total=0
files=['wazuh.chunk.2.js','wazuh.plugin.js','wazuh.chunk.4.js','wazuh.chunk.5.js','wazuh.chunk.6.js','wazuh.chunk.8.js','wazuh.chunk.9.js','wazuh.chunk.10.js','wazuh.chunk.12.js']
paths=['out/wazuh/public/'+f for f in files]+['out/wazuhCore/public/wazuhCore.plugin.js']
changed=[]
for p in paths:
    t=open(p,encoding='utf-8').read(); n=0
    def f1(m):
        global n
        s=m.group(2)
        if s in tr: return m.group(1)+':'+enc(tr[s])
        return m.group(0)
    def f2(m):
        s=m.group(2)
        if s in tr: return m.group(1)+enc(tr[s])+')'
        return m.group(0)
    t2=pk.sub(f1,t); t2=ce.sub(f2,t2)
    # widget lỗ hổng của agent so nhãn mức độ (đã dịch) với vulnerability.severity (tiếng Anh): đổi nhãn về khóa tiếng Anh trước khi so
    old='v.key.toUpperCase()===severity.toUpperCase()'
    if old in t2:
        t2=t2.replace(old,'v.key.toUpperCase()===(({"NGHI\\u00caM TR\\u1eccNG":"CRITICAL","CAO":"HIGH","TRUNG B\\u00ccNH":"MEDIUM","TH\\u1ea4P":"LOW"})[severity.toUpperCase()]||severity.toUpperCase())')
    if t2!=t:
        open(p,'w',encoding='utf-8').write(t2); changed.append(p)
        print(p, sum(1 for _ in pk.finditer(t)) )
print('changed',len(changed))
open('changed.txt','w').write('\n'.join(changed))
