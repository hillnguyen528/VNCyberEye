# Kiểm tra 1 lô: python3 check.py NN  (đọc bNN.txt + tNN.txt)
import sys,re,json
from icu import args
n=sys.argv[1]; pre='u' if n.startswith('u') else 'b'; n=n.lstrip('u'); src=open(f'{pre}{n}.txt').read().split('\n'); tr=open(f't{"u" if pre=="u" else ""}{n}.txt').read().rstrip('\n').split('\n')
S={int(l.split('\t',1)[0]):l.split('\t',1)[1] for l in src}; T={}
for l in tr:
    if not l.strip(): continue
    a,b=l.split('\t',1); T[int(a)]=b
bad=[]
ph=lambda s:(lambda a: sorted(a) if a is not None else ['<ICU lỗi>'])(args(s))
tags=lambda s:sorted(re.findall(r'</?\w+[^>]*>',s))
code=lambda s:sorted(re.findall(r'`[^`]+`',s))
for k in S:
    if k not in T: bad.append((k,'THIẾU')); continue
    if ph(S[k])!=ph(T[k]): bad.append((k,'placeholder',ph(S[k]),ph(T[k])))
    if len(tags(S[k]))!=len(tags(T[k])): bad.append((k,'thẻ'))
    if code(S[k])!=code(T[k]): bad.append((k,'code',code(S[k])[:3]))
extra=[k for k in T if k not in S]
print(f'lô {n}: {len(T)}/{len(S)}', 'OK' if not bad and not extra else '', bad[:15], extra[:5])
