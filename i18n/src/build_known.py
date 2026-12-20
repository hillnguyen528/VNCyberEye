# Gom bản dịch đã có -> known.json {en: vi}; xuất các câu tiếng Anh DUY NHẤT còn thiếu thành lô u*.txt
import json,glob,re,os
allm=json.load(open('all_messages.json'))
vi=json.load(open('../vi-VN.json'))['messages']
unesc=lambda s:s.replace('\\n','\n').replace('\\t','\t').replace('\\\\','\\')
esc=lambda s:s.replace('\\','\\\\').replace('\n','\\n').replace('\t','\\t')
known={}
for k,v in vi.items():
    if k in allm: known.setdefault(allm[k],v)
def load_pair(bfile,tfile):
    src={int(l.split('\t',1)[0]):unesc(l.split('\t',1)[1]) for l in open(bfile).read().split('\n') if l}
    tr={int(l.split('\t',1)[0]):unesc(l.split('\t',1)[1]) for l in open(tfile).read().rstrip('\n').split('\n') if l.strip()}
    for i,en in src.items():
        if i in tr: known.setdefault(en,tr[i])
for t in sorted(glob.glob('t[0-9][0-9].txt')): load_pair('b'+t[1:],t)
for t in sorted(glob.glob('tu[0-9][0-9].txt')): load_pair('u'+t[2:],t)
json.dump(known,open('known.json','w'),ensure_ascii=False,indent=0)
need=sorted({m for k,m in allm.items() if k not in vi and m not in known and m.strip()})
print('đã biết',len(known),'câu duy nhất còn thiếu',len(need),'ký tự',sum(map(len,need)))
if os.environ.get('SPLIT'):
    for f in glob.glob('u[0-9][0-9].txt'): os.remove(f)
    b=[];cur=[];n=0
    for m in need:
        if cur and n+len(m)>6500: b.append(cur);cur=[];n=0
        cur.append(m);n+=len(m)
    if cur:b.append(cur)
    for i,x in enumerate(b): open(f'u{i:02d}.txt','w').write('\n'.join(f'{j+1}\t{esc(m)}' for j,m in enumerate(x)))
    print(len(b),'lô u:',[len(x) for x in b])
