import re
def args(s):
    """Tên đối số ICU (kể cả lồng trong nhánh plural/select). Trả None nếu ngoặc lệch."""
    out=set(); i=0; n=len(s)
    def msg(i, depth):
        while i<n:
            c=s[i]
            if c=="'" and i+1<n and s[i+1] in "{}'": i+=2; continue
            if c=='{':
                i=arg(i+1, depth)
                if i is None: return None
                continue
            if c=='}':
                return i if depth>0 else None
            i+=1
        return i if depth==0 else None
    def arg(i, depth):
        m=re.match(r'\s*([\w.]+)\s*(,\s*(\w+)\s*(,)?)?\s*', s[i:])
        if not m: # không phải arg (vd. JSON) -> bỏ qua tới }
            j=s.find('}',i); return j+1 if j>=0 else None
        name, typ = m.group(1), m.group(3); out.add(name); i+=m.end()
        if typ in ('plural','select','selectordinal'):
            while i<n and s[i]!='}':
                m2=re.match(r'\s*(=?[\w-]+:?\s*\d*)\s*\{', s[i:])
                if not m2:
                    m3=re.match(r'\s*offset:\s*\d+\s*',s[i:])
                    if m3: i+=m3.end(); continue
                    if s[i].isspace(): i+=1; continue
                    return None
                i+=m2.end(); j=msg(i, depth+1)
                if j is None: return None
                i=j+1
            return i+1
        j=s.find('}',i); return j+1 if j>=0 else None
    r=msg(0,0)
    return out if r is not None else None
