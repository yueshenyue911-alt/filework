import fitz, re, os
SRC = 'work/2.pdf'
OUT = 'work/错题集.pdf'
doc = fitz.open(SRC)
sets = [
('片段阅读','一',2,121.6,[1,4,9]),('片段阅读','二',5,531.45,[2,6,14,15]),
('片段阅读','三',9,531.45,[1,4,5,14,15]),('片段阅读','四',13,319.05,[4,7,12,14]),
('片段阅读','五',17,90.2,[1,6,7,9]),('片段阅读','六',20,547.77,[4]),
('片段阅读','七',24,319.05,[1,12,15]),('片段阅读','八',27,719.37,[5,9,13]),
('语句表达','一',36,109.65,[5,11,18,20,21,25,28]),
('语句表达','二',45,384.33,[2,3,5,10,11,13,14,17,20,24,27,28]),
('语句表达','三',53,482.37,[4,5,7,9,14,16,26,30]),
('语句表达','四',61,466.05,[2,10,12]),
('逻辑填空','一',95,109.65,[3,5,9,10,11,14,15])]
heads = [(5,531.45),(9,531.45),(13,319.05),(17,90.2),(20,547.77),(24,319.05),(27,719.37),(32,72.93),(36,109.65),(45,384.33),(53,482.37),(61,466.05),(70,155.61),(77,613.17),(86,72.93),(95,109.65),(97,645.81),(99,719.37),(102,72.93)]
questions=[]
for section, ex, sp, sy, wanted in sets:
    ep, ey = next(((p,y) for p,y in heads if p>sp), (sp+8,72.0))
    starts=[]
    for pi in range(sp,min(ep+1,len(doc))):
        ymin=sy+15 if pi==sp else 60
        ymax=ey-4 if pi==ep else 785
        for b in doc[pi].get_text('blocks'):
            x0,y0,x1,y1,txt=b[:5]
            m=re.match(r'^(\d{1,2})[.．、]', ' '.join(txt.split()))
            if m and x0>=90 and ymin<=y0<ymax:
                starts.append((pi,float(y0),int(m.group(1))))
    starts.sort()
    for qn in wanted:
        ix=next((i for i,z in enumerate(starts) if z[2]==qn),None)
        if ix is None: raise RuntimeError(f'Missing {section} exercise {ex} question {qn}')
        questions.append((section,ex,qn,starts[ix],starts[ix+1] if ix+1<len(starts) else (ep,ey,-1)))
if len(questions)!=64: raise RuntimeError(f'Expected 64 questions, found {len(questions)}')
W,H=595.5,842.0
margin=36
content_w=W-2*margin
scale=content_w/(535-70)
out=fitz.open()
page=out.new_page(width=W,height=H)
y=38
for section,ex,qn,a,b in questions:
    p1,y1,_=a
    p2,y2,_=b
    if p1==p2:
        clips=[(p1,fitz.Rect(70,y1-3,535,min(785,y2-7)))]
    else:
        clips=[(p1,fitz.Rect(70,y1-3,535,785))]
        clips += [(pi,fitz.Rect(70,68,535,785)) for pi in range(p1+1,p2)]
        clips.append((p2,fitz.Rect(70,68,535,max(70,y2-7))))
    for pi,clip in clips:
        if clip.height<=0: continue
        h=clip.height*scale
        if y+h>H-34:
            page=out.new_page(width=W,height=H)
            y=34
        target=fitz.Rect(margin,y,margin+content_w,y+h)
        page.show_pdf_page(target,doc,pi,clip=clip,keep_proportion=False)
        y+=h
    y+=17
os.makedirs(os.path.dirname(OUT),exist_ok=True)
out.save(OUT,garbage=4,deflate=True)
print(f'CREATED {OUT}: {len(questions)} questions, {len(out)} pages, {os.path.getsize(OUT)} bytes')
