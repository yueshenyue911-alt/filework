import fitz,re,os
SRC='work/2.pdf'; OUT='work/错题集.pdf'
D=fitz.open(SRC)
sets=[
('片段阅读',1,2,121.6,[1,4,9]),('片段阅读',2,5,531.45,[2,6,14,15]),('片段阅读',3,9,531.45,[1,4,5,14,15]),('片段阅读',4,13,319.05,[4,7,12,14]),('片段阅读',5,17,90.2,[1,6,7,9]),('片段阅读',6,20,547.77,[4]),('片段阅读',7,24,319.05,[1,12,15]),('片段阅读',8,27,719.37,[5,9,13]),('语句表达',1,36,109.65,[5,11,18,20,21,25,28]),('语句表达',2,45,384.33,[2,3,5,10,11,13,14,17,20,24,27,28]),('语句表达',3,53,482.37,[4,5,7,9,14,16,26,30]),('语句表达',4,61,466.05,[2,10,12]),('逻辑填空',1,95,109.65,[3,5,9,10,11,14,15])]
heads=[(5,531.45),(9,563.1),(13,319.05),(17,90.2),(20,547.77),(24,319.05),(27,719.37),(32,72.93),(36,109.65),(45,384.33),(53,482.37),(61,466.05),(70,155.61),(77,613.17),(86,72.93),(95,109.65),(97,645.81),(99,719.37),(102,72.93)]
page_lines=[]
for p in D:
 arr=[]
 for b in p.get_text('dict')['blocks']:
  for l in b.get('lines',[]):
   s=''.join(sp['text'] for sp in l['spans']).strip()
   if not s: continue
   x0,y0,x1,y1=l['bbox']
   if y0>780 and re.fullmatch(r'\d{1,3}',s): continue
   arr.append((y0,y1,x0,x1,s))
 page_lines.append(arr)
segments=[]
for section,ex,sp,sy,wanted in sets:
 ep,ey=next(((p,y) for p,y in heads if p>sp),(sp+8,72.0))
 starts=[]
 for pi in range(sp,min(ep+1,len(D))):
  ymin=sy+15 if pi==sp else 60
  ymax=ey-4 if pi==ep else 785
  for b in D[pi].get_text('blocks'):
   x0,y0,x1,y1,txt=b[:5]
   m=re.match(r'^(\d{1,2})[.．、]',' '.join(txt.split()))
   if m and x0>=90 and ymin<=y0<ymax: starts.append((pi,float(y0),int(m.group(1))))
 starts.sort()
 for qn in wanted:
  idx=next((i for i,z in enumerate(starts) if z[2]==qn),None)
  if idx is None: raise RuntimeError(f'Missing {section} ex{ex} q{qn}; starts={starts}')
  p1,y1,_=starts[idx]
  if idx+1<len(starts): p2,y2,_=starts[idx+1]
  else: p2,y2=ep,ey
  slices=[]
  for pi in range(p1,p2+1):
   top=y1-3 if pi==p1 else 60
   bottom=y2-2 if pi==p2 else 780
   arr=[z for z in page_lines[pi] if z[0]>=top and z[0]<bottom and z[2]>=60 and z[3]<=535.5]
   if not arr: continue
   ct=max(0,min(z[0] for z in arr)-2)
   cb=min(790,max(z[1] for z in arr)+12)
   slices.append((pi,fitz.Rect(60,ct,535.5,cb)))
  if not slices: raise RuntimeError(f'No source content {section} ex{ex} q{qn}')
  if qn==wanted[0]:
   header_blocks=[]
   cn=['一','二','三','四','五','六','七','八','九','十'][ex-1]
   for block in D[sp].get_text('blocks'):
    bx0,by0,bx1,by1,bt=block[:5]
    if f'练习{cn}' in bt: header_blocks.append((bx0,by0,bx1,by1))
    if ex==1 and (section in bt or by0<sy): header_blocks.append((bx0,by0,bx1,by1))
   if header_blocks:
    ht=max(0,min(z[1] for z in header_blocks)-2)
    hb=min(780,max(z[3] for z in header_blocks)+2)
    slices.insert(0,(sp,fitz.Rect(60,ht,535.5,hb)))
  segments.append((section,ex,qn,slices))
if len(segments)!=64: raise RuntimeError(f'Expected 64, got {len(segments)}')
W,H=595.5,842.0; left=60; top=40; bottom=40; gap=8
out=fitz.open(); page=out.new_page(width=W,height=H); y=top
for section,ex,qn,slices in segments:
 needed=sum(r.height for _,r in slices)+gap
 if y+needed>H-bottom:
  page=out.new_page(width=W,height=H); y=top
 for pno,clip in slices:
  h=clip.height
  if y+h>H-bottom:
   page=out.new_page(width=W,height=H); y=top
  page.show_pdf_page(fitz.Rect(left,y,left+clip.width,y+h),D,pno,clip=clip,keep_proportion=False)
  y+=h
 y+=gap
out.set_metadata({'title':'错题集（原版排版）'})
os.makedirs(os.path.dirname(OUT),exist_ok=True)
out.save(OUT,garbage=4,deflate=True)
print('CREATED',OUT,'questions',len(segments),'pages',len(out),'bytes',os.path.getsize(OUT))
