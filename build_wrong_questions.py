import fitz,re,os
SRC='work/2.pdf'; OUT='work/错题集.pdf'
D=fitz.open(SRC)
# source page indices are zero-based; y values are the original PDF coordinates.
sets=[
('言语理解与表达','片段阅读',1,2,121.6,[1,4,9]),
('言语理解与表达','片段阅读',2,5,531.45,[2,6,14,15]),
('言语理解与表达','片段阅读',3,9,531.45,[1,4,5,14,15]),
('言语理解与表达','片段阅读',4,13,319.05,[4,7,12,14]),
('言语理解与表达','片段阅读',5,17,90.2,[1,6,7,9]),
('言语理解与表达','片段阅读',6,20,547.77,[4]),
('言语理解与表达','片段阅读',7,24,319.05,[1,12,15]),
('言语理解与表达','片段阅读',8,27,719.37,[5,9,13]),
('言语理解与表达','语句表达',1,36,109.65,[5,11,18,20,21,25,28]),
('言语理解与表达','语句表达',2,45,384.33,[2,3,5,10,11,13,14,17,20,24,27,28]),
('言语理解与表达','语句表达',3,53,482.37,[4,5,7,9,14,16,26,30]),
('言语理解与表达','语句表达',4,61,466.05,[2,10,12]),
('言语理解与表达','逻辑填空',1,95,109.65,[3,5,9,10,11,14,15]),
('言语理解与表达','逻辑填空',2,97,645.81,[3,4,5,6,7,8,9,11,12,13]),
('言语理解与表达','逻辑填空',3,99,719.37,[3,4,9,15]),
('言语理解与表达','逻辑填空',4,102,72.93,[3,7,11,14]),
('言语理解与表达','逻辑填空',5,104,72.4,[1,2,4,5,11,13,15]),
('言语理解与表达','逻辑填空',6,106,270.0,[5,7,9,12]),
('判断推理','类比推理',1,192,73.1,[4,6,9,12,15,20,21,22,25]),
('判断推理','类比推理',2,195,531.4,[8,17,20]),
('判断推理','类比推理',3,198,662.1,[2,4,10,11,12,13])]
# Start of the next exercise/section. These are page-top cutoffs from the original.
heads=[
(5,531.45),(9,563.1),(13,319.05),(17,90.2),(20,547.77),(24,319.05),(27,719.37),(32,72.93),
(36,109.65),(45,384.33),(53,482.37),(61,466.05),(70,155.61),(77,613.17),(86,72.93),
(95,109.65),(97,645.81),(99,719.37),(102,72.93),(104,72.4),(106,270.0),(108,662.1),(110,72.9),
(192,73.1),(195,531.4),(198,662.1),(201,72.9)]
# Read source line geometry once. Text line bboxes retain the original line spacing.
page_lines=[]
for p in D:
 arr=[]
 for b in p.get_text('dict')['blocks']:
  for l in b.get('lines',[]):
   s=''.join(sp['text'] for sp in l['spans']).strip()
   if not s: continue
   x0,y0,x1,y1=l['bbox']
   if y0>780 and re.fullmatch(r'\d{1,3}',s): continue
   arr.append((float(y0),float(y1),float(x0),float(x1),s))
 page_lines.append(sorted(arr))
segments=[]
for category,section,ex,sp,sy,wanted in sets:
 ep,ey=next(((p,y) for p,y in heads if p>sp),(sp+8,72.0))
 starts=[]
 for pi in range(sp,min(ep+1,len(D))):
  ymin=sy+15 if pi==sp else 60
  ymax=ey-4 if pi==ep else 785
  for b in D[pi].get_text('blocks'):
   x0,y0,x1,y1,txt=b[:5]
   m=re.match(r'^(\d{1,2})[.．、]',' '.join(txt.split()))
   if m and x0>=70 and ymin<=y0<ymax:
    starts.append((pi,float(y0),int(m.group(1))))
 starts.sort()
 # Validate each requested number is present exactly once within the exercise.
 for qn in wanted:
  matches=[i for i,z in enumerate(starts) if z[2]==qn]
  if len(matches)!=1:
   raise RuntimeError(f'{section} exercise {ex}: question {qn} found {len(matches)} times; starts={starts}')
  idx=matches[0]; p1,y1,_=starts[idx]
  p2,y2,_=starts[idx+1] if idx+1<len(starts) else (ep,ey,-1)
  slices=[]
  for pi in range(p1,p2+1):
   top=y1-3 if pi==p1 else 60
   bottom=y2-2 if pi==p2 else 780
   lines=[z for z in page_lines[pi] if z[0]>=top and z[0]<bottom and z[2]>=60 and z[3]<=535.5]
   if not lines: continue
   # Split only genuinely oversized blank gaps; normal original leading stays untouched.
   groups=[]; group=[lines[0]]
   for line in lines[1:]:
    if line[0]-group[-1][1]>24:
     groups.append(group); group=[line]
    else: group.append(line)
   groups.append(group)
   for group in groups:
    ct=max(0,group[0][0]-2); cb=min(790,group[-1][1]+10)
    slices.append((pi,fitz.Rect(60,ct,535.5,cb)))
  if not slices: raise RuntimeError(f'No source content for {section} exercise {ex} question {qn}')
  # Add the original section/exercise heading to the first selected question.
  if qn==wanted[0]:
   cn=['一','二','三','四','五','六','七','八','九','十'][ex-1]
   hb=[]
   for b in D[sp].get_text('blocks'):
    bx0,by0,bx1,by1,bt=b[:5]
    if f'练习{cn}' in bt or (ex==1 and section in bt): hb.append((by0,by1))
   if hb:
    ht=max(0,min(z[0] for z in hb)-2); he=min(780,max(z[1] for z in hb)+2)
    slices.insert(0,(sp,fitz.Rect(60,ht,535.5,he)))
  segments.append((category,section,ex,qn,slices))
expected=sum(len(x[5]) for x in sets)
if len(segments)!=expected: raise RuntimeError(f'Question count mismatch: {len(segments)} vs {expected}')
# Pack complete source slices only. Never cut a slice at an arbitrary output-page
# boundary: that was causing the first/last lines of questions to be clipped.
W,H=595.5,842.0; left=60; top=36; bottom=36; gap=3
capacity=H-top-bottom
out=fitz.open(); page=out.new_page(width=W,height=H); y=top
for category,section,ex,qn,slices in segments:
    total=sum(clip.height for _,clip in slices)
    # If this question fits on one page, move it intact when the current page
    # has insufficient room. Longer questions may continue only between
    # naturally separated source slices, never through the middle of a line.
    if total<=capacity and y>top and total+gap>H-bottom-y:
        page=out.new_page(width=W,height=H); y=top
    for pno,clip in slices:
        h=clip.height
        if h>capacity:
            raise RuntimeError(f"Source slice exceeds page capacity: {section} ex{ex} q{qn}, height={h}")
        if h>H-bottom-y:
            page=out.new_page(width=W,height=H); y=top
        dest=fitz.Rect(left,y,left+clip.width,y+h)
        page.show_pdf_page(dest,D,pno,clip=clip,keep_proportion=False)
        y+=h
    y+=gap
out.set_metadata({'title':'错题集'})
os.makedirs(os.path.dirname(OUT),exist_ok=True)
out.save(OUT,garbage=4,deflate=True)
print('CREATED',OUT,'questions',len(segments),'pages',len(out),'bytes',os.path.getsize(OUT))
