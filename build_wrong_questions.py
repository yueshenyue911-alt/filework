import fitz,re,html,os
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate,Paragraph,Spacer
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.enums import TA_CENTER
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.cidfonts import UnicodeCIDFont
from reportlab.lib.units import mm
src='work/2.pdf'; dst='work/错题集.pdf'
D=fitz.open(src)
exercises=[
('言语理解与表达','片段阅读',1,1,[1,4,9]),('言语理解与表达','片段阅读',2,4,[2,6,14,15]),('言语理解与表达','片段阅读',3,8,[1,4,5,14,15]),('言语理解与表达','片段阅读',4,12,[4,7,12,14]),('言语理解与表达','片段阅读',5,16,[1,6,7,9]),('言语理解与表达','片段阅读',6,19,[4]),('言语理解与表达','片段阅读',7,23,[1,12,15]),('言语理解与表达','片段阅读',8,26,[5,9,13]),
('言语理解与表达','语句表达',1,35,[5,11,18,20,21,25,28]),('言语理解与表达','语句表达',2,44,[2,3,5,10,11,13,14,17,20,24,27,28]),('言语理解与表达','语句表达',3,52,[4,5,7,9,14,16,26,30]),('言语理解与表达','语句表达',4,60,[2,10,12]),('言语理解与表达','逻辑填空',1,94,[3,5,9,10,11,14,15])]
cn_num={1:'一',2:'二',3:'三',4:'四',5:'五',6:'六',7:'七',8:'八',9:'九',10:'十'}
section_ranges={'片段阅读':(2,36),'语句表达':(36,95),'逻辑填空':(95,len(D))}
allq=[]
for cat,sub,ex,start,wanted in exercises:
    lo,hi=section_ranges[sub]; lines=[]
    for pi in range(lo,hi): lines.extend(D[pi].get_text(sort=True).splitlines())
    heading='练习'+cn_num[ex]
    hidx=next((i for i,x in enumerate(lines) if x.strip()==heading),None)
    if hidx is None: raise SystemExit(f'Cannot find heading {sub} {heading}')
    next_heads=[]
    for k in range(1,11):
        if k==ex: continue
        idx=next((i for i in range(hidx+1,len(lines)) if lines[i].strip()=='练习'+cn_num[k]),None)
        if idx is not None: next_heads.append(idx)
    stop=min(next_heads) if next_heads else len(lines); part=lines[hidx+1:stop]
    qstarts=[]
    for i,line in enumerate(part):
        m=re.match(r'^\s*(\d{1,2})\s*[.．、]\s*(.*)$',line)
        if m: qstarts.append((i,int(m.group(1)),m.group(2)))
    for j,(pos,num,first_text) in enumerate(qstarts):
        if num not in wanted: continue
        end=qstarts[j+1][0] if j+1<len(qstarts) else len(part)
        raw=part[pos:end]
        if raw: raw[0]=first_text
        clean=[]
        for ln in raw:
            ss=ln.strip()
            if re.fullmatch(r'\d{1,3}',ss): continue
            if ss in ('片段阅读','语句表达','逻辑填空') or re.fullmatch(r'练习[一二三四五六七八九十]+',ss): continue
            clean.append(ss)
        while clean and not clean[0]: clean.pop(0)
        while clean and not clean[-1]: clean.pop()
        # PDF text extraction may isolate a printed blank line. Join it to the next
        # text line so the blank remains inline rather than forcing a new paragraph.
        merged=[]; pending=''; join_next=False
        for ss in clean:
            if re.fullmatch(r'[_＿]{1,}',ss):
                if merged and merged[-1]:
                    merged[-1] += ss
                    join_next=True
                else:
                    pending += ss
            elif ss:
                if pending:
                    merged.append(pending+ss); pending=''
                elif join_next and merged:
                    merged[-1] += ss
                    join_next=False
                else:
                    merged.append(ss)
            else:
                if pending:
                    if merged: merged[-1] += pending
                    else: merged.append(pending)
                    pending=''
                merged.append('')
                join_next=False
        if pending:
            if merged: merged[-1] += pending
            else: merged.append(pending)
        allq.append((cat,sub,ex,num,merged))
for cat,sub,ex,start,wanted in exercises:
    got=[n for c,s,e,n,_ in allq if s==sub and e==ex]
    missing=[n for n in wanted if n not in got]
    duplicates=[n for n in set(got) if got.count(n)>1]
    if missing or duplicates: raise SystemExit(f'Extraction mismatch {sub} {ex}: missing={missing}, duplicates={duplicates}, got={got}')
if len(allq)!=64: raise SystemExit(f'Count mismatch: {len(allq)}')
pdfmetrics.registerFont(UnicodeCIDFont('STSong-Light'))
def render_text(value):
    escaped=html.escape(value)
    return re.sub(r'[_＿]{1,}', lambda m: '<u>' + ('&nbsp;' * max(2, min(6, len(m.group(0))))) + '</u>', escaped)
styles={
 'title':ParagraphStyle('title',fontName='STSong-Light',fontSize=22,leading=29,alignment=TA_CENTER,spaceAfter=17),
 'cat':ParagraphStyle('cat',fontName='STSong-Light',fontSize=15,leading=21,spaceBefore=10,spaceAfter=7,keepWithNext=True),
 'sub':ParagraphStyle('sub',fontName='STSong-Light',fontSize=12.5,leading=18,spaceBefore=7,spaceAfter=5,keepWithNext=True),
 'ex':ParagraphStyle('ex',fontName='STSong-Light',fontSize=11,leading=16,spaceBefore=6,spaceAfter=6,keepWithNext=True),
 'q':ParagraphStyle('q',fontName='STSong-Light',fontSize=10.2,leading=15.5,spaceAfter=1,wordWrap='CJK',allowWidows=0,allowOrphans=0),
 'opt':ParagraphStyle('opt',fontName='STSong-Light',fontSize=10,leading=15,leftIndent=12,spaceAfter=0.5,wordWrap='CJK')}
doc=SimpleDocTemplate(dst,pagesize=A4,rightMargin=20*mm,leftMargin=20*mm,topMargin=17*mm,bottomMargin=18*mm,title='错题集')
story=[Paragraph('错题集',styles['title'])]; lastcat=lastsub=lastex=None
for cat,sub,ex,num,lines in allq:
    if cat!=lastcat: story.append(Paragraph(cat,styles['cat'])); lastcat=cat; lastsub=None
    if sub!=lastsub: story.append(Paragraph(sub,styles['sub'])); lastsub=sub; lastex=None
    if ex!=lastex: story.append(Paragraph(f'练习{ex}',styles['ex'])); lastex=ex
    # Keep question number and its first text line in the same paragraph.
    first=lines[0] if lines else ''
    story.append(Paragraph(f'<b>{num}.</b> '+render_text(first),styles['q']))
    for ln in lines[1:]:
        if not ln: story.append(Spacer(1,3))
        else:
            opts=list(re.finditer(r'(?<!\S)([A-D])\s*',ln))
            if len(opts)>=2:
                for oi,m in enumerate(opts):
                    ee=opts[oi+1].start() if oi+1<len(opts) else len(ln)
                    piece=ln[m.start():ee].strip()
                    story.append(Paragraph(render_text(piece),styles['opt']))
            else:
                st=styles['opt'] if re.match(r'^[A-D][.、\s]',ln) else styles['q']
                story.append(Paragraph(render_text(ln),st))
    story.append(Spacer(1,6))
doc.build(story)
print('CREATED',dst,'questions',len(allq),'bytes',os.path.getsize(dst))
