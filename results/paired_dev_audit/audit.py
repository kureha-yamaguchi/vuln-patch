from pathlib import Path
import subprocess,json,hashlib,csv
from collections import Counter
out=Path(__file__).resolve().parent
root=out.parents[1]
rows=[]
for kind in ['semantic','crashing']:
 q=subprocess.check_output(['python3','src/java/dataset/build_split_queue.py','--side','dev','--kind',kind],cwd=root,text=True)
 for row in q.splitlines():
  flag,path=row.split(maxsplit=1)
  p=Path(path)
  bug='-'.join(p.name.split('-')[1:3])
  digest=hashlib.sha256(p.read_bytes()).hexdigest()
  rows.append(dict(kind=kind,bug=bug,record=str(p.relative_to(root)),label={'-o':'overfitting','-c':'correct'}[flag],sha256=digest))
with (out/'development.csv').open('w',newline='') as f:
 w=csv.DictWriter(f,fieldnames=list(rows[0]))
 w.writeheader()
 w.writerows(rows)
summary={}
for group in ['semantic','crashing','all','Lang-50','Math-32']:
 r=[x for x in rows if group in ('all',x['kind'],x['bug'])]
 keys={(x['bug'],x['sha256']) for x in r}
 summary[group]=dict(records=len(r),bugs=len(set(x['bug'] for x in r)),labels=Counter(x['label'] for x in r),unique=len(keys),conflicts=len({(x['bug'],x['sha256'],x['label']) for x in r})-len(keys))
print(summary)
(out/'audit.json').write_text(json.dumps(summary,indent=2)+'\n')
