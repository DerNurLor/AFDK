"""Index PE and Delphi TPF0 resources without executing components."""
from metadata import pe, table, methods, base, va, b, rel, num
import json, struct, hashlib, re
from pathlib import Path
forms=Path('forms')
forms.mkdir(exist_ok=True)
events=[];components=[];resources=[]
targets={(cl.lower(),n.lower()):a for a,cl,n,*_ in methods}
class Reader:
 def __init__(self,data):self.data=data;self.at=4
 def take(self,n):
  v=self.data[self.at:self.at+n];assert len(v)==n;self.at+=n;return v
 def read(self,t):
  return struct.unpack('<'+t,self.take(struct.calcsize('<'+t)))[0]
 def byte(self):return self.read('B')
 def short(self):return self.take(self.byte()).decode('cp1251','replace')
 def value(self):
  t=self.byte()
  if t in (0,13):return None
  if t==1:
   out=[]
   while self.data[self.at]:out.append(self.value())
   self.byte();return out
  if t in (2,3,4,15,16,17,19,21):return self.read({2:'b',3:'h',4:'i',15:'f',16:'q',17:'d',19:'q',21:'d'}[t])
  if t==5:return {'extended80_le':self.take(10).hex()}
  if t in (6,7):return self.short()
  if t in (8,9):return t==9
  if t==10:
   n=self.read('I');a=self.at
   return {'dfm_offset':a,'length':n,'sha256':hashlib.sha256(self.take(n)).hexdigest()}
  if t==11:return list(iter(self.short,''))
  if t in (12,18,20):return self.take(self.read('I')*(2 if t==18 else 1)).decode({12:'cp1251',18:'utf-16le',20:'utf8'}[t],'replace')
  if t==14:
   out=[]
   while self.data[self.at]:
    if self.data[self.at]!=1:self.value()
    assert self.byte()==1;out.append(self.properties())
   self.byte();return out
  raise ValueError((self.at,t))
 def properties(self):
  out={}
  while key:=self.short():out[key]=self.value()
  return out
 def obj(self,root=None,path=''):
  start=self.at;flags=0
  if self.data[self.at]>=240:
   flags=self.byte()
   if flags&2:self.value()
  cls=self.short();name=self.short();root=root or cls;path+=name
  p=self.properties();kids=[]
  components.append((root,hex(start),cls,path,p.get('Caption',''),p.get('Action',''),p.get('Hint',''),p.get('ShortCut','')))
  for k,v in p.items():
   if k.startswith('On') or '.On' in k:
    events.append((root,path,k,v,targets.get((root.lower(),str(v).lower()),'?')))
  while self.data[self.at]:kids.append(self.obj(root,path+'.'))
  self.byte()
  return dict(offset=start,flags=flags,type=cls,name=name,properties=p,children=kids)
for r in pe.DIRECTORY_ENTRY_RESOURCE.entries:
 for x in r.directory.entries:
  for l in x.directory.entries:
   d=l.data.struct;data=pe.get_data(d.OffsetToData,d.Size)
   resources.append((r.id,str(x.name or x.id),l.id,va(base+d.OffsetToData),hex(pe.get_offset_from_rva(d.OffsetToData)),len(data),hashlib.sha256(data).hexdigest()))
   if data[:4]==b'TPF0':
    f=Reader(data);tree=f.obj()
    assert f.at==len(data),(x.name,f.at,len(data))
    (forms/(tree['type']+'.json')).write_text(json.dumps(tree,ensure_ascii=False,indent=2))
   if str(x.name)=='PACKAGEINFO':
    rows=[];i=12
    for _ in range(struct.unpack_from('<I',data,8)[0]):
     end=data.index(0,i+2);rows.append((hex(i),data[i:i+2].hex(),data[i+2:end].decode()));i=end+1
    assert not data[i:].strip(bytes(1));table('units','offset flags unit',rows)
table('resources','type name lang va file size sha256',resources)
table('events','class component event method va',events)
table('components','class offset type path caption action hint shortcut',components)
table('sections','name va vsize file_offset raw_size flags sha256',[(s.Name.rstrip(b'\0').decode(),va(base+s.VirtualAddress),s.Misc_VirtualSize,hex(s.PointerToRawData),s.SizeOfRawData,hex(s.Characteristics),hashlib.sha256(s.get_data()).hexdigest()) for s in pe.sections])
strings={}
for a in rel:
 t=num(a)
 if not base+0x1000<t<0x4e5000:continue
 if num(t-8)==0xffffffff and 0<num(t-4)<8192 and b[t+num(t-4)]==0:
  strings[t]=b[t:t+num(t-4)].decode('cp1251','replace')
table('ansi','va length text',[(va(a),len(s),json.dumps(s,ensure_ascii=False)) for a,s in sorted(strings.items())])
print(len(components),len(events),len(strings))
