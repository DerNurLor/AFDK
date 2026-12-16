"""Reconstruct Delphi VMTs from relocated self pointers, not guessed class strings."""
import pefile, struct, pathlib, csv, re
base=0x400000
pe=pefile.PE("AFDK.exe")
b=bytes(base)+pe.get_memory_mapped_image()
def num(a):return struct.unpack_from('<I',b,a)[0]
def word(a):return struct.unpack_from('<H',b,a)[0]
def pas(a):return b[a+1:a+1+b[a]].decode("cp1251",errors="replace")
def table(name,header,rows):
 with open(name+'.tsv','w') as f:
  t=csv.writer(f,delimiter='\t',lineterminator='\n');t.writerow(header.split());t.writerows(rows)
def va(a):return f'{a:08x}'
rel=[base+i.rva for block in pe.DIRECTORY_ENTRY_BASERELOC for i in block.entries if i.type==3]
rel=set(rel)
classes={}
for a in rel:
 if num(a)==a+76 and 0x401000<num(a+32)<0x4e2780:
  name=pas(num(a+32))
  if re.fullmatch(r'\w+',name):classes[a+76]=name
cl=[];fields=[];methods=[];virtuals=[];seeds={}
for v,name in sorted(classes.items()):
 ptr=num(v-36);parent=num(ptr) if ptr else 0
 typ=num(v-60)
 unit=pas(typ+12+b[typ+1]) if typ and b[typ]==7 else ''
 cl.append((va(v),name,num(v-40),va(parent),classes.get(parent,''),unit,va(typ)))
 a=num(v-56)
 if a:
  i=a+6;typetab=num(a+2)
  for _ in range(word(a)):
   idx=word(i+4);p=num(typetab+2+4*idx)
   fields.append((name,hex(num(i)),pas(i+6),classes.get(num(p),'?'),va(i)))
   i+=7+b[i+6]
 a=num(v-52)
 if a:
  i=a+2
  for _ in range(word(a)):
   addr=num(i+2);n=pas(i+6)
   methods.append((va(addr),name,n,va(i),word(i)))
   seeds[addr]=name+'__'+n
   i+=word(i)
 for i in range(-32,4096,4):
  dst=num(v+i)
  if not 0x401000<=dst<0x4e2780 or v+i not in rel:break
  virtuals.append((name,hex(i),va(dst),va(v+i)))
  seeds.setdefault(dst,'')
table('classes','vmt class size parent_va parent unit rtti',cl)
table('fields','class offset field type record',fields)
table('methods','va class method record length',sorted(methods))
table('virtuals','class slot va cell',virtuals)
table('seeds','va name',[(va(a),n) for a,n in sorted(seeds.items())])
table('relocs','va target',[(va(a),va(num(a))) for a in sorted(rel)])
table('imports','iat dll name',[(va(i.address),e.dll.decode(),i.name.decode() if i.name else i.ordinal) for e in pe.DIRECTORY_ENTRY_IMPORT for i in e.imports])
print(len(cl),len(fields),len(methods),len(virtuals),len(seeds))
# Old-style object descriptors are separate from class RTTI.
objects=[];slots=[];records=[]
for a in sorted(rel):
 if num(a)==a+4 and b[a+4]==14 and 1<b[a+5]<60:
  i=a+6+b[a+5]; n=num(i+4)
  records.append((va(a+4),pas(a+5),num(i),n))
 if num(a)!=a+12 or not num(a+8)<num(a+4)<0x10000:continue
 i=a+12
 while i in rel and 0x401000<=num(i)<0x4e2780:
  if num(i) in (i+4,i+12,i+76):break
  slots.append((va(a),hex(i-a-12),va(i),va(num(i))))
  seeds.setdefault(num(i),'')
  i+=4
 objects.append((va(a),va(a+12),num(a+4),hex(num(a+8)),(i-a-12)//4))
table('objects','descriptor vmt size vmt_offset candidates',objects)
table('slots','descriptor offset cell target',slots)
table('records','rtti name size managed_count',records)
if pathlib.Path('pass1/instructions.tsv').exists():
 used=set()
 for line in open('pass1/instructions.tsv').readlines()[1:]:
  a,f,h,_=line.split('\t',3);used.update(range(int(a,16),int(a,16)+len(h)//2))
 extra=[i for i in range(base+4096,0x4e2780,4) if i not in used and b[i:i+3]==bytes.fromhex('558bec') and i not in seeds]
 table('prologs','va',[(va(i),) for i in extra])
 seeds.update({a:'' for a in extra})
table('seeds','va name',[(va(a),n) for a,n in sorted(seeds.items())])
