// Seed published methods and VMT references.
import ghidra.app.script.GhidraScript;
import java.nio.file.*;
public class Seeds extends GhidraScript {
 public void run() throws Exception {
  for(String row:Files.readAllLines(Paths.get(getScriptArgs()[0],"seeds.tsv"))){
   String[] col=row.split("\t"); if(col[0].equals("va")) continue;
   var a=toAddr(Long.parseLong(col[0],16));
   try{
    if(getInstructionAt(a)==null) disassemble(a);
    if(getInstructionAt(a)!=null && getFunctionAt(a)==null)
     createFunction(a,col.length>1?col[1]:null);
   }catch(Exception e){println(a+" "+e);}
  }
 }
}
