// Export the analysis and decompile each discovered code function.
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.util.NumericUtilities;
import java.io.*;
public class Atlas extends GhidraScript {
 public void run() throws Exception {
  String dir=getScriptArgs()[0]+"/";
  var fm=currentProgram.getFunctionManager();
  var listing=currentProgram.getListing();
  try(var fun=new PrintWriter(dir+"functions.tsv");var ins=new PrintWriter(dir+"instructions.tsv");var ref=new PrintWriter(dir+"refs.tsv");var vars=new PrintWriter(dir+"variables.tsv")){
   fun.println("va\tname\tbytes\tframe_size\tbody");
   ins.println("va\tfunction\tbytes\tasm");
   ref.println("src\ttarget\ttype\toperand");
   vars.println("function\tstorage\ttype\tname");
   for(var f:fm.getFunctions(true)){
    fun.println(f.getEntryPoint()+"\t"+f.getName()+"\t"+f.getBody().getNumAddresses()+"\t"+f.getStackFrame().getFrameSize()+"\t"+f.getBody());
    for(var v:f.getAllVariables())vars.println(f.getEntryPoint()+"\t"+v.getVariableStorage()+"\t"+v.getDataType()+"\t"+v.getName());
   }
   for(var i:listing.getInstructions(true)){
    var a=i.getAddress(); var f=fm.getFunctionContaining(a);
    ins.println(a+"\t"+(f==null?"-":f.getEntryPoint())+"\t"+NumericUtilities.convertBytesToString(i.getBytes())+"\t"+i);
   }
   var rm=currentProgram.getReferenceManager();
   for(var a:rm.getReferenceSourceIterator(currentProgram.getMemory(),true)){
    for(var r:rm.getReferencesFrom(a)) ref.println(a+"\t"+r.getToAddress()+"\t"+r.getReferenceType()+"\t"+r.getOperandIndex());
   }
  }
  var decomp=new DecompInterface();
  decomp.openProgram(currentProgram);
  try(var out=new PrintWriter(dir+"decompiled.c"); var status=new PrintWriter(dir+"decomp.tsv")){
   status.println("va\tline\tresult"); int line=1;
   for(var f:fm.getFunctions(false)){
    if(f.isExternal())continue;
    var result=decomp.decompileFunction(f,15,monitor);
    var c=result.getDecompiledFunction();
    String s="/* "+f.getEntryPoint()+" "+f.getName()+" */\n"+(c==null?"/* failed */":c.getC());
    status.println(f.getEntryPoint()+"\t"+line+"\t"+(c==null?result.getErrorMessage():"OK"));
    out.println(s); line+=1+(int)s.chars().filter(x->x==10).count();
   }
  } finally {decomp.dispose();}
 }
}
