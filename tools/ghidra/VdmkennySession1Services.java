import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.SourceType;
import java.io.*;
import java.nio.file.*;
import java.math.BigInteger;
import java.util.*;

// Run after the prior session helpers. Args: exact full SFI, evidence output.
public class VdmkennySession1Services extends GhidraScript {
 private long shift;
 private Function fn(long a,int size,String name,String comment)throws Exception {
  a+=shift;var at=toAddr(a);
  for(long p=a;p<a+size;p+=4)if(getInstructionAt(toAddr(p))==null){currentProgram.getProgramContext().setValue(currentProgram.getRegister("TMode"),toAddr(p),toAddr(p),BigInteger.ZERO);disassemble(toAddr(p));}
  var f=getFunctionAt(at);if(f==null)f=createFunction(at,null);if(f==null)throw new IOException("Missing function "+at);
  f.setBody(new AddressSet(at,toAddr(a+size-1)));f.setName(name,SourceType.USER_DEFINED);f.setComment("vdmkenny session 1 service trace: "+comment);return f;
 }
 private FunctionDefinitionDataType signature(String name,DataType result,DataType... types){
  var f=new FunctionDefinitionDataType(name);f.setReturnType(result);ParameterDefinition[] args=new ParameterDefinition[types.length];for(int i=0;i<types.length;i++)args[i]=new ParameterDefinitionImpl("arg"+i,types[i],null);f.setArguments(args);return f;
 }
 private void prototype(Function f,DataType result,DataType... types)throws Exception {
  f.setCallingConvention(currentProgram.getCompilerSpec().getDefaultCallingConvention().getName());Parameter[] args=new Parameter[types.length];for(int i=0;i<types.length;i++)args[i]=new ParameterImpl("arg"+i,types[i],currentProgram);f.replaceParameters(Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,true,SourceType.USER_DEFINED,args);f.setReturnType(result,SourceType.USER_DEFINED);
 }
 public void run()throws Exception {
  byte[] full=Files.readAllBytes(Path.of(getScriptArgs()[0]));String hash=HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(full));boolean latest=hash.equals("e1850f74cdac1fc410be4293c25a08e1cd856f6e2b4918c9fe06fb1ab68f734f");if(!latest&&!hash.equals("81eb66ae9199d9d32022b100c41e2a22764e9010f8e4067b2cd6055d52647699"))throw new IOException("Wrong specimen");shift=latest?44:0;
  byte[] prefix=new byte[0x400000];currentProgram.getMemory().getBytes(toAddr(0x3fffffecL),prefix);if(!Arrays.equals(prefix,Arrays.copyOf(full,prefix.length)))throw new IOException("Wrong mapping");
  var u=UnsignedIntegerDataType.dataType;var v=VoidDataType.dataType;var ptr=new PointerDataType(v,4);
  var errorRecord=new StructureDataType("BbPblErrorRecord",0);errorRecord.add(u,"line_or_code",null);errorRecord.add(new PointerDataType(CharDataType.dataType,4),"text",null);errorRecord.add(u,"error_code",null);
  var er=currentProgram.getDataTypeManager().addDataType(errorRecord,DataTypeConflictHandler.REPLACE_HANDLER);
  var cb0=new PointerDataType(signature("BbPblErrorCallbackDirect",v,ptr,u,u),4);var cb1=new PointerDataType(signature("BbPblErrorCallbackRecord",u,new PointerDataType(er,4)),4);
  DataType[] eleven=new DataType[11];Arrays.fill(eleven,u);
  var table=new StructureDataType("BbPblServicesObservedPrefix",0x18);
  table.replaceAtOffset(0,new PointerDataType(signature("BbPblSubmitErrorCallbacks",v,cb0,cb1),4),4,"submit_error_callbacks","Callback registration inferred from arguments; implementation address remains runtime supplied.");
  table.replaceAtOffset(4,u,4,"unknown_slot04",null);
  table.replaceAtOffset(8,new PointerDataType(signature("BbPblService08",u,u,u,u,u,u,u,u,u),4),4,"slot08_with_root_trust",null);
  table.replaceAtOffset(12,new PointerDataType(signature("BbPblService0c",u,eleven),4),4,"slot0c_eleven_arguments",null);
  table.replaceAtOffset(16,u,4,"unknown_slot10",null);table.replaceAtOffset(20,u,4,"slot14_target","ABI and semantics unresolved; wrapper branches with r0 holding target.");
  var stored=currentProgram.getDataTypeManager().addDataType(table,DataTypeConflictHandler.REPLACE_HANDLER);var tablePtr=new PointerDataType(stored,4);
  var state=(Structure)currentProgram.getDataTypeManager().getDataType("/BbPblSharedState");if(state==null)throw new IOException("Run PBL state helper first");state.replaceAtOffset(4,tablePtr,4,"service_table_address","Copied from incoming source+4; no runtime value established.");
  var getter=fn(0x40008450L,40,"pbl_get_service_table_checked","Normal return preserves the nonnull state+4 pointer in r0. Corrects the prior void prototype/name pbl_require_service_table. Null path tail-dispatches to error interface; return behavior of that target is not assumed.");prototype(getter,tablePtr);
  fn(0x40008478L,56,"pbl_service_tailcall_slot14","Checks state+4, loads table+0x14 into r0, restores frame, BX r0. No explicit argument setup; target ABI and meaning remain unknown.");
  var f08=fn(0x400085f8L,124,"pbl_service_call_slot08_with_trust","Passes input arg0,arg1, state+0x30 format,state+0x28 trust, state+0x2c length,0,0,input arg2. Preserves the service return in r0. The previous void/four-argument decompilation was misleading; input r3 is unused.");prototype(f08,u,u,u,u);
  var f0c=fn(0x400086a0L,140,"pbl_service_call_slot0c_bounded","Forwards eleven arguments unchanged to table+0xc if arg9<=0x200; normalizes the service result to 0/1. Entry frame is 0x50 bytes; outgoing SP+0..0x18 carries args4..10. Saved r0 at SP+0x1c is not a twelfth outgoing argument. Does not source or copy shared state.");prototype(f0c,u,eleven);
  var f00=fn(0x4000872cL,112,"pbl_service_submit_error_callbacks","Checks table and slot0, forwards two callback pointers, then returns 1 regardless of callback-registration target return. Only recovered direct caller is boot-metadata setup; this consumes an already populated table.");prototype(f00,u,cb0,cb1);
  var direct=fn(0x40005368L,12,"osbl_error_callback_direct","Tail-dispatches through local error interface at 0x466051dc, preserving incoming r0-r2. First argument passed to runtime service slot0.");prototype(direct,v,ptr,u,u);
  var record=fn(0x40005374L,92,"osbl_error_callback_record","Second argument passed to runtime service slot0. Takes a three-word record and dispatches text,word0,word2 through the local error interface. No call to the PBL state initializer.");prototype(record,u,new PointerDataType(er,4));
  var setup=fn(0x400053d0L,212,"osbl_copy_boot_metadata_and_submit_error_callbacks","Copies 0x3c/0x18/0x14-byte metadata blocks to 0x4661dc60/0x4661dc9c/0x4661dcb4, redirects context pointers, then submits the two error callbacks through service slot0. Neither r0 nor r1 at that call is a shared-state buffer. No caller of this setup routine found in the bounded raw direct/pointer audit; runtime reachability remains open.");prototype(setup,v,ptr,ptr);
  for(long lit:new long[]{0x400054e0L,0x400054e4L}){var a=toAddr(lit+shift);clearListing(a,a.add(3));createData(a,lit==0x400054e0L?cb1:cb0);}
  setEOLComment(toAddr(0x40005494L+shift),"r0=osbl_error_callback_direct, r1=osbl_error_callback_record; service slot0 consumes code pointers, not pbl_copy_shared_state(source).");
  setEOLComment(toAddr(0x40008664L+shift),"Runtime service+8: r0=in0,r1=in1,r2=trust format,r3=trust pointer; stack={trust length,0,0,in2}.");
  setEOLComment(toAddr(0x40008710L+shift),"Runtime service+0xc: eleven forwarded arguments, seventh stack word at SP+0x18; no twelfth argument.");
  var init=getFunctionAt(toAddr(0x400085a4L+shift));String note="Service-table follow-up: observed wrappers consume state+4; slot0 caller supplies two error callbacks. No source-buffer supplier or reverse callback into this initializer established. Runtime table values and reachability of the metadata-setup caller remain unresolved.";if(!init.getComment().contains("Service-table follow-up:"))init.setComment(init.getComment()+"\n"+note);
  DecompInterface dc=new DecompInterface();dc.openProgram(currentProgram);
  try(PrintWriter out=new PrintWriter(getScriptArgs()[1])){
   out.println("SFI SHA256 "+hash);
   for(long a:new long[]{0x40008450L,0x40008478L,0x400085f8L,0x400086a0L,0x4000872cL,0x40005368L,0x40005374L,0x400053d0L}){var f=getFunctionAt(toAddr(a+shift));out.println("\nFUNCTION "+f.getEntryPoint()+" "+f.getName());var d=dc.decompileFunction(f,35,monitor);if(d.decompileCompleted())out.println(d.getDecompiledFunction().getC());out.println("Incoming references:");for(var ref:getReferencesTo(f.getEntryPoint()))out.println(ref);}
   out.println("Initializer incoming references:");for(var ref:getReferencesTo(init.getEntryPoint()))out.println(ref);
   if(!latest){for(long a:new long[]{0x4a0857feL,0x4a085a36L}){if(getInstructionAt(toAddr(a))==null){currentProgram.getProgramContext().setValue(currentProgram.getRegister("TMode"),toAddr(a),toAddr(a),BigInteger.ONE);disassemble(toAddr(a));}out.println("Raw service08 pointer-match context "+Long.toHexString(a));var it=currentProgram.getListing().getInstructions(toAddr(a),true);for(int k=0;k<4&&it.hasNext();k++){var i=it.next();out.println(i.getAddress()+" "+i);}setPlateComment(toAddr(a),"Raw unaligned pointer-pattern candidate for service08 wrapper starts at next byte. Decoded context is recorded in service-table evidence; this is not an established function pointer or caller.");}}
  }dc.dispose();
 }
}
