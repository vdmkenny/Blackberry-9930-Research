import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.SourceType;
import java.io.*;

public class VdmkennySession1PblState extends GhidraScript {
 private void name(long a,String n,String comment) throws Exception {
  var at=toAddr(a);var f=getFunctionAt(at);if(f==null){disassemble(at);f=createFunction(at,null);}
  if(f==null)throw new IOException("Missing function "+at);
  f.setName(n,SourceType.USER_DEFINED);f.setComment("vdmkenny session 1: "+comment);
 }
 public void run() throws Exception {
  byte[] specimen=new byte[0x400000];
  if(currentProgram.getMemory().getBytes(toAddr(0x3fffffecL),specimen)!=specimen.length)throw new IllegalArgumentException("Requires correctly mapped first 4 MiB");
  String hash=java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(specimen));
  if(!hash.equals("f6c5913af06d35b0fc051458ccbdd5e1fc135302748dfae6339dfdb5deeea7a7"))throw new IllegalArgumentException("Wrong specimen or mapping");
  var u32=UnsignedIntegerDataType.dataType;
  var s=new StructureDataType("BbPblSharedState",0x58);
  String[] fields={"unknown_00","service_table_address","boot_info_address","unknown_0c","unknown_10","unknown_14","config_address","authentication_policy","unknown_20","unknown_24","root_trust_address","root_trust_length","root_trust_format","unknown_34","unknown_38","unknown_3c","hardware_id_low","hardware_id_high","unknown_address_48","unknown_4c","unknown_50","unknown_54"};
  for(int i=0;i<fields.length;i++)s.replaceAtOffset(i*4,u32,4,fields[i],null);
  var stored=currentProgram.getDataTypeManager().addDataType(s,DataTypeConflictHandler.REPLACE_HANDLER);
  name(0x400085a4L,"pbl_copy_shared_state","Confirmed writer: null source returns 0; otherwise copies 0x58 bytes from caller r0 into 0x46634248 through 0x400e3ba0 and returns 1. Policy at destination+0x1c comes from source+0x1c. Caller and source trust provenance remain unresolved. Corrects earlier incomplete decoded-reference search.");
  var f=getFunctionAt(toAddr(0x400085a4L));f.setCallingConvention(currentProgram.getCompilerSpec().getDefaultCallingConvention().getName());f.replaceParameters(Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,true,SourceType.USER_DEFINED,new ParameterImpl("source",new PointerDataType(stored,4),currentProgram));f.setReturnType(u32,SourceType.USER_DEFINED);
  name(0x400e3ba0L,"copy_bytes_forward_word_aligned","Observed forward copy: 32-byte groups, then 16/8/4/2/1-byte tails. Used by PBL state initializer for 0x58 bytes. Does not preserve a conventional memcpy return value; do not infer overlap safety or general unaligned-source support.");
  name(0x40008438L,"pbl_get_state_word_00","Returns state+0; field semantics unresolved.");
  name(0x40008444L,"pbl_get_state_word_14","Returns state+0x14; field semantics unresolved.");
  name(0x40008450L,"pbl_require_service_table","Checks state+4 service-table pointer, dispatching to the error interface if absent.");
  name(0x400084b0L,"pbl_get_authentication_policy","Reads 0x46634264, state+0x1c. Confirmed whole-state writer pbl_copy_shared_state at 0x400085a4 copies this field from caller source+0x1c. That caller and the upstream trust source remain unresolved. Static zero-fill record is not the runtime value.");
  var lit=toAddr(0x40008674L);clearListing(lit,lit.add(3));createData(lit,new PointerDataType(stored,4));
  createLabel(toAddr(0x46634248L),"pbl_shared_state",true,SourceType.USER_DEFINED);
  setEOLComment(toAddr(0x400085bcL),"r0=0x46634248, r1=caller source, r2=0x58; policy overwritten from source+0x1c. Saved r4 at SP+0 and LR at SP+4 in initializer frame.");
  name(0x40004b8cL,"osbl_initialize_hardware_and_callbacks","Observed hardware-register accesses: 0xA0000000 written 1, then later bits [3:2] changed to 01; 0xA0000004 bit 7 set; 0xAB8000EC written 0xD. Peripheral/block identities unresolved; do not label these UART/timer/interrupt registers without corroboration. Saved frame: r4=SP+0, r5=SP+4, r6=SP+8, LR=SP+12.");
  setEOLComment(toAddr(0x40004bf8L),"r1=0xA0000000+0x0B800000; writes 0xD to 0xAB8000EC. Exact peripheral identity unresolved.");
  setEOLComment(toAddr(0x40004c04L),"Read-modify-write: [0xA0000004] |= 0x80.");
  setEOLComment(toAddr(0x40004c14L),"Read-modify-write: [0xA0000000] = (value & ~0x0C) | 0x04; bits [3:2] become 01.");
  var bridge=getFunctionAt(toAddr(0x400ca9e8L));if(bridge!=null)bridge.setComment("vdmkenny session 1: Thumb startup bridge, calls OSBL init at 0x400cab40. Source pointer slot 0x40000028 initially contains 0x40000150; destination slot 0x49ad0028 initially contains 0x49ad00e0. Both point to component descriptors with ec_agent/build text in this SFI. This is component-metadata synchronization, not an established PBL-state handoff. Runtime replacement of pointer slots was not excluded.");
  DecompInterface dc=new DecompInterface();dc.openProgram(currentProgram);
  try(PrintWriter out=new PrintWriter(getScriptArgs()[0])){
   for(long a:new long[]{0x400085a4L,0x400084b0L,0x400e3ba0L}){var fn=getFunctionAt(toAddr(a));out.println("\nFUNCTION "+fn.getEntryPoint()+" "+fn.getName());var r=dc.decompileFunction(fn,30,monitor);if(r.decompileCompleted())out.println(r.getDecompiledFunction().getC());}
   out.println("\nInitializer references (decoded program):");for(var ref:getReferencesTo(toAddr(0x400085a4L)))out.println(ref);
   out.println("\nState literal references:");for(var ref:getReferencesTo(lit))out.println(ref);
  }dc.dispose();
 }
}
