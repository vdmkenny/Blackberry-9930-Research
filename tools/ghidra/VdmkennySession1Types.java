import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.SourceType;
import java.io.*;
import java.util.*;
// 9900 7.1.0.342 only. Requires the initial raw SFI span mapped at 0x3fffffec.
// See notes/vdmkenny-session01-firmware-loader-policy-and-callers.md.
public class VdmkennySession1Types extends GhidraScript {
 private final DataType u32=UnsignedIntegerDataType.dataType;
 private final DataType u16=UnsignedShortDataType.dataType;
 private final DataType u8=UnsignedCharDataType.dataType;
 private void field(StructureDataType s,int o,DataType t,String n){s.replaceAtOffset(o,t,t.getLength(),n,null);}
 public void run() throws Exception {
  byte[] specimen=new byte[0x400000];
  if(currentProgram.getMemory().getBytes(toAddr(0x3fffffecL),specimen)!=specimen.length)throw new IllegalArgumentException("Requires first 4 MiB of the raw SFI at 0x3fffffec");
  String hash=java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(specimen));
  if(!hash.equals("f6c5913af06d35b0fc051458ccbdd5e1fc135302748dfae6339dfdb5deeea7a7"))throw new IllegalArgumentException("Wrong specimen or mapping; refusing fixed-address annotations");
  var h=new StructureDataType("BbElf32Header",0x34);
  field(h,0,new ArrayDataType(u8,16,1),"ident");field(h,0x10,u16,"type");field(h,0x12,u16,"machine");
  String[] hw={"version","entry","program_header_offset","section_header_offset","flags"};for(int i=0;i<hw.length;i++)field(h,0x14+i*4,u32,hw[i]);
  String[] hs={"header_size","program_header_size","program_header_count","section_header_size","section_header_count","section_name_index"};for(int i=0;i<hs.length;i++)field(h,0x28+i*2,u16,hs[i]);
  var ph=new StructureDataType("BbElf32ProgramHeader",0x20);
  String[] ps={"type","file_offset","virtual_address","physical_address","file_size","memory_size","flags","alignment"};for(int i=0;i<ps.length;i++)field(ph,i*4,u32,ps[i]);
  var core=new StructureDataType("BbElfLoaderCore",0x89e0);
  String[] a={"metadata","methods","before_segment_load","after_segment_load","reader_object"};for(int i=0;i<a.length;i++)field(core,i*4,u32,a[i]);
  field(core,0x14,u8,"header_loaded");field(core,0x15,u8,"program_headers_loaded");
  field(core,0x18,u32,"error_status");field(core,0x1c,u32,"protected_regions");field(core,0x20,u32,"header_source_offset");field(core,0x24,u32,"segment_source_offset");
  field(core,0x28,h,"header");field(core,0x5c,new ArrayDataType(ph,0x44c,0x20),"program_headers");field(core,0x89dc,u32,"read_segment_callback");
  var dtm=currentProgram.getDataTypeManager();
  var stored=dtm.addDataType(core,DataTypeConflictHandler.REPLACE_HANDLER);
  var secure=new StructureDataType("BbSecureElfLoader",0x9b28);field(secure,0,stored,"core");field(secure,0x89e0,u32,"backend");
  String[] flags={"hash_checks_enabled","hash_header_loaded","hash_table_ready","entry_resolved"};for(int i=0;i<4;i++)field(secure,0x89e4+i,u8,flags[i]);
  field(secure,0x89e8,u32,"hash_segment_header");field(secure,0x89ec,u32,"secure_error_status");field(secure,0x89f0,new ArrayDataType(u32,0x44c,4),"hash_entry_addresses");dtm.addDataType(secure,DataTypeConflictHandler.REPLACE_HANDLER);
  var f=getFunctionAt(toAddr(0x40006c0cL));
  f.replaceParameters(Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,true,SourceType.USER_DEFINED,new ParameterImpl("ctx",new PointerDataType(stored,4),currentProgram),new ParameterImpl("index",u32,currentProgram),new ParameterImpl("field_index",u32,currentProgram));f.setReturnType(u32,SourceType.USER_DEFINED);
  f.setComment("Boundary review: table capacity is 0x44c; ctx+0x89dc follows the final allocated entry. Equality index==e_phnum is accepted; at count==capacity, field 0 reads read_segment_callback and subsequent fields enter derived state. No untrusted call path established. Segment-loading method independently rejects index>=count.");
  DecompInterface dc=new DecompInterface();dc.openProgram(currentProgram);
  try(PrintWriter out=new PrintWriter(getScriptArgs()[0])){
   out.println("Typed accessor:");var r=dc.decompileFunction(f,25,monitor);if(r.decompileCompleted())out.println(r.getDecompiledFunction().getC());
   Set<Function> callers=new LinkedHashSet<>();
   for(var ref:getReferencesTo(toAddr(0x46634248L))){out.println("PBL state reference "+ref.getFromAddress());var lit=ref.getFromAddress();for(var rr:getReferencesTo(lit)){var cf=getFunctionContaining(rr.getFromAddress());if(cf!=null)callers.add(cf);}}
   for(var cf:callers){out.println("\nPBL consumer "+cf.getEntryPoint()+" "+cf.getName());var cr=dc.decompileFunction(cf,25,monitor);if(cr.decompileCompleted())out.println(cr.getDecompiledFunction().getC());}
  }dc.dispose();
 }
}
