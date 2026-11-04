import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.SourceType;
import java.io.*;
import java.nio.*;
import java.nio.file.*;
import java.math.BigInteger;
import java.util.*;

// Run after ReleaseComparison. Args: exact full SFI, decompiler evidence output.
public class VdmkennySession1ContainerFlags extends GhidraScript {
 private Function function(long a,String name,String comment)throws Exception {
  if(getInstructionAt(toAddr(a))==null)currentProgram.getProgramContext().setValue(currentProgram.getRegister("TMode"),toAddr(a),toAddr(a),BigInteger.ONE);
  disassemble(toAddr(a));var f=getFunctionAt(toAddr(a));if(f==null)f=createFunction(toAddr(a),null);
  if(f==null)throw new IOException("Cannot create function "+Long.toHexString(a));
  f.setName(name,SourceType.USER_DEFINED);f.setComment(comment);return f;
 }
 private void typed(long a,DataType type,String label,String comment)throws Exception {
  clearListing(toAddr(a),toAddr(a+type.getLength()-1));createData(toAddr(a),type);
  createLabel(toAddr(a),label,true);setPlateComment(toAddr(a),comment);
 }
 public void run()throws Exception {
  byte[] full=Files.readAllBytes(Path.of(getScriptArgs()[0]));
  String hash=HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(full));
  boolean latest=hash.equals("e1850f74cdac1fc410be4293c25a08e1cd856f6e2b4918c9fe06fb1ab68f734f");
  if(!latest&&!hash.equals("81eb66ae9199d9d32022b100c41e2a22764e9010f8e4067b2cd6055d52647699"))throw new IOException("Wrong specimen");
  ByteBuffer b=ByteBuffer.wrap(full).order(ByteOrder.LITTLE_ENDIAN);
  int terminal=latest?0x31271bc:0x3135bf0;long tail=Integer.toUnsignedLong(b.getInt(terminal));int length=b.getInt(terminal+4);
  byte[] actual=new byte[length];currentProgram.getMemory().getBytes(toAddr(tail),actual);
  if(!Arrays.equals(actual,Arrays.copyOfRange(full,terminal+10,terminal+10+length)))throw new IOException("Terminal payload is not mapped correctly");
  long decoder=latest?0x49ee6544L:0x49ee1f84L,wrapper=latest?0x49d8319eL:0x49d7fd56L;
  // Earlier exploratory wrapper disassembly absorbed the shared tail target.
  // Retain the wrappers' actual 18-byte bodies and define the decoder once.
  for(long a:new long[]{wrapper,wrapper+18}){var f=getFunctionAt(toAddr(a));if(f!=null)f.setBody(new AddressSet(toAddr(a),toAddr(a+17)));}
  var flags=new EnumDataType("BbInitRecordFlags",2);
  flags.add("ZERO_FILL",1);flags.add("PHASE_10",0x10);flags.add("PHASE_20",0x20);
  flags.add("SKIP_PLAIN_WRITE",0x100);flags.add("COMPRESSED_GROUP",0x400);flags.add("SKIP_APPLY",0x800);
  flags.add("EXTENDED_FILTER",0x4000);flags.add("LAST_RECORD",0x8000);
  var storedFlags=currentProgram.getDataTypeManager().addDataType(flags,DataTypeConflictHandler.REPLACE_HANDLER);
  var record=new StructureDataType("BbPlainInitRecordHeader",0);
  record.add(UnsignedIntegerDataType.dataType,"destination",null);record.add(UnsignedIntegerDataType.dataType,"length",null);record.add(storedFlags,"flags",null);
  var header=new StructureDataType("BbInitStreamHeader",0);header.add(UnsignedIntegerDataType.dataType,"marker",null);header.add(UnsignedIntegerDataType.dataType,"record_bytes",null);
  var storedHeader=currentProgram.getDataTypeManager().addDataType(header,DataTypeConflictHandler.REPLACE_HANDLER);
  var storedRecord=currentProgram.getDataTypeManager().addDataType(record,DataTypeConflictHandler.REPLACE_HANDLER);
  var fn=function(decoder,"apply_initialization_record_stream","vdmkenny session 1: r0=required phase mask, r1=stream. Reads destination/length and 16-bit flags; ordinary copy payload starts +10. Bit 0 zero-fills; 0x8000 ends after processing. 0x8020 is final copy, not compression. 0x400 takes a separate compressed-group path; that path is not fully reviewed. No call to pbl_copy_shared_state identified here. Decoder is startup data initialization, not an authentication decision.");
  fn.setBody(new AddressSet(toAddr(decoder),toAddr(decoder+0x20f)));
  fn.setCallingConvention(currentProgram.getCompilerSpec().getDefaultCallingConvention().getName());
  fn.replaceParameters(Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,true,SourceType.USER_DEFINED,new ParameterImpl("required_flags",UnsignedIntegerDataType.dataType,currentProgram),new ParameterImpl("stream",new PointerDataType(storedHeader,4),currentProgram));
  fn.setReturnType(VoidDataType.dataType,SourceType.USER_DEFINED);
  for(int k=0;k<2;k++){
   var f=function(wrapper+k*18,k==0?"secondary_apply_init_phase10":"secondary_apply_init_phase20","Reads descriptor 0x49ad00e0+0xd0; tail-calls apply_initialization_record_stream with required flags "+(k==0?"0x10":"0x20")+". Observed nested records all carry phase 0x20.");
   f.setBody(new AddressSet(toAddr(wrapper+k*18),toAddr(wrapper+k*18+17)));
  }
  setEOLComment(toAddr(decoder+0x1d8),"TST flags,#0x8000: terminal check AFTER record application; confirms 0x8020/0x8021 semantics.");
  long marker=latest?0x4af0aa68L:0x4af03a68L,streamEnd=latest?0x4af6fa28L:0x4af68758L;
  typed(0x49ad01b0L,new PointerDataType(storedHeader,4),"secondary_init_stream_pointer","Descriptor +0xd0 points to the nested stream consumed by both phase wrappers.");
  typed(marker,storedHeader,"secondary_init_record_stream","Bounded reconstruction validates "+(latest?8780:8752)+" records and exact terminal boundary. Static recipe, not live RAM.");
  typed(tail-8,storedRecord,"secondary_record_split_across_outer_chunks","Eight header bytes were in the previous outer chunk; the final copy's first two bytes complete flags=0x21. This explains the apparent nested-header conflict after outer 0x8020.");
  typed(streamEnd-12,storedRecord,"secondary_last_zero_record","flags=0x8021: zero-fill 0x4000 bytes at 0x49a5b000, then stop. Aligning this record end equals the declared stream length.");
  setPlateComment(toAddr(tail),"Final outer 0x8020 copy begins here, from SFI file "+Integer.toHexString(terminal+10)+", length "+Integer.toHexString(length)+". No initializer/state/policy pointer match in the tail. Nested data plus identical 0x230-byte trailer; no PBL source supplier established.");
  long p=marker+8;int count=0,copies=0;
  while(p<streamEnd){long dest=Integer.toUnsignedLong(getInt(toAddr(p))),n=Integer.toUnsignedLong(getInt(toAddr(p+4)));int op=Short.toUnsignedInt(getShort(toAddr(p+8)));long end=p+10+((op&1)==0?n:0);if(op!=0x20&&op!=0x21&&op!=0x8021)throw new IOException("Unexpected nested flags");
   if(end>tail&&(op&1)==0){
    typed(p,storedRecord,"recovered_tail_copy_"+copies,"Small static payload recovered after decoding the terminal outer record. Identical payload in both releases; no established PBL handoff.");
    byte[] data=new byte[(int)n];currentProgram.getMemory().getBytes(toAddr(p+10),data);
    var block=currentProgram.getMemory().getBlock(toAddr(dest));
    if(block==null){block=currentProgram.getMemory().createInitializedBlock("nested_tail_data_"+copies,toAddr(dest),new ByteArrayInputStream(data),n,monitor,false);block.setRead(true);block.setWrite(true);block.setExecute(false);}
    else{byte[] existing=new byte[(int)n];currentProgram.getMemory().getBytes(toAddr(dest),existing);if(!Arrays.equals(data,existing))throw new IOException("Existing nested data differs");}
    block.setComment("Static nested copy recipe; not live RAM. Source "+Long.toHexString(p+10)+". No PBL interpretation established.");
    createLabel(toAddr(dest),"nested_tail_data_"+copies,true);copies++;
   }
   p=(end+3)&~3L;count++;if((op&0x8000)!=0)break;
  }
  if(p!=streamEnd||count!=(latest?8780:8752)||copies!=3)throw new IOException("Nested evidence mismatch");
  var init=getFunctionAt(toAddr(latest?0x400085d0L:0x400085a4L));String note="Container follow-up: complete 0x8020 tail and nested initialization stream recovered. No nested destination overlaps the 0x58-byte shared state, and no state/initializer pointer match occurs in the recovered tail. Runtime source buffer remains unresolved.";
  if(!init.getComment().contains("Container follow-up:"))init.setComment(init.getComment()+"\n"+note);
  DecompInterface dc=new DecompInterface();dc.openProgram(currentProgram);
  try(PrintWriter out=new PrintWriter(getScriptArgs()[1])){out.println("SFI SHA256 "+hash+" nested records="+count+" recovered copy payloads="+copies);for(long a:new long[]{decoder,wrapper,wrapper+18}){var f=getFunctionAt(toAddr(a));out.println("\nFUNCTION "+f.getEntryPoint()+" "+f.getName());var d=dc.decompileFunction(f,40,monitor);if(d.decompileCompleted())out.println(d.getDecompiledFunction().getC());}out.println("Decoder incoming references:");for(var r:getReferencesTo(toAddr(decoder)))out.println(r);}
  dc.dispose();
 }
}
