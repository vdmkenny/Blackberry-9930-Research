import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.SourceType;
import java.io.*;
import java.nio.*;
import java.nio.file.*;
import java.math.BigInteger;
import java.util.*;

// Arguments: exact full SFI path (342 or 1033), output text path.
public class VdmkennySession1ReleaseComparison extends GhidraScript {
 private long u32(ByteBuffer b,int p){return Integer.toUnsignedLong(b.getInt(p));}
 private void map(long address,String name,byte[] data,String comment)throws Exception {
  var a=toAddr(address);var old=currentProgram.getMemory().getBlock(a);
  if(old==null){var block=currentProgram.getMemory().createInitializedBlock(name,a,new ByteArrayInputStream(data),data.length,monitor,false);block.setRead(true);block.setWrite(true);block.setExecute(true);block.setComment(comment);}
  else{int covered=(int)Math.min(old.getEnd().subtract(a)+1,data.length);byte[] actual=new byte[covered];if(currentProgram.getMemory().getBytes(a,actual)!=covered||!Arrays.equals(actual,Arrays.copyOf(data,covered)))throw new IOException("Existing block differs at "+a);old.setComment(comment);if(covered<data.length)map(address+covered,name+"_terminal_tail",Arrays.copyOfRange(data,covered,data.length),comment);}
 }
 private Function name(long address,boolean thumb,String name,String comment)throws Exception {
  var a=toAddr(address);if(getInstructionAt(a)==null)currentProgram.getProgramContext().setValue(currentProgram.getRegister("TMode"),a,a,thumb?BigInteger.ONE:BigInteger.ZERO);
  disassemble(a);var f=getFunctionAt(a);if(f==null)f=createFunction(a,null);if(f==null)throw new IOException("Missing function "+a);
  f.setName(name,SourceType.USER_DEFINED);String old=f.getComment();String mark="Release comparison: ";if(old==null||!old.contains(mark))f.setComment((old==null?"":old+"\n")+mark+comment);return f;
 }
 public void run()throws Exception {
  byte[] full=Files.readAllBytes(Path.of(getScriptArgs()[0]));String hash=HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(full));
  boolean latest=hash.equals("e1850f74cdac1fc410be4293c25a08e1cd856f6e2b4918c9fe06fb1ab68f734f");
  if(!latest&&!hash.equals("81eb66ae9199d9d32022b100c41e2a22764e9010f8e4067b2cd6055d52647699"))throw new IllegalArgumentException("Unsupported full SFI");
  byte[] prefix=new byte[0x400000];if(currentProgram.getMemory().getBytes(toAddr(0x3fffffecL),prefix)!=prefix.length||!Arrays.equals(prefix,Arrays.copyOf(full,prefix.length)))throw new IllegalArgumentException("Mapped prefix differs");
  ByteBuffer b=ByteBuffer.wrap(full).order(ByteOrder.LITTLE_ENDIAN);
  int descriptor=(int)(u32(b,0x3c)-0x40000000L+20);int marker=(int)(u32(b,descriptor+0xd0)-0x40000000L+20);if(b.getInt(marker)!=0x77777777)throw new IOException("Missing record marker");
  int p=marker+8,limit=p+b.getInt(marker+4);boolean terminal=false;List<long[]> records=new ArrayList<>();
  while(p+10<=limit){long dest=u32(b,p),size=u32(b,p+4);int op=Short.toUnsignedInt(b.getShort(p+8));if((op!=0x20&&op!=0x21&&op!=0x8020&&op!=0x8021)||size>0x10000000L||dest+size>0x100000000L)throw new IOException("Unsupported record");long payloadEnd=p+10+((op&1)==0?size:0);if(payloadEnd>limit)throw new IOException("Record exceeds stream");int next=(int)((payloadEnd+3)&~3L);for(int q=(int)payloadEnd;q<next;q++)if(full[q]!=0&&full[q]!=(byte)255)throw new IOException("Invalid padding");records.add(new long[]{dest,size,op,p+10});p=next;if((op&0x8000)!=0){terminal=true;break;}}
  if(!terminal||p!=limit)throw new IOException("Terminal flag and declared boundary disagree");
  List<long[]> second=new ArrayList<>();for(var r:records)if(r[0]>=0x49ad0000L&&r[0]<0x4b000000L)second.add(r);second.sort(Comparator.comparingLong(r->r[0]));long end=0x49ad0000L;for(var r:second){if(r[0]!=end)throw new IOException("Second component gap/overlap");end+=r[1];}
  byte[] reconstructed=new byte[(int)(end-0x49ad0000L)];for(var r:second)if((r[2]&1)==0)System.arraycopy(full,(int)r[3],reconstructed,(int)(r[0]-0x49ad0000L),(int)r[1]);
  map(0x49ad0000L,"sfi_second_native",reconstructed,"Reconstructed from "+second.size()+" adjacent SFI load records. Static operation-0x21 zeros included; not live RAM. Terminal 0x8000 flag decoded; declared stream boundary "+Integer.toHexString(p)+" verified; component end "+Long.toHexString(end)+".");
  for(var r:records)if(r[2]==0x20&&r[0]>=0x4660519cL&&r[0]<=0x466051f0L)map(r[0],"sfi_init_"+Long.toHexString(r[0]),Arrays.copyOfRange(full,(int)r[3],(int)(r[3]+r[1])),"Static initialization payload for this exact release; not live RAM.");
  long shift=latest?0x2c:0;long init=0x400085a4L+shift,getter=0x400084b0L+shift;
  var state=new StructureDataType("BbPblSharedState",0x58);String[] fields={"unknown_00","service_table_address","boot_info_address","unknown_0c","unknown_10","unknown_14","config_address","authentication_policy","unknown_20","unknown_24","root_trust_address","root_trust_length","root_trust_format","unknown_34","unknown_38","unknown_3c","hardware_id_low","hardware_id_high","unknown_address_48","unknown_4c","unknown_50","unknown_54"};for(int i=0;i<fields.length;i++)state.replaceAtOffset(i*4,UnsignedIntegerDataType.dataType,4,fields[i],null);
  var stored=currentProgram.getDataTypeManager().addDataType(state,DataTypeConflictHandler.REPLACE_HANDLER);
  var f=name(init,false,"pbl_copy_shared_state","342 and 1033 have the same 0x58-byte copy contract; only the copy-helper BL relocation differs. Destination remains 0x46634248. No source-buffer supplier established.");f.setCallingConvention(currentProgram.getCompilerSpec().getDefaultCallingConvention().getName());f.replaceParameters(Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,true,SourceType.USER_DEFINED,new ParameterImpl("source",new PointerDataType(stored,4),currentProgram));f.setReturnType(UnsignedIntegerDataType.dataType,SourceType.USER_DEFINED);
  name(getter,false,"pbl_get_authentication_policy","12 instruction bytes identical between releases; returns shared state+0x1c. State literal unchanged at 0x46634248.");
  name(0x40004400L+shift,false,"boot_authenticate_image","156-byte body identical across 342 and 1033 at relocated addresses. Zero policy returns success; source policy trust remains unresolved.");
  name(0x4000412cL+shift,false,"boot_authenticate_image_get_entry","52-byte body identical across 342 and 1033. Default auth-table slot +4 resolves to this release's boot_authenticate_image.");
  name(0x49ad002cL,false,"secondary_native_startup","Entry of native component at 0x49ad0000 reconstructed from chunked SFI records. Flat file-offset mapping past record boundaries is invalid. No PBL source-buffer handoff established by this entry trace.");
  long lit=0x40008674L+shift;clearListing(toAddr(lit),toAddr(lit+3));createData(toAddr(lit),new PointerDataType(stored,4));
  for(long q=0x466051c8L;q<0x466051d8L;q+=4){clearListing(toAddr(q),toAddr(q+3));createData(toAddr(q),new PointerDataType());}
  if(latest){byte[] page=new byte[0x2000];boolean[] covered=new boolean[page.length];for(var r:records){long lo=Math.max(0x4dd38000L,r[0]),hi=Math.min(0x4dd3a000L,r[0]+r[1]);if(lo>=hi)continue;for(long q=lo;q<hi;q++){int off=(int)(q-0x4dd38000L);page[off]=r[2]==0x20?full[(int)(r[3]+q-r[0])]:0;covered[off]=true;}}for(boolean yes:covered)if(!yes)throw new IOException("Candidate page gap");map(0x4dd38000L,"pointer_candidate_context",page,"Mapped record context for raw SFI pointer coincidence at file 0x13f8391. Not a function-pointer table.");name(0x4dd38f6cL,true,"collect_enabled_entries_candidate_review","Collects active entries from 32 records (stride 0x5c, flag +0x11). Apparent initializer pointer 0x400085d0 at 0x4dd38f83 spans BEQ / LSLS / ADDS instruction bytes; not a pointer or call.");setEOLComment(toAddr(0x4dd38f82L),"Raw file 0x13f8391 match begins at second byte of this instruction; it is not a pointer to pbl_copy_shared_state.");}
  DecompInterface dc=new DecompInterface();dc.openProgram(currentProgram);try(PrintWriter out=new PrintWriter(getScriptArgs()[1])){out.println("SFI SHA256 "+hash+" records="+records.size()+" stop="+Integer.toHexString(p));for(long q:new long[]{init,getter,0x40004400L+shift,0x4000412cL+shift,0x49ad002cL}){var fn=getFunctionAt(toAddr(q));out.println("\nFUNCTION "+fn.getEntryPoint()+" "+fn.getName());var dr=dc.decompileFunction(fn,35,monitor);if(dr.decompileCompleted())out.println(dr.getDecompiledFunction().getC());}out.println("Initializer entry references:");for(var ref:getReferencesTo(toAddr(init)))out.println(ref);}dc.dispose();
 }
}
