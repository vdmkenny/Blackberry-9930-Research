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

// Args: exact full SFI, evidence output. Apply after BootBoundary, then save/export.
public class VdmkennySession1AddressEquivalence extends GhidraScript {
 private final ArrayList<Function> saved=new ArrayList<>();
 private Function name(long va,int size,boolean thumb,String name,String comment)throws Exception {
  var a=toAddr(va);if(getInstructionAt(a)==null){currentProgram.getProgramContext().setValue(currentProgram.getRegister("TMode"),a,a,thumb?BigInteger.ONE:BigInteger.ZERO);disassemble(a);}
  var f=getFunctionAt(a);if(f==null)f=createFunction(a,null);if(f==null)throw new IOException("Missing function "+a);
  if(size>0)f.setBody(new AddressSet(a,a.add(size-1)));f.setName(name,SourceType.USER_DEFINED);
  String old=f.getComment(),mark="Address equivalence follow-up: ";
  if(old!=null&&old.contains(mark))old=old.substring(0,old.indexOf(mark)).stripTrailing();
  f.setComment((old==null||old.isEmpty()?"":old+"\n")+mark+comment);saved.add(f);return f;
 }
 private void proto(Function f,DataType ret,String[] names,DataType...types)throws Exception {
  Parameter[] args=new Parameter[types.length];for(int i=0;i<types.length;i++)args[i]=new ParameterImpl(names[i],types[i],currentProgram);
  f.setCallingConvention(currentProgram.getCompilerSpec().getDefaultCallingConvention().getName());f.replaceParameters(Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,true,SourceType.USER_DEFINED,args);f.setReturnType(ret,SourceType.USER_DEFINED);
 }
 public void run()throws Exception {
  byte[] full=Files.readAllBytes(Path.of(getScriptArgs()[0]));String hash=HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(full));
  boolean later=hash.equals("e1850f74cdac1fc410be4293c25a08e1cd856f6e2b4918c9fe06fb1ab68f734f");
  if(!later&&!hash.equals("81eb66ae9199d9d32022b100c41e2a22764e9010f8e4067b2cd6055d52647699"))throw new IOException("Wrong specimen");
  byte[] prefix=new byte[0x400000];currentProgram.getMemory().getBytes(toAddr(0x3fffffecL),prefix);if(!Arrays.equals(prefix,Arrays.copyOf(full,prefix.length)))throw new IOException("Wrong mapping");
  long early=later?44:0,late=later?0x600:0,prep=later?0x5f8:0,crypto=later?0x20:0,feed=later?0x74:0;
  var u=UnsignedIntegerDataType.dataType;var v=VoidDataType.dataType;var p=new PointerDataType(v,4);var up=new PointerDataType(u,4);
  var mt=currentProgram.getDataTypeManager().getDataType("/BbMmuMappingDescriptor");if(mt==null)throw new IOException("Run BootBoundary types first");
  var f=name(0x400f01bcL+late,52,false,"mmu_install_startup_table_and_control","Direct startup call at 400000d4, repeated by startup_reinitialize_translation_and_caches. SCTLR=00450278|2000=00452278 (M=0); TTBR0="+(later?"46be8018":"46be4018")+"; DACR=fffffff7; clears TLB and FCSE PID. This routine does not write TTBCR. Followed by explicit M-bit enable. Startup state is not a capture of verification state.");proto(f,v,new String[]{});
  f=name(0x400f01f0L+late,16,false,"mmu_clear_translation_enable","Reads SCTLR, clears bit0, writes SCTLR. Called explicitly by the default pre-download trampoline, before command initialization and authentication.");proto(f,u,new String[]{});
  f=name(0x400f0200L+late,16,false,"mmu_set_translation_enable","Reads SCTLR, sets bit0, writes SCTLR. Direct startup call and platform operation 2 when requested by flags bit4.");proto(f,u,new String[]{});
  f=name(0x400f0210L+late,12,false,"mmu_get_translation_enable","Returns SCTLR & 1.");proto(f,u,new String[]{});
  f=name(0x400144fcL+early,0,true,"platform_cache_mmu_operation","Operation 1 with flags bit4 clears SCTLR.M; operation 2 with flags bit4 enables it if clear. Other flags select cache operations. Used with (1f,1,1000,0) before native download. Many other callers exist; no whole-runtime state claim.");proto(f,u,new String[]{"flags","operation","address","length"},u,u,u,u);
  f=name(0x400e8310L+late,36,true,"startup_reinitialize_translation_and_caches","Reinstalls startup TTBR0/control, invokes platform operation 5 then 2 with flags 1f. Operation 2 explicitly enables translation. Later default-download trampoline disables it again.");proto(f,v,new String[]{});
  // The old analysis merged three adjacent routines and their literal. Separate known bodies.
  var copy=getFunctionAt(toAddr(0x400e5778L+prep));if(copy!=null)copy.setBody(new AddressSet(toAddr(0x400e5778L+prep),toAddr(0x400e57cbL+prep)));
  var zero=getFunctionAt(toAddr(0x400e57ccL+prep));if(zero!=null)zero.setBody(new AddressSet(toAddr(0x400e57ccL+prep),toAddr(0x400e5833L+prep)));
  clearListing(toAddr(0x400e5834L+prep),toAddr(0x400e5837L+prep));createData(toAddr(0x400e5834L+prep),u);
  setPlateComment(toAddr(0x400e5834L+prep),"Literal 0xb8001064 used by following download trampoline; not an ARM instruction. Hardware block identity unresolved.");
  f=name(0x400e5838L+prep,88,false,"download_disable_translation_and_branch","r4=entry. Clears bit1 at MMIO b8001064 and bit0 at b8001068; CPSR_c=d3; saves r4/r5 around platform_cache_mmu_operation(1f,1,1000,0), explicitly clears SCTLR.M, then BX r4. Default caller supplies native_download_initialize_and_loop. Translation is already disabled on entry to that route. Transport/callback effects and hardware aliases are not fully bounded.");proto(f,v,new String[]{"entry"},u);
  f.setNoReturn(true);
  setEOLComment(toAddr(0x400e5888L+prep),"Explicit M-bit clear immediately before BX r4. This precedes native download command verification, not merely the final payload handoff.");
  setEOLComment(toAddr(0x400e586cL+prep),"8-byte temporary frame: [sp]=entry held in r4, [sp+4]=saved r5; restored at +0x4c before M-bit-clear call.");
  name(0x40004de4L+early,40,false,"osbl_enter_native_download","Literal at "+Long.toHexString(0x40004e24L+early)+" supplies "+Long.toHexString(0x40006254L+early)+" to download_disable_translation_and_branch. The normal route branches through the MMU-off trampoline; the subsequent linear BL is not needed to reach initialization.");
  f=name(0x40014ef4L+early,256,true,"mmu_decode_mapping_descriptor","Software page-table decoder: VA>>20 indexes L1; coarse L2 indexed by VA bits19:12. Returns aligned virtual/physical bases and span. Used for mapping inspection; not an authentication-path address normalization.");proto(f,u,new String[]{"table","virtual_address","mapping"},p,u,new PointerDataType(mt,4));
  f=name(0x400150d8L+early,184,true,"mmu_translate_virtual_address","Software descriptor walk. Section PA=(descriptor&fff00000)|(VA&fffff); large/small pages use 16/12-bit offsets. Contains a fine-table fallback. Does not mutate source bytes or CPU translation state. No call from reviewed auth/transfer bodies.");proto(f,u,new String[]{"table","virtual_address","physical_address"},p,u,up);
  f=name(0x40015190L+early,24,true,"mmu_translate_current_virtual_address","Reads TTBR0 & ffffc000, delegates to software translation walker. Caller reachability to native verification not established.");proto(f,u,new String[]{"virtual_address","physical_address"},u,up);
  f=name(0x400151a8L+early,132,true,"mmu_find_virtual_alias_for_physical","Walks decoded mapping ranges; computes virtual_base+(PA-physical_base). Prefers a nonidentity match when encountered. It is a lookup, not a mapping writer; no verified link to image authentication.");proto(f,u,new String[]{"table","physical_address","virtual_address"},p,u,up);
  f=name(0x4001522cL+early,24,true,"mmu_find_current_virtual_alias_for_physical","TTBR0 wrapper for reverse mapping lookup; not a demonstrated source-buffer or verify/execute conversion.");proto(f,u,new String[]{"physical_address","virtual_address"},u,up);
  f=name(0x40014d50L+early,48,true,"mmu_unmap_current_range","Creates a descriptor with domain_or_disabled=0x10; installer emits invalid entries. The equal VA/PA words here do not create a new identity mapping or alias.");proto(f,v,new String[]{"virtual_base","length"},u,u);
  f=name(0x4001bd80L+crypto,332,false,"boot_digest_stream_update","Reads caller bytes into a 64-byte context buffer and forwards whole blocks in chunks no larger than 0x8000. Source pointer is advanced, not aligned down or translated. Context+0x68 holds buffered byte count. Header/payload are not copied into an immutable image snapshot.");proto(f,u,new String[]{"context","selector","source","length"},p,u,p,u);
  f=name(0x4003cd18L+feed,96,false,"boot_copy_swap32_bytes","Copies each four-byte group with reversed byte order using byte loads/stores. No source address mask, virtual/physical translation, or DMA pointer submission.");proto(f,u,new String[]{"destination","source","length"},p,p,u);
  f=name(0x4003d058L+feed,276,false,"boot_hash_feed_words_and_wait","CPU reads source via boot_copy_swap32_bytes and writes words to inferred hash hardware at b8300000. Polls +20 bit2 before writes and bit1 at completion, checks bit0 for error. No source-address descriptor/DMA handoff in this body. Stack after prologue: +0 word staging, +4..+13 sixteen-byte tail. Partial-tail semantics are not a demonstrated boot-image flaw; stream layer sends full blocks.");proto(f,u,new String[]{"context","source","length","selector"},p,p,u,u);
  setEOLComment(toAddr(0x4003d0e8L+feed),"CPU loads four source bytes via byte-swap helper into [sp]; subsequent STR feeds MMIO b8300000. Input address is not submitted to DMA here.");
  setEOLComment(toAddr(0x40004150L+early),"Re-reads image+0xc after auth success; no immutable header snapshot. Stable header contents are required to identify this with the authenticated entry field.");
  setEOLComment(toAddr(0x40004484L+early),"Payload source is the raw image+0xc word; no alignment or address translation helper here. BX later interprets bit0 as instruction-set state.");
  // Disassemble the known ARM command-five block so its call/stack flow is visible.
  for(long x=0x4000605cL+early;x<=0x400060c0L+early;x+=4)if(getInstructionAt(toAddr(x))==null){currentProgram.getProgramContext().setValue(currentProgram.getRegister("TMode"),toAddr(x),toAddr(x),BigInteger.ZERO);disassemble(toAddr(x));}
  setEOLComment(toAddr(0x4000607cL+early),"[sp+4] initially holds the header pointer decoded from packet bytes1..4 in big-endian order; no mapping lookup in this block.");
  setEOLComment(toAddr(0x40006088L+early),"Reuses [sp+4] for returned authenticated entry, then preserves it across ACK/transport cleanup.");
  setEOLComment(toAddr(0x400060b8L+early),"Reloads saved entry from [sp+4], not from the image header, for final transfer.");
  var transfer=getFunctionAt(toAddr(0x400e6c8cL+late));String old=transfer.getComment();String mark="Address equivalence follow-up: ";if(old.contains(mark))old=old.substring(0,old.indexOf(mark)).stripTrailing();transfer.setComment(old+"\n"+mark+"Default download route already disabled translation at "+Long.toHexString(0x400e5838L+prep)+" before verification. Startup aliases alone do not establish a mismatch. Need stable buffers, aligned entry convention, and no intervening re-enable/remap to conclude identical physical bytes. Odd entry bit is consumed by BX but not masked by the digest input path; signed-image occurrence remains unverified.");
  DecompInterface dc=new DecompInterface();dc.openProgram(currentProgram);
  try(PrintWriter out=new PrintWriter(getScriptArgs()[1])){out.println("SFI SHA256 "+hash);for(Function fn:saved){out.println("\nFUNCTION "+fn.getEntryPoint()+" "+fn.getName());var r=dc.decompileFunction(fn,40,monitor);if(r.decompileCompleted())out.println(r.getDecompiledFunction().getC());var it=currentProgram.getListing().getInstructions(fn.getBody(),true);while(it.hasNext()){var ins=it.next();out.println(ins.getAddress()+" "+ins);}}out.println("\nCOMMAND FIVE");for(long x=0x4000605cL+early;x<=0x400060c0L+early;x+=4)out.println(toAddr(x)+" "+getInstructionAt(toAddr(x)));}
  dc.dispose();println("Saved address-equivalence annotations for "+(later?"1033":"342"));
 }
}
