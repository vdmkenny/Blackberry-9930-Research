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

// Args: exact full SFI, evidence output. Run after previous session helpers.
public class VdmkennySession1BootBoundary extends GhidraScript {
 private Function name(long address,int size,boolean thumb,String name,String comment)throws Exception {
  var a=toAddr(address);if(getInstructionAt(a)==null){currentProgram.getProgramContext().setValue(currentProgram.getRegister("TMode"),a,a,thumb?BigInteger.ONE:BigInteger.ZERO);disassemble(a);}var f=getFunctionAt(a);if(f==null)f=createFunction(a,null);if(f==null)throw new IOException("Function missing "+a);if(size>0)f.setBody(new AddressSet(a,a.add(size-1)));f.setName(name,SourceType.USER_DEFINED);
  String old=f.getComment();String mark="Boot boundary follow-up: ";if(old==null||!old.contains(mark))f.setComment((old==null?"":old+"\n")+mark+comment);return f;
 }
 private void proto(Function f,DataType ret,String[] names,DataType...types)throws Exception {
  Parameter[] args=new Parameter[types.length];for(int i=0;i<types.length;i++)args[i]=new ParameterImpl(names[i],types[i],currentProgram);f.setCallingConvention(currentProgram.getCompilerSpec().getDefaultCallingConvention().getName());f.replaceParameters(Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,true,SourceType.USER_DEFINED,args);f.setReturnType(ret,SourceType.USER_DEFINED);
 }
 public void run()throws Exception {
  byte[] full=Files.readAllBytes(Path.of(getScriptArgs()[0]));String hash=HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(full));boolean latest=hash.equals("e1850f74cdac1fc410be4293c25a08e1cd856f6e2b4918c9fe06fb1ab68f734f");if(!latest&&!hash.equals("81eb66ae9199d9d32022b100c41e2a22764e9010f8e4067b2cd6055d52647699"))throw new IOException("Wrong specimen");long shift=latest?44:0,transfer=latest?0x400e728cL:0x400e6c8cL,prepShift=latest?0x5f8:0;
  byte[] prefix=new byte[0x400000];currentProgram.getMemory().getBytes(toAddr(0x3fffffecL),prefix);if(!Arrays.equals(prefix,Arrays.copyOf(full,prefix.length)))throw new IOException("Wrong prefix mapping");
  var u=UnsignedIntegerDataType.dataType;var v=VoidDataType.dataType;var ptr=new PointerDataType(v,4);
  var h=new StructureDataType("BbBootSignedImageHeader",0);String[] fields={"unknown_00","unknown_04","unknown_08","payload_and_entry_address","unknown_10","payload_length","signature_address","signature_length","certificate_chain_address","certificate_chain_length"};for(String field:fields)h.add(u,field,null);var header=currentProgram.getDataTypeManager().addDataType(h,DataTypeConflictHandler.REPLACE_HANDLER);var hp=new PointerDataType(header,4);
  var fn=name(0x4000412cL+shift,52,false,"boot_authenticate_image_get_entry","Calls registered auth method +4; only on nonzero result returns header+0xc. The same header field supplies the payload start to the default verifier. Header has a 40-byte authenticated span. Runtime policy and physical-address equivalence remain open.");proto(fn,u,new String[]{"image"},hp);
  fn=name(0x40004400L+shift,156,false,"boot_authenticate_image","For nonzero policy, validates chain then verifies header[0:0x28] and payload at header+0xc with length header+0x14. Policy zero follows the already documented success branch; source control is not established.");proto(fn,u,new String[]{"image"},hp);
  var chain=getFunctionAt(toAddr(0x40004340L+shift));if(chain==null){disassemble(toAddr(0x40004340L+shift));chain=createFunction(toAddr(0x40004340L+shift),null);}proto(chain,u,new String[]{"chain_bytes","chain_length"},ptr,u);
  fn=name(0x400043e4L+shift,28,false,"boot_auth_clear_certificate_metadata","Clears four words at auth-context+0x10 before parsing the next certificate chain.");proto(fn,v,new String[]{});
  fn=name(0x4000a8c8L+shift,0x3dc,false,"image_digest_rsa_signature_check","Hash updates cover header followed by payload. Digest then mixes reversed 8-byte certificate-binding words XOR 0x36 and hardware-ID bytes XOR 0x5c. Signature bound is 1..0x200 bytes. RSA/padding/digest success is required; no bypass demonstrated. Eleven word-level parameters now recover stack provenance explicitly.");
  proto(fn,u,new String[]{"header","header_length","payload","payload_length","hardware_id_low","hardware_id_high","certificate_binding_low","certificate_binding_high","signature","signature_length","verified_certificate"},ptr,u,ptr,u,u,u,u,u,ptr,u,ptr);
  for(long a:new long[]{0x4000ad08L,0x4000ad3cL,0x4000ad98L}){
   String n=a==0x4000ad08L?"boot_digest_initialize_checked":a==0x4000ad3cL?"boot_digest_update_checked":"boot_digest_finalize_checked";
   int len=a==0x4000ad08L?52:a==0x4000ad3cL?92:156;
   var f=name(a+shift,len,false,n,"Selector 1 produces 20 bytes; selector 2 produces 32 bytes. Other selectors fail. Names reflect observed contract; algorithm identity not inferred solely from output length.");
   if(a==0x4000ad08L)proto(f,u,new String[]{"context","selector"},ptr,u);else proto(f,u,new String[]{"context",a==0x4000ad3cL?"bytes":"digest",a==0x4000ad3cL?"length":"capacity"},ptr,ptr,u);
  }
  for(long a:new long[]{0x4000a94cL,0x4000a964L})setEOLComment(toAddr(a+shift),a==0x4000a94cL?"First digest update: complete 0x28-byte header supplied by boot_authenticate_image.":"Second digest update: payload address equals image header+0xc; length equals header+0x14.");
  setEOLComment(toAddr(0x40004494L+shift),"Header span=0x28. Stack carries HWID low/high, certificate metadata low/high, signature pointer/length, verified certificate context.");
  long[] wrappers={0x400e550cL,0x400e5548L,0x400e5578L};long[] leaves={0x400e52e8L,0x400e5348L,0x400e540cL};String[] wn={"download_prepare_data_cache","download_prepare_instruction_cache","download_prepare_translation_state"};String[] ln={"download_data_cache_maintenance_leaf","download_instruction_cache_invalidate_leaf","download_set_mmu_off_control_leaf"};int[] lengths={32,16,60};
  for(int i=0;i<3;i++){var f=name(wrappers[i]+prepShift,12,false,wn[i],"Resolved literal callback before BX r7; forwards to matching CP15 preparation leaf.");proto(f,v,new String[]{});f=name(leaves[i]+prepShift,lengths[i],false,ln[i],i==2?"Saves/restores r0,r1 and CPSR; writes SCTLR=0x00c56870 with M/C/I bits clear, plus cache/TLB/remap operations. Does not alter r7 or explicitly write payload bytes. Prior SCTLR/page-table state and verified-versus-executed physical bytes remain unresolved.":"CP15 cache maintenance; preserves r7. Only explicit stores are the saved-register frame; no direct payload write in this body.");proto(f,v,new String[]{});}
  fn=name(transfer,16,true,"download_prepare_and_jump_to_entry","Preserves entry in r7; calls three resolved preparation wrappers; BX r7 after translation-control change. No claim of runtime identity mapping or an address-alias vulnerability.");proto(fn,v,new String[]{"entry"},u);
  setEOLComment(toAddr(0x400e5434L+prepShift),"SCTLR <- 0x00c56870: M bit0=0, C bit2=0, I bit12=0. Check physical-address equivalence across verify/execute boundary; prior state not observed.");
  var meta=getFunctionAt(toAddr(0x400053d0L+shift));String text="Metadata reachability follow-up: bounded ARM/Thumb ADR, PC-relative word and MOVW scans found no accepted address construction. In 342, low-half matches at 4021f6a0/4021fa6c pair with MOVT 0x4050 and form 405053d0, not this entry. No source supplier established.";if(!meta.getComment().contains("Metadata reachability follow-up:"))meta.setComment(meta.getComment()+"\n"+text);
  if(!latest){for(long a:new long[]{0x4021f6a0L,0x4021fa6cL}){for(long p=a;p<a+8;p+=4)if(getInstructionAt(toAddr(p))==null){currentProgram.getProgramContext().setValue(currentProgram.getRegister("TMode"),toAddr(p),toAddr(p),BigInteger.ZERO);disassemble(toAddr(p));}setEOLComment(toAddr(a),"Rejected metadata-setup address lead: following MOVT forms 0x405053d0, not 0x400053d0.");}}
  var mapping=new StructureDataType("BbMmuMappingDescriptor",0);for(String field:new String[]{"virtual_base","physical_base","length","attribute_selector","access_bits","domain_or_disabled"})mapping.add(u,field,null);var mt=currentProgram.getDataTypeManager().addDataType(mapping,DataTypeConflictHandler.REPLACE_HANDLER);
  long mapAddress=Integer.toUnsignedLong(currentProgram.getMemory().getInt(toAddr(0x4001546cL+shift)));var mapAt=toAddr(mapAddress);clearListing(mapAt,mapAt.add(0x11f));createData(mapAt,new ArrayDataType(mt,12,24));createLabel(mapAt,"initial_translation_mapping_descriptors",true);setPlateComment(mapAt,"Twelve static startup mappings; identical descriptors in both releases. Includes identity 40000000..4fffffff, aliases c92e6000->fffe6000 and ffff0000->40000000. This is a build recipe, not captured live page-table state.");
  var mf=name(0x40014b24L+shift,0,true,"mmu_install_mapping_descriptor","Descriptor+0 indexes virtual L1 entries; +4 supplies physical descriptor bits; +8 is length. Static startup descriptors establish identity RAM mappings plus two explicit aliases. Runtime table contents at payload verification are not observed.");proto(mf,u,new String[]{"table","mapping"},ptr,new PointerDataType(mt,4));
  mf=name(0x40015088L+shift,4,true,"mmu_set_mapping_attribute_selector","Only writes descriptor+0xc; leaves virtual/physical bases unchanged. Callback used by the current-table range updater.");proto(mf,v,new String[]{"mapping","selector"},new PointerDataType(mt,4),u);
  name(0x400158e0L+shift,0x8e,true,"mmu_update_range_with_callback","Reads mapping descriptors, trims to requested span, applies caller callback and reinstalls descriptors. In the OSBL caller the callback modifies only attribute selector.");
  mf=name(0x400150b8L+shift,0x1e,true,"mmu_update_current_range_attributes","Reads TTBR0, masks low 14 bits, updates requested span using attribute-selector callback with selector 1. OSBL requests 4fe00000 length ff000; this call preserves each virtual/physical offset.");proto(mf,v,new String[]{"virtual_base","length"},u,u);
  name(0x40015314L+shift,0x70,true,"mmu_build_initial_translation_table","Builds table at "+(latest?"46be8000":"46be4000")+" from twelve descriptors. Later writes or different live TTBR0 remain outside this static baseline.");
  mf=name(latest?0x400ef89cL:0x400ef29cL,8,false,"read_ttbr0","Reads CP15 c2,c0,0 for current translation-table base. Value is runtime state, not inferred from the SFI.");proto(mf,u,new String[]{});
  DecompInterface dc=new DecompInterface();dc.openProgram(currentProgram);
  try(PrintWriter out=new PrintWriter(getScriptArgs()[1])){out.println("SFI SHA256 "+hash);for(long a:new long[]{0x4000412cL+shift,0x40004400L+shift,0x4000a8c8L+shift,0x4000ad08L+shift,0x4000ad3cL+shift,0x4000ad98L+shift,transfer,0x400e540cL+prepShift,0x40014b24L+shift,0x40015088L+shift,0x400150b8L+shift}){var f=getFunctionAt(toAddr(a));out.println("\nFUNCTION "+f.getEntryPoint()+" "+f.getName());var r=dc.decompileFunction(f,40,monitor);if(r.decompileCompleted())out.println(r.getDecompiledFunction().getC());}out.println("Metadata setup incoming references:");for(var ref:getReferencesTo(meta.getEntryPoint()))out.println(ref);out.println("Initializer incoming references:");for(var ref:getReferencesTo(toAddr(0x400085a4L+shift)))out.println(ref);}
  dc.dispose();
 }
}
