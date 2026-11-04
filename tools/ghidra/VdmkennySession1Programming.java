import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.SourceType;
import java.io.*;
import java.nio.file.*;
import java.util.*;

// Args: loader|firmware, exact specimen, evidence output. Requires prior mappings.
public class VdmkennySession1Programming extends GhidraScript {
 private final List<Function> saved=new ArrayList<>();
 private Function name(long va,String label,String comment,int thumb)throws Exception {
  var a=toAddr(va);var f=getFunctionAt(a);
  if(f==null){if(getInstructionAt(a)==null){currentProgram.getProgramContext().setValue(currentProgram.getRegister("TMode"),a,a,java.math.BigInteger.valueOf(thumb));disassemble(a);}f=createFunction(a,null);}
  if(f==null)throw new IOException("Cannot create function "+a);
  f.setName(label,SourceType.USER_DEFINED);
  String old=f.getComment(),mark="Programming-boundary review: ";
  if(old!=null&&old.contains(mark))old=old.substring(0,old.indexOf(mark)).stripTrailing();
  f.setComment((old==null||old.isEmpty()?"":old+"\n")+mark+comment);saved.add(f);return f;
 }
 private void proto(Function f,DataType ret,String[] names,DataType...types)throws Exception {
  Parameter[] p=new Parameter[types.length];for(int i=0;i<p.length;i++)p[i]=new ParameterImpl(names[i],types[i],currentProgram);
  f.setCallingConvention(currentProgram.getCompilerSpec().getDefaultCallingConvention().getName());
  f.replaceParameters(Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,true,SourceType.USER_DEFINED,p);f.setReturnType(ret,SourceType.USER_DEFINED);
 }
 private void label(long va,String n,String c)throws Exception{createLabel(toAddr(va),n,true);setPlateComment(toAddr(va),c);}
 private DataType add(DataType t){return currentProgram.getDataTypeManager().addDataType(t,DataTypeConflictHandler.REPLACE_HANDLER);}
 private void data(long va,DataType t)throws Exception {clearListing(toAddr(va),toAddr(va+t.getLength()-1));createData(toAddr(va),t);}
 private void check(long va,long expected)throws Exception{if(Integer.toUnsignedLong(getInt(toAddr(va)))!=expected)throw new IOException("Guard failed "+Long.toHexString(va));}
 public void run()throws Exception{
  String mode=getScriptArgs()[0];boolean loader=mode.equals("loader");if(!loader&&!mode.equals("firmware"))throw new IOException("Bad mode");
  byte[] src=Files.readAllBytes(Path.of(getScriptArgs()[1]));String hash=HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(src));
  if(!hash.equals(loader?"d86593b3e984b6dc730ff5edf12d0422910182f7ac3189385ae74695aaf0b2c5":"81eb66ae9199d9d32022b100c41e2a22764e9010f8e4067b2cd6055d52647699"))throw new IOException("Wrong specimen");
  byte[] mapped=new byte[loader?src.length:0x400000];currentProgram.getMemory().getBytes(toAddr(loader?0x40000000L:0x3fffffecL),mapped);
  if(!Arrays.equals(mapped,Arrays.copyOf(src,mapped.length)))throw new IOException("Wrong mapping");
  var u=UnsignedIntegerDataType.dataType;var v=VoidDataType.dataType;var p=new PointerDataType(v,4);var b=ByteDataType.dataType;
  var extent=new StructureDataType("BbPersistentImageExtent",0);extent.add(u,4,"start","Observed stored byte offset; consumer boot semantics unresolved");extent.add(u,4,"length","Observed extent span");
  var ent=new StructureDataType("BbPersistentImageEntry",0);ent.add(u,4,"word_00",null);ent.add(b,1,"kind",null);ent.add(new ArrayDataType(b,3,1),3,"reserved_05",null);ent.add(u,4,"word_08",null);ent.add(u,4,"extent_count",null);ent.add(new ArrayDataType(add(extent),16,8),128,"extents",null);
  var cat=new StructureDataType("BbPersistentImageCatalog",0);cat.add(u,4,"word_00",null);cat.add(u,4,"entry_count",null);cat.add(new ArrayDataType(add(ent),8,0x90),0x480,"entries",null);var catalog=add(cat);
  if(catalog.getLength()!=0x488)throw new IOException("Catalog layout error");
  if(loader){
   check(0x40012020L,0x2823);check(0x4001683cL,0xeafffffeL);check(0x400300dcL,0x1d);check(0x40010f5cL,0xea000022L);
   for(int n=0;n<256;n++){int c=n;for(int j=0;j<8;j++)c=(c>>>1)^((c&1)!=0?0xedb88320:0);check(0x40026fc0L+n*4,Integer.toUnsignedLong(c));}
   // Explicit LR construction proves these BX instructions are calls with continuations.
   disassemble(toAddr(0x4001a64cL));
   for(long va:new long[]{0x4001a680L,0x4001a690L,0x4001a6a0L,0x4001a6bcL}){disassemble(toAddr(va));var i=getInstructionAt(toAddr(va));if(i==null)throw new IOException("Missing callback instruction");i.setFlowOverride(FlowOverride.CALL);disassemble(toAddr(va+4));setEOLComment(toAddr(va),"Indirect call: LR explicitly contains continuation. Function table target remains runtime-dependent; not a tail handoff.");}
   var cleanup=name(0x4001a64cL,"ramloader_transport_cleanup_callbacks","Calls selected ops+14,+48,+10,+18, returning through explicitLR continuations. Startup pointer400302e0 selects sentinel400302f8 and skips callbacks; actual active transport selection unresolved. Clear state400303a0+8; may reset ops pointer after calls. This is not evidence of a PBL service handoff.",0);
   cleanup.setBody(new AddressSet(toAddr(0x4001a64cL),toAddr(0x4001a6d3L)));
   name(0x400132c4L,"ramloader_dispatch_storage_commands","Commandfd buffers programming data after range check; c0(bit40) flushes/readback-verifies then resets session buffer via30d8. ee is erase path, dc computes checksum. Command-specific minimum-length proof still requires ingress audit. No authentication decision inferred from CRC/readback.",0);
   name(0x400130f8L,"ramloader_pump_buffered_storage_write","Uses state40030078: block,+4 committed,+8 buffered,+c force,+10 quantum. Calls12a64 with buffer40071e00+(committed&~1). Geometry limits and storage offsets are separate from CPU destination pointers.",0);
   proto(name(0x400131a8L,"ramloader_flush_buffered_storage_write","Forces full quanta, pads final quantum with byte4003006c, flushes, restores committed length to logical unpadded length on success. Returnr0 preserved, not void.",0),u,new String[]{});
   name(0x4001323cL,"ramloader_verify_storage_readback","Invalidates image cache40030034; reads storage block into41100000, compares with40071e00 forstate.buffered_bytes via25da4. Returns3 on mismatch. Byte equality only; not RSA or policy verification.",0);
   name(0x40012a64L,"ramloader_write_storage_pages","Validates block/page, buffer and geometry, pads short page, then12574->14a18->15450->07668->094f0 SD-storage write path. Reconstructed arithmetic does not show direct writes to native PBL shared state.",0);
   name(0x400126bcL,"ramloader_read_storage_block","Reads selected storage block via125c0->14c20->139f0->0763c->0919c. Used for CRC/image metadata and readback. Status handling and retries are not signature checks.",0);
   name(0x4001da14L,"ramloader_check_storage_range","Checks block/byte span against ranges4010ad8c,count40030460 using64-bit arithmetic; emits protocol error if no match. Does not authenticate bytes. Range source built by1db2c from persistent table TLVs and CRC.",0);
   name(0x4001db2cL,"ramloader_build_storage_ranges_from_tlvs","Loads persistent92be564a table; validates type9 CRC, collects types1c,22,1b,1f,24,20,21 and19/1a boundaries, capped near50 entries. CRC provenance is not cryptographic authorization; root trust in stored table remains open.",0);
   name(0x400004e8L,"ramloader_find_persistent_table_tlv","Walks cached persistent table from00354; records have tagbyte0,lengthbyte1, next=record+length; terminates length0 or tagff. Full hostile-table bounds proof not established.",0);
   name(0x400110d0L,"ramloader_load_programmed_image_for_metadata","Selects persistent table type19, fallback1b (or1f for alternate argument); reads blocks into41100000 until translated image metadata endpoint is covered. Data source is stored image, not incoming PBL state.",0);
   name(0x40012030L,"ramloader_translate_stored_image_pointer","Returns41100000+(declared_pointer-declared_base); base fromimage+24 cached at40030038. This is pointer translation inside readback buffer, not native virtual-memory mapping.",0);
   name(0x400112ecL,"ramloader_read_programmed_image_metadata","Loads image and follows translatedimage+28 metadata pointer; checks version/magic, copies metadata and invokes1122c checksum. Supplies image class and span to persistent catalog update11de0.",0);
   name(0x4001122cL,"ramloader_check_image_crc32","CRC32 over stored image bytes excluding trailing checksum; compares computed finalCRC withwordatend-4. Exact256-entry table at26fc0 matches polynomialedb88320. Not a signature check.",0);
   name(0x40011de0L,"ramloader_update_persistent_image_catalog","Exit path40011044 calls only whenimage-cache flag set. Reads/writes item2823,length488 at4007096c; validates count<=8, removes same-kind entry, shifts entries, inserts programmed-image kind/start/span. Native342 consumer2b3c4 reads identical layout for diagnostics. No boot-policy consumer established.",0);
   name(0x40006db0L,"ramloader_read_persistent_item","Persistent-item read wrapper used for2823 catalog and2814 flags. Storage backend is reached; no evidence this item buffer is source of nativepbl_copy_shared_state.",0);
   name(0x40006df4L,"ramloader_write_persistent_item","Checks persistent-store write gate06e40, then2523c. Special2050 item updates cached word. Uses separate persistent subsystem; not a write to native46634264.",0);
   name(0x40001a84L,"ramloader_set_item2814_flag","Wrapper forces namespace1 then shared019cc: read-modify-write128-byte item2814, accepting indices<5. Commande8 withpayloadword8 setsbit4. Meaning ofbit4 and relation to boot policy not established.",0);
   name(0x400165e0L,"ramloader_bridge_read_byte","control[ad90001c]=((index&ff00)>>4)|5; command[ad900008]=((index&ff)<<16)|01000000; waitstatus[ad900014]&4; return[ad900010]&ff. Peripheral identity remains provisional.",0);
   name(0x400165a4L,"ramloader_bridge_write_byte","Writes control/index asread; command=(value&ff)|((index&ff)<<16), waitswhile[ad900014]&1. Logicalregister indices1c/28 are bridge transactions, not direct CPU offsets.",0);
   name(0x40016898L,"ramloader_gpio_apply_mode","Uses pin->bank map40101e20 and bitmask16c60. Mode0 clears mask in register selected bytable400280b8. Default shutdownpin29->bank1,mask2000,addressabd00400. Board-level reset/power semantics unverified.",0);
   name(0x40016bf0L,"ramloader_initialize_gpio_bank_map","Fills pin->bank forpins0..181 fromboundaries0,16,44,68,95,107,134,151. Confirms defaultpin29 mapsbank1.",0);
   name(0x40016c60L,"ramloader_gpio_pin_mask","Returns1<<(pin-bank_start[bank]); bank-start table40028038.",0);
   name(0x40016ec8L,"ramloader_cpu_maintenance","Exit uses(mask1f,operation3,start0,length0), thenoperation1. Dispatches cache/TLB/MMU helpers. Operation1 includes26940 MMUdisable. Not PBL shared-state initialization.",0);
   var shutdown=name(0x400167f8L,"ramloader_shutdown_hardware_and_spin","Directexit path aftercommandef: close storage, bridgeRMW index1c|8 and28&~4, gpio_apply_mode(*400300dc,0), infinitebranch1683c. Defaultcopiedpin29; runtime override excluded neither by names nor literal scan. No branch to native entry on reviewed final sequence; external reset behavior unobserved.",0);shutdown.setNoReturn(true);
   name(0x40001128L,"ramloader_crc32_init","Initial CRC accumulatorffffffff.",0);
   name(0x40001148L,"ramloader_crc32_update","Reflected tableCRC32; all256entries at26fc0 matchpolynomialedb88320. Optional fourthargument records whether allbytes areff; hardware keepalive writesb800010c. Not cryptographic authentication.",0);
   name(0x4000125cL,"ramloader_crc32_final","Complements accumulator.",0);
   var cmp=name(0x40025dacL,"ramloader_memcmp_thumb","ConfirmedThumb target25dad fromARMveneer25da4; handles alignedwords and remainingbytes. Prior truncatedARM-only decode was an interworking artifact, not a malformed function.",1);proto(cmp,IntegerDataType.dataType,new String[]{"left","right","length"},p,p,u);
   name(0x40025da4L,"ramloader_memcmp_veneer","ADRr12,25dad; BXr12. Readback1323c compares bytes throughthisThumbveneer.",0);
   check(0x40002d50L,0xe2442004L);check(0x40002ea4L,0x10002);check(0x40002cb4L,0x9a000000L);
   proto(name(0x40002af8L,"ramloader_parse_stored_components","DEFENSIVE FINDING: version>=10002 uses header+30 trailer length. Upper bound690 and truncationto230 exist, butlength0..3 isnot rejected. At2cac..b4 itonlyclears acheckflag;2d50 unconditionally subtracts4 beforeCRC32update2d58. Thus0..3 wraptofffffffc..ffffffff, readingpast stacktrailer storage. Parsercalledby31f0->2eb4 duringcommandsf4/f5, sourcepersistenttabletype24 range. Abilitytoinstall suchstoredheader andliveimpactunproven; no signaturebypass established. Rejecttrailer length<4 before arithmetic/CRC asdefensive repair.",0),u,new String[]{});
   name(0x400029e4L,"ramloader_read_component_storage_cursor","Readsrequestedbytes acrossblock/page/offset cursor using128d8. Ifrequestedcount0, returns1 withoutread. This doesnotfilter zero trailerlength beforetheparser's CRC subtraction.",0);
   name(0x40002eb4L,"ramloader_initialize_component_catalog","Calls2af8 parser; on success resets enumeration via29b8. No additional trailerlength guard beforeparser.",0);
   name(0x40002ed8L,"ramloader_component_catalog_ready","Returns400465c0+8;31f0 parsesonlywhenstate!=1. Persistentmalformedrecord reachability additionally needsuncached/invalidationstate.",0);
   proto(name(0x400031f0L,"ramloader_ensure_component_catalog","Usedby03264 commandsf4/f5. If2ed8!=1, clearsenumeration count, calls2eb4->2af8 and enumeratesparsed entries. Commandpathconfirmed statically; relevantstoredinput control remainsopen.",0),u,new String[]{});
   name(0x40003264L,"ramloader_dispatch_component_queries","Commandsf4/f5 reach31f0 andstoredcomponentparser2af8. f4 reports count/status; f5 returnsselected header/details. Otheroperationsusepersistenttable updatehelpers. No connectiontoPBLsharedstate found.",0);
   var hdr=new StructureDataType("BbStoredComponentHeader",0);String[] hn={"magic","version","header_bytes","payload_bytes","word_10","word_14","word_18","word_1c","word_20","word_24","word_28","word_2c","trailer_bytes"};for(String n:hn)hdr.add(u,4,n,null);add(hdr);
   setEOLComment(toAddr(0x40002c80L),"[sp+4c] = stored header+30 trailer_bytes; header starts sp+1c, signature window sp+50..27f.");
   setEOLComment(toAddr(0x40002cb4L),"length<=4 skips tag-check flag setup; DOES NOT reject length0..3 or skip later CRC.");
   setEOLComment(toAddr(0x40002d50L),"Unchecked unsigned subtraction: CRC length=trailer_bytes-4. For0..3 yieldsfffffffc..ffffffff.");
   setEOLComment(toAddr(0x40002d58L),"Huge CRC read reached before trailing CRC equality or signature-tag checks. Static memory-safety flaw; source-control/device-impact prerequisites remainopen.");
   var ws=new StructureDataType("BbRamloaderWriteState",0);for(String n:new String[]{"storage_block","committed_bytes","buffered_bytes","force_flush","write_quantum"})ws.add(u,4,n,null);data(0x40030078L,add(ws));data(0x4007096cL,catalog);
   label(0x400300dcL,"ramloader_shutdown_gpio_pin","Static copied default29; finalmode0 uses this value. Board role provisional.");
   label(0x40071e00L,"ramloader_program_staging_buffer","Programming staging area; capacity check in132c4 uses80000. Does not by itself prove every frame length and arithmetic precondition.");
   label(0x4007096cL,"ramloader_persistent_image_catalog","Item2823; header8bytes plus8entriesof90bytes. Persistent input, not trusted merely because CRC/readback succeeded.");
   label(0x40030034L,"ramloader_image_cache_state","word0 imagecache flag,word4 declaredbase cache,word8 metadata-table cache flag. Not PBL authentication policy.");
   var mem=currentProgram.getMemory();if(mem.getBlock(toAddr(0xad900008L))==null){var block=mem.createUninitializedBlock("observed_shutdown_bridge",toAddr(0xad900008L),0x18,false);block.setVolatile(true);block.setWrite(true);block.setExecute(false);}
   if(mem.getBlock(toAddr(0xabd00400L))==null){var block=mem.createUninitializedBlock("observed_shutdown_gpio",toAddr(0xabd00400L),4,false);block.setVolatile(true);block.setWrite(true);block.setExecute(false);}
   long[] regs={0xad900008L,0xad900010L,0xad900014L,0xad90001cL,0xabd00400L};String[] labels={"shutdown_bridge_command","shutdown_bridge_read_data","shutdown_bridge_status","shutdown_bridge_control","gpio_bank1_mode0_register"};for(int k=0;k<regs.length;k++){data(regs[k],u);label(regs[k],labels[k],"Observed accessed address and inferred operation; no vendor peripheral identity assumed.");}
   setEOLComment(toAddr(0x40010f5cL),"Commandef dispatches to10fec: sendc7 response, setfinish flag atsp+c. Exit sequence110030 follows.");
   setEOLComment(toAddr(0x40011044L),"Conditional update ofpersistent item2823; producer shared withnative diagnostic reader, not a provenpolicy handoff.");
  }else{
   check(0x4002b510L,0x2823);check(0x40035e48L,0x2814);
   name(0x4002b3c4L,"native_dump_persistent_image_catalog","Allocates488bytes, readsitem2823, emitsword0,count and8*90 entryfields/extentpairs tologging helpers; checksentrycount<=8 andextentcount<=16. Calledby52d6e operation11. Matchesloader11de0 data layout, butthisconsumer isdiagnostic, notbootselection orPBL policy.",1);
   proto(name(0x40035cf4L,"native_get_persistent_namespace_flag","Reads128bytes from2814 whennamespace!=0(index<5), otherwise2019(index<2a). Knownwrapper35770 passesnamespace0 andtherefore2019; raw2814match doesnotestablish an activepolicy consumer.",1),u,new String[]{"index","namespace_selector"},u,u);
   proto(name(0x40035d6eL,"native_set_persistent_namespace_flag","Read-modify-write128-byte item2814(nonzero namespace) or2019(zero). Knownwrapper3596e passesnamespace0; donotconflatewithloader2814bit4 orPBL policy46634264.",1),u,new String[]{"index","enabled","namespace_selector"},u,u,u);
   name(0x400085a4L,"pbl_copy_shared_state","Matching loader programmingtrace reaches stored-image metadata/catalog andhardware shutdown. Native2823consumer found isdiagnostic; generic2814flaghelper has noestablished link tothissourcebuffer. Caller/source+1c remainunresolved.",0);
  }
  DecompInterface dc=new DecompInterface();dc.openProgram(currentProgram);
  try(PrintWriter out=new PrintWriter(getScriptArgs()[2])){out.println("Specimen "+hash+" mode="+mode+"\nProgramming/reboot trust-boundary review. No livehardware trace.");for(var f:saved){out.println("\nFUNCTION "+f.getEntryPoint()+" "+f.getName()+"\n"+f.getComment());var r=dc.decompileFunction(f,35,monitor);if(r.decompileCompleted())out.println(r.getDecompiledFunction().getC());var it=currentProgram.getListing().getInstructions(f.getBody(),true);while(it.hasNext()){var i=it.next();out.println(i.getAddress()+" "+i);}}}finally{dc.dispose();}
  println("Saved "+saved.size()+" programming-boundary annotations; catalog layout "+catalog.getLength());
 }
}
