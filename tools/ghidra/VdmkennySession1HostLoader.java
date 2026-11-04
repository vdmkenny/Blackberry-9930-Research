import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.SourceType;
import java.io.*;
import java.nio.file.*;
import java.util.*;

// Args: host|loader|firmware, exact source specimen, evidence output.
// Host: PE import. Loader: raw ARM:LE:32:v7 at40000000. Firmware: existing342 mapping.
public class VdmkennySession1HostLoader extends GhidraScript {
 private final List<Function> functions=new ArrayList<>();
 private void name(long va,String name,String comment,int thumb)throws Exception {
  var a=toAddr(va);var f=getFunctionAt(a);
  if(f==null){if(getInstructionAt(a)==null){if(thumb>=0)currentProgram.getProgramContext().setValue(currentProgram.getRegister("TMode"),a,a,java.math.BigInteger.valueOf(thumb));disassemble(a);}f=createFunction(a,null);}
  if(f==null)throw new IOException("No function at "+a);
  f.setName(name,SourceType.USER_DEFINED);
  String old=f.getComment(),mark="Matched-loader follow-up: ";
  if(old!=null&&old.contains(mark))old=old.substring(0,old.indexOf(mark)).stripTrailing();
  f.setComment((old==null||old.isEmpty()?"":old+"\n")+mark+comment);functions.add(f);
 }
 private void label(long va,String name,String text)throws Exception {
  createLabel(toAddr(va),name,true);setPlateComment(toAddr(va),text);
 }
 public void run()throws Exception {
  String mode=getScriptArgs()[0];byte[] src=Files.readAllBytes(Path.of(getScriptArgs()[1]));
  String hash=HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(src));
  String expected=mode.equals("host")?"ffca522a350d84891f452943bad1a100e6757a8ff98d151387fc158925fbb018":mode.equals("loader")?"d86593b3e984b6dc730ff5edf12d0422910182f7ac3189385ae74695aaf0b2c5":"81eb66ae9199d9d32022b100c41e2a22764e9010f8e4067b2cd6055d52647699";
  if(!hash.equals(expected))throw new IOException("Wrong specimen");
  if(mode.equals("host")){
   if(!hash.equalsIgnoreCase(currentProgram.getExecutableSHA256()))throw new IOException("Wrong imported PE");
   name(0x7d0750L,"host_get_embedded_loader_table","Returns dd1a60; table count at dd1a54 is172. Contains distinct9900/9930 type10 variant2 gzip rows. Table matching does not establish signature validity.",-1);
   name(0x5b05b0L,"host_create_cfp_with_loader_library","Allocates8d60-byte CFP object and calls5afe70 with table/count supplied by callers4abd10/4abff0.",-1);
   name(0x5afe70L,"host_cfp_constructor","Passes embedded loader table/count to5b8400, which calls5b7b50 to replace gzip entries with decompressed buffers.",-1);
   name(0x5b8400L,"host_loader_library_constructor","Stores table/count atcontext+28/+24, validates library versionhighword70000 and invokes5b7b50 decompression before5b7a50 metadata processing.",-1);
   name(0x5b7b50L,"host_expand_embedded_gzip_loaders","For each nonnull/nonzero-size1f8b entry, inflates into80000-byte scratch buffer; on success allocates total_out bytes, copies result and replaces row+10/+14. Size0 on disk is filled by925300. Decompiler incorrectly treats shared free helper as no-return; inspect instructions for cleanup flow.",-1);
   name(0x925300L,"host_initialize_compressed_loader_sizes","Compiler initialization pointer at92d940. Writes9900 row+14(dd25e4) fromd880e4=93623 and9930 row+14(dd25b4) fromd25da0=93629. Explains size0 on disk; matches exact independently bounded gzip member sizes.",-1);
   name(0x5a1dc0L,"host_select_loader_from_device_metrics","Calls secure flag getter59c710, hardwareID getter59c740 and secondaryID getter59c7e0, then5b8500. This host policy is not proven to supply firmware PBL shared state.",-1);
   name(0x59c710L,"host_device_metrics_is_secure","Boolean low-byte result: metrics.version>20000 AND metrics[7c]==0. Caller uses AL; decompiler upper bytes are not semantic return data. No relationship established to firmware46634264.",-1);
   name(0x59c740L,"host_device_metrics_hardware_id","Returns validated metrics+c, otherwiseffffffff. Supplies first hardware-ID criterion to loader selection.",-1);
   name(0x59c7e0L,"host_device_metrics_secondary_id","Reads metrics+bc on supported records; older versions returnff000000 sentinel. Do not infer this is the PBL authentication policy.",-1);
   name(0x5b8500L,"host_select_default_loader","Stores hardwareID, secure flag and secondaryID in selection context; calls5b7cb0 and saves selected row index atcontext+18.",-1);
   name(0x5b7740L,"host_find_loader_row","Iterates48-byte rows. Matches type+8, deviceID+0, secondaryID+4 with prioritized fallbacks;5b76c0 filters variant+c. Exact match is not the only accepted candidate class.",-1);
   name(0x5b76c0L,"host_accept_loader_variant","Checks row+c against context+20, with type3 and preference exceptions. Variant meanings are not fully reconstructed; do not call this a signature check.",-1);
   name(0x5b7cb0L,"host_choose_loader_type","Default selection tries type1 unless secure flag, then2, then10, then3. Row selection subsequently consults library object. 9900/9930 extracted rows are type10; null-image type3 rows also exist.",-1);
   name(0x5b7f90L,"host_get_selected_ram_image","Reads selected row+10/+14 and validates through library vtable+4; returns additional image metadata. Fields initially gzip VA/0;925300 supplies compressed size,5b7b50 replaces both with expanded buffer/length before selection.",-1);
   name(0x5b7870L,"host_get_selected_loader_type","Returns selected48-byte row+8.",-1);
   name(0x5ae1c0L,"host_load_default_ram_image","Gets selected image through5b7f90, invokes5ac860, then sets up post-upload transport5ac700. Selection and upload error paths return failure.",-1);
   name(0x5ac860L,"host_validate_and_upload_ram_image","Builds image object. Secure-device path calls5bddf0 and rejects unsigned/insecure images;5a3060 checks image before5d9b00. Does not directly initialize modem PBL policy.",-1);
   name(0x5d9b00L,"host_cfp_upload_verify_execute_ram","Requires DWORD-aligned base and length. CFP commands f009 setup (secure),f004 chunks,f00a verify (secure),f005 execute base. Device status8000000a logged as BootROM CRC/RSA verification failure. This is not the native40-byte Qualcomm download-header protocol.",-1);
   name(0x5d3470L,"host_ram_image_is_insecure_variant","Returns1 only if object+8 valid and pointed record+c equals1. Used by5b79d0 in secure-device image rejection. Not the firmware policy getter.",-1);
   name(0x5ac700L,"host_prepare_post_upload_transport","Allocates transport adapters depending on selected type/mode; actual execute command is in5d9b00, not here.",-1);
   var row=new StructureDataType("BbHostLoaderRow",0);var u=UnsignedIntegerDataType.dataType;
   for(String field:new String[]{"hardware_id","secondary_id","loader_type","variant","image_pointer","image_size","range0_start","range0_end","range1_start","range1_end","unknown28","unknown2c"})row.add(u,4,field,null);
   var dt=currentProgram.getDataTypeManager().addDataType(row,DataTypeConflictHandler.REPLACE_HANDLER);
   for(long va:new long[]{0xdd25a0L,0xdd25d0L,0xdd3860L}){clearListing(toAddr(va),toAddr(va+47));createData(toAddr(va),dt);}
   label(0xdd25d0L,"loader_row_9900_type10","HW07001204; gzip VA d880e8, disk size field0. Extracted payload176688 bytes SHA d86593b3... Signature records present, not validated.");
   label(0xdd25a0L,"loader_row_9930_type10","HW05001204; gzip VA d0efe0. Same176688-byte length and trailer geometry as9900, different payload hash.");
   label(0xdd3860L,"loader_row_9900_type3_empty","Alternate type3 row has null image pointer; do not assume every selection necessarily uploads type10.");
  } else if(mode.equals("loader")){
   byte[] mapped=new byte[src.length];currentProgram.getMemory().getBytes(toAddr(0x40000000L),mapped);
   if(!Arrays.equals(src,mapped))throw new IOException("Wrong raw loader mapping");
   var mem=currentProgram.getMemory();
   if(mem.getBlock(toAddr(0x4002ff48L))==null){var b=mem.createInitializedBlock("startup_data_copy",toAddr(0x4002ff48L),new ByteArrayInputStream(Arrays.copyOfRange(src,0x29f48,0x2a4b0)),0x568,monitor,false);b.setWrite(true);b.setExecute(false);b.setComment("Static reconstruction of copy40000060, source40029f48 length568. Not observed runtime state.");}
   if(mem.getBlock(toAddr(0x400304c0L))==null){var b=mem.createUninitializedBlock("startup_bss_unobserved",toAddr(0x400304c0L),0x4011d730L-0x400304c0L,false);b.setWrite(true);b.setExecute(false);b.setComment("Startup40000060 zeros this range. Kept uninitialized in analysis; no runtime snapshot.");}
   name(0x40000010L,"ramloader_reset_entry","Header ARM branch enters here. Sets CPSR d3 andSP4002ff44, checks load base40000000, runs MMU/data/platform setup thencommand loop40010bcc. Overwrites incomingr0 immediately; no PBL source-buffer argument preserved by this prologue.",0);
   name(0x40000060L,"ramloader_copy_data_and_zero_bss","Copies568 bytes40029f48->4002ff48, then zeros[400304c0,4011d730). Reconstructed data block is static, not a live memory dump.",0);
   name(0x40026e7cL,"ramloader_build_mmu_tables_veneer","Loads40017d8d and BX r12, entering Thumb table builder at40017d8c. Not an external ROM handoff.",0);
   name(0x40017d8cL,"ramloader_build_mmu_tables","Confirmed Thumb target. Builds tables at40120000 with subordinate tables4011e000. Apparent indirect exit in decompiler is shared pop/BX return through400175dc..e0, not proven external callback.",1);
   name(0x40026910L,"ramloader_configure_mmu","Writes SCTLR00450278,TTBR0=40120018,DACRfffffff7; invalidates unifiedTLB andFCSEPID. Separate from earlier native SFI MMU-off download route.",0);
   name(0x40026950L,"ramloader_enable_mmu","Reads SCTLR, sets bit0 and writes it back.",0);
   name(0x40010bccL,"ramloader_command_loop","Startup reaches this dispatcher. Receives commands including flash/storage and termination. No direct link established to nativePBL copy400085a4 (different program) or policy46634264.",0);
   name(0x400085a4L,"ramloader_sd_memory_callback","Strings identify SDMemCallback: Invalid Handle. Numeric address equals342 PBL initializer, but it is unrelated code in a separate binary. Address match is a dead end.",0);
   name(0x4001616cL,"ramloader_select_platform_value","Selects copied-data record40030224+28 or+54 via16114, stores4002ffc0. No evidence this is authentication policy.",0);
   name(0x400167f8L,"ramloader_shutdown_hardware_and_spin","Runs storage/hardware cleanup, changes register bits through165e0/165a4, calls16898 thenloops. Not a demonstrated branch to nativePBL entry.",0);
   label(0x40000000L,"ramloader_header","Words ea000002,d7d32d1f,40000000,40026f38. Entry is branch target40000010, not header+c. Do not interpret as native40-byte signature header.");
   label(0x40030224L,"ramloader_platform_config_record","Static copied-data record used by16114/1616c. Field meanings beyond observed uses remain provisional.");
   label(0x4003024cL,"ramloader_platform_config_word_28","One of two source words selected by1616c; not established as authentication policy.");
   label(0x40030278L,"ramloader_platform_config_word_54","Alternative source word selected by1616c; provisional positional name.");
   label(0x4002ffc0L,"ramloader_selected_platform_value","Destination of1616c selection; semantic meaning unresolved. Descriptive name records use without guessing hardware role.");
   label(0x4002b170L,"ramloader_final_signature_record","Bounded trailer: magicd7c82d1f at2b228, sizeb4, version10001; RIMOSSA1 at2b178. Signature validity not tested.");
   setPlateComment(toAddr(0x40002eb0L),"Raw RSA tag match is a code constant; preceding sizeb5a60bfd exceeds file bounds. Not another signature record.");
  } else if(mode.equals("firmware")){
   byte[] mapped=new byte[0x400000];currentProgram.getMemory().getBytes(toAddr(0x3fffffecL),mapped);
   if(!Arrays.equals(mapped,Arrays.copyOf(src,mapped.length)))throw new IOException("Wrong342 mapping");
   name(0x400085a4L,"pbl_copy_shared_state","July2012 host matching9900/9930 RAM loaders recovered separately. In matched9900 loader, same numeric address is SD callback. No actual supplier/source buffer found; host secure metrics flag is not established as this policy's origin.",0);
   name(0x400c1588L,"tdi_cancel_queued_requests","Matching host/loader acquisition does not establish nonempty native queued cancellation or allocation between CDC release and stale+2c link read. Preserve conditional lifetime concern; no concrete memory-reuse case demonstrated.",0);
  } else throw new IOException("Unknown mode");
  DecompInterface dc=new DecompInterface();dc.openProgram(currentProgram);
  try(PrintWriter out=new PrintWriter(getScriptArgs()[2])){out.println("Mode="+mode+" SHA256="+hash+"\nStatic review; no signature validity or runtime exploit claimed.");for(var f:functions){out.println("\nFUNCTION "+f.getEntryPoint()+" "+f.getName()+"\n"+f.getComment());var d=dc.decompileFunction(f,30,monitor);if(d.decompileCompleted())out.println(d.getDecompiledFunction().getC());var it=currentProgram.getListing().getInstructions(f.getBody(),true);while(it.hasNext()){var i=it.next();out.println(i.getAddress()+" "+i);}}}finally{dc.dispose();}
  println("Saved "+functions.size()+" matched-loader annotations for "+mode);
 }
}
