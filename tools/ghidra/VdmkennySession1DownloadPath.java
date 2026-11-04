import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.symbol.SourceType;
import java.io.*;
import java.math.BigInteger;

// Reproduces the focused download-path annotations for the exact 9900 specimen.
public class VdmkennySession1DownloadPath extends GhidraScript {
 private void name(long address,String name,String comment) throws Exception {
  var a=toAddr(address);var f=getFunctionAt(a);
  if(f==null){disassemble(a);f=createFunction(a,null);}
  if(f==null)throw new IOException("Cannot define function at "+a);
  f.setName(name,SourceType.USER_DEFINED);f.setComment("vdmkenny session 1: "+comment);
 }
 public void run() throws Exception {
  byte[] specimen=new byte[0x400000];
  if(currentProgram.getMemory().getBytes(toAddr(0x3fffffecL),specimen)!=specimen.length)throw new IllegalArgumentException("Requires correctly mapped first 4 MiB");
  String hash=java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(specimen));
  if(!hash.equals("f6c5913af06d35b0fc051458ccbdd5e1fc135302748dfae6339dfdb5deeea7a7"))throw new IllegalArgumentException("Wrong specimen or mapping");
  // Eight bytes from full-SFI record 0x680396, payload 0x6803a2. Verified by Python audit.
  byte[] table={(byte)0xe4,0x4d,0,0x40,(byte)0xe0,0x4d,0,0x40};
  if(currentProgram.getMemory().getBlock(toAddr(0x4660519cL))==null){
   var b=currentProgram.getMemory().createInitializedBlock("sfi_init_4660519c",toAddr(0x4660519cL),new ByteArrayInputStream(table),table.length,monitor,false);
   b.setRead(true);b.setWrite(true);b.setExecute(false);b.setComment("Recovered static download vtable; not a live RAM capture. SFI file payload 0x6803a2.");
  }else for(int i=0;i<table.length;i++)if(currentProgram.getMemory().getByte(toAddr(0x4660519cL+i))!=table[i])throw new IOException("Download table differs");
  for(long a=0x4660519cL;a<0x466051a4L;a+=4){clearListing(toAddr(a),toAddr(a+3));createData(toAddr(a),new PointerDataType());}
  createLabel(toAddr(0x4660519cL),"boot_download_default_vtable",true,SourceType.USER_DEFINED);
  createLabel(toAddr(0x46605235L),"download_session_state",true,SourceType.USER_DEFINED);
  // Correct a mid-function fragment left by exploratory decoding.
  var fragment=getFunctionAt(toAddr(0x40004fbcL));if(fragment!=null)removeFunction(fragment);
  var main=toAddr(0x400ca9e8L);
  if(getInstructionAt(main)==null)currentProgram.getProgramContext().setValue(currentProgram.getRegister("TMode"),main,main,BigInteger.ONE);
  name(0x400ca9e8L,"runtime_osbl_startup_bridge","Thumb caller of OSBL initialization: BLX at 0x400cab40 targets 0x400048dc. Copies selected component-descriptor fields through pointer slots 0x40000028 and 0x49ad0028, initially pointing to 0x40000150 and 0x49ad00e0. Both contain ec_agent/build metadata. No link to PBL policy storage established.");
  name(0x400048dcL,"osbl_initialize_and_run_callbacks","Sets clobber regions and runs callback table 0x46605200 with context 0x4661db94. The table includes interface initialization before conditional download dispatch.");
  name(0x40004008L,"osbl_run_callback_list","Runs a null-terminated function-pointer list, passing the same context to each callback.");
  name(0x40004fe0L,"osbl_initialize_boot_interfaces","Registers default authentication/download/hash interfaces if absent, then locks registrations and initializes loader services. Registration alone does not establish policy provenance.");
  name(0x40004160L,"boot_download_register_default_interface","Initializes object 0x466051a4 with metadata and methods at 0x4660519c; registers it through 0x40008000. Default slot 0 points to 0x40004de4.");
  name(0x40008040L,"boot_download_interface_get","Returns the registered download object. Default registration is conditional on no prior interface; alternative registered implementations are not excluded.");
  name(0x400040d8L,"osbl_maybe_enter_download","Conditional callback in table 0x46605200. Tests boot/download conditions, then invokes 0x40004068. Does not itself write 0x46634264.");
  getFunctionAt(toAddr(0x400040d8L)).setBody(new AddressSet(toAddr(0x400040d8L),toAddr(0x4000412bL)));
  name(0x40004068L,"osbl_dispatch_download_interface","Runs first-entry callbacks then gets registered download interface; tail-dispatch at 0x400040a0 through method slot 0. Recovered default target is 0x40004de4.");
  name(0x40004de4L,"osbl_enter_native_download","Default download method; performs target setup and calls native_download_initialize_and_loop at 0x40004e00.");
  name(0x40006254L,"native_download_initialize_and_loop","Initializes session bytes +1,+2,+3 at 0x46605235, performs transport setup, tail-branches at 0x400062a8 to command loop 0x40005ef4. This session state is distinct from the PBL authentication-policy word.");
  name(0x40005ef4L,"native_download_command_loop","dloadarm.c command dispatcher. Command 5 requires frame length and session gate, calls boot_authenticate_image_get_entry at 0x40006080, rejects zero, then transfers through 0x400e6c8c. This proves a static download-command authentication caller, not production transport availability or a signature bypass.");
  name(0x40006304L,"native_download_receive_frame","Decodes 0x7e-delimited frames with 0x7d escape handling and CRC residue check. Recovered bounds and framing are not a complete transport audit.");
  var transfer=toAddr(0x400e6c8cL);var oldTransfer=getFunctionAt(transfer);if(oldTransfer!=null)removeFunction(oldTransfer);
  clearListing(transfer,toAddr(0x400e6c9bL));
  currentProgram.getProgramContext().setValue(currentProgram.getRegister("TMode"),transfer,toAddr(0x400e6c9bL),BigInteger.ONE);
  name(0x400e6c8cL,"download_prepare_and_jump_to_entry","Thumb routine: preserves entry in r7, invokes three preparation callbacks, then BX r7 at 0x400e6c9a. Called after successful authentication in the native download command loop.");
  name(0x40004fa8L,"osbl_publish_loader_headers","Gets loader object from context+0x0c and tail-calls osbl_copy_program_headers_to_boot_info at 0x40004fdc. That consumer uses count and whole-table methods, not the weak field getters.");
  getFunctionAt(toAddr(0x40004fa8L)).setBody(new AddressSet(toAddr(0x40004fa8L),toAddr(0x40004fdfL)));
  setEOLComment(toAddr(0x40006080L),"Confirmed download-command call to image-authentication wrapper; runtime policy provenance remains unresolved.");
  DecompInterface dc=new DecompInterface();dc.openProgram(currentProgram);
  try(PrintWriter out=new PrintWriter(getScriptArgs()[0])){
   for(long a:new long[]{0x400ca9e8L,0x400048dcL,0x40004fe0L,0x400040d8L,0x40004068L,0x40004160L,0x40004de4L,0x40006254L,0x40005ef4L,0x400e6c8cL,0x40004fa8L}){
    var f=getFunctionAt(toAddr(a));out.println("\nFUNCTION "+f.getEntryPoint()+" "+f.getName());var r=dc.decompileFunction(f,30,monitor);if(r.decompileCompleted())out.println(r.getDecompiledFunction().getC());
   }
  }dc.dispose();
 }
}
