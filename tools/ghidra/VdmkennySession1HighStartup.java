import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.symbol.SourceType;
import java.io.*;
import java.math.BigInteger;
import java.nio.file.*;

// Arguments: exact full 9900 SFI path, output text path.
public class VdmkennySession1HighStartup extends GhidraScript {
 private void name(long address,boolean thumb,String name,String comment) throws Exception {
  var a=toAddr(address);
  if(getInstructionAt(a)==null)currentProgram.getProgramContext().setValue(currentProgram.getRegister("TMode"),a,a,thumb?BigInteger.ONE:BigInteger.ZERO);
  disassemble(a);var f=getFunctionAt(a);if(f==null)f=createFunction(a,null);
  if(f==null)throw new IOException("Cannot define function "+a);
  f.setName(name,SourceType.USER_DEFINED);f.setComment("vdmkenny session 1: "+comment);
 }
 public void run() throws Exception {
  byte[] full=Files.readAllBytes(Path.of(getScriptArgs()[0]));
  String hash=java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(full));
  if(!hash.equals("81eb66ae9199d9d32022b100c41e2a22764e9010f8e4067b2cd6055d52647699"))throw new IllegalArgumentException("Wrong full SFI");
  byte[] loaded=new byte[0x400000];
  if(currentProgram.getMemory().getBytes(toAddr(0x3fffffecL),loaded)!=loaded.length || !java.util.Arrays.equals(loaded,java.util.Arrays.copyOf(full,loaded.length)))throw new IllegalArgumentException("Wrong mapped program");
  long[][] blocks={{0xfffe6100L,0x690c0aL,0x8f4L},{0xfffe6a0cL,0x691516L,0x17cL}};
  for(var row:blocks){var a=toAddr(row[0]);int off=(int)row[1],size=(int)row[2];
   if(currentProgram.getMemory().getBlock(a)==null){
    var b=currentProgram.getMemory().createInitializedBlock("sfi_high_"+Long.toHexString(row[0]),a,new ByteArrayInputStream(full,off,size),size,monitor,false);
    b.setRead(true);b.setWrite(true);b.setExecute(true);b.setComment("Recovered SFI operation-0x20 startup payload. Not a boot-ROM capture. File payload "+Long.toHexString(row[1]));
   }else{byte[] actual=new byte[size];currentProgram.getMemory().getBytes(a,actual);if(!java.util.Arrays.equals(actual,java.util.Arrays.copyOfRange(full,off,off+size)))throw new IOException("Existing high block differs");}
  }
  if(currentProgram.getMemory().getBlock(toAddr(0xfffe69f4L))==null){var b=currentProgram.getMemory().createUninitializedBlock("high_startup_saved_state",toAddr(0xfffe69f4L),24,false);b.setRead(true);b.setWrite(true);b.setExecute(false);b.setComment("Mutable saved CPSR and banked-stack slots; SFI op 0x21 record at 0x691500. Uninitialized in analysis to avoid presenting runtime contents as known.");}
  name(0xfffe6a0cL,false,"startup_call_with_temporary_mode_stacks","Recovered from SFI payload 0x691516 (0x17c bytes). Saves CPSR and FIQ/IRQ/ABT/UND/SVC stack pointers, sets temporary stacks, BLX r0 at 0xfffe6a80, then restores stacks/control. Boot-stub caller supplies r0=0xfffe6101, a Thumb code pointer, not a PBL source-buffer pointer.");
  name(0xfffe6100L,true,"startup_high_address_hardware_setup","Recovered SFI payload 0x690c0a. Thumb callback selected by boot stub. Programs/polls hardware registers at A860xxxx/A870xxxx and calls local helper plus veneers. No established call to pbl_copy_shared_state.");
  name(0xfffe61daL,true,"startup_high_address_hardware_adjustment","Local hardware register setup/polling helper called by startup_high_address_hardware_setup. Peripheral identities not inferred solely from addresses.");
  name(0xfffe69b4L,false,"startup_veneer_set_runtime_flag","LDR PC through literal 0xfffe69b8 = 0x400159d9, selecting Thumb function 0x400159d8. Not a PBL initializer target.");
  name(0xfffe69bcL,false,"startup_veneer_dispatch_platform_operation","LDR PC through literal 0xfffe69c0 = 0x400144fd. Startup callback supplies (3,1,0,0) before register setup and (3,2,0,0) after. Further platform-operation callees are not a complete call-graph proof.");
  name(0x40016436L,true,"osbl_clear_hardware_register_groups","Called before OSBL callback lists. Zeros AB800300/304/308/30c/314 and AB800354/358/35c/360/368. Does not construct or pass the PBL source buffer in this routine.");
  for(long a:new long[]{0xfffe69b8L,0xfffe69c0L}){clearListing(toAddr(a),toAddr(a+3));createData(toAddr(a),new PointerDataType());}
  String[] slotNames={"high_startup_saved_cpsr","high_startup_saved_svc_sp","high_startup_saved_fiq_sp","high_startup_saved_irq_sp","high_startup_saved_abt_sp","high_startup_saved_und_sp"};
  for(int i=0;i<slotNames.length;i++)createLabel(toAddr(0xfffe69f4L+i*4),slotNames[i],true,SourceType.USER_DEFINED);
  for(long a=0x466051f0L;a<=0x46605220L;a+=4){clearListing(toAddr(a),toAddr(a+3));createData(toAddr(a),new PointerDataType());}
  createLabel(toAddr(0x466051f0L),"osbl_first_download_callbacks",true,SourceType.USER_DEFINED);
  createLabel(toAddr(0x46605200L),"osbl_initialization_callbacks",true,SourceType.USER_DEFINED);
  setEOLComment(toAddr(0xfffe6a80L),"Resolved for initial boot-stub caller: r0=0xfffe6101 -> Thumb hardware setup at 0xfffe6100. This edge does not target pbl_copy_shared_state.");
  var entry=getFunctionAt(toAddr(0x4000002cL));if(entry!=null)entry.setComment("vdmkenny session 1: Correct raw SFI mapping includes 20-byte header. The call through 0x40000148 to 0xfffe6a0c is now resolved from SFI initialization payloads, not assumed external ROM. At 0x400000f4 r0 is loaded with 0xfffe6101; temporary-stack wrapper invokes that Thumb callback.");
  var init=getFunctionAt(toAddr(0x400085a4L));init.setComment("vdmkenny session 1: Copies 0x58 bytes from caller r0 to 0x46634248; policy comes from source+0x1c. Expanded audit found no entry/interior references, exact pointer table entry, ADR construction, or confirmed relative-table caller in the checked scopes. Known OSBL callback tables do not contain this initializer. Recovered high-startup indirect call resolves to 0xfffe6100, not this routine. Source supplier remains unidentified; unused-code status is not proved.");
  DecompInterface dc=new DecompInterface();dc.openProgram(currentProgram);
  try(PrintWriter out=new PrintWriter(getScriptArgs()[1])){
   for(long a:new long[]{0xfffe6a0cL,0xfffe6100L,0xfffe61daL,0xfffe69b4L,0xfffe69bcL,0x40016436L}){var f=getFunctionAt(toAddr(a));out.println("\nFUNCTION "+f.getEntryPoint()+" "+f.getName());var r=dc.decompileFunction(f,35,monitor);if(r.decompileCompleted())out.println(r.getDecompiledFunction().getC());}
   out.println("\nInitializer entry/interior references:");for(long a=0x400085a4L;a<0x400085c8L;a+=2)for(var ref:getReferencesTo(toAddr(a)))out.println(ref);
  }dc.dispose();
 }
}
