import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.symbol.SourceType;
import java.io.*;
// 9900 7.1.0.342 only; initial SFI span must be correctly mapped.
public class VdmkennySession1Callers extends GhidraScript {
 public void run() throws Exception {
  byte[] specimen=new byte[0x400000];
  if(currentProgram.getMemory().getBytes(toAddr(0x3fffffecL),specimen)!=specimen.length)throw new IllegalArgumentException("Requires first 4 MiB of the raw SFI at 0x3fffffec");
  String hash=java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(specimen));
  if(!hash.equals("f6c5913af06d35b0fc051458ccbdd5e1fc135302748dfae6339dfdb5deeea7a7"))throw new IllegalArgumentException("Wrong specimen or mapping; refusing fixed-address annotations");
  var header=getFunctionAt(toAddr(0x40006bc0L));if(header!=null){header.setName("elf_get_header_pointer",SourceType.USER_DEFINED);header.setComment("Base ELF-loader vtable slot +0x14. Returns ctx+0x28 after ensuring the ELF header is loaded. Distinct from the shared program-header-word accessor at 0x40006c0c.");}
  var copy=getFunctionAt(toAddr(0x400082d0L));if(copy!=null){copy.setName("osbl_copy_program_headers_to_boot_info",SourceType.USER_DEFINED);copy.setComment("Verified loader-interface consumer: invokes vtable +0x10 (header count), +0x38 (whole header array), then copies count*0x20 bytes. Does not invoke individual field-getter slots +0x18..+0x34.");}
  var find=getFunctionAt(toAddr(0x40006b2cL));if(find!=null)find.setComment("Verified bounded search: iterates strictly below header count and returns 0xfffffffe when no predicate matches. Used through loader vtable +8 by secure_elf_load_hash_segment_candidate.");
  DecompInterface dc=new DecompInterface();dc.openProgram(currentProgram);
  try(PrintWriter out=new PrintWriter(getScriptArgs()[0])){
   long[] targets={0x40006c0cL,0x40006b2cL,0x40006988L,0x40007164L,0x400082d0L,0x40008388L};
   for(long t:targets){var f=getFunctionAt(toAddr(t));if(f==null)continue;out.println("\nFUNCTION "+f.getEntryPoint()+" "+f.getName());var r=dc.decompileFunction(f,25,monitor);if(r.decompileCompleted())out.println(r.getDecompiledFunction().getC());}
   out.println("\nGetter entry references:");for(long t=0x40006c84L;t<=0x40006cbcL;t+=8)for(var ref:getReferencesTo(toAddr(t)))out.println(Long.toHexString(t)+" <- "+ref.getFromAddress()+" "+ref.getReferenceType());
  }dc.dispose();
 }
}
