import ghidra.app.script.GhidraScript;
import java.io.*;
import java.nio.file.*;
import java.math.BigInteger;
public class VdmkennySession1ServiceCandidates extends GhidraScript {
 public void run()throws Exception {
  byte[] b=Files.readAllBytes(Path.of(getScriptArgs()[0]));String hash=java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(b));if(!hash.equals("e1850f74cdac1fc410be4293c25a08e1cd856f6e2b4918c9fe06fb1ab68f734f"))throw new IOException("Wrong specimen");
  long[][] rows={{0x405afa00L,0x5afa14,0x100,0x405afa5cL},{0x4d7e4f80L,0xea7206,0x80,0x4d7e4fa6L}};
  try(PrintWriter out=new PrintWriter(getScriptArgs()[1])){
   for(var row:rows){var at=toAddr(row[0]);var old=currentProgram.getMemory().getBlock(at);if(old==null){var block=currentProgram.getMemory().createInitializedBlock("service_candidate_"+Long.toHexString(row[0]),at,new ByteArrayInputStream(b,(int)row[1],(int)row[2]),row[2],monitor,false);block.setRead(true);block.setWrite(false);block.setExecute(false);block.setComment("Hash-verified static candidate context; execution/reachability not established.");}
    at=toAddr(row[3]);if(getInstructionAt(at)==null){currentProgram.getProgramContext().setValue(currentProgram.getRegister("TMode"),at,at,BigInteger.ONE);disassemble(at);}out.println("CANDIDATE "+at);var it=currentProgram.getListing().getInstructions(at,true);for(int k=0;k<4&&it.hasNext();k++){var i=it.next();out.println(i.getAddress()+" "+i);}if(row[0]==0x405afa00L){clearListing(toAddr(row[0]),toAddr(row[0]+row[2]-1));createData(toAddr(row[0]),new ghidra.program.model.data.ArrayDataType(ghidra.program.model.data.ByteDataType.dataType,(int)row[2],1));setPlateComment(toAddr(row[0]),"Raw BLX pattern at 405afa5c is not a validated caller. Same bytes in a 0xa1edd-byte unchanged region map to 405ab1a0 in 342, where the branch would target veneer literal 40003bc0. Speculative instruction/reference removed; retained as data. See service-table-audit.json.");}setPlateComment(at,"Service audit raw candidate. No incoming executable control-flow provenance established; do not count a raw pattern as a reachable caller. See service-table-audit.json.");
   }
  }
 }
}
