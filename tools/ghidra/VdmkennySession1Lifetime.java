import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.SourceType;
import java.io.*;
import java.nio.file.*;
import java.util.*;

// Args: exact 7.1.0.342 full SFI, evidence output. Adds annotations, not patches.
public class VdmkennySession1Lifetime extends GhidraScript {
 private final ArrayList<Function> saved=new ArrayList<>();
 private Function name(long va,String name,String comment)throws Exception {
  var a=toAddr(va);var f=getFunctionAt(a);
  if(f==null){if(getInstructionAt(a)==null){currentProgram.getProgramContext().setValue(currentProgram.getRegister("TMode"),a,a,java.math.BigInteger.ZERO);disassemble(a);}f=createFunction(a,null);}
  if(f==null)throw new IOException("Cannot create reviewed ARM function at "+a);
  f.setName(name,SourceType.USER_DEFINED);
  String old=f.getComment(),mark="Lifetime follow-up: ";
  if(old!=null&&old.contains(mark))old=old.substring(0,old.indexOf(mark)).stripTrailing();
  f.setComment((old==null||old.isEmpty()?"":old+"\n")+mark+comment);saved.add(f);return f;
 }
 private void proto(Function f,DataType ret,String[] names,DataType...types)throws Exception {
  Parameter[] args=new Parameter[types.length];for(int i=0;i<types.length;i++)args[i]=new ParameterImpl(names[i],types[i],currentProgram);
  f.setCallingConvention(currentProgram.getCompilerSpec().getDefaultCallingConvention().getName());
  f.replaceParameters(Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,true,SourceType.USER_DEFINED,args);f.setReturnType(ret,SourceType.USER_DEFINED);
 }
 private void literal(long address,long value)throws Exception {
  if(Integer.toUnsignedLong(getInt(toAddr(address)))!=value)throw new IOException("Literal mismatch "+Long.toHexString(address));
 }
 public void run()throws Exception {
  byte[] full=Files.readAllBytes(Path.of(getScriptArgs()[0]));String hash=HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(full));
  if(!hash.equals("81eb66ae9199d9d32022b100c41e2a22764e9010f8e4067b2cd6055d52647699"))throw new IOException("342-only helper: wrong specimen");
  byte[] prefix=new byte[0x400000];currentProgram.getMemory().getBytes(toAddr(0x3fffffecL),prefix);
  if(!Arrays.equals(prefix,Arrays.copyOf(full,prefix.length)))throw new IOException("Wrong mapping");
  literal(0x400bd600L,0x400bd164L);literal(0x400c1648L,0x112fff31L);literal(0x400c1654L,0xe591102cL);literal(0x400be3ccL,0xe3a00000L);
  var u=UnsignedIntegerDataType.dataType;var v=VoidDataType.dataType;var p=new PointerDataType(v,4);
  var request=(Structure)currentProgram.getDataTypeManager().getDataType("/BbUsbRequest");if(request==null)throw new IOException("Run buffer types first");
  request.replaceAtOffset(0x2c,new PointerDataType(request,4),4,"queue_next","Next completion group; distinct from chain link at+30. Queued cancellation reads this after a callback that may free the group.");
  request.getComponentAt(0x30).setComment("Next request within one completion group; free_chain snapshots this before releasing each node.");
  name(0x400bd164L,"usb_obex_disable","Native constructor installs this at handle+10; core function-list entry stores ops=handle+8, so teardown ops+8 resolves here. Optional handle+6c callback is native no-op40020608; then calls40047510.");
  name(0x40047510L,"usb_cdc_disable_and_abort_pipes","Calls400462e4(handle,1), then400470f8 to abort handle+34,+24,+2c pipes, then clears their pointers/length fields. Reaches controller cancellation from native function teardown.");
  name(0x400470f8L,"usb_cdc_abort_all_pipes","Passes core=*handle and each nonnull pipe in r1 to400801d0, in order handle+34,+24,+2c. Code at47124 is a shared tail retaining r4; do not interpret its decompiler unaff_r4 as externally supplied state.");
  name(0x400801d0L,"usb_core_abort_pipe","Preserves incoming pipe in r1 while replacing r0 with core+c device; dispatches core->ops+34=400bfd50. Logs controller error, no propagation to caller (void). Corrected two-argument prototype.");
  name(0x400462e4L,"usb_cdc_clear_control_transfer","Clears handle+50/+60/+64, frees handle+5c, optionally invokes handle+78. Native registration initialized handle+78=0, so this control-transfer callback is a dead end in that initial configuration.");
  name(0x400c1588L,"tdi_cancel_queued_requests","POST-RELEASE LINK READ: callbacks at400c15d8/400c1648 run before queue_next loads at400c15e0/400c1654. Known CDC callbacks free request chain. On a nonempty queued-cancel path these reads access released request storage. Reachable queued depth and adversarial reuse not established; not a demonstrated exploit. Default allocator preserves+2c on free; reviewed CDC callback performs only further frees after releasing chain.");
  name(0x4008168cL,"usb_request_free_chain","Snapshots next(+30) into a preserved register before pool_free_push_block, then advances saved pointer. Free-chain itself does not fetch next from the just-freed node. Distinct queue_next+2c is used unsafely later by queued cancellation.");
  name(0x4007a368L,"pool_allocate_optional_zero","Pops suitable free-list block, or allocates new backing; flags bit0 clears requested bytes. A later allocation could overwrite stale queue_next, but no such allocation occurs between request release and the reviewed native queued-cancel link read.");
  name(0x40044d6cL,"usb_cdc_rx_complete","Invokes native callback before freeing request chain, then frees scratch with no subsequent allocation in this body. Cancellation status2 maps to native1, which records pending index. If a descriptor finished before cancel and reports success, rearm attempt is rejected while pipe state4 is set.");
  name(0x40044fccL,"usb_cdc_tx_complete","Calls TX handler before freeing request chain and scratch. Native handler only sets completion flag. No post-release allocation in this body, limiting immediate reuse on known callback path.");
  name(0x40044c9cL,"usb_cdc_translate_completion_status","Request.status2 returns native status1 (canceled); status5 returns0 for RX or exact-length TX; other cases returnffffffff. Cancellation does not force status2 for descriptors already completed.");
  name(0x400be4d4L,"tdi_complete_endpoint_requests","Ordinary single-request completion advances pipe queue at400bea90..aa8 before final tail callback400beb4c. Thus that path avoids queued-cancel post-callback link read. When pipe state4, next request is not started. Descriptor cancellation can report success if hardware completed before abort; subsequent submit is blocked by pipe state4.");
  name(0x400bfd50L,"tdi_cancel_endpoint_requests","For a nonempty pipe queue sets pipe+22=4 before canceling active and queued requests. Common submit400804f4 rejects state4. Active cancellation removes completed head before callbacks, so reaching queued-cancel stale-link case additionally requires pending groups.");
  name(0x40082870L,"usb_core_enable","Only state4 invokes controller enable after setting core state5. Repeated enable in state5 returns0 without registering again. Normal duplicate-registration lead weakened; failures and alternate callers remain outside full proof.");
  name(0x400bff70L,"tdi_disable_controller","Unregisters polling only if controller+48 wrapper is nonzero at400c0038; clears wrapper after unregister at400c004c. Repeated normal disable therefore does not repeatedly decrement callback count. Flush remains unbounded; no hardware-stuck trigger established.");
  name(0x40048318L,"usb_remove_last_poll_callback","Still assumes last-in-first-out and nonzero count. Reviewed4MiB aligned ARM direct-call scan finds only wrapper400d7534; wrapper registration only from default enable400c0ab0. Normal enable/disable guards weaken easy repeated/multi-registration corruption claims; do not prove every external or computed caller absent.");
  name(0x400be2b8L,"tdi_start_single_transfer","Prime polling: up to10 attempts, each at most100 register reads. Both successful readback and exhausted retries reach mov r0,0 at400be3cc. Descriptor/active request remain submitted; no error propagated on exhaustion. Counts are iterations, not elapsed-time units.");
  name(0x4002066cL,"native_download_wait_tx_complete","Command5 uses this unbounded polling wait before shutdown/handoff. If TX never completes after silent prime failure, this path stalls; exhaustion does not itself authorize handoff. No verified-image bypass shown.");
  name(0x4002068cL,"native_download_poll_tx_bounded","Separate bounded helper: at most(uint32)(argument<<3) iterations with poll and delay0x7d; returns void. No aligned ARM direct branch in reviewed4MiB, nor saved Ghidra xref. Not the command5 wait and not evidence of a timeout there.");
  name(0x4007b4bcL,"usb_task_cancel_stub","Returns immediately. Scheduler on reviewed build invokes callbacks synchronously, so presumed pending task cancellation is not an established asynchronous race or queue drain.");

  proto(getFunctionAt(toAddr(0x400801d0L)),v,new String[]{"core","pipe"},p,p);
  proto(getFunctionAt(toAddr(0x400470f8L)),v,new String[]{"handle"},p);
  proto(getFunctionAt(toAddr(0x400bd164L)),v,new String[]{"handle"},p);
  proto(getFunctionAt(toAddr(0x400c1588L)),v,new String[]{"controller","endpoint"},p,p);
  proto(getFunctionAt(toAddr(0x40082870L)),u,new String[]{"core"},p);
  proto(getFunctionAt(toAddr(0x4002068cL)),v,new String[]{"iteration_argument"},u);
  setEOLComment(toAddr(0x400c15d8L),"Completion callback can free current request/group. Next queue link is NOT snapshotted before this call.");
  setEOLComment(toAddr(0x400c15e0L),"Reads group.queue_next after callback; known CDC completion releases group before returning.");
  setEOLComment(toAddr(0x400c1648L),"Known CDC callback frees request chain, then scratch. Pipe head remains current group until later STR.");
  setEOLComment(toAddr(0x400c1654L),"Post-release read of queue_next for CDC-completed queued group. Native queued-depth/reuse conditions remain unproven.");
  setEOLComment(toAddr(0x400be3ccL),"Returns success even after10*100 prime-register poll reads without clear; caller cannot distinguish timeout here.");
  setEOLComment(toAddr(0x400c004cL),"Clears wrapper handle after successful unregister call; prevents repeated ordinary disable from removing twice.");
  setEOLComment(toAddr(0x400801e4L),"Indirect abort: r0=core.device, r1=pipe retained from caller; target core.ops+34 resolved to400bfd50.");
  DecompInterface dc=new DecompInterface();dc.openProgram(currentProgram);
  try(PrintWriter out=new PrintWriter(getScriptArgs()[1])){out.println("342 SFI SHA256 "+hash+"\nRequest lifetime/order/timeout review; no device trace or signature bypass established.");for(var fn:saved){out.println("\nFUNCTION "+fn.getEntryPoint()+" "+fn.getName()+"\n"+fn.getComment());var rr=dc.decompileFunction(fn,40,monitor);if(rr.decompileCompleted())out.println(rr.getDecompiledFunction().getC());var it=currentProgram.getListing().getInstructions(fn.getBody(),true);while(it.hasNext()){var ins=it.next();out.println(ins.getAddress()+" "+ins);}}
   out.println("\nALIGNED ARM DIRECT BRANCH SCAN OF EXACT4MiB PREFIX (not all instruction sets/call forms)");long[] targets={0x400482d0L,0x40048318L,0x400d7578L,0x400d751cL,0x4002068cL};var buf=java.nio.ByteBuffer.wrap(prefix).order(java.nio.ByteOrder.LITTLE_ENDIAN);for(long target:targets){out.print(Long.toHexString(target)+":");for(int off=20;off+4<=prefix.length;off+=4){int word=buf.getInt(off);if((word&0x0e000000)!=0x0a000000||(word>>>28)==15)continue;int displacement=(word<<8)>>6;long dest=(0x3fffffecL+off+8+displacement)&0xffffffffL;if(dest==target)out.print(" "+Long.toHexString(0x3fffffecL+off));}out.println();}
  }finally{dc.dispose();}
  println("Saved "+saved.size()+" lifetime/registration/timeout annotations and queue_next field");
 }
}
