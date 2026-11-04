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
public class VdmkennySession1BufferWrites extends GhidraScript {
 private final ArrayList<Function> saved=new ArrayList<>();
 private Function name(long va,String name,String comment)throws Exception {
  var a=toAddr(va);var f=getFunctionAt(a);
  if(f==null){if(getInstructionAt(a)==null){currentProgram.getProgramContext().setValue(currentProgram.getRegister("TMode"),a,a,java.math.BigInteger.ZERO);disassemble(a);}f=createFunction(a,null);}
  if(f==null)throw new IOException("Cannot create reviewed ARM function at "+a);
  f.setName(name,SourceType.USER_DEFINED);
  String old=f.getComment(),mark="Buffer-write follow-up: ";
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
  literal(0x400208f8L,0x4660d194L);literal(0x400208fcL,0x46bce000L);literal(0x40020918L,0x46bd6000L);
  literal(0x40020900L,0x40020580L);literal(0x40020904L,0x400205c4L);literal(0x40020908L,0x400205d4L);literal(0x40020914L,0x400206c8L);
  literal(0x40045404L,0x40044fccL);literal(0x4004597cL,0x40044d6cL);literal(0x40020170L,0xfffe7f38L);
  var u=UnsignedIntegerDataType.dataType;var b=UnsignedCharDataType.dataType;var v=VoidDataType.dataType;var p=new PointerDataType(v,4);
  var state=new StructureDataType("BbNativeDownloadTransportState",0);
  state.add(b,"pending_rx_index","0xff means no pending rearm");state.add(b,"active_rx_index",null);state.add(b,"tx_complete",null);state.add(b,"unknown_03",null);
  state.add(p,"cdc_handle",null);state.add(u,"tx_length",null);state.add(u,"rx_consumed",null);state.add(u,"rx_available",null);
  currentProgram.getDataTypeManager().resolve(state,DataTypeConflictHandler.REPLACE_HANDLER);
  var req=new StructureDataType("BbUsbRequest",0x5c);
  req.replaceAtOffset(0,u,4,"flags",null);req.replaceAtOffset(4,p,4,"buffer",null);
  req.replaceAtOffset(8,p,4,"buffer_alias","Physical-versus-virtual semantics not established");req.replaceAtOffset(12,u,4,"allocation_length",null);
  req.replaceAtOffset(16,p,4,"backing_allocation",null);req.replaceAtOffset(20,p,4,"completion_callback","Code pointer; observed argument r0=request");
  req.replaceAtOffset(24,p,4,"context",null);req.replaceAtOffset(28,b,1,"status",null);
  req.replaceAtOffset(32,u,4,"requested_length",null);req.replaceAtOffset(36,u,4,"actual_length","Completion producer/bounds not fully audited");
  req.replaceAtOffset(40,p,4,"caller_buffer",null);req.replaceAtOffset(48,new PointerDataType(req,4),4,"next",null);
  req.replaceAtOffset(60,u,4,"request_count",null);req.replaceAtOffset(64,u,4,"single_request",null);
  var request=currentProgram.getDataTypeManager().resolve(req,DataTypeConflictHandler.REPLACE_HANDLER);var rp=new PointerDataType(request,4);
  // Isolate the proven tail target formerly absorbed into the byte selector.
  var selector=getFunctionAt(toAddr(0x400062acL));if(selector==null)throw new IOException("Missing byte selector");
  selector.setBody(new AddressSet(toAddr(0x400062acL),toAddr(0x400062c3L)));
  if(getFunctionAt(toAddr(0x400207b0L))==null&&createFunction(toAddr(0x400207b0L),null)==null)throw new IOException("Cannot separate byte writer");
  var f=name(0x400062acL,"native_download_send_byte","Session mode 2 branches to native_download_tx_buffer_byte; separated from its previously merged tail body.");proto(f,v,new String[]{"value"},u);
  name(0x400062c4L,"native_download_send_status_frame","Command-five success sends ACK/status before cleanup. Sends bytes through native_download_send_byte; may set session mode at 46605238 to 2 when flag 46605237 is zero.");
  f=name(0x400207b0L,"native_download_tx_buffer_byte","If state+8 >= 1000, returns. Otherwise writes byte at 46bd6000+tx_length, increments length. Delimiter 7e with length>1 clears state+2 and submits TX, then resets length. This bound applies to this byte-writer path; bulk path is separate.");proto(f,v,new String[]{"value"},u);
  f=name(0x4002066cL,"native_download_wait_tx_complete","Post-auth cleanup polls native_download_poll_transport while byte 4660d196 is zero. This is a callback window after authentication; does not prove a write to signed bytes.");proto(f,v,new String[]{});
  f=name(0x400205c4L,"native_download_tx_complete","Only writes byte 4660d196=1. Registered through callbacks+1c. Extra callback arguments are ignored.");proto(f,v,new String[]{});
  f=name(0x40020580L,"native_download_rx_complete_and_rearm","Status0 stores count at state+10, toggles active index to (~index)&1, queues 4000-byte RX at 46bce000+index*4000. Status1 saves active index at state+0. Does not directly copy the received payload; CDC completion does.");proto(f,v,new String[]{"status","buffer","count"},u,p,u);
  f=name(0x400205d4L,"native_download_transport_reset","Clears state+c,+8,+1,+10 and submits 4000-byte RX to 46bce000. Does not clear or authenticate an image header.");proto(f,u,new String[]{});
  f=name(0x400206c8L,"native_download_rearm_pending_rx","For event1 and pending index !=ff, queues RX at 46bce000+pending*4000, then pending=ff. Registered via 40048e94 by transport initialization.");proto(f,v,new String[]{"event"},u);
  name(0x40049410L,"native_download_register_transport_handlers","Guard 466128c0; tail40020610 writes CDC handle to state+4 and callbacks+14=40020580,+1c=400205c4,+0=400205d4,+4=40020608. Constructor400bd340 passes callbacks=handle+68 and config=handle+bc. Thus RX installs directly at handle+7c, TX at+84. Config1f initially selects borrowed/direct-buffer mode (bit0 set); later mutation remains possible.");
  name(0x400bd340L,"usb_cdc_create_native_download_context","Allocates0xf4-byte context; passes context, context+68 callbacks, context+bc config, context+4 flag to40049410 at400bd3b4. Directly resolves RX slot+7c=40020580 and TX slot+84=400205c4; state+4 holds same context. Config initially1f selects borrowed buffers. Calls400470cc and400477e4 for setup; whole-lifetime config immutability not established.");
  name(0x40049430L,"native_download_poll_transport","Checks runtime flags via400485d8, then 4004862c -> usb_poll_registered_callbacks(0). Runtime poll targets remain unresolved.");
  name(0x40020860L,"native_download_send_bulk","Separate transmit path: rejects individual length>1000, but when tx_length!=0 copies length bytes at46bd6000+tx_length and submits the sum. Combined bound and caller reachability are not established; not the command-five byte ACK path.");
  name(0x400200fcL,"native_download_finish_transport","Command-five mode2 cleanup: wait TX completion, shutdown transport, then writes handoff status. Final entry is preserved separately at caller [sp+4].");
  name(0x400208d8L,"native_download_shutdown_transport","Calls400480d8(0),40047d34,40049254(0); tail400494bc writes uint16 fffe7f44=1. Core disable and unload contain indirect callbacks and allocator writes.");
  f=name(0x40020168L,"boot_handoff_status_get","Returns fixed fffe7f38; cleanup writes 16-bit status at +c. Not an image source-buffer getter.");proto(f,p,new String[]{});
  f=name(0x40045428L,"usb_cdc_submit_tx","Allocates request; stores source at request+28, completion40044fcc at+14, handle at+18, length at+20. Unless handle+bc bit0 is set, copies source to allocated request+4 buffer. Otherwise uses caller buffer directly. Submits via40080960.");proto(f,u,new String[]{"handle","source","length"},p,p,u);
  f=name(0x400457ccL,"usb_cdc_submit_rx","Stores destination at request+28, completion40044d6c at+14, handle at+18, requested length at+20, single flag at+40. Native callbacks supply the two fixed16KiB buffers. Constructor initializes handle+bc=1f, so initially bit0 selects direct/borrowed buffers, not completion copy mode. Lower-layer actual-length/DMA behavior is not fully audited.");proto(f,u,new String[]{"handle","destination","length"},p,p,u);
  f=name(0x40044fccL,"usb_cdc_tx_complete","Builds status/length/buffer arrays in9*request_count scratch bytes; dispatches handle+84(single) or+88(multiple), then frees request chain and scratch. Does not itself copy TX bytes into signed image storage.");proto(f,v,new String[]{"request"},rp);
  f=name(0x40044d6cL,"usb_cdc_rx_complete","If handle+bc bit0 is clear, memcpy(request+28 destination, request+4 source, request+24 actual_length). Dispatches handle+7c(single) or+80(multiple), frees request chain and scratch. Requested native span is4000; producer validation of actual_length remains open. No header/payload overlap established.");proto(f,v,new String[]{"request"},rp);
  f=name(0x40081590L,"usb_request_allocate","Allocates0x5c-byte request. Nonzero source is recorded at+4,+8,+10; otherwise allocates backing memory and sets flags bit2. Context/descriptor writes can touch heap, not proven signed buffers.");proto(f,rp,new String[]{"length","source","flags"},u,p,u);
  f=name(0x40081684L,"usb_request_allocate_default","Tail wrapper supplying flags=0 to usb_request_allocate.");proto(f,rp,new String[]{"length","source"},u,p);
  f=name(0x4008168cL,"usb_request_free_chain","Traverses request+30. For owned storage (flags&4) frees backing allocation at+10 through4007b088, then pool_free_push_block(request). Free operations mutate metadata.");proto(f,v,new String[]{"request"},rp);
  f=name(0x4007a4e8L,"pool_free_push_block","Selects size bucket from ptr[-1] against4661625c; writes ptr[0]=old bucket head and467d07b4[index]=ptr. No image overlap established; not a no-write cleanup.");proto(f,v,new String[]{"allocation"},p);
  f=name(0x40048248L,"usb_poll_registered_callbacks","Context pointer obtained via400fd054 ->4661286c ->46612674; runtime context=[46612674]+port*500. Count+1e4; record-pointer array+1e8. Calls record+4 predicate(record+8); if1 calls record+c service(record+10). Live record targets unresolved.");proto(f,v,new String[]{"port"},u);
  name(0x40048e94L,"usb_register_event_callback","Stores callback/argument in first free8-byte pair at467ba72c, at most15 records. Native initializer supplies400206c8 and argument0.");
  name(0x40082b98L,"usb_core_disable","For core state4/5/6 invokes4007dd5c(core,0), then core->ops(+10)[+4](core+0c); writes core+2=4. Runtime operation targets not resolved.");
  name(0x4007dd5cL,"usb_core_set_configuration","Calls ops+58(context,configuration), traverses function objects/callbacks, may invoke core+144(core+148,configuration). Configuration0 occurs during shutdown; effects not exhaustively bounded.");
  name(0x4007b7f8L,"usb_unload_registered_drivers","Traverses runtime list headed at46616298; calls node->vtable+18 if nonnull, then frees node. Also invokes active teardown entries from12-byte records at467d07d0 in reverse order. Recovered initial non-USB table is empty, not a runtime guarantee.");
  name(0x400c1564L,"usb_register_default_tdi_driver","Recovered USB init list4661627c contains400c1564 then0. Registers tdi_4x with vtable46619b80: [400c10a4,400c11a4,400c10ac,400c1360,400c1368,400c1370,0]. Its unload slot+18 is null; this does not resolve core operations or every runtime registration.");
  setPlateComment(toAddr(0x400208f8L),"Transport-state pointer4660d194 (BbNativeDownloadTransportState). RX base46bce000: two4000-byte buffers; TX base46bd6000: byte writer bound1000. These are intended ranges, not an exhaustive write-safety proof.");
  setEOLComment(toAddr(0x40044e2cL),"RX copy uses actual_length, not requested_length. Destination is caller_buffer; native submissions use fixed RX buffers. Need lower-layer length provenance for a complete bound.");
  setEOLComment(toAddr(0x40006088L),"Entry saved at[sp+4] before ACK and callback-polling cleanup. Known fixed transport buffers are disjoint from ordinary non-wrapping low download writes; runtime overlap/stability not proved globally.");
  setEOLComment(toAddr(0x40004150L),"Header+0xc re-read after authentication. Reviewed post-auth wait occurs after this return; it can affect payload contents but does not cause another header read at final handoff. Earlier asynchronous activity remains unbounded.");
  setPlateComment(toAddr(0x40006400L),"Command1 uses24-bit destination; command0xf at400065a0 uses32-bit destination. Both test destination+length<01ffe000 and use an inclusive copy loop. Non-wrapping writes are disjoint from46bc/46bd transport buffers. This is not proof of safety for arithmetic wrap, malformed state, or arbitrary command5 header pointers.");
  DecompInterface dc=new DecompInterface();dc.openProgram(currentProgram);
  try(PrintWriter out=new PrintWriter(getScriptArgs()[1])){
   out.println("SFI SHA256 "+hash+"\nScope: 342 only; static callback/write audit, no signed image overlap demonstrated.");
   for(var fn:saved){out.println("\nFUNCTION "+fn.getEntryPoint()+" "+fn.getName()+"\n"+fn.getComment());var r=dc.decompileFunction(fn,40,monitor);if(r.decompileCompleted())out.println(r.getDecompiledFunction().getC());var it=currentProgram.getListing().getInstructions(fn.getBody(),true);while(it.hasNext()){var ins=it.next();out.println(ins.getAddress()+" "+ins);}}
  }finally{dc.dispose();}
  println("Saved "+saved.size()+" buffer/callback function annotations and two structure types (342 only)");
 }
}
