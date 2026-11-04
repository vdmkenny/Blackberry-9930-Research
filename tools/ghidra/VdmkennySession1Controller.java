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
public class VdmkennySession1Controller extends GhidraScript {
 private final ArrayList<Function> saved=new ArrayList<>();
 private Function name(long va,String name,String comment)throws Exception {
  var a=toAddr(va);var f=getFunctionAt(a);
  if(f==null){if(getInstructionAt(a)==null){currentProgram.getProgramContext().setValue(currentProgram.getRegister("TMode"),a,a,java.math.BigInteger.ZERO);disassemble(a);}f=createFunction(a,null);}
  if(f==null)throw new IOException("Cannot create reviewed ARM function at "+a);
  f.setName(name,SourceType.USER_DEFINED);
  String old=f.getComment(),mark="Controller follow-up: ";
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
  literal(0x400c1484L,0x46619b0cL);literal(0x400c0cccL,0x400c0218L);literal(0x400c0cd0L,0x400c07d0L);
  byte[] table=new byte[0x74];System.arraycopy(full,0x68eb16,table,0,12);System.arraycopy(full,0x68eb3a,table,24,0x5c);
  long[] expected={0x400c09a4L,0x400bff70L,0x400beee4L,0,0,0,0x400bef3cL,0,0x400befccL,0,0,0x400bf74cL,0x400bfa88L,0x400bfd50L,0x400bfde0L,0x400bec84L,0x400bf1acL,0x400bf190L,0x400bf624L,0x400c0d70L,0,0x400c0b90L,0x400c0dd4L,0x400bdb1cL,0x400bff54L,0,0x400c14fcL,0x400c152cL,0};
  var bb=java.nio.ByteBuffer.wrap(table).order(java.nio.ByteOrder.LITTLE_ENDIAN);for(long word:expected)if(Integer.toUnsignedLong(bb.getInt())!=word)throw new IOException("Recovered table mismatch");
  var mem=currentProgram.getMemory();var at=toAddr(0x46619b0cL);
  if(!mem.contains(at)){var block=mem.createInitializedBlock("sfi_initial_tdi_ops",at,new ByteArrayInputStream(table),table.length,monitor,false);block.setWrite(true);block.setExecute(false);}
  else{byte[] actual=new byte[table.length];mem.getBytes(at,actual);if(!Arrays.equals(actual,table))throw new IOException("Existing table differs");}
  var u=UnsignedIntegerDataType.dataType;var v=VoidDataType.dataType;var p=new PointerDataType(v,4);
  var ops=new StructureDataType("BbTdiControllerOps",0);String[] slots={"enable","disable","remote_wakeup","unknown_0c","unknown_10","unknown_14","unknown_18","unknown_1c","unknown_20","unknown_24","unknown_28","enable_endpoint","disable_endpoint","cancel_endpoint","stall_endpoint","queue_request","select_endpoint","unknown_44","unknown_48","unknown_4c","unknown_50","handle_feature","set_configuration","unknown_5c","unknown_60","unknown_64","unknown_68","unknown_6c","unknown_70"};for(String slot:slots)ops.add(p,slot,"Observed code pointer or null; unknown slots not semantically assigned");
  var ot=currentProgram.getDataTypeManager().resolve(ops,DataTypeConflictHandler.REPLACE_HANDLER);clearListing(at,at.add(table.length-1));createData(at,ot);createLabel(at,"sfi_initial_tdi_controller_ops",true);setPlateComment(at,"Reconstructed initial SFI table, not live capture. Records68eb0c copy12,68eb24 zero12,68eb30 copy remainder. Driver attach400c11a4 supplies this to40081d20, which writes core+10. See Controller follow-up; native342 only.");
  var td=new StructureDataType("BbTdiHardwareDescriptor",0);td.add(u,"next",null);td.add(u,"token","length<<16 | IOC<<15 | active(0x80); completion reads remaining=token>>16 without extra mask");td.add(new ArrayDataType(u,5,4),"pages","First pointer retains low12 bits; later entries are next4KiB page bases");currentProgram.getDataTypeManager().resolve(td,DataTypeConflictHandler.REPLACE_HANDLER);
  var sw=new StructureDataType("BbTdiDescriptorNode",0);sw.add(p,"descriptor",null);sw.add(u,"device_descriptor_address",null);sw.add(p,"allocation",null);sw.add(u,"descriptor_count",null);sw.add(u,"programmed_bytes",null);sw.add(p,"next",null);sw.add(p,"previous_link",null);currentProgram.getDataTypeManager().resolve(sw,DataTypeConflictHandler.REPLACE_HANDLER);
  var f=getFunctionAt(toAddr(0x400beec8L));if(f!=null)f.setBody(new AddressSet(toAddr(0x400beec8L),toAddr(0x400beee3L)));
  f=name(0x400bec84L,"tdi_queue_request","Recovered ops+3c. Separate entry formerly absorbed into400beec8. Direction=(request.flags>>1)&1; for single request passes requested_length and request+8 buffer to400be2b8. No arbitrary payload address from the header in this route.");f.setBody(new AddressSet(toAddr(0x400bec84L),toAddr(0x400bee83L)));proto(f,u,new String[]{"device","pipe","request"},p,p,p);
  name(0x400beec8L,"tdi_start_next_pipe_request","28-byte wrapper: pipe=endpoint+10; request=pipe+24; if nonnull tailbranches tdi_queue_request(controller.device,pipe,request). Corrected tail-merged decompilation.");
  name(0x400c11a4L,"tdi_attach_controller","Passes table46619b0c to usb_core_register_controller at400c12f4; stores resulting core at controller+4c.");
  name(0x40081d20L,"usb_core_register_controller","Writes caller device at core+c and ops at core+10. Recovered default table resolves enable, disable, submit, endpoint cancellation and configuration callbacks; this is stronger than an unvalidated pointer match.");
  name(0x40080980L,"usb_core_submit_receive","Sets request.flags bit1 along chain then tail400804f4. Common submission clears request.actual_length(+24), sets status1, queues, and dispatches core->ops+3c when ready.");
  name(0x400be2b8L,"tdi_start_single_transfer","Calls descriptor builder with remaining length and device buffer address; sets endpoint+18=request and primes offset1b0. Finite prime polling retries then returns0 even when retries exhaust; hardware-fault/error-propagation lead, not demonstrated signature issue.");
  name(0x400bde0cL,"tdi_build_transfer_descriptors","Ordinary non-iso receive programs min(length,4000) for one segment. Software node+10 records programmed bytes; caller later resubmits remaining span. Other direction branches build chains in4000-byte chunks. Queue-head+8 receives descriptor address.");
  name(0x400bda04L,"tdi_allocate_transfer_descriptor","Allocates28-byte software node and28-byte hardware TD aligned0x40. token=(length<<16)|(ioc<<15)|80, next=1; five page pointers begin at supplied address, subsequent pointers=(address&fffff000)+1000. Four pages of data fit five page pointers at arbitrary page offset; no independent length rejection in this leaf.");
  name(0x400be4d4L,"tdi_complete_endpoint_requests","Checks active bit80 (returns if active on normal path), marks errors for token&68, actual_length += programmed_bytes - (token>>16) at400be6f8..400be70c. No local remaining<=programmed guard or clamp. Hardware-token/descriptor integrity is the assumption; no hostile control established. Short receive stops; fully consumed segment may restart at buffer+actual for requested-actual. Finally invokes request+14(request).");
  name(0x400c07d0L,"tdi_poll_controller_status","Registered predicate. Reads/acknowledges status+144 and completion+1bc, accumulates event/setup/completion bits in controller+20/+24/+28. Returns whether service is needed. Offsets are resource-relative; physical MMIO base unresolved.");
  name(0x400c0218L,"tdi_service_controller_events","Service body snapshots and clears pending event/completion masks. Completion bit b maps endpoint index to2*b if b<16, else2*b-31; calls tdi_complete_endpoint_requests on active endpoint. Other branches handle reset/setup/port changes; whole USB control-request audit not performed.");
  name(0x400c09a4L,"tdi_enable_controller","Registers status predicate400c07d0 and service400c0218 via400d7578. Writes queue-head DMA base to resource+158; reset/run/interrupt and endpoint registers are resource-relative. Registration concrete, not a captured live table.");
  name(0x400d7578L,"usb_register_poll_service_wrapper","Allocates12-byte wrapper {service,argument,task}; calls400482d0(resource,predicate,predicate_arg,400d74dc,wrapper). Controller supplies known status/service functions.");
  name(0x400482d0L,"usb_append_poll_callback","Writes predicate/arg and service/arg to resource+4/+8/+c/+10; appends resource to context+1e8 and increments count+1e4. No local capacity guard; caller count/order not proved.");
  name(0x400d74dcL,"usb_run_poll_service_wrapper","Passes wrapper service/argument to4007b548 with delay0. That helper calls synchronously in this build; no deferred work queue is created here.");
  name(0x4007b548L,"usb_run_task_synchronously","Rejects nonzero delay through assertion; calls callback(argument) directly and returns0. Apparent deferred callback lead is a dead end on this build/path; does not establish whole-system interrupt exclusion.");
  name(0x400bff70L,"tdi_disable_controller","Clears pending setup/completion masks, writesffffffff to flush+1b4, waits until readback0, acknowledges completion+1bc and setup+1ac, writes command+140=0 and interrupt-enable+148=0, unregisters poll wrapper. No timeout in whole-controller flush loop; no unconditional progress guarantee. Hardware drain correctness not observed.");
  name(0x400d751cL,"usb_unregister_poll_service_wrapper","Calls40048318(resource), uninitializes wrapper.task and frees wrapper. Task scheduling is synchronous here; no independent queued-worker drain established or needed on that reviewed path.");
  name(0x40048318L,"usb_remove_last_poll_callback","Decrements context count, clears final pointer slot, zeros passed record callbacks. Assumes removal order/count invariant; no index search or empty-count guard. Multi-registration/out-of-order reachability open.");
  name(0x400c0dd4L,"tdi_set_configuration_state","Resolved ops+58. Writes controller+8=3 and returns0. Does not itself remap image memory or perform endpoint teardown.");
  name(0x400bfa88L,"tdi_disable_endpoint","Resolved ops+30. For enabled pipe states1/3, clears endpoint-enable bits at resource+1c0+4*endpoint_number, sets pipe state2, clears endpoint flag10 and frees endpoint task. This body alone does not flush outstanding DMA.");
  name(0x400bfd50L,"tdi_cancel_endpoint_requests","Resolved ops+34. Marks pipe state4 when queue nonempty, cancels active request through400c1690 and queued requests through400c1588. Separate from disable_endpoint.");
  name(0x400bfbd0L,"tdi_flush_endpoint_until_inactive","Mask=1<<(endpoint_number+(direction?16:0)). Writes flush+1b4 with bounded inner retries, then checks status+1b8; outer loop continues until endpoint bit clear. No global timeout. Concrete hardware-quiescence condition before cancellation completion.");
  name(0x400c1690L,"tdi_cancel_active_request","Flushes endpoint first, marks still-active request descriptors status2, clears queue-head overlay, then routes through common completion. Completion callback can run during shutdown; native status1 handler records pending rearm rather than immediately resubmitting.");
  name(0x400c1588L,"tdi_cancel_queued_requests","Marks queued requests status2 and invokes their completion callbacks; drains endpoint pending lists and restores pipe state1. Callbacks are synchronous on reviewed path; callback-induced list mutations not fully audited.");
  name(0x4007d704L,"usb_disable_interface_endpoints","Walks interface pipes, dispatches ops+30 for pipe states1/3. Configuration0 reaches via4007d8a4. This is disable, not the separate ops+34 cancellation dispatch; higher function teardown coverage remains open.");
  name(0x400485b8L,"usb_resource_read32","Resource {port,offset}; maps port through4661286c+4 then calls400498d0(port,resource.offset+offset). Actual controller base is runtime state.");
  name(0x400487e0L,"usb_resource_write32","Three arguments resource,offset,value; forwards value in r2 unchanged to40049924 after translating resource port/base offset.");
  name(0x400498d0L,"usb_bus_read32","Loads from [ [4661292c+4] + port*14 +4 ] + offset. Initial bus records at467ba9d4 are zero; no physical base inferred from those initial values.");
  name(0x40049924L,"usb_bus_write32","Stores value to runtime bus base + offset. No literal absolute USB MMIO base established in this pass.");
  name(0x40048800L,"usb_platform_barrier_stub","This build returns immediately. Do not infer a hardware memory barrier from caller placement or a presumed API name.");
  name(0x400d76b0L,"usb_platform_prepare_buffer_stub","This build returns immediately. No cache operation or CPU payload write in this leaf.");
  name(0x400d76b4L,"usb_platform_complete_buffer_stub","This build returns immediately. No cache operation or CPU payload write in this leaf.");

  proto(getFunctionAt(toAddr(0x400487e0L)),v,new String[]{"resource","offset","value"},p,u,u);
  proto(getFunctionAt(toAddr(0x400485b8L)),u,new String[]{"resource","offset"},p,u);
  proto(getFunctionAt(toAddr(0x400be4d4L)),v,new String[]{"controller","endpoint"},p,p);
  proto(getFunctionAt(toAddr(0x400bda04L)),p,new String[]{"length","interrupt_on_complete","buffer_address"},u,u,u);
  setEOLComment(toAddr(0x400be6fcL),"remaining = token >> 16; no 0x7fff mask here. Valid hardware token expected; not attacker-supplied packet length.");
  setEOLComment(toAddr(0x400be70cL),"request.actual_length += node.programmed_bytes - remaining; no local clamp or residual <= programmed check.");
  setEOLComment(toAddr(0x400bee44L),"Outgoing stack args: [sp]=request.requested_length, [sp+4]=request.buffer_alias/device address; r0=controller,r1=endpoint,r2=request,r3=direction.");
  setEOLComment(toAddr(0x400c12f4L),"Registers recovered controller ops table46619b0c; callee assigns core+10. Closes runtime callback provenance for the default driver.");
  var update=getFunctionAt(toAddr(0x40020580L));update.setComment(update.getComment()+"\nController follow-up: native initial borrowed-buffer mode receives through DMA descriptor pages. CDC CPU copy is conditional and not initially selected. Cancel status1 only records pending index; immediate rearm occurs on success status0.");
  DecompInterface dc=new DecompInterface();dc.openProgram(currentProgram);
  try(PrintWriter out=new PrintWriter(getScriptArgs()[1])){out.println("SFI SHA256 "+hash+"\nScope342 only. Reconstructed initial ops table and callback registration, not live hardware validation.");for(var fn:saved){out.println("\nFUNCTION "+fn.getEntryPoint()+" "+fn.getName()+"\n"+fn.getComment());var result=dc.decompileFunction(fn,40,monitor);if(result.decompileCompleted())out.println(result.getDecompiledFunction().getC());var it=currentProgram.getListing().getInstructions(fn.getBody(),true);while(it.hasNext()){var ins=it.next();out.println(ins.getAddress()+" "+ins);}}}finally{dc.dispose();}
  println("Saved "+saved.size()+" controller function annotations, recovered operations table, and descriptor types");
 }
}
