use polkavm::{Caller, Config, Engine, Instance, Linker, Module, ProgramBlob, ProgramCounter};
use std::collections::{HashMap, HashSet};

#[derive(Default)]
struct LinkingState {
    /// PVM blobs the host knows how to load, keyed by blob name.
    blobs: HashMap<String, Module>,
    /// PVM blob names registered as dependencies by the service.
    registered: HashSet<String>,
}

const STATUS_OK: u32 = 0;
const STATUS_NOT_REGISTERED: u32 = 1;
const STATUS_FUNCTION_NOT_FOUND: u32 = 2;

fn pack_pointer(status: u32, pointer: u32) -> u64 {
    (u64::from(status) << 32) | u64::from(pointer)
}

fn read_string(caller: &mut Caller<LinkingState>, ptr: u32, len: u32) -> Result<String, String> {
    let bytes = caller
        .instance
        .read_memory(ptr, len)
        .map_err(|err| format!("failed to read string: {err}"))?;
    String::from_utf8(bytes).map_err(|err| format!("invalid utf-8 string: {err}"))
}

fn write_bytes(instance: &mut Instance<LinkingState, String>, scratch_ptr: u32, offset: &mut u32, bytes: &[u8]) -> u32 {
    let ptr = scratch_ptr + *offset;
    instance.write_memory(ptr, bytes).unwrap();
    *offset += bytes.len() as u32;
    ptr
}

fn register_pvm(instance: &mut Instance<LinkingState, String>, state: &mut LinkingState, scratch_ptr: u32, name: &str) -> u32 {
    let ptr = write_bytes(instance, scratch_ptr, &mut 0, name.as_bytes());
    let status = instance
        .call_typed_and_get_result::<u32, (u32, u32)>(state, "linking_register_pvm", (ptr, name.len() as u32))
        .unwrap();
    println!("guest linking_register_pvm({name:?}) -> {status}");
    status
}

fn get_function_pointer(
    instance: &mut Instance<LinkingState, String>,
    state: &mut LinkingState,
    scratch_ptr: u32,
    pvm_name: &str,
    func_name: &str,
) -> (u32, u32) {
    let mut offset = 0;
    let pvm_ptr = write_bytes(instance, scratch_ptr, &mut offset, pvm_name.as_bytes());
    let func_ptr = write_bytes(instance, scratch_ptr, &mut offset, func_name.as_bytes());
    let packed = instance
        .call_typed_and_get_result::<u64, (u32, u32, u32, u32)>(
            state,
            "linking_get_function_pointer",
            (pvm_ptr, pvm_name.len() as u32, func_ptr, func_name.len() as u32),
        )
        .unwrap();
    ((packed >> 32) as u32, packed as u32)
}

fn main() {
    env_logger::init();

    let config = Config::from_env().unwrap();
    let engine = Engine::new(&config).unwrap();

    let linking_blob = ProgramBlob::parse(include_bytes!("../../../guest-programs/output/linking-service.polkavm")[..].into()).unwrap();
    let verify_blob = ProgramBlob::parse(include_bytes!("../../../guest-programs/output/slh-dsa-verify.polkavm")[..].into()).unwrap();
    let render_blob = ProgramBlob::parse(include_bytes!("../../../guest-programs/output/jam-render.polkavm")[..].into()).unwrap();

    let linking_module = Module::from_blob(&engine, &Default::default(), linking_blob).unwrap();
    let verify_module = Module::from_blob(&engine, &Default::default(), verify_blob).unwrap();
    let render_module = Module::from_blob(&engine, &Default::default(), render_blob).unwrap();

    let mut state = LinkingState::default();
    state.blobs.insert("slh-dsa-verify".to_owned(), verify_module);
    state.blobs.insert("jam-render".to_owned(), render_module);

    // Host side of the linking service. The dependency registry lives in
    // `state.registered`; the host only returns function pointers for PVM
    // blob names that were registered first.
    let mut linker: Linker<LinkingState, String> = Linker::new();
    linker
        .define_typed(
            "host_linking_register_pvm",
            |mut caller: Caller<LinkingState>, name_ptr: u32, name_len: u32| -> Result<u32, String> {
                let name = read_string(&mut caller, name_ptr, name_len)?;
                if !caller.user_data.blobs.contains_key(&name) {
                    println!("host register_pvm({name:?}) -> unknown blob");
                    return Ok(STATUS_NOT_REGISTERED);
                }
                let inserted = caller.user_data.registered.insert(name.clone());
                println!(
                    "host register_pvm({name:?}) -> {}",
                    if inserted { "registered" } else { "already registered" }
                );
                Ok(STATUS_OK)
            },
        )
        .unwrap();
    linker
        .define_typed(
            "host_linking_get_function_pointer",
            |mut caller: Caller<LinkingState>, pvm_ptr: u32, pvm_len: u32, func_ptr: u32, func_len: u32| -> Result<u64, String> {
                let pvm_name = read_string(&mut caller, pvm_ptr, pvm_len)?;
                let func_name = read_string(&mut caller, func_ptr, func_len)?;

                if !caller.user_data.registered.contains(&pvm_name) {
                    println!("host get_function_pointer({pvm_name:?}, {func_name:?}) -> pvm not registered");
                    return Ok(pack_pointer(STATUS_NOT_REGISTERED, 0));
                }

                let Some(module) = caller.user_data.blobs.get(&pvm_name) else {
                    println!("host get_function_pointer({pvm_name:?}, {func_name:?}) -> unknown blob");
                    return Ok(pack_pointer(STATUS_NOT_REGISTERED, 0));
                };

                let Some(export) = module.exports().find(|export| export == func_name.as_str()) else {
                    println!("host get_function_pointer({pvm_name:?}, {func_name:?}) -> function not found");
                    return Ok(pack_pointer(STATUS_FUNCTION_NOT_FOUND, 0));
                };

                let pointer = export.program_counter().0;
                println!("host get_function_pointer({pvm_name:?}, {func_name:?}) -> 0x{pointer:x}");
                Ok(pack_pointer(STATUS_OK, pointer))
            },
        )
        .unwrap();

    let linking_pre = linker.instantiate_pre(&linking_module).unwrap();
    let mut linking_instance = linking_pre.instantiate().unwrap();

    let scratch_ptr = linking_instance
        .call_typed_and_get_result::<u32, ()>(&mut state, "linking_scratch_ptr", ())
        .unwrap();
    let scratch_len = linking_instance
        .call_typed_and_get_result::<u32, ()>(&mut state, "linking_scratch_len", ())
        .unwrap() as usize;
    assert!(scratch_len >= 256);

    // 1. Reading a pointer before registering the PVM dependency must fail.
    let (status, pointer) = get_function_pointer(
        &mut linking_instance,
        &mut state,
        scratch_ptr,
        "slh-dsa-verify",
        "slh_dsa_scratch_len",
    );
    println!("get_function_pointer before register: status={status} pointer=0x{pointer:x}");
    assert_eq!(status, STATUS_NOT_REGISTERED);
    assert_eq!(pointer, 0);

    // 2. Register the PVM dependency, then request the function pointer again.
    assert_eq!(
        register_pvm(&mut linking_instance, &mut state, scratch_ptr, "slh-dsa-verify"),
        STATUS_OK
    );

    let (status, pointer) = get_function_pointer(
        &mut linking_instance,
        &mut state,
        scratch_ptr,
        "slh-dsa-verify",
        "slh_dsa_scratch_len",
    );
    println!("get_function_pointer after register: status={status} pointer=0x{pointer:x}");
    assert_eq!(status, STATUS_OK);
    assert_ne!(pointer, 0);

    // The returned pointer is the trampoline program counter of the export in
    // the registered module; call it on an instance of that module.
    let expected_pointer = state.blobs["slh-dsa-verify"]
        .exports()
        .find(|export| export == "slh_dsa_scratch_len")
        .unwrap()
        .program_counter()
        .0;
    assert_eq!(pointer, expected_pointer);

    let verify_pre = Linker::<(), String>::new().instantiate_pre(&state.blobs["slh-dsa-verify"]).unwrap();
    let mut verify_instance = verify_pre.instantiate().unwrap();
    let scratch_len = verify_instance
        .call_typed_and_get_result::<u32, ()>(&mut (), ProgramCounter(pointer), ())
        .unwrap();
    println!("called returned pointer: slh_dsa_scratch_len={scratch_len}");
    assert_eq!(scratch_len, 32 + 17088 + 64 * 1024);

    // 3. A registered PVM with an unknown function name reports function-not-found.
    let (status, pointer) = get_function_pointer(&mut linking_instance, &mut state, scratch_ptr, "slh-dsa-verify", "no_such_export");
    assert_eq!(status, STATUS_FUNCTION_NOT_FOUND);
    assert_eq!(pointer, 0);

    // 4. Register a second blob and resolve one of its exports too.
    assert_eq!(
        register_pvm(&mut linking_instance, &mut state, scratch_ptr, "jam-render"),
        STATUS_OK
    );
    let (status, pointer) = get_function_pointer(
        &mut linking_instance,
        &mut state,
        scratch_ptr,
        "jam-render",
        "jam_render_signed_ext",
    );
    println!("get_function_pointer(jam-render, jam_render_signed_ext) -> status={status} pointer=0x{pointer:x}");
    assert_eq!(status, STATUS_OK);
    assert_ne!(pointer, 0);

    // 5. Registering an unknown blob name fails.
    assert_eq!(
        register_pvm(&mut linking_instance, &mut state, scratch_ptr, "unknown-blob"),
        STATUS_NOT_REGISTERED
    );

    println!("All linking-service checks passed.");
}
