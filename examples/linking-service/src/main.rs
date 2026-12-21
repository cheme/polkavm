mod store;

use polkavm::{Caller, Config, Engine, Instance, Linker, Module, ProgramBlob, ProgramCounter};
use std::collections::HashMap;
use store::{hash_multiple, Proof, Store, EMPTY_HASH, PROOF_SIZE};

/// Size of the passed root + proof bundle for `linking_get_function_pointer`:
/// 32-byte store root followed by the encoded proof.
const PROOF_BUNDLE_LEN: usize = 32 + PROOF_SIZE;

const STATUS_OK: u32 = 0;
const STATUS_NOT_REGISTERED: u32 = 1;
const STATUS_FUNCTION_NOT_FOUND: u32 = 2;
const STATUS_INVALID_PROOF: u32 = 3;
const STATUS_INVALID_PROOF_BUNDLE: u32 = 4;

struct BlobEntry {
    module: Module,
    /// Hash of the blob bytes stored in the merkle store on registration.
    hash: [u8; 32],
}

struct LinkingState {
    /// PVM blobs the host knows how to load, keyed by blob name.
    blobs: HashMap<String, BlobEntry>,
    /// Merkle-proven external store (jam_public tutorial state store port).
    /// Registration inserts the blob hash under the blob name and produces a
    /// new root.
    store: Store,
    /// Root stored during accumulation by the new host function.
    /// TODO @cheme useless should be accessed from store
    stored_root: [u8; 32],
}

impl Default for LinkingState {
    fn default() -> Self {
        Self {
            blobs: HashMap::new(),
            // TODO @cheme should init EMPTY_HASH at root: implem of default/empty need change
            store: Store::new(),
            // TODO @cheme should be accessed from store
            stored_root: EMPTY_HASH,
        }
    }
}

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

fn register_pvm(instance: &mut Instance<LinkingState, String>, state: &mut LinkingState, scratch_ptr: u32, name: &str) -> (u32, [u8; 32]) {
    let mut offset = 0;
    let name_ptr = write_bytes(instance, scratch_ptr, &mut offset, name.as_bytes());
    let root_ptr = scratch_ptr + offset;
    let status = instance
        .call_typed_and_get_result::<u32, (u32, u32, u32)>(state, "linking_register_pvm", (name_ptr, name.len() as u32, root_ptr))
        .unwrap();
    let root_bytes = instance.read_memory(root_ptr, 32).unwrap();
    let mut new_root = [0u8; 32];
    new_root.copy_from_slice(&root_bytes);
    println!(
        "guest linking_register_pvm({name:?}) -> status={status} new_root={}",
        hex(&new_root)
    );
    (status, new_root)
}

fn proof_bundle(root: &[u8; 32], proof: &Proof) -> [u8; PROOF_BUNDLE_LEN] {
    let mut bundle = [0u8; PROOF_BUNDLE_LEN];
    // TODO @cheme why pass root in bundle, not usefull...
    bundle[0..32].copy_from_slice(root);
    bundle[32..].copy_from_slice(&proof.encode());
    bundle
}

fn get_function_pointer(
    instance: &mut Instance<LinkingState, String>,
    state: &mut LinkingState,
    scratch_ptr: u32,
    pvm_name: &str,
    func_name: &str,
    bundle: &[u8; PROOF_BUNDLE_LEN],
) -> (u32, u32) {
    let mut offset = 0;
    let pvm_ptr = write_bytes(instance, scratch_ptr, &mut offset, pvm_name.as_bytes());
    let func_ptr = write_bytes(instance, scratch_ptr, &mut offset, func_name.as_bytes());
    let bundle_ptr = write_bytes(instance, scratch_ptr, &mut offset, bundle);
    let packed = instance
        .call_typed_and_get_result::<u64, (u32, u32, u32, u32, u32, u32)>(
            state,
            "linking_get_function_pointer",
            (
                pvm_ptr,
                pvm_name.len() as u32,
                func_ptr,
                func_name.len() as u32,
                bundle_ptr,
                PROOF_BUNDLE_LEN as u32,
            ),
        )
        .unwrap();
    ((packed >> 32) as u32, packed as u32)
}

// TODO @cheme this is not really what is needed, accumulate should have a root proof to check
// against its state, and error if not checked (associated refine payload would be discard, but not
// needed for example), accumulate would also possibly update state root like here: when register
// was call.
// need to have register, stack new root on message and get fn stack fn result and proof root on
// the message to pass to accumulate . tHen accumulate just process this list of message (no need
// to encode to payload, makes sense enough).
// For refine we pass a list of the calls to be mapped into this list of message. TODO refactor to two
// exports refine and accumulate only? like in jam, and use encoded payload too?? maybe
fn accumulate(instance: &mut Instance<LinkingState, String>, state: &mut LinkingState, scratch_ptr: u32, new_root: &[u8; 32]) -> u32 {
    let root_ptr = write_bytes(instance, scratch_ptr, &mut 0, new_root);
    let status = instance
        .call_typed_and_get_result::<u32, (u32,)>(state, "linking_accumulate", (root_ptr,))
        .unwrap();
    println!("guest linking_accumulate(new_root={}) -> status={status}", hex(new_root));
    status
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn main() {
    env_logger::init();

    let config = Config::from_env().unwrap();
    let engine = Engine::new(&config).unwrap();

    let linking_bytes = include_bytes!("../../../guest-programs/output/linking-service.polkavm");
    let verify_bytes = include_bytes!("../../../guest-programs/output/slh-dsa-verify.polkavm");
    let render_bytes = include_bytes!("../../../guest-programs/output/jam-render.polkavm");

    let linking_blob = ProgramBlob::parse(linking_bytes[..].into()).unwrap();
    let verify_blob = ProgramBlob::parse(verify_bytes[..].into()).unwrap();
    let render_blob = ProgramBlob::parse(render_bytes[..].into()).unwrap();

    let linking_module = Module::from_blob(&engine, &Default::default(), linking_blob).unwrap();
    let verify_module = Module::from_blob(&engine, &Default::default(), verify_blob).unwrap();
    let render_module = Module::from_blob(&engine, &Default::default(), render_blob).unwrap();

    let mut state = LinkingState::default();
    state.blobs.insert(
        "slh-dsa-verify".to_owned(),
        BlobEntry {
            module: verify_module,
            hash: hash_multiple(&[verify_bytes]),
        },
    );
    state.blobs.insert(
        "jam-render".to_owned(),
        BlobEntry {
            module: render_module,
            hash: hash_multiple(&[render_bytes]),
        },
    );

    // Host side of the linking service. The dependency registry is the merkle
    // store: registration updates the store and returns a new root; the host
    // only returns function pointers for PVM blob names present in the store.
    let mut linker: Linker<LinkingState, String> = Linker::new();
    linker
        .define_typed(
            "host_linking_register_pvm",
            |mut caller: Caller<LinkingState>, name_ptr: u32, name_len: u32, out_root_ptr: u32| -> Result<u32, String> {
                let name = read_string(&mut caller, name_ptr, name_len)?;
                let Some(blob_hash) = caller.user_data.blobs.get(&name).map(|entry| entry.hash) else {
                    println!("host register_pvm({name:?}) -> unknown blob");
                    return Ok(STATUS_NOT_REGISTERED);
                };

                if !caller.user_data.store.set(name.as_bytes(), blob_hash) {
                    println!("host register_pvm({name:?}) -> store key collision");
                    return Ok(STATUS_NOT_REGISTERED);
                }
                let new_root = caller.user_data.store.root();
                caller
                    .instance
                    .write_memory(out_root_ptr, &new_root)
                    .map_err(|err| format!("failed to write new root: {err}"))?;
                println!("host register_pvm({name:?}) -> store updated, new_root={}", hex(&new_root));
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

                if caller.user_data.store.get(pvm_name.as_bytes()).is_none() {
                    println!("host get_function_pointer({pvm_name:?}, {func_name:?}) -> pvm not registered");
                    return Ok(pack_pointer(STATUS_NOT_REGISTERED, 0));
                }

                let Some(entry) = caller.user_data.blobs.get(&pvm_name) else {
                    println!("host get_function_pointer({pvm_name:?}, {func_name:?}) -> unknown blob");
                    return Ok(pack_pointer(STATUS_NOT_REGISTERED, 0));
                };

                let Some(export) = entry.module.exports().find(|export| export == func_name.as_str()) else {
                    println!("host get_function_pointer({pvm_name:?}, {func_name:?}) -> function not found");
                    return Ok(pack_pointer(STATUS_FUNCTION_NOT_FOUND, 0));
                };

                let pointer = export.program_counter().0;
                println!("host get_function_pointer({pvm_name:?}, {func_name:?}) -> 0x{pointer:x}");
                // TODO @cheme would make more sense and less sec risk by returning some ids
                Ok(pack_pointer(STATUS_OK, pointer))
            },
        )
        .unwrap();
    linker
        .define_typed(
            "host_linking_store_root",
            |caller: Caller<LinkingState>, root_ptr: u32| -> Result<u32, String> {
                let bytes = caller
                    .instance
                    .read_memory(root_ptr, 32)
                    .map_err(|err| format!("failed to read root: {err}"))?;
                let mut root = [0u8; 32];
                root.copy_from_slice(&bytes);
                caller.user_data.stored_root = root;
                // TODO @cheme does not really work, we should just update with new module and
                // other: so just by declaring -> this should be removed.
                println!("host store_root({}) -> stored during accumulation", hex(&root));
                Ok(STATUS_OK)
            },
        )
        .unwrap();
    linker
        .define_typed(
            "host_linking_get_stored_root",
            |caller: Caller<LinkingState>, out_ptr: u32| -> Result<u32, String> {
                // TODO @cheme should be from store
                let root = caller.user_data.stored_root;
                caller
                    .instance
                    .write_memory(out_ptr, &root)
                    .map_err(|err| format!("failed to write stored root: {err}"))?;
                Ok(STATUS_OK)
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
    // makes little sense...
    assert!(scratch_len >= 1024);

    // 1. Function pointer access asserts the blob was registered: without a
    // proof of existence in the store, the refine check rejects it.
    let bogus_bundle = proof_bundle(
        &EMPTY_HASH,
        &Proof {
            value: EMPTY_HASH,
            siblings: [EMPTY_HASH; store::TREE_DEPTH],
        },
    );
    let (status, pointer) = get_function_pointer(
        &mut linking_instance,
        &mut state,
        scratch_ptr,
        // and poof
        "slh-dsa-verify",
        "slh_dsa_scratch_len",
        &bogus_bundle,
    );
    println!("get_function_pointer before register: status={status} pointer=0x{pointer:x}");
    assert_eq!(status, STATUS_INVALID_PROOF);
    assert_eq!(pointer, 0);

    // 2. Register the PVM dependency: the host store is updated and returns
    // the new root.
    let (status, root0) = register_pvm(&mut linking_instance, &mut state, scratch_ptr, "slh-dsa-verify");
    assert_eq!(status, STATUS_OK);
    assert_ne!(root0, EMPTY_HASH);
    assert_eq!(root0, state.store.root());
    assert_eq!(state.store.get(b"slh-dsa-verify"), Some(state.blobs["slh-dsa-verify"].hash));
    // The host store is the same proof system as the guest: round-trip the
    // encoded proof through Proof::decode.
    let proof0_encoded = state.store.prove(b"slh-dsa-verify").unwrap().encode();
    let proof0_decoded = Proof::decode(&proof0_encoded).unwrap();
    assert!(store::verify_proof(&root0, b"slh-dsa-verify", &proof0_decoded));

    // 3. Refine path: attach the proof of existence for the passed store root.
    let proof0 = state.store.prove(b"slh-dsa-verify").unwrap();
    assert!(store::verify_proof(&root0, b"slh-dsa-verify", &proof0));
    let bundle0 = proof_bundle(&root0, &proof0);

    let (status, pointer) = get_function_pointer(
        &mut linking_instance,
        &mut state,
        scratch_ptr,
        "slh-dsa-verify",
        "slh_dsa_scratch_len",
        &bundle0,
    );
    println!("get_function_pointer after register: status={status} pointer=0x{pointer:x}");
    assert_eq!(status, STATUS_OK);
    assert_ne!(pointer, 0);

    // The returned pointer is the trampoline program counter of the export in
    // the registered module; call it on an instance of that module.
    let expected_pointer = state.blobs["slh-dsa-verify"]
        .module
        .exports()
        .find(|export| export == "slh_dsa_scratch_len")
        .unwrap()
        .program_counter()
        .0;
    assert_eq!(pointer, expected_pointer);

    let verify_pre = Linker::<(), String>::new()
        .instantiate_pre(&state.blobs["slh-dsa-verify"].module)
        .unwrap();
    let mut verify_instance = verify_pre.instantiate().unwrap();
    let scratch_len_verify = verify_instance
        .call_typed_and_get_result::<u32, ()>(&mut (), ProgramCounter(pointer), ())
        .unwrap();
    println!("called returned pointer: slh_dsa_scratch_len={scratch_len_verify}");
    assert_eq!(scratch_len_verify, 32 + 17088 + 64 * 1024);

    // 4. A tampered proof must be rejected against the passed store root.
    let mut tampered_bundle = bundle0;
    tampered_bundle[32 + 32] ^= 0x01;
    let (status, pointer) = get_function_pointer(
        &mut linking_instance,
        &mut state,
        scratch_ptr,
        "slh-dsa-verify",
        "slh_dsa_scratch_len",
        &tampered_bundle,
    );
    assert_eq!(status, STATUS_INVALID_PROOF);
    assert_eq!(pointer, 0);

    // 5. A registered PVM with an unknown function name reports function-not-found.
    let (status, pointer) = get_function_pointer(
        &mut linking_instance,
        &mut state,
        scratch_ptr,
        "slh-dsa-verify",
        "no_such_export",
        &bundle0,
    );
    assert_eq!(status, STATUS_FUNCTION_NOT_FOUND);
    assert_eq!(pointer, 0);

    // 6. Register a second blob; the store root changes and the old proof no
    // longer verifies against the new root.
    let (status, root1) = register_pvm(&mut linking_instance, &mut state, scratch_ptr, "jam-render");
    assert_eq!(status, STATUS_OK);
    assert_ne!(root1, root0);
    assert_eq!(root1, state.store.root());
    assert!(!store::verify_proof(&root1, b"slh-dsa-verify", &proof0));

    let proof1 = state.store.prove(b"jam-render").unwrap();
    let bundle1 = proof_bundle(&root1, &proof1);
    let (status, pointer) = get_function_pointer(
        &mut linking_instance,
        &mut state,
        scratch_ptr,
        "jam-render",
        "jam_render_signed_ext",
        &bundle1,
    );
    println!("get_function_pointer(jam-render, jam_render_signed_ext) -> status={status} pointer=0x{pointer:x}");
    assert_eq!(status, STATUS_OK);
    assert_ne!(pointer, 0);

    // 7. Accumulate path: store the new root returned by registration through
    // the new host function. It matches the root used to check the proof in
    // the prior refine call, so accumulate succeeds.
    assert_eq!(accumulate(&mut linking_instance, &mut state, scratch_ptr, &root1), STATUS_OK);
    assert_eq!(state.stored_root, root1);

    // 8. Accumulate errors if the stored root differs from the refine root.
    assert_eq!(accumulate(&mut linking_instance, &mut state, scratch_ptr, &root0), 1);
    assert_eq!(state.stored_root, root0);

    // 9. Registering an unknown blob name fails and leaves the store unchanged.
    let (status, _) = register_pvm(&mut linking_instance, &mut state, scratch_ptr, "unknown-blob");
    assert_eq!(status, STATUS_NOT_REGISTERED);
    assert_eq!(state.store.root(), root1);

    // 10. Invalid proof bundle length is rejected before decoding.
    let mut offset = 0;
    let pvm_ptr = write_bytes(&mut linking_instance, scratch_ptr, &mut offset, b"slh-dsa-verify");
    let func_ptr = write_bytes(&mut linking_instance, scratch_ptr, &mut offset, b"slh_dsa_scratch_len");
    let bundle_ptr = write_bytes(&mut linking_instance, scratch_ptr, &mut offset, &bundle0);
    let packed = linking_instance
        .call_typed_and_get_result::<u64, (u32, u32, u32, u32, u32, u32)>(
            &mut state,
            "linking_get_function_pointer",
            (pvm_ptr, 14, func_ptr, 20, bundle_ptr, (PROOF_BUNDLE_LEN - 1) as u32),
        )
        .unwrap();
    assert_eq!((packed >> 32) as u32, STATUS_INVALID_PROOF_BUNDLE);
    assert_eq!(packed as u32, 0);

    println!("All linking-service checks passed.");
}
