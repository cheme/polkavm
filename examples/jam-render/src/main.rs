use jam_codec::{Decode, Encode};
use polkavm::{Caller, Config, Engine, Linker, Module, ProgramBlob};

#[derive(Debug, PartialEq, Eq, Encode, Decode)]
struct AuthParams {
    param: Vec<u8>,
    package: WorkPackage,
    core: u16,
}

#[derive(Debug, PartialEq, Eq, Encode, Decode)]
struct WorkPackage {
    version: u32,
    authorization: Vec<u8>,
    auth_code_host: u32,
    authorizer: Authorizer,
    context: RefineContext,
    items: Vec<WorkItem>,
}

#[derive(Debug, PartialEq, Eq, Encode, Decode)]
struct Authorizer {
    code_hash: [u8; 32],
    param: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq, Encode, Decode)]
struct RefineContext {
    anchor: [u8; 32],
    state_root: [u8; 32],
    beefy_root: [u8; 32],
    lookup_anchor: [u8; 32],
    lookup_anchor_slot: u32,
    prerequisite: Option<[u8; 32]>,
}

#[derive(Debug, PartialEq, Eq, Encode, Decode)]
struct WorkItem {
    service: u32,
    code_hash: [u8; 32],
    payload: Vec<u8>,
    gas_limit: u64,
}

#[derive(Default)]
struct HostState {
    // TODO @cheme need to bee directly a stream writer, do not fill this kind of buffer, defeats
    // all purpose... in example would be stream to stdout
    output: Vec<u8>,
}

fn main() {
    env_logger::init();

    let raw_blob = include_bytes!("../../../guest-programs/output/jam-render.polkavm");
    let blob = ProgramBlob::parse(raw_blob[..].into()).unwrap();

    let config = Config::from_env().unwrap();
    let engine = Engine::new(&config).unwrap();
    let module = Module::from_blob(&engine, &Default::default(), blob).unwrap();

    let mut linker: Linker<HostState, String> = Linker::new();
    linker
        .define_typed(
            "corevm_yield_console_data_ext",
            |caller: Caller<HostState>, stream: u32, address: u32, len: u32| -> Result<(), String> {
                if stream != 1 {
                    return Err(format!("unexpected console stream: {stream}"));
                }
                let bytes = caller
                    .instance
                    .read_memory(address, len)
                    .map_err(|err| format!("console read failed: {err}"))?;
                // TODO @cheme just write to out stream
                caller.user_data.output.extend_from_slice(&bytes);
                Ok(())
            },
        )
        .unwrap();

    let instance_pre = linker.instantiate_pre(&module).unwrap();

    let auth_params = AuthParams {
        param: b"auth-param".to_vec(),
        package: WorkPackage {
            version: 2,
            authorization: b"authorization-token".to_vec(),
            auth_code_host: 42,
            authorizer: Authorizer {
                code_hash: [0x11; 32],
                param: vec![1, 2, 3],
            },
            context: RefineContext {
                anchor: [0x21; 32],
                state_root: [0x22; 32],
                beefy_root: [0x23; 32],
                lookup_anchor: [0x24; 32],
                lookup_anchor_slot: 1234,
                prerequisite: Some([0x25; 32]),
            },
            items: vec![
                WorkItem {
                    service: 7,
                    code_hash: [0x31; 32],
                    payload: b"Hello, JAM!".to_vec(),
                    gas_limit: 5_000_000,
                },
                WorkItem {
                    service: 9,
                    code_hash: [0x32; 32],
                    payload: vec![0, 1, 2, 250],
                    gas_limit: 64,
                },
            ],
        },
        core: 3,
    };
    let encoded = auth_params.encode();
    // Sanity-check the host-side encoding with the Rust jam-codec decoder.
    assert_eq!(AuthParams::decode(&mut &encoded[..]).unwrap(), auth_params);

    for (format, name) in [(0u32, "toml"), (1u32, "json")] {
        let mut instance = instance_pre.instantiate().unwrap();
        let scratch_ptr = instance
            .call_typed_and_get_result::<u32, ()>(&mut HostState::default(), "jam_render_scratch_ptr", ())
            .unwrap();
        let scratch_len = instance
            .call_typed_and_get_result::<u32, ()>(&mut HostState::default(), "jam_render_scratch_len", ())
            .unwrap() as usize;
        assert!(encoded.len() <= scratch_len);
        // TODO @cheme streamline that on multiple call, use a buffer size (scratch len  rather
        // small 256o? TODO then try with a payload larger than this.
        instance.write_memory(scratch_ptr, &encoded).unwrap();

        let mut state = HostState::default();
        let status = instance
            .call_typed_and_get_result::<u32, (u32, u32, u32)>(&mut state, "jam_render_ext", (scratch_ptr, encoded.len() as u32, format))
            .unwrap();
        assert_eq!(status, 0, "guest returned status {status} for {name}");
        // @cheme should be ok to split as long as we do not jam_render_ext splitted utf8 char.
        // TODO @cheme here should be written/print already by jam_render_ext so move first println out of the display
        // loop...
        let rendered = String::from_utf8(state.output).unwrap();
        println!("--- {name} ---");
        print!("{rendered}");
        // TODO @cheme terrible test, should just read all and parse by proper json / toml parser,
        // then compare that in mem read struct are the same than input.
        if format == 0 {
            assert!(rendered.contains("param = \"0x617574682d706172616d\""));
            assert!(rendered.contains("version = 2"));
            assert!(rendered.contains("auth_code_host = 42"));
            assert!(rendered.contains("lookup_anchor_slot = 1234"));
            assert!(rendered.contains("service = 7"));
            assert!(rendered.contains("service = 9"));
            assert!(rendered.contains("gas_limit = 5000000"));
            assert!(rendered.contains("core = 3"));
        } else {
            assert!(rendered.contains("\"param\": \"0x617574682d706172616d\""));
            assert!(rendered.contains("\"version\": 2"));
            assert!(rendered.contains("\"auth_code_host\": 42"));
            assert!(rendered.contains("\"lookup_anchor_slot\": 1234"));
            assert!(rendered.contains("\"service\": 7"));
            assert!(rendered.contains("\"service\": 9"));
            assert!(rendered.contains("\"gas_limit\": 5000000"));
            assert!(rendered.contains("\"core\": 3"));
        }
    }

    // Invalid format selector is rejected by the guest.
    let mut instance = instance_pre.instantiate().unwrap();
    let scratch_ptr = instance
        .call_typed_and_get_result::<u32, ()>(&mut HostState::default(), "jam_render_scratch_ptr", ())
        .unwrap();
    instance.write_memory(scratch_ptr, &encoded).unwrap();
    let status = instance
        .call_typed_and_get_result::<u32, (u32, u32, u32)>(
            &mut HostState::default(),
            "jam_render_ext",
            (scratch_ptr, encoded.len() as u32, 7),
        )
        .unwrap();
    assert_eq!(status, 1);

    // Truncated input returns the decoding error status.
    let mut instance = instance_pre.instantiate().unwrap();
    let scratch_ptr = instance
        .call_typed_and_get_result::<u32, ()>(&mut HostState::default(), "jam_render_scratch_ptr", ())
        .unwrap();
    instance.write_memory(scratch_ptr, &encoded[..encoded.len() / 2]).unwrap();
    let status = instance
        .call_typed_and_get_result::<u32, (u32, u32, u32)>(
            &mut HostState::default(),
            "jam_render_ext",
            (scratch_ptr, (encoded.len() / 2) as u32, 0),
        )
        .unwrap();
    assert_eq!(status, 2);

    println!("All jam-codec rendering checks passed.");
}
