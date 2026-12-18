//! Shared host logic for the signed jam-service examples.
//!
//! Loads three PVM blobs: the SLH-DSA verifier, the jam-render renderer, and a
//! forwarding service blob (Rust or Zig) that imports the two Zig exports. The
//! service blob never decodes the jam-codec payload; the host only wires its
//! imports to the other blobs and drives its exports.

use fips205::slh_dsa_shake_128f::KG;
use fips205::traits::{KeyGen, SerDes, Signer};
use fips205::{CryptoRng, RngCore};
use jam_codec::Encode;
use polkavm::{Caller, Config, Engine, Linker, Module, ProgramBlob};
use std::sync::{Arc, Mutex};

#[derive(Encode)]
pub struct AuthParams {
    pub param: Vec<u8>,
    pub package: WorkPackage,
    pub core: u16,
}

#[derive(Encode)]
pub struct WorkPackage {
    pub version: u32,
    pub authorization: Vec<u8>,
    pub auth_code_host: u32,
    pub authorizer: Authorizer,
    pub context: RefineContext,
    pub items: Vec<WorkItem>,
}

#[derive(Encode)]
pub struct Authorizer {
    pub code_hash: [u8; 32],
    pub param: Vec<u8>,
}

#[derive(Encode)]
pub struct RefineContext {
    pub anchor: [u8; 32],
    pub state_root: [u8; 32],
    pub beefy_root: [u8; 32],
    pub lookup_anchor: [u8; 32],
    pub lookup_anchor_slot: u32,
    pub prerequisite: Option<[u8; 32]>,
}

#[derive(Encode)]
pub struct WorkItem {
    pub service: u32,
    pub code_hash: [u8; 32],
    pub payload: Vec<u8>,
    pub gas_limit: u64,
}

/// jam-codec layout rendered by the jam-render blob: the encoded AuthParams
/// followed by the raw SLH-DSA signature.
#[derive(Encode)]
pub struct SignedAuthParams {
    pub data: AuthParams,
    pub signature: [u8; SLH_DSA_SIGNATURE_LENGTH],
}

pub const SLH_DSA_SIGNATURE_LENGTH: usize = 17088;

pub struct DeterministicRng;

impl RngCore for DeterministicRng {
    fn next_u32(&mut self) -> u32 {
        0
    }

    fn next_u64(&mut self) -> u64 {
        0
    }

    fn fill_bytes(&mut self, out: &mut [u8]) {
        out.fill(0);
    }

    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), fips205::RngError> {
        self.fill_bytes(out);
        Ok(())
    }
}

impl CryptoRng for DeterministicRng {}

#[derive(Default)]
pub struct HostState {
    pub output: Vec<u8>,
}

/// Load the three blobs, sign a jam-codec encoded `AuthParams` natively in
/// Rust, and drive the service blob's exports through its linked imports.
pub fn run(verify_blob: &'static [u8], render_blob: &'static [u8], service_blob: &'static [u8]) {
    env_logger::init();

    let config = Config::from_env().unwrap();
    let engine = Engine::new(&config).unwrap();

    let verify_blob = ProgramBlob::parse(verify_blob.into()).unwrap();
    let render_blob = ProgramBlob::parse(render_blob.into()).unwrap();
    let service_blob = ProgramBlob::parse(service_blob.into()).unwrap();

    let verify_module = Module::from_blob(&engine, &Default::default(), verify_blob).unwrap();
    let render_module = Module::from_blob(&engine, &Default::default(), render_blob).unwrap();
    let service_module = Module::from_blob(&engine, &Default::default(), service_blob).unwrap();

    let verify_linker: Linker<(), String> = Linker::new();
    let verify_pre = verify_linker.instantiate_pre(&verify_module).unwrap();
    let verify_pre_for_service = verify_pre.clone();

    // jam-render imports the console external from the host; capture it.
    let mut render_linker: Linker<HostState, String> = Linker::new();
    render_linker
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
                caller.user_data.output.extend_from_slice(&bytes);
                Ok(())
            },
        )
        .unwrap();
    let render_pre = render_linker.instantiate_pre(&render_module).unwrap();

    let last_render: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let last_render_for_host = Arc::clone(&last_render);
    let render_pre_for_service = render_pre.clone();

    // Link the service's imports to the exported functions of the two Zig
    // blobs. The service itself never decodes the jam-codec bytes.
    let mut service_linker: Linker<(), String> = Linker::new();
    service_linker
        .define_typed(
            "slh_dsa_verify",
            move |caller: Caller<()>, pk_ptr: u32, sig_ptr: u32, msg_ptr: u32, msg_len: u32| -> Result<u32, String> {
                // Translate the service's pointers into the verifier instance's
                // scratch memory; instances have separate address spaces.
                let pk = caller
                    .instance
                    .read_memory(pk_ptr, 32)
                    .map_err(|err| format!("read pk failed: {err}"))?;
                let sig = caller
                    .instance
                    .read_memory(sig_ptr, SLH_DSA_SIGNATURE_LENGTH as u32)
                    .map_err(|err| format!("read sig failed: {err}"))?;
                let msg = caller
                    .instance
                    .read_memory(msg_ptr, msg_len)
                    .map_err(|err| format!("read msg failed: {err}"))?;

                let mut verify_instance = verify_pre_for_service
                    .instantiate()
                    .map_err(|err| format!("verify instantiate failed: {err}"))?;
                let v_scratch = verify_instance
                    .call_typed_and_get_result::<u32, ()>(&mut (), "slh_dsa_scratch_ptr", ())
                    .map_err(|err| format!("verify scratch ptr failed: {err:?}"))?;
                let v_pk = v_scratch;
                let v_sig = v_pk + pk.len() as u32;
                let v_msg = v_sig + sig.len() as u32;
                verify_instance
                    .write_memory(v_pk, &pk)
                    .map_err(|err| format!("write pk failed: {err}"))?;
                verify_instance
                    .write_memory(v_sig, &sig)
                    .map_err(|err| format!("write sig failed: {err}"))?;
                verify_instance
                    .write_memory(v_msg, &msg)
                    .map_err(|err| format!("write msg failed: {err}"))?;
                verify_instance
                    .call_typed_and_get_result::<u32, (u32, u32, u32, u32)>(
                        &mut (),
                        "slh_dsa_verify",
                        (v_pk, v_sig, v_msg, msg.len() as u32),
                    )
                    .map_err(|err| format!("slh_dsa_verify failed: {err:?}"))
            },
        )
        .unwrap();
    service_linker
        .define_typed(
            "jam_render_signed_ext",
            move |caller: Caller<()>, signed_ptr: u32, signed_len: u32, format: u32| -> Result<u32, String> {
                let signed = caller
                    .instance
                    .read_memory(signed_ptr, signed_len)
                    .map_err(|err| format!("read signed failed: {err}"))?;
                let mut render_instance = render_pre_for_service
                    .instantiate()
                    .map_err(|err| format!("render instantiate failed: {err}"))?;
                let mut scratch_state = HostState::default();
                let r_scratch = render_instance
                    .call_typed_and_get_result::<u32, ()>(&mut scratch_state, "jam_render_scratch_ptr", ())
                    .map_err(|err| format!("render scratch ptr failed: {err:?}"))?;
                render_instance
                    .write_memory(r_scratch, &signed)
                    .map_err(|err| format!("write signed failed: {err}"))?;
                let mut state = HostState::default();
                let status = render_instance
                    .call_typed_and_get_result::<u32, (u32, u32, u32)>(&mut state, "jam_render_signed_ext", (r_scratch, signed_len, format))
                    .map_err(|err| format!("jam_render_signed_ext failed: {err:?}"))?;
                let rendered = String::from_utf8_lossy(&state.output).into_owned();
                *last_render_for_host.lock().unwrap() = Some(rendered);
                Ok(status)
            },
        )
        .unwrap();
    let service_pre = service_linker.instantiate_pre(&service_module).unwrap();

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
    let data = auth_params.encode();
    println!("jam-codec encoded AuthParams: {} bytes", data.len());

    // Native Rust signature over the encoded data, as in slh-dsa-verify.
    let (public_key, signing_key) = KG::keygen_from_seed(&[0x11u8; 16], &[0x22u8; 16], &[0x33u8; 16]);
    let public_key_bytes = public_key.into_bytes();
    let mut rng = DeterministicRng;
    let signature = signing_key.try_sign_with_rng(&mut rng, &data, b"", false).unwrap();
    assert_eq!(signature.len(), SLH_DSA_SIGNATURE_LENGTH);

    let signed = SignedAuthParams {
        data: auth_params,
        signature,
    };
    let signed_encoded = signed.encode();
    assert_eq!(signed_encoded.len(), data.len() + SLH_DSA_SIGNATURE_LENGTH);

    let mut service_instance = service_pre.instantiate().unwrap();
    let scratch_ptr = service_instance
        .call_typed_and_get_result::<u32, ()>(&mut (), "service_scratch_ptr", ())
        .unwrap();
    let scratch_len = service_instance
        .call_typed_and_get_result::<u32, ()>(&mut (), "service_scratch_len", ())
        .unwrap() as usize;

    let pk_addr = scratch_ptr;
    let sig_addr = pk_addr + public_key_bytes.len() as u32;
    let msg_addr = sig_addr + signature.len() as u32;
    let signed_addr = msg_addr + data.len() as u32;
    let total = (signed_addr - scratch_ptr) as usize + signed_encoded.len();
    assert!(total <= scratch_len, "guest scratch too small: {total} > {scratch_len}");

    service_instance.write_memory(pk_addr, &public_key_bytes).unwrap();
    service_instance.write_memory(sig_addr, &signature).unwrap();
    service_instance.write_memory(msg_addr, &data).unwrap();
    service_instance.write_memory(signed_addr, &signed_encoded).unwrap();

    // 1. Service calls Zig slh_dsa_verify via its import.
    let verified = service_instance
        .call_typed_and_get_result::<u32, (u32, u32, u32, u32)>(&mut (), "service_verify", (pk_addr, sig_addr, msg_addr, data.len() as u32))
        .unwrap();
    println!("service_verify (valid): {verified}");
    assert_eq!(verified, 1);

    let mut bad_signature = signature;
    bad_signature[0] ^= 0xff;
    service_instance.write_memory(sig_addr, &bad_signature).unwrap();
    let verified = service_instance
        .call_typed_and_get_result::<u32, (u32, u32, u32, u32)>(&mut (), "service_verify", (pk_addr, sig_addr, msg_addr, data.len() as u32))
        .unwrap();
    println!("service_verify (corrupted): {verified}");
    assert_eq!(verified, 0);
    service_instance.write_memory(sig_addr, &signature).unwrap();

    // 2. Service calls Zig jam_render_signed_ext via its import for TOML/JSON.
    for (format, name) in [(0u32, "toml"), (1u32, "json")] {
        *last_render.lock().unwrap() = None;
        let status = service_instance
            .call_typed_and_get_result::<u32, (u32, u32, u32)>(
                &mut (),
                "service_render_signed",
                (signed_addr, signed_encoded.len() as u32, format),
            )
            .unwrap();
        assert_eq!(status, 0, "render status {status} for {name}");
        let rendered = last_render.lock().unwrap().take().unwrap();
        println!("--- signed {name} ---");
        print!("{rendered}");
        assert!(rendered.contains("signature = \"0x") || rendered.contains("\"signature\": \"0x"));
        assert!(rendered.contains("auth_code_host = 42") || rendered.contains("\"auth_code_host\": 42"));
        assert!(rendered.contains("gas_limit = 5000000") || rendered.contains("\"gas_limit\": 5000000"));
    }

    // 3. Combined service path: verify through slh_dsa_verify, then render
    // through jam_render_signed_ext, all inside the service.
    for (format, name) in [(0u32, "toml"), (1u32, "json")] {
        *last_render.lock().unwrap() = None;
        let packed = u64::from(format) << 32 | u64::from(data.len() as u32);
        let status = service_instance
            .call_typed_and_get_result::<u32, (u32, u32, u32, u64, u32, u32)>(
                &mut (),
                "service_verify_and_render",
                (pk_addr, sig_addr, msg_addr, packed, signed_addr, signed_encoded.len() as u32),
            )
            .unwrap();
        assert_eq!(status, 0, "combined status {status} for {name}");
        let rendered = last_render.lock().unwrap().take().unwrap();
        assert!(rendered.contains("signature = \"0x") || rendered.contains("\"signature\": \"0x"));
    }

    // A bad signature makes the combined path fail before rendering.
    let mut bad_signature = signature;
    bad_signature[0] ^= 0xff;
    service_instance.write_memory(sig_addr, &bad_signature).unwrap();
    *last_render.lock().unwrap() = None;
    let packed = u64::from(0u32) << 32 | u64::from(data.len() as u32);
    let status = service_instance
        .call_typed_and_get_result::<u32, (u32, u32, u32, u64, u32, u32)>(
            &mut (),
            "service_verify_and_render",
            (pk_addr, sig_addr, msg_addr, packed, signed_addr, signed_encoded.len() as u32),
        )
        .unwrap();
    assert_eq!(status, 0x100);
    assert!(last_render.lock().unwrap().is_none());

    println!("All signed jam-service checks passed.");
}
