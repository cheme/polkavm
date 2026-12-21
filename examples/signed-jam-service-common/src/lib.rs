//! Shared host logic for the signed jam-service examples.
//!
//! Loads three PVM blobs: the SLH-DSA verifier, the jam-render renderer, and a
//! forwarding service blob (Rust or Zig) that imports the two Zig exports. The
//! service blob never decodes the jam-codec payload; the host only wires its
//! imports to the other blobs and drives its exports.
//! TODO @cheme reuse code from jam-render and slh-dsa-verify (most of this
//! is huge code redundancy!!).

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
    // TODO @cheme same as jam render: should be println directly.
    // TODO @cheme actually host state would be only part of the module
    // call? or single host state for all? likely single host state
    // for all so should be imported from jam-render.
    pub output: Vec<u8>,
}

/// One native Rust host-function call observed while driving the linked guest
/// services. The trace records calls in execution order so each scenario can
/// assert that the guest took the expected path.
/// TODO @cheme check trace displayed, does it make sense?
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostCall {
    /// The service called the `slh_dsa_verify` host function.
    Verify { msg_len: usize, verified: u32 },
    /// The service entered the `jam_render_signed_ext` host function.
    RenderSigned { signed_len: usize, format: u32 },
    /// The renderer called `corevm_yield_console_data_ext`.
    Console { stream: u32, len: usize },
    /// The `jam_render_signed_ext` host function returned to the service.
    RenderSignedReturned { status: u32 },
}

type HostTrace = Arc<Mutex<Vec<HostCall>>>;

fn take_trace(trace: &HostTrace) -> Vec<HostCall> {
    std::mem::take(&mut *trace.lock().unwrap())
}

// TODO @cheme ai cannot do proper stdout and put crazy buffer everywhe, use writer
// here and write in stdout on call...
// input could be an iterator of HostCall to be able to stream it too, yet this is
// just a dummy example, doesn’t really matter.
fn describe_trace(trace: &[HostCall]) -> String {
    let mut out = String::from("[");
    let mut first = true;
    let mut index = 0;
    while index < trace.len() {
        if !first {
            out.push_str(", ");
        }
        first = false;
        match &trace[index] {
            HostCall::Verify { msg_len, verified } => {
                out.push_str(&format!("Verify {{ msg_len: {msg_len}, verified: {verified} }}"));
                index += 1;
            }
            HostCall::RenderSigned { signed_len, format } => {
                out.push_str(&format!("RenderSigned {{ signed_len: {signed_len}, format: {format} }}"));
                index += 1;
            }
            HostCall::Console { .. } => {
                // Collapse a run of consecutive console writes into one entry.
                let mut chunks = 0usize;
                let mut bytes = 0usize;
                while let Some(HostCall::Console { stream, len }) = trace.get(index) {
                    assert_eq!(*stream, 1);
                    chunks += 1;
                    bytes += len;
                    index += 1;
                }
                out.push_str(&format!("Console x{chunks} ({bytes} bytes)"));
            }
            HostCall::RenderSignedReturned { status } => {
                out.push_str(&format!("RenderSignedReturned {{ status: {status} }}"));
                index += 1;
            }
        }
    }
    out.push(']');
    out
}

fn assert_verify_trace(trace: &[HostCall], msg_len: usize, verified: u32) {
    assert_eq!(trace, &[HostCall::Verify { msg_len, verified }]);
}

fn assert_render_trace(trace: &[HostCall], signed_len: usize, format: u32, rendered_len: usize) {
    assert!(trace.len() >= 2, "render trace too short: {}", describe_trace(trace));
    assert_eq!(trace.first(), Some(&HostCall::RenderSigned { signed_len, format }));
    assert_eq!(trace.last(), Some(&HostCall::RenderSignedReturned { status: 0 }));

    let console_calls = &trace[1..trace.len() - 1];
    assert!(!console_calls.is_empty(), "expected console host calls during render");
    let mut console_bytes = 0usize;
    for call in console_calls {
        match call {
            HostCall::Console { stream, len } => {
                assert_eq!(*stream, 1);
                assert!(*len > 0 && *len <= 256, "unexpected console chunk len {len}");
                console_bytes += len;
            }
            other => panic!("unexpected call between render start and return: {other:?}"),
        }
    }
    assert_eq!(
        console_bytes, rendered_len,
        "console chunk total does not match rendered output length"
    );
}

fn assert_combined_trace(trace: &[HostCall], msg_len: usize, signed_len: usize, format: u32, rendered_len: usize) {
    assert!(trace.len() >= 3, "combined trace too short: {}", describe_trace(trace));
    assert_eq!(trace.first(), Some(&HostCall::Verify { msg_len, verified: 1 }));
    assert_render_trace(&trace[1..], signed_len, format, rendered_len);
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

    // Native host-function trace shared by every host callback below.
    let trace: HostTrace = Arc::new(Mutex::new(Vec::new()));

    // jam-render imports the console external from the host; capture it.
    let trace_for_console = Arc::clone(&trace);
    let mut render_linker: Linker<HostState, String> = Linker::new();
    render_linker
        .define_typed(
            "corevm_yield_console_data_ext",
            move |caller: Caller<HostState>, stream: u32, address: u32, len: u32| -> Result<(), String> {
                if stream != 1 {
                    return Err(format!("unexpected console stream: {stream}"));
                }
                trace_for_console
                    .lock()
                    .unwrap()
                    .push(HostCall::Console { stream, len: len as usize });
                log::info!("host call corevm_yield_console_data_ext stream={stream} len={len}");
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
    let trace_for_verify = Arc::clone(&trace);
    let mut service_linker: Linker<(), String> = Linker::new();
    service_linker
        .define_typed(
            "slh_dsa_verify",
            move |caller: Caller<()>, pk_ptr: u32, sig_ptr: u32, msg_ptr: u32, msg_len: u32| -> Result<u32, String> {
                log::info!("host call slh_dsa_verify pk={pk_ptr} sig={sig_ptr} msg={msg_ptr} msg_len={msg_len}");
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
                let verified = verify_instance
                    .call_typed_and_get_result::<u32, (u32, u32, u32, u32)>(
                        &mut (),
                        "slh_dsa_verify",
                        (v_pk, v_sig, v_msg, msg.len() as u32),
                    )
                    .map_err(|err| format!("slh_dsa_verify failed: {err:?}"))?;
                trace_for_verify.lock().unwrap().push(HostCall::Verify {
                    msg_len: msg.len(),
                    verified,
                });
                log::info!("host call slh_dsa_verify returned {verified}");
                Ok(verified)
            },
        )
        .unwrap();
    let trace_for_render = Arc::clone(&trace);
    service_linker
        .define_typed(
            "jam_render_signed_ext",
            move |caller: Caller<()>, signed_ptr: u32, signed_len: u32, format: u32| -> Result<u32, String> {
                trace_for_render.lock().unwrap().push(HostCall::RenderSigned {
                    signed_len: signed_len as usize,
                    format,
                });
                log::info!("host call jam_render_signed_ext signed_len={signed_len} format={format}");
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
                trace_for_render.lock().unwrap().push(HostCall::RenderSignedReturned { status });
                log::info!("host call jam_render_signed_ext returned {status}");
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
    let _ = take_trace(&trace);
    let verified = service_instance
        .call_typed_and_get_result::<u32, (u32, u32, u32, u32)>(&mut (), "service_verify", (pk_addr, sig_addr, msg_addr, data.len() as u32))
        .unwrap();
    let calls = take_trace(&trace);
    println!("service_verify (valid): {verified}");
    println!("  host trace: {}", describe_trace(&calls));
    assert_eq!(verified, 1);
    assert_verify_trace(&calls, data.len(), 1);

    let mut bad_signature = signature;
    bad_signature[0] ^= 0xff;
    service_instance.write_memory(sig_addr, &bad_signature).unwrap();
    let verified = service_instance
        .call_typed_and_get_result::<u32, (u32, u32, u32, u32)>(&mut (), "service_verify", (pk_addr, sig_addr, msg_addr, data.len() as u32))
        .unwrap();
    let calls = take_trace(&trace);
    println!("service_verify (corrupted): {verified}");
    println!("  host trace: {}", describe_trace(&calls));
    assert_eq!(verified, 0);
    assert_verify_trace(&calls, data.len(), 0);
    service_instance.write_memory(sig_addr, &signature).unwrap();

    // 2. Service calls Zig jam_render_signed_ext via its import for TOML/JSON.
    for (format, name) in [(0u32, "toml"), (1u32, "json")] {
        *last_render.lock().unwrap() = None;
        let _ = take_trace(&trace);
        let status = service_instance
            .call_typed_and_get_result::<u32, (u32, u32, u32)>(
                &mut (),
                "service_render_signed",
                (signed_addr, signed_encoded.len() as u32, format),
            )
            .unwrap();
        let calls = take_trace(&trace);
        assert_eq!(status, 0, "render status {status} for {name}");
        let rendered = last_render.lock().unwrap().take().unwrap();
        println!("--- signed {name} ---");
        println!("  host trace: {}", describe_trace(&calls));
        print!("{rendered}");
        assert!(rendered.contains("signature = \"0x") || rendered.contains("\"signature\": \"0x"));
        assert!(rendered.contains("auth_code_host = 42") || rendered.contains("\"auth_code_host\": 42"));
        assert!(rendered.contains("gas_limit = 5000000") || rendered.contains("\"gas_limit\": 5000000"));
        assert_render_trace(&calls, signed_encoded.len(), format, rendered.len());
    }

    // 3. Combined service path: verify through slh_dsa_verify, then render
    // through jam_render_signed_ext, all inside the service.
    // TODO @cheme only call this? too much code here, or make utility functino and factor rpoperly
    // with other services!.
    for (format, name) in [(0u32, "toml"), (1u32, "json")] {
        *last_render.lock().unwrap() = None;
        let _ = take_trace(&trace);
        let packed = u64::from(format) << 32 | u64::from(data.len() as u32);
        let status = service_instance
            .call_typed_and_get_result::<u32, (u32, u32, u32, u64, u32, u32)>(
                &mut (),
                "service_verify_and_render",
                (pk_addr, sig_addr, msg_addr, packed, signed_addr, signed_encoded.len() as u32),
            )
            .unwrap();
        let calls = take_trace(&trace);
        assert_eq!(status, 0, "combined status {status} for {name}");
        let rendered = last_render.lock().unwrap().take().unwrap();
        println!("--- combined {name} host trace ---");
        println!("  {}", describe_trace(&calls));
        assert!(rendered.contains("signature = \"0x") || rendered.contains("\"signature\": \"0x"));
        assert_combined_trace(&calls, data.len(), signed_encoded.len(), format, rendered.len());
    }

    // A bad signature makes the combined path fail before rendering.
    let mut bad_signature = signature;
    bad_signature[0] ^= 0xff;
    service_instance.write_memory(sig_addr, &bad_signature).unwrap();
    *last_render.lock().unwrap() = None;
    let _ = take_trace(&trace);
    let packed = u64::from(0u32) << 32 | u64::from(data.len() as u32);
    let status = service_instance
        .call_typed_and_get_result::<u32, (u32, u32, u32, u64, u32, u32)>(
            &mut (),
            "service_verify_and_render",
            (pk_addr, sig_addr, msg_addr, packed, signed_addr, signed_encoded.len() as u32),
        )
        .unwrap();
    let calls = take_trace(&trace);
    println!("--- combined corrupted signature host trace ---");
    println!("  {}", describe_trace(&calls));
    assert_eq!(status, 0x100);
    assert!(last_render.lock().unwrap().is_none());
    assert_eq!(
        calls,
        vec![HostCall::Verify {
            msg_len: data.len(),
            verified: 0,
        }]
    );

    println!("All signed jam-service checks passed.");
}
