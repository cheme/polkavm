use fips205::slh_dsa_shake_128f::KG;
use fips205::traits::{KeyGen, SerDes, Signer};
use fips205::{CryptoRng, RngCore};
use polkavm::{Config, Engine, Linker, Module, ProgramBlob};

// TODO @cheme rename, eg StaticRngForTesting: do not give the idea this code
// could be fine at all.
struct DeterministicRng;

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

fn main() {
    env_logger::init();

    let raw_blob = include_bytes!("../../../guest-programs/output/slh-dsa-verify.polkavm");
    let blob = ProgramBlob::parse(raw_blob[..].into()).unwrap();

    let config = Config::from_env().unwrap();
    let engine = Engine::new(&config).unwrap();
    let module = Module::from_blob(&engine, &Default::default(), blob).unwrap();

    let mut linker: Linker = Linker::new();
    let instance_pre = linker.instantiate_pre(&module).unwrap();
    let mut instance = instance_pre.instantiate().unwrap();
    // TODO @cheme have ai find explanations for this line, do we want to trigger deref_mut, that is terrible
    // style.
    let _ = &mut linker;

    let public_key_len = instance
        .call_typed_and_get_result::<u32, ()>(&mut (), "slh_dsa_public_key_length", ())
        .unwrap() as usize;
    let signature_len = instance
        .call_typed_and_get_result::<u32, ()>(&mut (), "slh_dsa_signature_length", ())
        .unwrap() as usize;
    let scratch_ptr = instance
        .call_typed_and_get_result::<u32, ()>(&mut (), "slh_dsa_scratch_ptr", ())
        .unwrap();
    let scratch_len = instance
        .call_typed_and_get_result::<u32, ()>(&mut (), "slh_dsa_scratch_len", ())
        .unwrap() as usize;

    println!("guest SLH-DSA-SHAKE-128f sizes: public_key={public_key_len}, signature={signature_len}, scratch={scratch_len}");

    // Deterministic test only SLH-DSA key pair and signatures created with the Rust fips205 crate.
    let (public_key, signing_key) = KG::keygen_from_seed(&[0x11u8; 16], &[0x22u8; 16], &[0x33u8; 16]);
    let public_key_bytes = public_key.into_bytes();

    let message = b"post-quantum signature verification from polkavm";
    let context = b"polkajam";

    let mut rng = DeterministicRng;
    let signature = signing_key.try_sign_with_rng(&mut rng, message, b"", false).unwrap();
    let context_signature = signing_key.try_sign_with_rng(&mut rng, message, context, false).unwrap();

    let public_key_addr = scratch_ptr;
    let signature_addr = public_key_addr + public_key_len as u32;
    let message_addr = signature_addr + signature_len as u32;
    let context_addr = message_addr + message.len() as u32;
    // TODO @cheme have ai rewrite this to make it  clearer it is comparing written less than
    // scratch buf... this is terrible style testing two different things in a single line.
    assert!(context_addr as usize + context.len() <= scratch_ptr as usize + scratch_len);

    instance.write_memory(public_key_addr, &public_key_bytes).unwrap();
    instance.write_memory(signature_addr, &signature).unwrap();
    instance.write_memory(message_addr, message).unwrap();
    // TODO @cheme shouldn’t context be b"" for signature?? is check done properly, should
    // error, no ? seing the proto it is very likely context is simply not passed to verify.
    instance.write_memory(context_addr, context).unwrap();

    let result = instance
        .call_typed_and_get_result::<u32, (u32, u32, u32, u32)>(
            &mut (),
            "slh_dsa_verify",
            (public_key_addr, signature_addr, message_addr, message.len() as u32),
        )
        .unwrap();
    println!("verify valid signature: {result}");
    assert_eq!(result, 1);

    instance.write_memory(message_addr, b"modified message").unwrap();
    let result = instance
        .call_typed_and_get_result::<u32, (u32, u32, u32, u32)>(
            &mut (),
            "slh_dsa_verify",
            (public_key_addr, signature_addr, message_addr, b"modified message".len() as u32),
        )
        .unwrap();
    println!("verify modified message: {result}");
    assert_eq!(result, 0);
    instance.write_memory(message_addr, message).unwrap();

    instance.write_memory(signature_addr, &context_signature).unwrap();
    // TODO @cheme only write context here, writing at start is confusing
    let result = instance
        .call_typed_and_get_result::<u32, (u32, u32, u32, u32, u32, u32)>(
            &mut (),
            "slh_dsa_verify_with_context",
            (
                public_key_addr,
                signature_addr,
                message_addr,
                message.len() as u32,
                context_addr,
                context.len() as u32,
            ),
        )
        .unwrap();
    println!("verify with matching context: {result}");
    assert_eq!(result, 1);

    let result = instance
        .call_typed_and_get_result::<u32, (u32, u32, u32, u32, u32, u32)>(
            &mut (),
            "slh_dsa_verify_with_context",
            (public_key_addr, signature_addr, message_addr, message.len() as u32, context_addr, 0),
        )
        .unwrap();
    println!("verify with empty context: {result}");
    assert_eq!(result, 0);

    let mut corrupted = context_signature;
    corrupted[0] ^= 0xff;
    instance.write_memory(signature_addr, &corrupted).unwrap();
    let result = instance
        .call_typed_and_get_result::<u32, (u32, u32, u32, u32, u32, u32)>(
            &mut (),
            "slh_dsa_verify_with_context",
            (
                public_key_addr,
                signature_addr,
                message_addr,
                message.len() as u32,
                context_addr,
                context.len() as u32,
            ),
        )
        .unwrap();
    println!("verify corrupted signature: {result}");
    assert_eq!(result, 0);

    println!("All SLH-DSA guest verification checks passed.");
}
