#![no_std]
#![no_main]

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe {
        core::arch::asm!("unimp", options(noreturn));
    }
}

/// Host-filled scratch memory. The host places the public key, signature,
/// jam-codec encoded data and signed wrapper here before calling the exports.
const SCRATCH_LEN: usize = 64 * 1024;
static mut SCRATCH: [u8; SCRATCH_LEN] = [0; SCRATCH_LEN];

#[polkavm_derive::polkavm_export]
extern "C" fn service_scratch_ptr() -> u32 {
    core::ptr::addr_of!(SCRATCH) as usize as u32
}

#[polkavm_derive::polkavm_export]
extern "C" fn service_scratch_len() -> u32 {
    SCRATCH_LEN as u32
}

// Exposed functions of the two service blobs. This service never decodes
// the jam-codec payload; it only forwards pointers and lengths.
#[polkavm_derive::polkavm_import]
extern "C" {
    fn slh_dsa_verify(pk_ptr: u32, sig_ptr: u32, msg_ptr: u32, msg_len: u32) -> u32;
    fn jam_render_signed_ext(signed_ptr: u32, signed_len: u32, format: u32) -> u32;
}

#[polkavm_derive::polkavm_export]
extern "C" fn service_verify(pk_ptr: u32, sig_ptr: u32, msg_ptr: u32, msg_len: u32) -> u32 {
    unsafe { slh_dsa_verify(pk_ptr, sig_ptr, msg_ptr, msg_len) }
}

#[polkavm_derive::polkavm_export]
extern "C" fn service_render_signed(signed_ptr: u32, signed_len: u32, format: u32) -> u32 {
    unsafe { jam_render_signed_ext(signed_ptr, signed_len, format) }
}

/// Verify the signature through the SLH-DSA blob, then render the signed
/// wrapper through the jam-render blob. `msg_len_and_format` packs the message
/// length in the low 32 bits and the output format in the high 32 bits.
#[polkavm_derive::polkavm_export]
extern "C" fn service_verify_and_render(
    pk_ptr: u32,
    sig_ptr: u32,
    msg_ptr: u32,
    msg_len_and_format: u64,
    signed_ptr: u32,
    signed_len: u32,
) -> u32 {
    let msg_len = (msg_len_and_format & 0xffff_ffff) as u32;
    let format = (msg_len_and_format >> 32) as u32;
    let verified = unsafe { slh_dsa_verify(pk_ptr, sig_ptr, msg_ptr, msg_len) };
    if verified != 1 {
        // TODO @cheme would need better mgmt with proper constants: or at least what is verified,
        // likely error enum, make utility function doing this next line related to the expected error.
        return 0x100 | (verified & 0xff);
    }
    unsafe { jam_render_signed_ext(signed_ptr, signed_len, format) }
}
