fn main() {
    signed_jam_service_host_common::run(
        include_bytes!("../../../guest-programs/output/slh-dsa-verify.polkavm"),
        include_bytes!("../../../guest-programs/output/jam-render.polkavm"),
        include_bytes!("../../../guest-programs/output/signed-jam-service-zig.polkavm"),
    );
}
