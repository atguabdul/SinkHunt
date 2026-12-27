use std::process::Command;

#[derive(Debug, Deserialize)]
struct Member {
    url: Option<String>,
}

fn fetch(client: &reqwest::Client, addr: &str) {
    let _ = client.get(addr).send();
}

fn run(installer: &str) {
    Command::new(installer).spawn().ok();
}

fn apply() {
    let staged = cache_dir().join("setup.exe");
    Command::new(&staged).spawn().ok();
}

fn load(base: &std::path::Path, name: &str) {
    let joined = base.join(name);
    let _ = std::fs::read(&joined);
}

fn parse(bytes: &[u8]) -> Member {
    serde_json::from_slice(bytes).unwrap()
}

fn digest(data: &[u8], expected: &str) {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let got = hasher.finalize();
    assert_eq!(encode(got), expected);
}

unsafe extern "C" {
    fn ch_free(ptr: *mut u8);
}

fn reclaim(ptr: *mut u8, len: usize) {
    let data = unsafe { Vec::from_raw_parts(ptr, len, len) };
    drop(data);
    todo!()
}
