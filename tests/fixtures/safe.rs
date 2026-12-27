fn fetch(client: &reqwest::Client, addr: &Url) {
    if is_public(addr) && addr.scheme() == "https" {
        let _ = client.get(addr.as_str()).send();
    }
}

fn load(base: &std::path::Path, name: &str) {
    let joined = base.join(name);
    let real = std::fs::canonicalize(&joined).unwrap();
    if real.starts_with(base) {
        let _ = std::fs::read(&real);
    }
}

fn digest(data: &[u8], sig: &[u8], key: &VerifyingKey) {
    key.verify(data, sig).expect("signature");
    let mut hasher = Sha256::new();
    hasher.update(data);
    let _ = hasher.finalize();
}

fn raw() {
    let value = &42u8;
    // SAFETY: value is live and initialized for this read.
    let _ = unsafe { std::ptr::read(value) };
}
