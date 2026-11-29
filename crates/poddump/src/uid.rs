pub fn valid_uid(uid: &str) -> Result<(), String> {
    if uid.len() != 36
        || !uid.chars().enumerate().all(|(i, c)| {
            if [8, 13, 18, 23].contains(&i) {
                c == '-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
    {
        return Err("Pod UID must be a full UUID".into());
    }
    Ok(())
}
