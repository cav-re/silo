/// Maps an exit status the guest reported onto one this process can exit with.
///
/// `exit(2)` keeps only the low 8 bits, so a command reporting 256 would leave
/// this process exiting 0 and a script would read a failure as a success.
/// Anything nonzero therefore lands in 1..=255, and only a real 0 stays 0.
pub fn exit_status(code: i32) -> i32 {
    if code == 0 { 0 } else { code.clamp(1, 255) }
}

#[cfg(test)]
mod tests {
    /// `exit(2)` keeps only the low 8 bits, so an unclamped 256 exits 0 and a
    /// script reads a failed command as a successful one.
    #[test]
    fn a_nonzero_status_never_clamps_to_success() {
        let status = super::exit_status;
        assert_eq!(status(0), 0);
        assert_eq!(status(137), 137);
        assert_eq!(status(256), 255);
        assert_eq!(status(-1), 1);
    }
}
