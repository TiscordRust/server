//! LiveKit publication grants shared by channel and direct calls.
//! Screen video and system audio use the same SFU as the microphone.
pub fn sources() -> Vec<String> {
    ["microphone", "camera", "screen_share", "screen_share_audio"]
        .map(String::from)
        .into()
}
