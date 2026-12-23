//! Log core: stderr (desktop/lab) + android.util.Log (perangkat).
//! Tag "onering-core" — filter logcat: `adb logcat -s onering-core`.

#[macro_export]
macro_rules! corelog {
    ($($arg:tt)*) => {{
        let msg = format!($($arg)*);
        eprintln!("{}", msg);
        #[cfg(target_os = "android")]
        unsafe {
            // android.util.Log.DEBUG = 3
            android_log_sys::__android_log_write(
                3,
                b"onering-core\0".as_ptr() as *const _,
                format!("{}\0", msg).as_ptr() as *const _,
            );
        }
    }};
}
