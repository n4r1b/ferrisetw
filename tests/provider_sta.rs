use ferrisetw::provider::Provider;
use windows::core::GUID;
use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED};

#[test]
fn provider_by_name_works_when_called_from_an_sta_thread() {
    let result = std::thread::spawn(|| {
        struct Apartment;
        impl Drop for Apartment {
            fn drop(&mut self) {
                unsafe { CoUninitialize() };
            }
        }

        unsafe {
            if let Err(error) = CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok() {
                return Err(format!("failed to initialize STA: {error:?}"));
            }
        }
        let _apartment = Apartment;

        Provider::by_name("Microsoft-Windows-Kernel-Process")
            .map(|builder| builder.build().guid())
            .map_err(|error| format!("provider lookup failed: {error:?}"))
    })
    .join()
    .expect("STA worker panicked");

    assert_eq!(
        result,
        Ok(GUID::from_u128(0x22FB2CD6_0E7B_422B_A0C7_2FAD1FD0E716))
    );
}
