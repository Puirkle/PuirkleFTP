//! Opens the window. Tries Direct3D (wgpu) first, which also works on servers and virtual machines
//! without a graphics driver (Windows then draws in software), and OpenGL (glow) if that fails.
//! If neither works, or the program crashes, the reason is shown in a message box instead of the
//! program just disappearing. `PUIRKLE_RENDERER=glow` or `=wgpu` forces one of them.

use std::cell::Cell;
use std::rc::Rc;

pub fn run<A: eframe::App + 'static>(
    title: &str,
    options: impl Fn() -> eframe::NativeOptions,
    make: impl Fn(&eframe::CreationContext<'_>) -> A,
) -> eframe::Result<()> {
    install_panic_hook(title);
    let forced = std::env::var("PUIRKLE_RENDERER").unwrap_or_default().to_lowercase();
    let order: &[eframe::Renderer] = match forced.as_str() {
        "glow" | "opengl" => &[eframe::Renderer::Glow],
        "wgpu" | "d3d" => &[eframe::Renderer::Wgpu],
        _ => &[eframe::Renderer::Wgpu, eframe::Renderer::Glow],
    };
    let mut errors = Vec::new();
    for &renderer in order {
        let started = Rc::new(Cell::new(false));
        let flag = started.clone();
        let make = &make;
        let result = eframe::run_native(
            title,
            eframe::NativeOptions { renderer, ..options() },
            Box::new(move |cc| {
                flag.set(true);
                Ok(Box::new(make(cc)) as Box<dyn eframe::App>)
            }),
        );
        match result {
            Ok(()) => return Ok(()),
            // The window was open and working: this is not a start-up problem, so don't retry.
            Err(e) if started.get() => {
                show_error(title, &format!("{title} stopped because of an error:\n\n{e}"));
                return Err(e);
            }
            Err(e) => errors.push(format!("{renderer:?}: {e}")),
        }
    }
    let msg = format!(
        "{title} could not open its window, because no graphics renderer worked on this PC.\n\n{}\n\n\
         On Windows Server or a virtual machine, check that the display adapter has a driver \
         (\"Microsoft Basic Display Adapter\" is enough) and that Direct3D is not disabled.",
        errors.join("\n")
    );
    show_error(title, &msg);
    Err(eframe::Error::AppCreation(msg.into()))
}

fn install_panic_hook(title: &str) {
    let title = title.to_string();
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        default(info);
        let text = format!("{title} crashed:\n\n{info}");
        if let Some(dir) = dirs::config_dir().map(|d| d.join("PuirkleFTP")) {
            let _ = std::fs::create_dir_all(&dir);
            let _ = std::fs::write(dir.join("crash.txt"), &text);
        }
        // Only the main thread brings the program down; worker threads report their own errors.
        if std::thread::current().name() == Some("main") {
            show_error(&title, &text);
        }
    }));
}

#[cfg(windows)]
pub fn show_error(title: &str, text: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};
    let w = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    let (t, m) = (w(title), w(text));
    // Own thread: the window's event loop may have left a quit message on this thread's
    // queue, which would close the box straight away.
    let _ = std::thread::spawn(move || unsafe {
        MessageBoxW(std::ptr::null_mut(), m.as_ptr(), t.as_ptr(), MB_OK | MB_ICONERROR);
    })
    .join();
}

#[cfg(all(test, windows))]
mod tests {
    /// What a PC without a graphics card uses: Direct3D 12 drawn in software (WARP).
    /// Also runs in CI, whose Windows Server machines have no GPU.
    #[test]
    fn direct3d_software_renderer_works() {
        let instance = wgpu::Instance::new(wgpu::InstanceDescriptor {
            backends: wgpu::Backends::DX12,
            ..Default::default()
        });
        let adapter = pollster::block_on(instance.request_adapter(&wgpu::RequestAdapterOptions {
            force_fallback_adapter: true,
            ..Default::default()
        }))
        .expect("no Direct3D 12 software adapter");
        assert_eq!(adapter.get_info().device_type, wgpu::DeviceType::Cpu);
        pollster::block_on(adapter.request_device(&Default::default(), None)).expect("no device");
    }
}

#[cfg(not(windows))]
pub fn show_error(title: &str, text: &str) {
    eprintln!("{title}: {text}");
}
