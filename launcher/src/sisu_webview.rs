//! The Microsoft sign-in window: the page is shown in a WebKitGTK webview and the redirect that
//! carries the code is caught before it navigates.
//!
//! Catching it is the point. Microsoft rewrites the address bar to `removed=true` once the page
//! renders, so a player who copies the address afterwards often gets no code; the launchers that
//! sign in through `sisu` all intercept the navigation instead, as this does.
//!
//! Run as `horizon-launcher sisu-login <url>` in a child process: GTK wants the main thread of the
//! process it runs in, and the launcher's main thread drives the game window.

#[cfg(target_os = "linux")]
pub fn run(url: &str) -> Result<String, String> {
    use gtk::prelude::*;
    use std::cell::RefCell;
    use wry::WebViewBuilderExtUnix;

    thread_local! {
        /// The caught code. An empty string means the page came back without one.
        static CAUGHT: RefCell<Option<String>> = const { RefCell::new(None) };
    }

    if gtk::init().is_err() {
        return Err("No display for the sign-in window.".into());
    }

    let window = gtk::Window::new(gtk::WindowType::Toplevel);
    window.set_title("Sign in to Microsoft — Horizon");
    window.set_default_size(520, 720);
    window.connect_delete_event(|_, _| {
        gtk::main_quit();
        gtk::glib::Propagation::Proceed
    });

    let webview = wry::WebViewBuilder::new()
        .with_url(url)
        .with_navigation_handler(|target: String| {
            // Only the redirect itself. The sign-in URL carries `redirect_uri=…oauth20_desktop.srf`
            // in its query, so a `contains` test would fire on the first load.
            if target.starts_with("https://login.live.com/oauth20_desktop.srf") {
                let code = target
                    .split('?')
                    .nth(1)
                    .unwrap_or("")
                    .split('&')
                    .find_map(|pair| pair.strip_prefix("code="))
                    .filter(|c| c.starts_with("M."))
                    .unwrap_or("")
                    .to_string();
                CAUGHT.with(|c| *c.borrow_mut() = Some(code));
                gtk::main_quit();
                return false; // Keep the window on the sign-in page instead of a blank one.
            }
            true
        })
        .build_gtk(&window)
        .map_err(|e| format!("Could not start the sign-in window: {e}"))?;

    window.show_all();
    gtk::main();

    let _keep_alive = &webview;
    match CAUGHT.with(|c| c.borrow().clone()) {
        Some(code) if !code.is_empty() => Ok(code),
        Some(_) => Err("The sign-in page came back without a code.".into()),
        None => Err("The sign-in window was closed.".into()),
    }
}

#[cfg(not(target_os = "linux"))]
pub fn run(_url: &str) -> Result<String, String> {
    Err("The sign-in window is only built for Linux.".into())
}
