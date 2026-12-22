//! Scrolling the console user's desktop.
//!
//! The agent scrolls as a trackpad does, posting continuous scroll events
//! with gesture phases, which macOS lets it do once its privacy grant for
//! posting events applies; the node writes that grant before a cold boot.
//!
//! The rest is which way a wheel's scrolling goes, for a node that scrolls
//! through the display's wheel instead.
//! macOS turns a wheel's scrolling around while natural scrolling is on,
//! which it is unless the user turned it off. The setting is
//! `com.apple.swipescrolldirection` in the user's global domain. It is read
//! from the domain's file, which the user's cfprefsd writes as the setting
//! changes: asked for another user's preferences, root's sees none of them.

use std::ffi::c_void;
use std::os::unix::fs::MetadataExt as _;

use burrow_proto::guest::v1 as guestpb;
use tonic::Status;

type CFTypeRef = *const c_void;

const UTF8: u32 = 0x0800_0100;
const KEY: &str = "com.apple.swipescrolldirection";
const GLOBAL_DOMAIN: &str = "Library/Preferences/.GlobalPreferences.plist";

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFBooleanTrue: CFTypeRef;
    fn CFDataCreate(allocator: CFTypeRef, bytes: *const u8, length: isize) -> CFTypeRef;
    fn CFPropertyListCreateWithData(
        allocator: CFTypeRef,
        data: CFTypeRef,
        options: usize,
        format: *mut isize,
        error: *mut CFTypeRef,
    ) -> CFTypeRef;
    fn CFStringCreateWithBytes(
        allocator: CFTypeRef,
        bytes: *const u8,
        length: isize,
        encoding: u32,
        external: bool,
    ) -> CFTypeRef;
    fn CFDictionaryGetValue(dictionary: CFTypeRef, key: CFTypeRef) -> CFTypeRef;
    fn CFGetTypeID(object: CFTypeRef) -> usize;
    fn CFDictionaryGetTypeID() -> usize;
    fn CFRelease(object: CFTypeRef);
}

/// Whether scrolling is natural for whoever is logged in at the console, and
/// macOS's default, natural, when nobody is or they never chose.
pub fn is_inverted() -> bool {
    let Some(prefs) = std::fs::metadata("/dev/console")
        .ok()
        .filter(|console| console.uid() != 0)
        .and_then(|console| super::directory::user_with_id(console.uid()))
        .and_then(|user| std::fs::read(std::path::Path::new(&user.home).join(GLOBAL_DOMAIN)).ok())
    else {
        return true;
    };
    // SAFETY: every object made here is released before returning, and the
    // value looked up is the dictionary's, compared by identity alone.
    unsafe {
        let data = CFDataCreate(std::ptr::null(), prefs.as_ptr(), prefs.len() as isize);
        let list = CFPropertyListCreateWithData(
            std::ptr::null(),
            data,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
        CFRelease(data);
        if list.is_null() {
            return true;
        }
        let key = CFStringCreateWithBytes(
            std::ptr::null(),
            KEY.as_ptr(),
            KEY.len() as isize,
            UTF8,
            false,
        );
        let is_inverted = CFGetTypeID(list) != CFDictionaryGetTypeID() || {
            let value = CFDictionaryGetValue(list, key);
            value.is_null() || value == kCFBooleanTrue
        };
        CFRelease(key);
        CFRelease(list);
        is_inverted
    }
}

/// Listed in the health response by an agent that may post scroll events.
pub const FEATURE_SCROLL: &str = "scroll";

const PIXEL_UNITS: u32 = 0;
const HID_EVENT_TAP: u32 = 0;
const IS_CONTINUOUS: u32 = 88;
const SCROLL_PHASE: u32 = 99;
const MOMENTUM_PHASE: u32 = 123;
const PHASE_BEGAN: i64 = 1;
const PHASE_CHANGED: i64 = 2;
const PHASE_ENDED: i64 = 4;

#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    fn CGPreflightPostEventAccess() -> bool;
    fn CGEventCreateScrollWheelEvent2(
        source: CFTypeRef,
        units: u32,
        wheel_count: u32,
        wheel1: i32,
        wheel2: i32,
        wheel3: i32,
    ) -> CFTypeRef;
    fn CGEventSetIntegerValueField(event: CFTypeRef, field: u32, value: i64);
    fn CGEventPost(tap: u32, event: CFTypeRef);
}

/// Whether macOS lets this agent post input events.
pub fn may_post() -> bool {
    // SAFETY: a query without arguments.
    unsafe { CGPreflightPostEventAccess() }
}

/// Posts each event of the stream as a step of a trackpad scroll gesture,
/// and ends a gesture the stream leaves open.
pub async fn scroll(mut events: tonic::Streaming<guestpb::ScrollEvent>) -> Result<(), Status> {
    if !may_post() {
        return Err(Status::failed_precondition(
            "this agent may not post input events",
        ));
    }
    let mut gesture = Gesture::default();
    let ended = loop {
        match events.message().await {
            Ok(Some(event)) => gesture.step(&event)?,
            Ok(None) => break Ok(()),
            Err(status) => break Err(status),
        }
    };
    gesture.end()?;
    ended
}

/// A gesture in progress, and the fractions of a point it has yet to post.
#[derive(Default)]
struct Gesture {
    is_open: bool,
    dx: f64,
    dy: f64,
}

impl Gesture {
    fn step(&mut self, event: &guestpb::ScrollEvent) -> Result<(), Status> {
        if event.phase() == guestpb::ScrollPhase::Ended {
            return self.end();
        }
        self.dx += event.dx;
        self.dy += event.dy;
        let (dx, dy) = (self.dx.trunc(), self.dy.trunc());
        self.dx -= dx;
        self.dy -= dy;
        let phase = match self.is_open {
            true if dx == 0.0 && dy == 0.0 => return Ok(()),
            true => PHASE_CHANGED,
            false => PHASE_BEGAN,
        };
        self.is_open = true;
        // macOS's deltas are positive up and left, as content moves.
        post(-dy as i32, -dx as i32, phase)
    }

    fn end(&mut self) -> Result<(), Status> {
        if !std::mem::take(&mut self.is_open) {
            return Ok(());
        }
        (self.dx, self.dy) = (0.0, 0.0);
        post(0, 0, PHASE_ENDED)
    }
}

fn post(vertical: i32, horizontal: i32, phase: i64) -> Result<(), Status> {
    // SAFETY: the event is checked for null, posted and released here.
    unsafe {
        let event = CGEventCreateScrollWheelEvent2(
            std::ptr::null(),
            PIXEL_UNITS,
            2,
            vertical,
            horizontal,
            0,
        );
        if event.is_null() {
            return Err(Status::internal("a scroll event could not be made"));
        }
        CGEventSetIntegerValueField(event, IS_CONTINUOUS, 1);
        CGEventSetIntegerValueField(event, SCROLL_PHASE, phase);
        CGEventSetIntegerValueField(event, MOMENTUM_PHASE, 0);
        CGEventPost(HID_EVENT_TAP, event);
        CFRelease(event);
    }
    Ok(())
}
