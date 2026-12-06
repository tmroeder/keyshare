use std::alloc::{GlobalAlloc, Layout, System};

/// The system allocator, but every block is wiped before it is freed.
///
/// Keys, shares, typed lines and plaintext pass through many short-lived
/// buffers: `String`s built for printing, lines read from the terminal, and
/// `Vec`s that move when they grow (including inside `keyshare-core`, which
/// can't use `zeroize`). Wiping here covers all of them. `realloc` is the
/// trait's default (allocate, copy, free), so a buffer that moves is wiped
/// at its old place too.
struct WipingAlloc;

// SAFETY: allocation is delegated to `System`; `dealloc` only writes zeros to
// the block it is given (which the caller owns, `layout.size()` bytes) before
// passing it to `System`.
unsafe impl GlobalAlloc for WipingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's guarantees are passed on.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's guarantees are passed on.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` is a live block of `layout.size()` bytes that we
        // allocated; `zeroize` writes with volatile stores, so the wipe isn't
        // removed as a dead store.
        unsafe {
            zeroize::Zeroize::zeroize(std::slice::from_raw_parts_mut(ptr, layout.size()));
            System.dealloc(ptr, layout)
        }
    }
}

#[global_allocator]
static ALLOC: WipingAlloc = WipingAlloc;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let stdin = std::io::stdin();
    let mut stdin = stdin.lock();
    let mut stdout = std::io::stdout();
    let mut stderr = std::io::stderr();
    let mut io = keyshare::cli::Io {
        stdin: &mut stdin,
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    std::process::exit(keyshare::cli::run(&args, &mut io));
}
