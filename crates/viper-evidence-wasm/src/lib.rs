// SPDX-License-Identifier: Apache-2.0
//! viper-evidence-wasm — the offline verifier behind a C-style interface,
//! for `wasm32-unknown-unknown`.
//!
//! A web page loads the module, feeds it the document in pieces and the
//! evidence file, and gets the verifier's report as JSON. The module imports
//! nothing: it cannot open a connection, read a clock or reach a file. What
//! it is given stays in the memory of the page.
//!
//! The interface is five functions and no generated glue:
//!
//! ```text
//! ve_alloc(len) -> ptr            memory for the caller to write into
//! ve_free(ptr, len)               give it back
//! ve_doc_new() -> doc             start fingerprinting a document
//! ve_doc_update(doc, ptr, len)    one more piece of it
//! ve_verify(ev_ptr, ev_len, doc) -> ptr
//!                                 doc = 0: no document to compare.
//!                                 The document handle is consumed.
//!                                 Result: 4 bytes of length (little
//!                                 endian), then that many bytes of JSON;
//!                                 free it with ve_free(ptr, 4 + length).
//! ```
//!
//! The JSON is `{"ok":true,"report":…}` with the report of
//! `pqcd evidence verify --json`, or `{"ok":false,"check":…,"describes":…,
//! "detail":…}` naming the first check that failed.

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
mod no_random;

use viper_evidence::{parse_evidence, verify, DocumentCheck, DocumentHasher, VerifyOptions};

/// The verdict on `evidence_json`, as the JSON described in the crate
/// documentation. Pure: this is what the tests call.
pub fn verdict_json(evidence_json: &[u8], document: Option<DocumentHasher>) -> String {
    let options = VerifyOptions {
        document: document.map(|hasher| DocumentCheck::Hashed(hasher.finish())),
        ..VerifyOptions::default()
    };
    let outcome = parse_evidence(evidence_json).and_then(|evidence| verify(&evidence, &options));
    let value = match outcome {
        Ok(report) => {
            let report: serde_json::Value =
                serde_json::from_str(&report.to_json()).unwrap_or(serde_json::Value::Null);
            serde_json::json!({ "ok": true, "report": report })
        }
        Err(error) => serde_json::json!({
            "ok": false,
            "check": error.check.name(),
            "describes": error.check.describes(),
            "detail": error.detail,
        }),
    };
    value.to_string()
}

/// Memory for the caller to write `len` bytes into. Null when `len` is 0.
#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn ve_alloc(len: usize) -> *mut u8 {
    if len == 0 {
        return std::ptr::null_mut();
    }
    let mut buffer = vec![0u8; len].into_boxed_slice();
    let ptr = buffer.as_mut_ptr();
    std::mem::forget(buffer);
    ptr
}

/// Give back memory obtained from [`ve_alloc`] or returned by
/// [`ve_verify`].
///
/// # Safety
/// `ptr` and `len` must be exactly what `ve_alloc(len)` returned, or the
/// pointer of a `ve_verify` result with `len` = 4 + its length; once only.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ve_free(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    // SAFETY: by the contract above this is a boxed slice of `len` bytes
    // that `ve_alloc` or `ve_verify` leaked, and it is not used again.
    drop(unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)) });
}

/// Start fingerprinting a document.
#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn ve_doc_new() -> *mut DocumentHasher {
    Box::into_raw(Box::new(DocumentHasher::new()))
}

/// One more piece of the document.
///
/// # Safety
/// `doc` must come from [`ve_doc_new`] and not have been given to
/// [`ve_verify`]; `ptr` must point to `len` readable bytes.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ve_doc_update(doc: *mut DocumentHasher, ptr: *const u8, len: usize) {
    if doc.is_null() || ptr.is_null() || len == 0 {
        return;
    }
    // SAFETY: by the contract above `doc` is a live `DocumentHasher` nobody
    // else holds, and `ptr..ptr+len` is readable for the length of the call.
    unsafe { (*doc).update(std::slice::from_raw_parts(ptr, len)) };
}

/// Verify the evidence file at `ev_ptr`; `doc` is null or a document handle,
/// which is consumed. See the crate documentation for the result.
///
/// # Safety
/// `ev_ptr` must point to `ev_len` readable bytes; `doc` must be null or
/// come from [`ve_doc_new`] and not have been given to `ve_verify` before.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ve_verify(
    ev_ptr: *const u8,
    ev_len: usize,
    doc: *mut DocumentHasher,
) -> *mut u8 {
    let document = if doc.is_null() {
        None
    } else {
        // SAFETY: by the contract above `doc` is a box `ve_doc_new` leaked,
        // taken back here once.
        Some(*unsafe { Box::from_raw(doc) })
    };
    let evidence: &[u8] = if ev_ptr.is_null() || ev_len == 0 {
        &[]
    } else {
        // SAFETY: by the contract above `ev_ptr..ev_ptr+ev_len` is readable
        // for the length of the call.
        unsafe { std::slice::from_raw_parts(ev_ptr, ev_len) }
    };
    let json = verdict_json(evidence, document);
    let length = u32::try_from(json.len()).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(json.len().saturating_add(4));
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(json.as_bytes());
    let mut boxed = out.into_boxed_slice();
    let ptr = boxed.as_mut_ptr();
    std::mem::forget(boxed);
    ptr
}
