use pkarr::dns::rdata::{RData, A, AAAA, TXT};
use pkarr::dns::Name;
use pkarr::{Client, Keypair, PublicKey, ResolvePolicy, SignedPacket};
use std::ffi::{CStr, CString};
use std::ptr;
use std::sync::{Arc, Mutex};
use tokio::runtime::{Builder, Runtime};

// Structure to hold the result of an operation. `data` is a boxed payload whose
// type depends on the entry point (a SignedPacketFFI for pkarr_resolve, a plain
// NUL-free byte buffer for pkarr_generate_keypair / pkarr_publish); free it with
// pkarr_free_signed_packet_ffi or pkarr_free_buffer respectively. `error` is a
// malloc'd C string, or null; free with pkarr_free_result.
#[repr(C)]
pub struct ResolveResult {
    data: *mut u8,
    length: usize,
    error: *const i8,
}

// Structure to represent a DNS Resource Record for FFI
#[repr(C)]
pub struct ResourceRecord {
    name: *const i8,
    class: u16,
    ttl: u32,
    rdata_type: u16,
    rdata_data: *const i8,
    rdata_length: usize,
}

// Structure to represent a SignedPacket for FFI
#[repr(C)]
pub struct SignedPacketFFI {
    public_key: *const i8,
    timestamp: u64,
    last_seen: u64,
    records: *mut ResourceRecord,
    records_count: usize,
    raw_data: *mut u8,
    raw_length: usize,
}

// Global runtime and client for reuse across calls
lazy_static::lazy_static! {
    static ref RUNTIME: Arc<Mutex<Option<Runtime>>> = Arc::new(Mutex::new(None));
    static ref PKARR_CLIENT: Arc<Mutex<Option<Client>>> = Arc::new(Mutex::new(None));
}

/// Own the C string so an interior NUL in user-controlled text can never panic
/// across the FFI boundary (the old code did CString::new(..).unwrap()).
fn c_string(s: String) -> *const i8 {
    CString::new(s)
        .unwrap_or_else(|_| CString::new("(string contained a NUL)").unwrap())
        .into_raw()
}

fn resolve_result_err(message: String) -> ResolveResult {
    ResolveResult {
        data: ptr::null_mut(),
        length: 0,
        error: c_string(message),
    }
}

fn resolve_result_ok(bytes: Vec<u8>) -> ResolveResult {
    let length = bytes.len();
    let layout = std::alloc::Layout::array::<u8>(length).unwrap();
    let data_ptr = unsafe { std::alloc::alloc(layout) } as *mut u8;
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), data_ptr, length) };
    ResolveResult {
        data: data_ptr,
        length,
        error: ptr::null(),
    }
}

#[no_mangle]
pub extern "C" fn pkarr_init() -> *const i8 {
    let mut rt_guard = RUNTIME.lock().unwrap();
    if rt_guard.is_some() {
        return c_string("Runtime already initialized".to_string());
    }

    match Builder::new_current_thread().enable_all().build() {
        Ok(rt) => {
            *rt_guard = Some(rt);
            drop(rt_guard);

            let mut client_guard = PKARR_CLIENT.lock().unwrap();
            match Client::builder().build() {
                Ok(client) => {
                    *client_guard = Some(client);
                    ptr::null()
                }
                Err(e) => c_string(format!("Failed to build client: {e}")),
            }
        }
        Err(e) => c_string(format!("Failed to build runtime: {e}")),
    }
}

#[no_mangle]
pub extern "C" fn pkarr_shutdown() {
    let mut rt_guard = RUNTIME.lock().unwrap();
    rt_guard.take();
    let mut client_guard = PKARR_CLIENT.lock().unwrap();
    client_guard.take();
}

// Helper function to convert RData to a string representation
fn rdata_to_string(rdata: &RData) -> (u16, String) {
    match rdata {
        RData::A(A { address }) => (1, address.to_string()),
        RData::AAAA(AAAA { address }) => (28, address.to_string()),
        RData::TXT(txt) => (
            16,
            txt.iter_raw()
                .map(|(raw, _)| String::from_utf8_lossy(raw).into_owned())
                .collect::<Vec<_>>()
                .join(" "),
        ),
        RData::CNAME(cname) => (5, cname.to_string()),
        RData::MX(mx) => (15, format!("Preference: {}, Exchange: {}", mx.preference, mx.exchange)),
        RData::NS(ns) => (2, ns.to_string()),
        RData::PTR(ptr) => (12, ptr.to_string()),
        RData::SOA(soa) => (6, format!(
            "MNAME: {}, RNAME: {}, SERIAL: {}, REFRESH: {}, RETRY: {}, EXPIRE: {}, MINIMUM: {}",
            soa.mname, soa.rname, soa.serial, soa.refresh, soa.retry, soa.expire, soa.minimum
        )),
        RData::SVCB(svcb) => (64, svcb.target.to_string()),
        RData::HTTPS(https) => (65, https.target.to_string()),
        _ => (0, format!("Unsupported RData type: {:?}", rdata)),
    }
}

// Convert a SignedPacket to a FFI-friendly structure
fn signed_packet_to_ffi(packet: &SignedPacket) -> SignedPacketFFI {
    let public_key = c_string(packet.public_key().to_z32());
    let timestamp = packet.timestamp().as_u64();
    let last_seen = packet.last_seen().as_u64();
    let raw_data = packet.as_bytes().to_vec();
    let raw_length = raw_data.len();
    let raw_layout = std::alloc::Layout::array::<u8>(raw_length).unwrap();
    let raw_data_ptr = unsafe { std::alloc::alloc(raw_layout) } as *mut u8;
    unsafe { std::ptr::copy_nonoverlapping(raw_data.as_ptr(), raw_data_ptr, raw_length) };

    let records: Vec<ResourceRecord> = packet
        .all_resource_records()
        .map(|rr| {
            let (rdata_type, rdata_str) = rdata_to_string(&rr.rdata);
            let rdata_length = rdata_str.len();
            ResourceRecord {
                name: c_string(rr.name.to_string()),
                class: rr.class as u16,
                ttl: rr.ttl,
                rdata_type,
                rdata_data: c_string(rdata_str),
                rdata_length,
            }
        })
        .collect();

    let records_count = records.len();
    let records_layout = std::alloc::Layout::array::<ResourceRecord>(records_count).unwrap();
    let records_ptr = unsafe { std::alloc::alloc(records_layout) } as *mut ResourceRecord;
    unsafe { std::ptr::copy_nonoverlapping(records.as_ptr(), records_ptr, records_count) };

    SignedPacketFFI {
        public_key,
        timestamp,
        last_seen,
        records: records_ptr,
        records_count,
        raw_data: raw_data_ptr,
        raw_length,
    }
}

#[no_mangle]
pub extern "C" fn pkarr_free_signed_packet_ffi(packet: SignedPacketFFI) {
    if !packet.public_key.is_null() {
        unsafe {
            let _ = CString::from_raw(packet.public_key as *mut i8);
        }
    }
    if !packet.raw_data.is_null() {
        unsafe {
            let layout = std::alloc::Layout::array::<u8>(packet.raw_length).unwrap();
            std::alloc::dealloc(packet.raw_data, layout);
        }
    }
    if !packet.records.is_null() {
        unsafe {
            let records = std::slice::from_raw_parts(packet.records, packet.records_count);
            for record in records {
                if !record.name.is_null() {
                    let _ = CString::from_raw(record.name as *mut i8);
                }
                if !record.rdata_data.is_null() {
                    let _ = CString::from_raw(record.rdata_data as *mut i8);
                }
            }
            let layout =
                std::alloc::Layout::array::<ResourceRecord>(packet.records_count).unwrap();
            std::alloc::dealloc(packet.records.cast::<u8>(), layout);
        }
    }
}

/// Free a plain byte buffer returned as ResolveResult.data by
/// pkarr_generate_keypair / pkarr_publish (the old surface leaked these).
#[no_mangle]
pub extern "C" fn pkarr_free_buffer(data: *mut u8, length: usize) {
    if !data.is_null() {
        unsafe {
            let layout = std::alloc::Layout::array::<u8>(length).unwrap();
            std::alloc::dealloc(data, layout);
        }
    }
}

#[no_mangle]
pub extern "C" fn pkarr_resolve(public_key_str: *const i8, most_recent: bool) -> ResolveResult {
    let rt_guard = RUNTIME.lock().unwrap();
    let Some(ref rt) = *rt_guard else {
        return resolve_result_err("Runtime not initialized. Call pkarr_init() first.".to_string());
    };

    let client_guard = PKARR_CLIENT.lock().unwrap();
    let Some(ref client) = *client_guard else {
        return resolve_result_err("Client not initialized. Call pkarr_init() first.".to_string());
    };

    let result = rt.block_on(async {
        let c_str = unsafe { CStr::from_ptr(public_key_str) };
        let public_key_str = match c_str.to_str() {
            Ok(s) => s,
            Err(_) => return resolve_result_err("Invalid public key string".to_string()),
        };

        let public_key: PublicKey = match public_key_str.try_into() {
            Ok(pk) => pk,
            Err(_) => {
                return resolve_result_err("Invalid zbase32 encoded key".to_string())
            }
        };

        // pkarr 9 replaced resolve()/resolve_most_recent() with a policy argument:
        // CacheFirst keeps the old "use cache if fresh" behavior, NetworkOnly is
        // the old resolve_most_recent (query the DHT for the newest value).
        let policy = if most_recent {
            ResolvePolicy::NetworkOnly
        } else {
            ResolvePolicy::CacheFirst
        };

        match client.resolve(&public_key, policy).await {
            Ok(packet) => {
                let ffi_packet = signed_packet_to_ffi(&packet);
                let ffi_packet_ptr = Box::new(ffi_packet);
                let data_ptr = Box::into_raw(ffi_packet_ptr) as *mut u8;
                ResolveResult {
                    data: data_ptr,
                    length: std::mem::size_of::<SignedPacketFFI>(),
                    error: ptr::null(),
                }
            }
            Err(e) => resolve_result_err(format!("Resolve failed: {e}")),
        }
    });

    result
}

#[no_mangle]
pub extern "C" fn pkarr_generate_keypair() -> ResolveResult {
    let keypair = Keypair::random();
    let public_key = keypair.public_key().to_z32();
    let private_key_hex = keypair
        .secret_key()
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect::<String>();

    // "zbase32-public|hex-secret"
    resolve_result_ok(format!("{public_key}|{private_key_hex}").into_bytes())
}

#[no_mangle]
pub extern "C" fn pkarr_publish(
    private_key_str: *const i8,
    txt_key: *const i8,
    txt_value: *const i8,
    ttl: u32,
) -> ResolveResult {
    let rt_guard = RUNTIME.lock().unwrap();
    let Some(ref rt) = *rt_guard else {
        return resolve_result_err("Runtime not initialized. Call pkarr_init() first.".to_string());
    };

    let client_guard = PKARR_CLIENT.lock().unwrap();
    let Some(ref client) = *client_guard else {
        return resolve_result_err("Client not initialized. Call pkarr_init() first.".to_string());
    };

    let result = rt.block_on(async {
        let private_key_str = match unsafe { CStr::from_ptr(private_key_str) }.to_str() {
            Ok(s) => s,
            Err(_) => return resolve_result_err("Invalid private key string".to_string()),
        };
        let txt_key_str = match unsafe { CStr::from_ptr(txt_key) }.to_str() {
            Ok(s) => s,
            Err(_) => return resolve_result_err("Invalid record name string".to_string()),
        };
        let txt_value_str = match unsafe { CStr::from_ptr(txt_value) }.to_str() {
            Ok(s) => s,
            Err(_) => return resolve_result_err("Invalid TXT value string".to_string()),
        };

        // Convert private key from hex string to bytes
        let private_key_bytes = match hex::decode(private_key_str) {
            Ok(bytes) => bytes,
            Err(e) => {
                return resolve_result_err(format!("Invalid private key format: {e}"))
            }
        };

        if private_key_bytes.len() != 32 {
            return resolve_result_err("Private key must be 32 bytes".to_string());
        }

        let mut key_bytes = [0u8; 32];
        key_bytes.copy_from_slice(&private_key_bytes);
        let keypair = Keypair::from_secret_key(&key_bytes);

        // pkarr 9's builder takes typed DNS pieces (Name + TXT) instead of raw
        // strings; parse them here so bad input is an error, never a panic.
        let name = match Name::new(txt_key_str) {
            Ok(n) => n,
            Err(e) => return resolve_result_err(format!("Invalid record name: {e}")),
        };
        let text = match TXT::new().with_string(txt_value_str) {
            Ok(t) => t,
            Err(e) => return resolve_result_err(format!("Invalid TXT value: {e}")),
        };

        let signed_packet =
            match SignedPacket::builder().txt(name, text, ttl).sign(&keypair) {
                Ok(sp) => sp,
                Err(e) => {
                    return resolve_result_err(format!("Failed to sign packet: {e}"))
                }
            };

        // pkarr 9 publish takes one argument and reports how many DHT nodes
        // acknowledged storing the packet.
        match client.publish(&signed_packet).await {
            Ok(stored_on) => {
                let public_key = keypair.public_key().to_z32();
                resolve_result_ok(format!(
                    "Published successfully for {public_key} (stored on {stored_on} node(s))"
                )
                .into_bytes())
            }
            Err(e) => resolve_result_err(format!("Failed to publish: {e}")),
        }
    });

    result
}

/// Free a bare C string returned by pkarr_init (the old surface leaked these).
#[no_mangle]
pub extern "C" fn pkarr_free_string(s: *const i8) {
    if !s.is_null() {
        unsafe {
            let _ = CString::from_raw(s as *mut i8);
        }
    }
}

#[no_mangle]
pub extern "C" fn pkarr_free_result(result: ResolveResult) {
    // This function only frees the error string if it exists.
    // The data must be freed by the specific free function for each type.
    if !result.error.is_null() {
        unsafe {
            let _ = CString::from_raw(result.error as *mut i8);
        }
    }
}