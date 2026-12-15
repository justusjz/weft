//! Windows Defender Firewall around Weft (see `sys::firewall`):
//! - permits in the Windows Filtering Platform (WFP), beneath Defender, in
//!   a dynamic session, which Windows removes when its handle closes (with
//!   the process at the latest, even if it crashes): for UDP to the listen
//!   port always, and with the bypass for everything inbound on the
//!   adapter. Each is a filter at the layers that authorize inbound
//!   traffic (IPv4 and IPv6), in a sublayer of ours with the highest
//!   weight, and marked so that Defender's blocks, in its own sublayer,
//!   can't override it (as Nebula's are);
//! - the adapter's network category, through the Network List Manager (a
//!   COM interface), once Windows has identified the adapter's network.

#![allow(unsafe_code)]

use std::{ffi::c_void, io, ptr, sync::OnceLock, thread, time::Duration};

use windows_sys::{
    Win32::{
        Foundation::{HANDLE, HMODULE},
        NetworkManagement::{
            Ndis::NET_LUID_LH,
            WindowsFilteringPlatform::{
                FWP_ACTION_PERMIT, FWP_CONDITION_VALUE0, FWP_MATCH_EQUAL, FWP_UINT8, FWP_UINT16,
                FWP_UINT64, FWP_VALUE0, FWPM_CONDITION_IP_LOCAL_INTERFACE,
                FWPM_CONDITION_IP_LOCAL_PORT, FWPM_CONDITION_IP_PROTOCOL, FWPM_DISPLAY_DATA0,
                FWPM_FILTER_CONDITION0, FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT, FWPM_FILTER0,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                FWPM_SESSION_FLAG_DYNAMIC, FWPM_SESSION0, FWPM_SUBLAYER0,
            },
        },
        Security::PSECURITY_DESCRIPTOR,
        System::{
            Com::{CLSCTX_ALL, COINIT_MULTITHREADED},
            LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW},
            Rpc::RPC_C_AUTHN_WINNT,
        },
    },
    core::{GUID, HRESULT, PCWSTR},
};

use super::{
    tun,
    wintun::{function, wide},
};
use crate::sys::firewall::Category;

/// WFP's functions, from `fwpuclnt.dll`, and COM's, from `ole32.dll`:
/// loaded when needed rather than imported, so that the node, which runs
/// the same executable in an AppContainer where COM can't initialize,
/// never loads them.
struct Functions {
    engine_open: unsafe extern "system" fn(
        PCWSTR,
        u32,
        *const c_void,
        *const FWPM_SESSION0,
        *mut HANDLE,
    ) -> u32,
    engine_close: unsafe extern "system" fn(HANDLE) -> u32,
    transaction_begin: unsafe extern "system" fn(HANDLE, u32) -> u32,
    transaction_commit: unsafe extern "system" fn(HANDLE) -> u32,
    transaction_abort: unsafe extern "system" fn(HANDLE) -> u32,
    sublayer_add:
        unsafe extern "system" fn(HANDLE, *const FWPM_SUBLAYER0, PSECURITY_DESCRIPTOR) -> u32,
    filter_add: unsafe extern "system" fn(
        HANDLE,
        *const FWPM_FILTER0,
        PSECURITY_DESCRIPTOR,
        *mut u64,
    ) -> u32,
    co_initialize_ex: unsafe extern "system" fn(*const c_void, u32) -> HRESULT,
    co_uninitialize: unsafe extern "system" fn(),
    co_create_instance: unsafe extern "system" fn(
        *const GUID,
        *mut c_void,
        u32,
        *const GUID,
        *mut *mut c_void,
    ) -> HRESULT,
}

static FUNCTIONS: OnceLock<Functions> = OnceLock::new();

/// A library from System32 (only there), loaded for the process's lifetime.
fn system_library(name: &str) -> io::Result<HMODULE> {
    let wide_name = wide(std::ffi::OsStr::new(name));
    // SAFETY: a zero-terminated name, searched for in System32 only
    let module = unsafe {
        LoadLibraryExW(
            wide_name.as_ptr(),
            ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if module.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(module)
}

fn functions() -> io::Result<&'static Functions> {
    if let Some(functions) = FUNCTIONS.get() {
        return Ok(functions);
    }
    let (fwp, ole) = ("fwpuclnt.dll", "ole32.dll");
    let (fwp_module, ole_module) = (system_library(fwp)?, system_library(ole)?);
    // SAFETY: these functions have the signatures of their Windows SDK
    // declarations (as in windows-sys), which the fields follow
    let functions = unsafe {
        Functions {
            engine_open: function(fwp_module, fwp, "FwpmEngineOpen0")?,
            engine_close: function(fwp_module, fwp, "FwpmEngineClose0")?,
            transaction_begin: function(fwp_module, fwp, "FwpmTransactionBegin0")?,
            transaction_commit: function(fwp_module, fwp, "FwpmTransactionCommit0")?,
            transaction_abort: function(fwp_module, fwp, "FwpmTransactionAbort0")?,
            sublayer_add: function(fwp_module, fwp, "FwpmSubLayerAdd0")?,
            filter_add: function(fwp_module, fwp, "FwpmFilterAdd0")?,
            co_initialize_ex: function(ole_module, ole, "CoInitializeEx")?,
            co_uninitialize: function(ole_module, ole, "CoUninitialize")?,
            co_create_instance: function(ole_module, ole, "CoCreateInstance")?,
        }
    };
    Ok(FUNCTIONS.get_or_init(|| functions))
}

/// `IPPROTO_UDP`.
const UDP: u8 = 17;
/// How long, and how often, to try setting the network category until
/// Windows has identified the adapter's network (usually a few seconds).
const CATEGORY_ATTEMPTS: u32 = 30;
const CATEGORY_INTERVAL: Duration = Duration::from_millis(500);

/// The permits, removed when dropped.
pub struct Firewall {
    engine: HANDLE,
    functions: &'static Functions,
}

// SAFETY: the engine handle is only used to close it
unsafe impl Send for Firewall {}
// SAFETY: as above
unsafe impl Sync for Firewall {}

impl Drop for Firewall {
    fn drop(&mut self) {
        // SAFETY: our engine handle, closed once; its dynamic session's
        // objects go with it
        unsafe { (self.functions.engine_close)(self.engine) };
    }
}

fn check(what: &str, result: u32) -> io::Result<()> {
    if result != 0 {
        return Err(io::Error::other(format!("{what}: error {result:#x}")));
    }
    Ok(())
}

/// A random GUID, for our sublayer: so that two nodes' don't collide.
fn random_guid() -> io::Result<GUID> {
    let mut bytes = [0u8; 16];
    aws_lc_rs::rand::fill(&mut bytes).map_err(|_| io::Error::other("no randomness"))?;
    Ok(GUID::from_u128(u128::from_be_bytes(bytes)))
}

/// Permit UDP to `port` (and, with `bypass`, everything inbound on the
/// adapter named `adapter`) past Defender, and set the adapter's network
/// `category` (in the background, once Windows has identified its network).
pub fn open(
    port: u16,
    adapter: &str,
    bypass: bool,
    category: Option<Category>,
) -> io::Result<Firewall> {
    let f = functions()?;
    let name = wide(std::ffi::OsStr::new("Weft"));
    let session = FWPM_SESSION0 {
        flags: FWPM_SESSION_FLAG_DYNAMIC,
        displayData: FWPM_DISPLAY_DATA0 {
            name: name.as_ptr() as *mut u16,
            description: ptr::null_mut(),
        },
        ..Default::default()
    };
    let mut engine: HANDLE = ptr::null_mut();
    // SAFETY: the local engine, a live session description and a live value
    // to write to
    check("FwpmEngineOpen0", unsafe {
        (f.engine_open)(
            ptr::null(),
            RPC_C_AUTHN_WINNT,
            ptr::null(),
            &session,
            &mut engine,
        )
    })?;
    let firewall = Firewall {
        engine,
        functions: f,
    };
    let luid = if bypass {
        Some(tun::luid(adapter)?)
    } else {
        None
    };
    // SAFETY: our engine
    check("FwpmTransactionBegin0", unsafe {
        (f.transaction_begin)(engine, 0)
    })?;
    if let Err(e) = add_filters(f, engine, &name, port, luid) {
        // SAFETY: our engine, in a transaction
        unsafe { (f.transaction_abort)(engine) };
        return Err(e);
    }
    // SAFETY: our engine, in a transaction
    check("FwpmTransactionCommit0", unsafe {
        (f.transaction_commit)(engine)
    })?;
    if let Some(category) = category {
        let guid = tun::adapter_guid(adapter);
        thread::Builder::new()
            .name("category".into())
            .spawn(move || apply_category(f, guid, category))?;
    }
    Ok(firewall)
}

fn add_filters(
    f: &Functions,
    engine: HANDLE,
    name: &[u16],
    port: u16,
    luid: Option<NET_LUID_LH>,
) -> io::Result<()> {
    let sublayer = FWPM_SUBLAYER0 {
        subLayerKey: random_guid()?,
        displayData: FWPM_DISPLAY_DATA0 {
            name: name.as_ptr() as *mut u16,
            description: ptr::null_mut(),
        },
        weight: u16::MAX,
        ..Default::default()
    };
    // SAFETY: our engine, a live sublayer, no security descriptor
    check("FwpmSubLayerAdd0", unsafe {
        (f.sublayer_add)(engine, &sublayer, ptr::null_mut())
    })?;
    let mut udp = FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_PROTOCOL,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT8,
            ..Default::default()
        },
    };
    udp.conditionValue.Anonymous.uint8 = UDP;
    let mut local_port = FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_LOCAL_PORT,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT16,
            ..Default::default()
        },
    };
    local_port.conditionValue.Anonymous.uint16 = port;
    let mut port_conditions = [udp, local_port];
    let mut interface_luid: u64 = luid.map_or(0, |l| {
        // SAFETY: a plain union of integers, all of whose bits are the
        // LUID's value
        unsafe { l.Value }
    });
    let mut interface = FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT64,
            ..Default::default()
        },
    };
    interface.conditionValue.Anonymous.uint64 = &mut interface_luid;
    let mut interface_conditions = [interface];
    let mut sets: Vec<&mut [FWPM_FILTER_CONDITION0]> = vec![&mut port_conditions];
    if luid.is_some() {
        sets.push(&mut interface_conditions);
    }
    for conditions in sets {
        for layer in [
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        ] {
            let mut weight = FWP_VALUE0 {
                r#type: FWP_UINT8,
                ..Default::default()
            };
            weight.Anonymous.uint8 = 15;
            let mut filter = FWPM_FILTER0 {
                displayData: FWPM_DISPLAY_DATA0 {
                    name: name.as_ptr() as *mut u16,
                    description: ptr::null_mut(),
                },
                flags: FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
                layerKey: layer,
                subLayerKey: sublayer.subLayerKey,
                weight,
                numFilterConditions: conditions.len() as u32,
                filterCondition: conditions.as_mut_ptr(),
                ..Default::default()
            };
            filter.action.r#type = FWP_ACTION_PERMIT;
            let mut id = 0u64;
            // SAFETY: our engine, a live filter whose conditions (and the
            // LUID one points to) outlive the call, no security descriptor
            check("FwpmFilterAdd0", unsafe {
                (f.filter_add)(engine, &filter, ptr::null_mut(), &mut id)
            })?;
        }
    }
    Ok(())
}

/// Set the category of the adapter's network, trying until Windows has
/// identified it (a few seconds after the adapter is up). Logs the result.
fn apply_category(f: &Functions, adapter: GUID, category: Category) {
    // SAFETY: once on this thread, which only does this; balanced below
    let hr = unsafe { (f.co_initialize_ex)(ptr::null(), COINIT_MULTITHREADED as u32) };
    if hr < 0 {
        log::warn!(error = format!("{hr:#x}").as_str(); "can't set the adapter's network category (COM)");
        return;
    }
    let mut result = Err(io::Error::other("not tried"));
    for _ in 0..CATEGORY_ATTEMPTS {
        result = nlm::set_category(f, &adapter, category);
        match &result {
            Ok(true) => break,
            Ok(false) => thread::sleep(CATEGORY_INTERVAL),
            Err(_) => break,
        }
    }
    // SAFETY: balances CoInitializeEx on this thread; nothing of COM's is
    // left
    unsafe { (f.co_uninitialize)() };
    match result {
        Ok(true) => log::debug!(category:? = category; "set the adapter's network category"),
        Ok(false) => log::warn!(
            category:? = category;
            "Windows didn't identify the adapter's network in time: its network category isn't set"
        ),
        Err(e) => {
            log::warn!(error:% = e, category:? = category; "can't set the adapter's network category")
        }
    }
}

/// The Network List Manager's interfaces, called through their vtables
/// (windows-sys has no COM interfaces). Only what we need, in their
/// declaration order from `netlistmgr.h`; all derive from `IDispatch`.
mod nlm {
    use std::{ffi::c_void, io, ptr};

    use windows_sys::core::{GUID, HRESULT};

    use super::{CLSCTX_ALL, Category, Functions};

    /// `CLSID_NetworkListManager`.
    const CLSID: GUID = GUID::from_u128(0xdcb00c01_570f_4a9b_8d69_199fdba5723b);
    /// `IID_INetworkListManager`.
    const IID: GUID = GUID::from_u128(0xdcb00000_570f_4a9b_8d69_199fdba5723b);

    type Method = usize;

    #[repr(C)]
    struct Dispatch {
        query_interface: Method,
        add_ref: Method,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        get_type_info_count: Method,
        get_type_info: Method,
        get_ids_of_names: Method,
        invoke: Method,
    }

    #[repr(C)]
    struct NetworkListManager {
        base: Dispatch,
        get_networks: Method,
        get_network: Method,
        get_network_connections:
            unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT,
    }

    #[repr(C)]
    struct EnumNetworkConnections {
        base: Dispatch,
        new_enum: Method,
        next: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void, *mut u32) -> HRESULT,
    }

    #[repr(C)]
    struct NetworkConnection {
        base: Dispatch,
        get_network: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT,
        is_connected_to_internet: Method,
        is_connected: Method,
        get_connectivity: Method,
        get_connection_id: Method,
        get_adapter_id: unsafe extern "system" fn(*mut c_void, *mut GUID) -> HRESULT,
    }

    #[repr(C)]
    struct Network {
        base: Dispatch,
        get_name: Method,
        set_name: Method,
        get_description: Method,
        set_description: Method,
        get_network_id: Method,
        get_domain_type: Method,
        get_network_connections: Method,
        get_time_created_and_connected: Method,
        is_connected_to_internet: Method,
        is_connected: Method,
        get_connectivity: Method,
        get_category: Method,
        set_category: unsafe extern "system" fn(*mut c_void, i32) -> HRESULT,
    }

    /// A COM object whose vtable is `V`, released when dropped.
    struct Object<V> {
        this: *mut c_void,
        _vtable: std::marker::PhantomData<V>,
    }

    impl<V> Object<V> {
        /// # Safety
        /// `this` must be a live object implementing the interface `V`
        /// describes, whose reference we own.
        unsafe fn new(this: *mut c_void) -> Object<V> {
            Object {
                this,
                _vtable: std::marker::PhantomData,
            }
        }

        fn vtable(&self) -> &V {
            // SAFETY: a COM object starts with a pointer to its vtable,
            // which lives as long as the object (by `new`'s contract)
            unsafe { &**(self.this as *const *const V) }
        }
    }

    impl<V> Drop for Object<V> {
        fn drop(&mut self) {
            // SAFETY: every vtable here starts with IDispatch's (and so
            // IUnknown's); our reference, released once
            unsafe {
                let dispatch = &**(self.this as *const *const Dispatch);
                (dispatch.release)(self.this);
            }
        }
    }

    fn check(what: &str, hr: HRESULT) -> io::Result<()> {
        if hr < 0 {
            return Err(io::Error::other(format!("{what}: {hr:#x}")));
        }
        Ok(())
    }

    /// Set the category of the network of the adapter `adapter`: whether
    /// it was found (Windows may not have identified it yet). COM must be
    /// initialized on this thread.
    pub fn set_category(f: &Functions, adapter: &GUID, category: Category) -> io::Result<bool> {
        let mut manager = ptr::null_mut();
        // SAFETY: the class and interface IDs, and a live value to write to
        check("CoCreateInstance", unsafe {
            (f.co_create_instance)(&CLSID, ptr::null_mut(), CLSCTX_ALL, &IID, &mut manager)
        })?;
        // SAFETY: a new INetworkListManager reference
        let manager = unsafe { Object::<NetworkListManager>::new(manager) };
        let mut connections = ptr::null_mut();
        // SAFETY: a live object, and a live value to write to
        check("GetNetworkConnections", unsafe {
            (manager.vtable().get_network_connections)(manager.this, &mut connections)
        })?;
        // SAFETY: a new IEnumNetworkConnections reference
        let connections = unsafe { Object::<EnumNetworkConnections>::new(connections) };
        loop {
            let (mut connection, mut fetched) = (ptr::null_mut(), 0u32);
            // SAFETY: a live object, room for one, and live values to write
            // to
            check("IEnumNetworkConnections::Next", unsafe {
                (connections.vtable().next)(connections.this, 1, &mut connection, &mut fetched)
            })?;
            if fetched == 0 {
                return Ok(false);
            }
            // SAFETY: a new INetworkConnection reference
            let connection = unsafe { Object::<NetworkConnection>::new(connection) };
            let mut id = GUID::from_u128(0);
            // SAFETY: a live object, and a live value to write to
            let hr = unsafe { (connection.vtable().get_adapter_id)(connection.this, &mut id) };
            let same = (id.data1, id.data2, id.data3, id.data4)
                == (adapter.data1, adapter.data2, adapter.data3, adapter.data4);
            if hr < 0 || !same {
                continue;
            }
            let mut network = ptr::null_mut();
            // SAFETY: a live object, and a live value to write to
            check("GetNetwork", unsafe {
                (connection.vtable().get_network)(connection.this, &mut network)
            })?;
            // SAFETY: a new INetwork reference
            let network = unsafe { Object::<Network>::new(network) };
            // NLM_NETWORK_CATEGORY: public 0, private 1
            let value = match category {
                Category::Public => 0,
                Category::Private => 1,
            };
            // SAFETY: a live object
            check("SetCategory", unsafe {
                (network.vtable().set_category)(network.this, value)
            })?;
            return Ok(true);
        }
    }
}
