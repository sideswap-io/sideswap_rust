use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use base64::Engine;
use serde::{Deserialize, Serialize};
use sideswap_types::{
    byte_array::{ByteArray, ByteArray32},
    proxy_address::ProxyAddress,
};

#[derive(Copy, Clone)]
pub enum TxType {
    Normal,
    MakerUtxo,
    Swap,
    OfflineSwap,
}

#[derive(Copy, Clone)]
pub enum JadeStatus {
    Connecting,
    ReadStatus,
    AuthUser,
    MasterBlindingKey,
    SignMessage,
    SignTx(TxType),
}

pub type JadeStatusCallback = std::sync::Arc<dyn Fn(Option<JadeStatus>) + Send + Sync>;

// Number of started Jade popups (only the first status is shown).
type ActiveStatuses = Arc<Mutex<usize>>;

pub struct JadeStatusFlag {
    active_statuses: ActiveStatuses,
    status_callback: JadeStatusCallback,
}

pub const AE_STUB_DATA: ByteArray32 = ByteArray([1u8; 32]);

impl JadeStatusFlag {
    fn new(
        status: JadeStatus,
        active_statuses: ActiveStatuses,
        status_callback: JadeStatusCallback,
    ) -> JadeStatusFlag {
        {
            let mut status_lock = active_statuses.lock().expect("must not fail");
            if *status_lock == 0 {
                (status_callback)(Some(status));
            }
            *status_lock += 1;
        }

        JadeStatusFlag {
            active_statuses,
            status_callback,
        }
    }
}

impl Drop for JadeStatusFlag {
    fn drop(&mut self) {
        let mut status_lock = self.active_statuses.lock().expect("must not fail");
        *status_lock -= 1;
        if *status_lock == 0 {
            (self.status_callback)(None);
        }
    }
}

use crate::{
    CancelGuard, CancelToken, CancelledError, JadeId,
    http_request::handle_http_request,
    is_cancelled_error, models,
    transports::{self, Connection, Transport},
};

#[derive(Serialize)]
struct ReqMsg<T> {
    id: String,
    method: String,
    params: T,
}

#[derive(Serialize)]
struct CancelMsg {
    id: String,
    method: &'static str,
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum AbortCancel {
    None,
    AfterWrite,
    Always,
}

#[derive(Deserialize, Debug)]
struct Error {
    #[allow(dead_code)]
    code: i32,
    message: String,
}

#[derive(Deserialize, Debug)]
struct RespMsg<T> {
    #[allow(dead_code)]
    id: String,
    result: Option<T>,
    error: Option<Error>,
}

#[derive(Debug, Clone, Copy)]
pub enum JadeState {
    Uninit,
    Main,
    Test,
}

#[derive(Debug)]
pub struct ManagedPort {
    pub jade_id: JadeId,
    pub port_name: String,
}

struct ManagedJadeData {
    connection: Option<Box<dyn Connection>>,
    last_request_id: u64,
}

pub struct ManagedJade {
    jade_id: JadeId,
    data: Arc<Mutex<ManagedJadeData>>,
    agent: ureq::Agent,
    transport: Arc<dyn Transport>,
    active_statuses: ActiveStatuses,
    status_callback: JadeStatusCallback,
    cancel_token: CancelToken,
}

pub struct JadeMng {
    transports: Vec<Arc<dyn Transport>>,
    active_statuses: ActiveStatuses,
    status_callback: JadeStatusCallback,
    cancel_token: CancelToken,
}

impl ManagedJade {
    #[must_use]
    pub fn start_status(&self, status: JadeStatus) -> JadeStatusFlag {
        JadeStatusFlag::new(
            status,
            Arc::clone(&self.active_statuses),
            Arc::clone(&self.status_callback),
        )
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel_token.is_cancelled()
    }

    fn send_cancel_locked(data: &mut ManagedJadeData) {
        let Some(jade) = data.connection.as_mut() else {
            return;
        };
        data.last_request_id += 1;
        let request_id = data.last_request_id;
        let req = CancelMsg {
            id: request_id.to_string(),
            method: "cancel",
        };
        let mut buf = Vec::<u8>::new();
        ciborium::ser::into_writer(&req, &mut buf).unwrap();
        debug!(
            "send: {:?}",
            &ciborium::de::from_reader::<ciborium::value::Value, _>(buf.as_slice()).unwrap()
        );
        if let Err(err) = jade.write(&buf) {
            log::debug!("jade cancel write failed: {err}");
            data.connection = None;
        }
    }

    fn send_cancel(&self) {
        let mut data = self.data.lock().expect("must not fail");
        Self::send_cancel_locked(&mut data);
    }

    fn try_make_request<Request: serde::Serialize, Response: serde::de::DeserializeOwned>(
        &self,
        name: &str,
        timeout: Duration,
        req: Request,
        abort_cancel: AbortCancel,
    ) -> Result<Response, anyhow::Error> {
        let mut data = self.data.lock().expect("must not fail");

        if self.cancel_token.is_cancelled() {
            if abort_cancel == AbortCancel::Always {
                Self::send_cancel_locked(&mut data);
            }
            return Err(CancelledError.into());
        }

        data.last_request_id += 1;
        let request_id = data.last_request_id;

        if let Some(connection) = data.connection.as_mut() {
            let res = connection.read();
            if let Err(err) = res {
                log::debug!("read error: {err}, reconnect...");
                data.connection = None;
            }
        }

        if data.connection.is_none() {
            let _status = match self.transport.transport_type() {
                transports::TransportType::Serial => None,
                transports::TransportType::Ble => Some(self.start_status(JadeStatus::Connecting)),
                transports::TransportType::Tcp => None,
            };
            let jade = self.transport.open(&self.jade_id, &self.cancel_token)?;
            data.connection = Some(jade);
        }

        if self.cancel_token.is_cancelled() {
            if abort_cancel == AbortCancel::Always {
                Self::send_cancel_locked(&mut data);
            }
            return Err(CancelledError.into());
        }

        loop {
            if self.cancel_token.is_cancelled() {
                if abort_cancel == AbortCancel::Always {
                    Self::send_cancel_locked(&mut data);
                }
                return Err(CancelledError.into());
            }
            let jade = data.connection.as_mut().expect("connection is open now");
            let resp = jade.read()?;
            if resp.is_empty() {
                break;
            }
        }

        {
            let jade = data.connection.as_mut().expect("connection is open now");
            let req = ReqMsg {
                id: request_id.to_string(),
                method: name.to_owned(),
                params: req,
            };
            let mut buf = Vec::<u8>::new();
            ciborium::ser::into_writer(&req, &mut buf).unwrap();
            debug!(
                "send: {:?}",
                &ciborium::de::from_reader::<ciborium::value::Value, _>(buf.as_slice()).unwrap()
            );
            jade.write(&buf)?;
        }

        let now = std::time::Instant::now();
        let reader = crate::reader::BufReader::default();
        let mut delay = 0;
        loop {
            if self.cancel_token.is_cancelled() {
                if matches!(abort_cancel, AbortCancel::AfterWrite | AbortCancel::Always) {
                    Self::send_cancel_locked(&mut data);
                }
                return Err(CancelledError.into());
            }

            let jade = data.connection.as_mut().expect("connection is open now");
            let chunk = jade.read()?;

            if chunk.is_empty() {
                if std::time::Instant::now().duration_since(now) > timeout {
                    bail!("timeout");
                }
                std::thread::sleep(Duration::from_millis(delay));
                delay = std::cmp::min(delay + 1, 100);
                continue;
            }
            delay = 0;

            reader.append_data(&chunk);
            reader.reset_pos();

            match ciborium::de::from_reader::<ciborium::value::Value, _>(reader.clone()) {
                Ok(v) => {
                    debug!("recv: {:?}", &v);
                    let data = reader.remove_read();

                    let expected = v
                        .as_map()
                        .map(|map| {
                            map.iter().any(|(key, value)| {
                                key.as_text() == Some("id")
                                    && value.as_text() == Some(&request_id.to_string())
                            })
                        })
                        .unwrap_or_default();
                    if expected {
                        let resp =
                            ciborium::de::from_reader::<RespMsg<Response>, _>(data.as_slice())?;
                        if let Some(error) = resp.error {
                            bail!("Jade error: {}", error.message);
                        }
                        match resp.result {
                            Some(resp) => return Ok(resp),
                            None => bail!("empty resp"),
                        }
                    } else {
                        debug!("drop unexpected message");
                    }
                }
                Err(e) => {
                    debug!("decode failed: {}, wait for more data", e);
                    continue;
                }
            }
        }
    }

    fn make_request_with_cancel<
        Request: serde::Serialize,
        Response: serde::de::DeserializeOwned,
    >(
        &self,
        name: &str,
        timeout: Duration,
        req: Request,
        abort_cancel: AbortCancel,
    ) -> Result<Response, anyhow::Error> {
        let res = self.try_make_request(name, timeout, req, abort_cancel);
        if let Err(err) = &res {
            if is_cancelled_error(err) {
                log::info!("jade request cancelled: {}", name);
            } else {
                log::error!("jade request error: {}", err);
            }
        }
        res
    }

    fn make_request<Request: serde::Serialize, Response: serde::de::DeserializeOwned>(
        &self,
        name: &str,
        timeout: Duration,
        req: Request,
    ) -> Result<Response, anyhow::Error> {
        self.make_request_with_cancel(name, timeout, req, AbortCancel::None)
    }

    fn handle_auth_http_request(
        &self,
        resp: &models::RespAuthUser,
    ) -> Result<ciborium::value::Value, anyhow::Error> {
        if self.cancel_token.is_cancelled() {
            self.send_cancel();
            return Err(CancelledError.into());
        }
        let res = handle_http_request(&self.agent, resp);
        if self.cancel_token.is_cancelled() {
            self.send_cancel();
            return Err(CancelledError.into());
        }
        if res.is_err() {
            self.send_cancel();
        }
        res
    }

    pub fn read_status(&self) -> Result<models::RespVersionInfo, anyhow::Error> {
        let resp = self.make_request::<models::EmptyRequest, models::RespVersionInfo>(
            "get_version_info",
            std::time::Duration::from_secs(5),
            None,
        )?;

        Ok(resp)
    }

    pub fn auth_user(&self, network: models::JadeNetwork) -> Result<bool, anyhow::Error> {
        // It might take some time to enter passphrase on Jade.
        // Use a long timeout for this reason.
        let resp = self.make_request_with_cancel::<models::ReqAuthUser, models::RespAuthUser>(
            "auth_user",
            std::time::Duration::from_secs(300),
            models::ReqAuthUser { network },
            AbortCancel::AfterWrite,
        )?;
        let http_resp = self.handle_auth_http_request(&resp)?;

        if resp.http_request.on_reply == "pin" {
            // New Jade
            let resp = self
                .make_request_with_cancel::<ciborium::value::Value, models::RespAuthComplete>(
                    &resp.http_request.on_reply,
                    std::time::Duration::from_secs(300),
                    http_resp,
                    AbortCancel::Always,
                )?;
            Ok(resp)
        } else {
            // Old Jade
            let resp = self
                .make_request_with_cancel::<ciborium::value::Value, models::RespAuthUser>(
                    &resp.http_request.on_reply,
                    std::time::Duration::from_secs(300),
                    http_resp,
                    AbortCancel::Always,
                )?;
            let http_resp = self.handle_auth_http_request(&resp)?;
            let resp = self
                .make_request_with_cancel::<ciborium::value::Value, models::RespAuthComplete>(
                    &resp.http_request.on_reply,
                    std::time::Duration::from_secs(300),
                    http_resp,
                    AbortCancel::Always,
                )?;
            Ok(resp)
        }
    }

    pub fn resolve_xpub(
        &self,
        network: models::JadeNetwork,
        path: &[u32],
    ) -> Result<String, anyhow::Error> {
        let resp = self.make_request::<models::ReqGetXPub, models::RespGetXPub>(
            "get_xpub",
            std::time::Duration::from_secs(300),
            models::ReqGetXPub {
                network,
                path: path.to_owned(),
            },
        )?;
        Ok(resp)
    }

    pub fn master_blinding_key(&self) -> Result<Vec<u8>, anyhow::Error> {
        let resp = self.make_request::<models::EmptyRequest, models::RespGetMasterBlindingKey>(
            "get_master_blinding_key",
            std::time::Duration::from_secs(300),
            None,
        )?;
        Ok(resp)
    }

    pub fn blinding_key(&self, script: Vec<u8>) -> Result<Vec<u8>, anyhow::Error> {
        let resp = self.make_request::<models::ReqGetBlindingKey, models::RespGetBlindingKey>(
            "get_blinding_key",
            std::time::Duration::from_secs(10),
            models::ReqGetBlindingKey {
                script: serde_bytes::ByteBuf::from(script),
            },
        )?;
        Ok(resp.into_vec())
    }

    pub fn shared_nonce(
        &self,
        script: Vec<u8>,
        their_pubkey: Vec<u8>,
    ) -> Result<Vec<u8>, anyhow::Error> {
        let resp = self.make_request::<models::ReqGetSharedNonce, models::RespGetSharedNonce>(
            "get_xpub",
            std::time::Duration::from_secs(10),
            models::ReqGetSharedNonce {
                script: serde_bytes::ByteBuf::from(script),
                their_pubkey: serde_bytes::ByteBuf::from(their_pubkey),
            },
        )?;
        Ok(resp.into_vec())
    }

    pub fn sign_liquid_tx(&self, sign_tx: models::ReqSignTx) -> Result<bool, anyhow::Error> {
        let resp = self.make_request::<models::ReqSignTx, models::RespSignTx>(
            "sign_liquid_tx",
            std::time::Duration::from_secs(300),
            sign_tx,
        )?;
        Ok(resp)
    }

    pub fn tx_input(&self, tx_input: Option<models::ReqTxInput>) -> Result<Vec<u8>, anyhow::Error> {
        if let Some(tx_input) = tx_input {
            let resp = self.make_request::<models::ReqTxInput, models::RespTxInput>(
                "tx_input",
                std::time::Duration::from_secs(300),
                tx_input,
            )?;
            Ok(resp.into_vec())
        } else {
            let resp = self.make_request::<models::ReqTxInputEmpty, models::RespTxInput>(
                "tx_input",
                std::time::Duration::from_secs(300),
                models::ReqTxInputEmpty {},
            )?;
            Ok(resp.into_vec())
        }
    }

    pub fn get_signature(
        &self,
        req: Option<ByteArray32>,
    ) -> Result<Option<Vec<u8>>, anyhow::Error> {
        let resp = self.make_request::<models::ReqGetSignature, models::RespGetSignature>(
            "get_signature",
            std::time::Duration::from_secs(10),
            models::ReqGetSignature {
                ae_host_entropy: req,
            },
        )?;
        match resp {
            ciborium::Value::Bytes(v) => Ok(Some(v)),
            ciborium::Value::Text(v) => {
                let v = base64::engine::general_purpose::STANDARD.decode(v).unwrap();
                Ok(Some(v))
            }
            ciborium::Value::Null => Ok(None),
            _ => Err(anyhow!("unexpected response")),
        }
    }

    pub fn sign_message(&self, req: models::SignMessageReq) -> Result<Vec<u8>, anyhow::Error> {
        // greenaddress.it requests are automatically signed, all others require user approval.
        // Use 60 seconds timeout.
        let resp = self.make_request::<models::ReqSignMessage, models::RespSignMessage>(
            "sign_message",
            std::time::Duration::from_secs(60),
            models::ReqSignMessage {
                path: req.path,
                message: req.message,
                ae_host_commitment: req.ae_host_commitment,
            },
        )?;
        Ok(resp.into_vec())
    }

    pub fn get_receive_address(
        &self,
        req: models::GetReceiveAddressReq,
    ) -> Result<String, anyhow::Error> {
        // The request requires user approval
        let resp = self.make_request::<models::GetReceiveAddressReq, String>(
            "get_receive_address",
            std::time::Duration::from_secs(300),
            req,
        )?;
        Ok(resp)
    }

    pub fn debug_set_mnemonic(&self, mnemonic: &str) -> Result<bool, anyhow::Error> {
        let resp = self.make_request::<models::DebugSetMnemonic, models::DebugSetMnemonicResp>(
            "debug_set_mnemonic",
            std::time::Duration::from_secs(30),
            models::DebugSetMnemonic {
                mnemonic: mnemonic.to_owned(),
                temporary_wallet: false,
            },
        )?;
        Ok(resp)
    }
}

// fn serial(efusemac: &str) -> &str {
//     &efusemac[6..]
// }

// fn state(status: &models::RespVersionInfo) -> JadeState {
//     match status.jade_state {
//         models::State::Locked | models::State::Ready => match status.jade_networks {
//             models::StatusNetwork::All => JadeState::Main,
//             models::StatusNetwork::Main => JadeState::Main,
//             models::StatusNetwork::Test => JadeState::Test,
//         },
//         models::State::Uninit | models::State::Unsaved | models::State::Temp => JadeState::Uninit,
//     }
// }

impl JadeMng {
    pub fn new(status_callback: JadeStatusCallback, cancel_token: CancelToken) -> Self {
        let transports: Vec<Arc<dyn Transport>> = vec![
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            Arc::new(transports::serial::SerialTransport::new()),
            #[cfg(any(target_os = "android", target_os = "ios"))]
            Arc::new(transports::ble::BleTransport::new()),
            Arc::new(transports::tcp::TcpTransport::new()),
        ];

        JadeMng {
            transports,
            active_statuses: Default::default(),
            status_callback,
            cancel_token,
        }
    }

    #[must_use]
    pub fn start_cancel_scope(&self, seq: Option<u64>) -> CancelGuard {
        self.cancel_token.start(seq)
    }

    pub fn ports(&mut self) -> Result<Vec<ManagedPort>, anyhow::Error> {
        // On macOS Jade reported as two devices.
        // Use BTreeMap to include every Jade just once.
        let mut ports = Vec::new();
        for transport in self.transports.iter() {
            ports.append(&mut transport.ports()?);
        }

        let ports = ports
            .into_iter()
            .map(|port| (port.jade_id.clone(), port))
            .collect::<std::collections::BTreeMap<_, _>>();

        Ok(ports
            .into_iter()
            .map(|(jade_id, jade)| ManagedPort {
                jade_id: jade_id.clone(),
                port_name: jade.port_name,
            })
            .collect())
    }

    pub fn open(
        &mut self,
        jade_id: &JadeId,
        proxy: &Option<ProxyAddress>,
    ) -> Result<ManagedJade, anyhow::Error> {
        log::debug!("trying to connect to jade, jade_id: {jade_id}");

        let seconds = std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let jade_data = ManagedJadeData {
            connection: None,
            last_request_id: seconds,
        };

        let transport = self
            .transports
            .iter()
            .find(|transport| transport.belongs(jade_id))
            .ok_or_else(|| anyhow!("can't find transport for {jade_id}"))?;

        log::debug!("connecting to jade succeed, jade_id: {jade_id}");

        let agent = match proxy {
            Some(proxy) => {
                let proxy = ureq::Proxy::new(proxy.to_string())?;
                ureq::builder().proxy(proxy).build()
            }
            None => ureq::Agent::new(),
        };

        Ok(ManagedJade {
            jade_id: jade_id.clone(),
            data: Arc::new(Mutex::new(jade_data)),
            agent,
            transport: Arc::clone(transport),
            active_statuses: Arc::clone(&self.active_statuses),
            status_callback: Arc::clone(&self.status_callback),
            cancel_token: self.cancel_token.clone(),
        })
    }
}

impl Drop for ManagedJade {
    fn drop(&mut self) {
        log::debug!("closing jade connection, jade_id: {}", self.jade_id);
    }
}
