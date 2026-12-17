use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    time::Duration,
};

use sideswap_api::{Asset, AssetId, IssuancePrevout, MarketType, Ticker};
use sideswap_types::{
    asset_precision::AssetPrecision,
    b64,
    env::Env,
    network::Network,
    proxy_address::ProxyAddress,
    retry_delay::{RetryDelay, RetryDelayOptions},
};

use crate::ffi::proto;

const DEFAULT_ICON: &[u8] = include_bytes!("../../images/icon_blank.png");

const REFRESH_RETRY_OPTIONS: RetryDelayOptions = RetryDelayOptions {
    base: 5.0,
    max: 300.0,
    multiply: 2.0,
    spread: 0.2,
};

pub struct AssetStore {
    policy_asset: AssetId,
    assets: BTreeMap<AssetId, Asset>,
    unknown_assets: BTreeSet<AssetId>,
}

impl AssetStore {
    pub fn new(policy_asset: AssetId) -> Self {
        Self {
            policy_asset,
            assets: BTreeMap::new(),
            unknown_assets: BTreeSet::new(),
        }
    }

    pub fn get(&self, asset_id: &AssetId) -> Option<&Asset> {
        self.assets.get(asset_id)
    }

    pub fn contains_key(&self, asset_id: &AssetId) -> bool {
        self.assets.contains_key(asset_id)
    }

    pub fn is_empty(&self) -> bool {
        self.assets.is_empty()
    }

    pub fn values(&self) -> impl Iterator<Item = &Asset> {
        self.assets.values()
    }

    pub fn as_map(&self) -> &BTreeMap<AssetId, Asset> {
        &self.assets
    }

    pub fn known_precision(&self, asset_id: &AssetId) -> Option<AssetPrecision> {
        if self.unknown_assets.contains(asset_id) {
            return None;
        }
        self.assets.get(asset_id).map(|asset| asset.precision)
    }

    pub fn unknown_asset_ids(&self) -> Vec<AssetId> {
        self.unknown_assets.iter().copied().collect()
    }

    pub fn missing_asset_ids<'a>(
        &self,
        asset_ids: impl Iterator<Item = &'a AssetId>,
    ) -> BTreeSet<AssetId> {
        asset_ids
            .copied()
            .filter(|asset_id| !self.assets.contains_key(asset_id))
            .collect()
    }

    pub fn register(&mut self, asset: Asset) -> proto::Asset {
        self.insert(asset, false)
    }

    pub fn register_unknown(&mut self, asset_id: AssetId) -> proto::Asset {
        let asset_id_str = asset_id.to_string();
        let asset = Asset {
            asset_id,
            name: asset_id_str[0..12].to_owned(),
            ticker: Ticker(asset_id_str[0..6].to_owned()),
            icon: None,
            precision: AssetPrecision::BITCOIN_PRECISION,
            icon_url: None,
            instant_swaps: None,
            domain: None,
            domain_agent: None,
            domain_agent_link: None,
            always_show: None,
            issuance_prevout: None,
            issuer_pubkey: None,
            contract: None,
            market_type: None,
            server_fee: None,
            amp_asset_restrictions: None,
            payjoin: None,
        };
        self.insert(asset, true)
    }

    fn insert(&mut self, asset: Asset, precision_unknown: bool) -> proto::Asset {
        let asset_id = asset.asset_id;
        let unregistered = asset.asset_id != self.policy_asset && asset.domain.is_none();
        let amp_asset_restrictions =
            asset
                .amp_asset_restrictions
                .clone()
                .map(|info| proto::AmpAssetRestrictions {
                    allowed_countries: info.allowed_countries.unwrap_or_default(),
                });
        let asset_copy = proto::Asset {
            asset_id: asset.asset_id.to_string(),
            name: asset.name.clone(),
            ticker: asset.ticker.0.clone(),
            icon: asset
                .icon
                .clone()
                .unwrap_or_else(|| b64::encode(DEFAULT_ICON)),
            precision: u32::from(asset.precision.value()),
            swap_market: asset.market_type == Some(MarketType::Stablecoin),
            amp_market: asset.market_type == Some(MarketType::Amp),
            domain: asset.domain.clone(),
            domain_agent: asset.domain_agent.clone(),
            domain_agent_link: asset.domain_agent_link.clone(),
            unregistered,
            instant_swaps: asset.instant_swaps.unwrap_or(false),
            always_show: asset.always_show,
            amp_asset_restrictions,
            payjoin: asset.payjoin,
            precision_unknown: precision_unknown.then_some(true),
        };

        if precision_unknown {
            self.unknown_assets.insert(asset_id);
        } else {
            self.unknown_assets.remove(&asset_id);
        }
        self.assets.insert(asset_id, asset);

        asset_copy
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum RefreshAction {
    Ignore,
    Succeeded,
    RetryAfter(Duration),
}

pub struct RefreshState {
    generation: u64,
    in_flight: bool,
    retry_delay: RetryDelay,
}

impl RefreshState {
    pub fn new() -> Self {
        Self {
            generation: 0,
            in_flight: false,
            retry_delay: RetryDelay::new(REFRESH_RETRY_OPTIONS),
        }
    }

    pub fn start(&mut self, force: bool) -> Option<u64> {
        if !force && self.in_flight {
            return None;
        }
        self.generation += 1;
        self.in_flight = true;
        self.retry_delay.reset();
        Some(self.generation)
    }

    pub fn start_retry(&mut self) -> Option<u64> {
        if self.in_flight {
            return None;
        }
        self.generation += 1;
        self.in_flight = true;
        Some(self.generation)
    }

    pub fn on_finished(&mut self, generation: u64, ok: bool) -> RefreshAction {
        if generation != self.generation || !self.in_flight {
            return RefreshAction::Ignore;
        }
        self.in_flight = false;
        if ok {
            self.retry_delay.reset();
            RefreshAction::Succeeded
        } else {
            RefreshAction::RetryAfter(self.retry_delay.next_delay())
        }
    }
}

pub fn init(registry_path: &std::path::Path) {
    if let Err(error) = gdk_registry::init(registry_path) {
        match error {
            gdk_registry::Error::AlreadyInitialized => {}
            _ => panic!("gdk_registry init failed: {}", error),
        }
    }
}

pub fn refresh(
    env: Env,
    xpub: bitcoin::bip32::Xpub,
    proxy: Option<ProxyAddress>,
    on_done: impl FnOnce(Result<(), anyhow::Error>) + Send + 'static,
) {
    std::thread::spawn(move || {
        let res = gdk_registry::refresh_assets(gdk_registry::RefreshAssetsParams {
            assets: true,
            icons: true,
            xpub: Some(xpub),
            config: get_registry_config(env, &proxy),
        })
        .map(|source| {
            log::debug!("assets registry refresh finished: {source:?}");
        })
        .map_err(anyhow::Error::from);
        on_done(res);
    });
}

pub fn get_assets(
    env: Env,
    xpub: bitcoin::bip32::Xpub,
    asset_ids: Vec<AssetId>,
    proxy: &Option<ProxyAddress>,
) -> Result<Vec<Asset>, anyhow::Error> {
    if asset_ids.is_empty() {
        return Ok(Vec::new());
    }

    let xpub = gdk_common::bitcoin::bip32::Xpub::decode(&xpub.encode()).unwrap();
    let loaded_assets = gdk_registry::get_assets(gdk_registry::GetAssetsParams {
        assets_id: Some(asset_ids.clone()),
        xpub: Some(xpub),
        config: get_registry_config(env, proxy),
        names: None,
        tickers: None,
        category: None,
    })?;

    let result = asset_ids
        .iter()
        .filter_map(|asset_id| {
            loaded_assets.assets.get(asset_id).map(|v| {
                let icon = loaded_assets.icons.get(asset_id).cloned();
                let default_ticker = || format!("{:0.4}", &asset_id.to_string());
                Asset {
                    asset_id: *asset_id,
                    name: v.name.clone(),
                    ticker: Ticker(v.ticker.clone().unwrap_or_else(default_ticker)),
                    icon,
                    precision: AssetPrecision::new(v.precision)
                        .expect("only precision in the 0..8 range is allowed in the GDK registry"),
                    icon_url: None,
                    instant_swaps: Some(false),
                    domain: v.entity["domain"].as_str().map(|s| s.to_owned()),
                    domain_agent: None,
                    domain_agent_link: None,
                    always_show: None,
                    issuance_prevout: Some(IssuancePrevout {
                        txid: v.issuance_prevout.txid,
                        vout: v.issuance_prevout.vout,
                    }),
                    issuer_pubkey: Some(v.issuer_pubkey.clone()),
                    contract: Some(v.contract.clone()),
                    market_type: Some(MarketType::Token),
                    server_fee: None,
                    amp_asset_restrictions: None,
                    payjoin: None,
                }
            })
        })
        .collect();
    Ok(result)
}

fn get_registry_config(env: Env, proxy: &Option<ProxyAddress>) -> gdk_registry::Config {
    let network = match env.d().network {
        Network::Liquid => gdk_registry::ElementsNetwork::Liquid,
        Network::LiquidTestnet => gdk_registry::ElementsNetwork::LiquidTestnet,
        Network::Regtest => gdk_registry::ElementsNetwork::ElementsRegtest,
    };
    gdk_registry::Config {
        // Must be in this format - socks5://{ip}:{port}
        proxy: proxy.as_ref().map(ToString::to_string),
        url: env.nd().asset_registry_url.to_owned(),
        network,
        custom_headers: HashMap::new(),
    }
}
