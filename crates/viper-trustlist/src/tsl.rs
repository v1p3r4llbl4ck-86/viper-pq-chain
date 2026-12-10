// SPDX-License-Identifier: Apache-2.0
//! Reader of a trusted list (ETSI TS 119 612): the EU list of the lists and
//! the lists of the member states.
//!
//! Only what the validation of a signer certificate needs is read: the
//! scheme information, the pointers to other lists with the certificates
//! their signatures are expected from, and for every trust service its type,
//! its digital identities and its status now and in the past.

use base64::Engine as _;
use roxmltree::{Document, Node};

use crate::{time::parse_xs_datetime, x509::Certificate};

pub const NS_TSL: &str = "http://uri.etsi.org/02231/v2#";
pub const TSL_TYPE_LOTL: &str = "http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUlistofthelists";
pub const TSL_TYPE_GENERIC: &str = "http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUgeneric";
pub const SERVICE_TYPE_CA_QC: &str = "http://uri.etsi.org/TrstSvc/Svctype/CA/QC";
const STATUS_PREFIX: &str = "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/";
const MIME_XML: &str = "application/vnd.etsi.tsl+xml";

/// A list that cannot be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TslError(pub String);

impl std::fmt::Display for TslError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "trusted list: {}", self.0)
    }
}

impl std::error::Error for TslError {}

/// Scheme information of a list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemeInfo {
    pub tsl_type: String,
    pub sequence_number: u64,
    /// Two-letter territory (`EU` for the list of the lists).
    pub territory: String,
    pub operator: String,
    pub issued_unix: i64,
    /// `None` for a closed list.
    pub next_update_unix: Option<i64>,
}

/// A pointer of a list to another one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pointer {
    pub location: String,
    pub territory: String,
    pub tsl_type: String,
    /// True for the machine-readable (XML) form of the list.
    pub xml: bool,
    /// DER of the certificates the signature of that list is expected from.
    pub certificates: Vec<Vec<u8>>,
}

/// A service at one moment of its history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceState {
    pub type_uri: String,
    pub status_uri: String,
    pub since_unix: i64,
}

impl ServiceState {
    /// The last segment of the status URI, e.g. `granted` or `withdrawn`.
    pub fn status(&self) -> &str {
        self.status_uri
            .strip_prefix(STATUS_PREFIX)
            .unwrap_or(&self.status_uri)
    }

    /// The service was approved at that moment: `granted` since eIDAS,
    /// `undersupervision`, `supervisionincessation` and `accredited` before.
    pub fn is_approved(&self) -> bool {
        matches!(
            self.status(),
            "granted" | "undersupervision" | "supervisionincessation" | "accredited"
        )
    }

    /// Listed and in operation without being a qualified service.
    pub fn is_recognised_nationally(&self) -> bool {
        self.status() == "recognisedatnationallevel"
    }

    pub fn is_ca_qc(&self) -> bool {
        self.type_uri == SERVICE_TYPE_CA_QC
    }
}

/// One certificate a service is identified by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub der: Vec<u8>,
    /// DER of the subject name.
    pub subject: Vec<u8>,
    /// DER of the `SubjectPublicKeyInfo`.
    pub spki: Vec<u8>,
}

/// A trust service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service {
    pub provider: String,
    pub name: String,
    pub current: ServiceState,
    /// Earlier states, latest first.
    pub history: Vec<ServiceState>,
    pub identities: Vec<Identity>,
}

impl Service {
    /// The state of the service at `unix`; `None` before it was listed.
    pub fn state_at(&self, unix: i64) -> Option<&ServiceState> {
        if unix >= self.current.since_unix {
            return Some(&self.current);
        }
        self.history.iter().find(|state| unix >= state.since_unix)
    }
}

/// A parsed list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustList {
    pub scheme: SchemeInfo,
    pub pointers: Vec<Pointer>,
    pub services: Vec<Service>,
    /// Certificates of service identities that could not be read.
    pub unreadable_identities: usize,
}

fn children<'a, 'i>(node: Node<'a, 'i>, name: &'static str) -> impl Iterator<Item = Node<'a, 'i>> {
    node.children()
        .filter(move |n| n.is_element() && n.tag_name().name() == name)
}

fn child<'a, 'i>(node: Node<'a, 'i>, name: &'static str) -> Option<Node<'a, 'i>> {
    children(node, name).next()
}

fn text_of(node: Node<'_, '_>, name: &'static str) -> Option<String> {
    child(node, name)
        .and_then(|n| n.text())
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
}

fn required(node: Node<'_, '_>, name: &'static str) -> Result<String, TslError> {
    text_of(node, name).ok_or_else(|| TslError(format!("no {name}")))
}

/// The English name among the `Name` children of `name`, or the first.
fn international_name(node: Node<'_, '_>, name: &'static str) -> String {
    let Some(holder) = child(node, name) else {
        return String::new();
    };
    let names: Vec<Node<'_, '_>> = children(holder, "Name").collect();
    names
        .iter()
        .find(|n| {
            n.attributes()
                .any(|a| a.name() == "lang" && a.value().eq_ignore_ascii_case("en"))
        })
        .or(names.first())
        .and_then(|n| n.text())
        .map(|t| t.trim().to_string())
        .unwrap_or_default()
}

fn time_of(node: Node<'_, '_>, name: &'static str) -> Result<i64, TslError> {
    let text = required(node, name)?;
    parse_xs_datetime(&text).ok_or_else(|| TslError(format!("{name} {text:?} is not a time")))
}

/// DER of the `X509Certificate` elements under the `ServiceDigitalIdentity`
/// children of `node`.
fn identity_certificates(node: Node<'_, '_>) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for identity in node
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "ServiceDigitalIdentity")
    {
        for digital_id in children(identity, "DigitalId") {
            if let Some(text) = child(digital_id, "X509Certificate").and_then(|n| n.text()) {
                let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
                if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(compact) {
                    out.push(der);
                }
            }
        }
    }
    out
}

fn service_state(node: Node<'_, '_>) -> Result<ServiceState, TslError> {
    Ok(ServiceState {
        type_uri: required(node, "ServiceTypeIdentifier")?,
        status_uri: required(node, "ServiceStatus")?,
        since_unix: time_of(node, "StatusStartingTime")?,
    })
}

fn parse_pointer(node: Node<'_, '_>) -> Option<Pointer> {
    let location = text_of(node, "TSLLocation")?;
    let mut territory = String::new();
    let mut tsl_type = String::new();
    let mut mime = String::new();
    for info in node
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "OtherInformation")
    {
        if let Some(value) = text_of(info, "SchemeTerritory") {
            territory = value;
        }
        if let Some(value) = text_of(info, "TSLType") {
            tsl_type = value;
        }
        if let Some(value) = text_of(info, "MimeType") {
            mime = value;
        }
    }
    Some(Pointer {
        xml: mime == MIME_XML || (mime.is_empty() && location.ends_with(".xml")),
        location,
        territory,
        tsl_type,
        certificates: child(node, "ServiceDigitalIdentities")
            .map(identity_certificates)
            .unwrap_or_default(),
    })
}

impl TrustList {
    /// Read a parsed document as a trusted list. Says nothing about its
    /// signature: see [`crate::xmldsig::verify_enveloped`].
    pub fn from_document(doc: &Document<'_>) -> Result<Self, TslError> {
        let root = doc.root_element();
        if root.tag_name().name() != "TrustServiceStatusList"
            || root.tag_name().namespace() != Some(NS_TSL)
        {
            return Err(TslError("not a TrustServiceStatusList".to_string()));
        }
        let info = child(root, "SchemeInformation")
            .ok_or_else(|| TslError("no SchemeInformation".to_string()))?;
        let sequence = required(info, "TSLSequenceNumber")?;
        let next_update = child(info, "NextUpdate")
            .and_then(|n| text_of(n, "dateTime"))
            .and_then(|t| parse_xs_datetime(&t));
        let scheme = SchemeInfo {
            tsl_type: required(info, "TSLType")?,
            sequence_number: sequence
                .parse()
                .map_err(|_| TslError(format!("TSLSequenceNumber {sequence:?}")))?,
            territory: required(info, "SchemeTerritory")?,
            operator: international_name(info, "SchemeOperatorName"),
            issued_unix: time_of(info, "ListIssueDateTime")?,
            next_update_unix: next_update,
        };

        let pointers = child(info, "PointersToOtherTSL")
            .map(|holder| {
                children(holder, "OtherTSLPointer")
                    .filter_map(parse_pointer)
                    .collect()
            })
            .unwrap_or_default();

        let mut services = Vec::new();
        let mut unreadable_identities = 0;
        let providers = child(root, "TrustServiceProviderList");
        for provider in providers
            .into_iter()
            .flat_map(|l| children(l, "TrustServiceProvider"))
        {
            let provider_name = child(provider, "TSPInformation")
                .map(|i| international_name(i, "TSPName"))
                .unwrap_or_default();
            let Some(list) = child(provider, "TSPServices") else {
                continue;
            };
            for service in children(list, "TSPService") {
                let Some(information) = child(service, "ServiceInformation") else {
                    continue;
                };
                let current = service_state(information)?;
                let mut history = Vec::new();
                if let Some(holder) = child(service, "ServiceHistory") {
                    for instance in children(holder, "ServiceHistoryInstance") {
                        history.push(service_state(instance)?);
                    }
                }
                history.sort_by_key(|state| std::cmp::Reverse(state.since_unix));
                let mut identities = Vec::new();
                for der in child(information, "ServiceDigitalIdentity")
                    .map(|_| identity_certificates(information))
                    .unwrap_or_default()
                {
                    match Certificate::parse(&der) {
                        Ok(cert) => identities.push(Identity {
                            subject: cert.subject.clone(),
                            spki: cert.spki.clone(),
                            der,
                        }),
                        Err(_) => unreadable_identities += 1,
                    }
                }
                services.push(Service {
                    provider: provider_name.clone(),
                    name: international_name(information, "ServiceName"),
                    current,
                    history,
                    identities,
                });
            }
        }
        Ok(Self {
            scheme,
            pointers,
            services,
            unreadable_identities,
        })
    }

    pub fn is_list_of_lists(&self) -> bool {
        self.scheme.tsl_type == TSL_TYPE_LOTL
    }

    /// The certificates this list of the lists announces for its own next
    /// signature (its pointer to itself).
    pub fn announced_own_signers(&self) -> Vec<Vec<u8>> {
        self.pointers
            .iter()
            .filter(|p| p.tsl_type == TSL_TYPE_LOTL && p.xml)
            .flat_map(|p| p.certificates.iter().cloned())
            .collect()
    }

    /// The pointer to the XML list of a member state.
    pub fn pointer_to(&self, territory: &str) -> Option<&Pointer> {
        self.pointers.iter().find(|p| {
            p.xml && p.tsl_type == TSL_TYPE_GENERIC && p.territory.eq_ignore_ascii_case(territory)
        })
    }

    /// Territories this list points to with an XML list.
    pub fn territories(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .pointers
            .iter()
            .filter(|p| p.xml && p.tsl_type == TSL_TYPE_GENERIC)
            .map(|p| p.territory.to_ascii_uppercase())
            .collect();
        out.sort();
        out.dedup();
        out
    }
}
