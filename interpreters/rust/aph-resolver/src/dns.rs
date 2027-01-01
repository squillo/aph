//! The §8.4.5 DNS TXT adapter, over `hickory-resolver`.
//!
//! This module contributes I/O and nothing else. It does not know what an
//! APH tag-list looks like, which record wins a rotation, or what a validity
//! window is — all of that is `aph_core::discovery::dns_txt`, reached through
//! the composer. What lives here is the DNS query and ONE decision the parsing
//! half cannot make on its own: whether a failed query means *nothing is
//! published* or *the lookup broke*.
//!
//! That decision is load-bearing. Spec §8.4.6 advances to the next mechanism
//! on ABSENCE and refuses outright on FAILURE, so an adapter that reports
//! absence as failure takes every `did:web` notary offline the moment it stops
//! publishing TXT, and one that reports failure as absence hands an attacker
//! the downgrade §8.4.6 exists to forbid: block the DNS answer, and the
//! verifier volunteers to trust whatever the web origin serves. The port says
//! which is which in its return type — `aph_core::discovery::DiscoveryOutcome`
//! — so this module's job is only to decide which DNS answers land where.

/// Which side of the absence/failure line a resolver error falls on.
///
/// Named rather than a `bool` because the two outcomes are not degrees of
/// the same thing: one continues the §8.4.6 sequence and the other stops it.
///
/// Deliberately NOT `aph_core::discovery::DiscoveryOutcome`, which is the
/// protocol's word for the same line. This classifies an ERROR, so it can
/// never be `Found`; reusing the port's type here would give a pure two-
/// valued classifier a third variant it cannot produce, and would force it
/// to construct an `AphError` it has no business owning.
/// [`negative_answer`] is the one place the two vocabularies meet.
#[derive(std::fmt::Debug, std::clone::Clone, std::marker::Copy, std::cmp::PartialEq, std::cmp::Eq)]
pub(crate) enum LookupOutcome {
  /// Nothing is published at this name. The composer may advance.
  Absence,
  /// The lookup could not be completed. `APH_E008`; the composer must stop.
  Failure,
}

/// A [`aph_core::discovery::ports::TxtRecordLookup`] backed by a system-
/// configured hickory resolver.
///
/// `Send + Sync` follows from the resolver's own bounds, so one instance can
/// be shared across concurrent verifications without wrapping.
pub struct HickoryTxtLookup {
  resolver: hickory_resolver::TokioResolver,
}

impl HickoryTxtLookup {
  /// Builds a lookup from the host's own resolver configuration —
  /// `/etc/resolv.conf` on Unix, the registry on Windows.
  ///
  /// # Errors
  ///
  /// `APH_E008` if the system configuration cannot be read. The failure is
  /// reported in the same opaque form as a failed query on purpose: a caller
  /// that could distinguish "this verifier is misconfigured" from "that
  /// notary is unreachable" by reading an error string would be reporting
  /// its own posture to whoever chose the DID.
  pub fn from_system_conf() -> std::result::Result<Self, aph_core::errors::AphError> {
    match hickory_resolver::TokioResolver::builder_tokio().and_then(|builder| builder.build()) {
      std::result::Result::Ok(resolver) => std::result::Result::Ok(Self { resolver }),
      std::result::Result::Err(_) => {
        std::result::Result::Err(aph_core::errors::AphError::NotaryServiceUnreachable)
      }
    }
  }

  /// Builds a lookup over a resolver the caller configured.
  ///
  /// The injection point for an adopter who already runs a resolver — a
  /// pinned recursive server, DNS-over-TLS, a shorter timeout — without
  /// having to reimplement the absence/failure split, which is the only part
  /// of this adapter that is protocol knowledge rather than plumbing.
  pub fn with_resolver(resolver: hickory_resolver::TokioResolver) -> Self {
    Self { resolver }
  }
}

impl aph_core::discovery::ports::TxtRecordLookup for HickoryTxtLookup {
  /// Returns EVERY TXT string at `name`, unparsed and unfiltered.
  ///
  /// No pre-filtering, per the port contract: a domain legitimately holds
  /// unrelated TXT records at one name and a rotating notary holds several
  /// APH records side by side, so an adapter that dropped what it judged
  /// malformed would turn one typo in DNS into a total verification outage.
  ///
  /// `name` arrives already derived by `DidUrl::dns_txt_name`; this adapter
  /// does not re-derive it. It looks the name up fully qualified, as §8.4.5 writes
  /// it.
  fn lookup_txt<'a>(
    &'a self,
    name: &'a str,
  ) -> aph_core::discovery::ports::DiscoveryFuture<
    'a,
    aph_core::discovery::DiscoveryOutcome<std::vec::Vec<String>>,
  > {
    std::boxed::Box::pin(async move {
      // §8.4.5 writes this name with its final dot, so it is looked up fully
      // qualified, exactly as given. A name that does not parse was never looked
      // up, so it is a failure and not absence.
      let mut name = match hickory_resolver::proto::rr::Name::from_utf8(name) {
        std::result::Result::Ok(name) => name,
        std::result::Result::Err(_) => {
          return std::result::Result::Err(aph_core::errors::AphError::NotaryServiceUnreachable);
        }
      };
      name.set_fqdn(true);
      match self.resolver.txt_lookup(name).await {
        std::result::Result::Ok(lookup) => {
          let mut records: std::vec::Vec<String> = std::vec::Vec::new();
          // `answers` is the whole answer section, so an alias on the way to
          // the records (a CNAME) sits in it too. Only TXT data is read; that
          // is choosing the record type asked for, not judging the records.
          for record in lookup.answers() {
            if let hickory_resolver::proto::rr::RData::TXT(txt) = &record.data {
              records.push(join_character_strings(txt.txt_data.iter().map(|part| &part[..])));
            }
          }
          // hickory reports the ordinary no-records answer as a
          // `NoRecordsFound` ERROR, classified on the arm below. This guard
          // is for the other shape — a lookup that succeeded and yielded
          // nothing — so that the port can never answer `Found` with nothing
          // found. Downstream it makes no difference (an empty record set
          // selects to absence anyway); it makes the port's own answer
          // honest, which is the whole point of the type.
          if records.is_empty() {
            return std::result::Result::Ok(aph_core::discovery::DiscoveryOutcome::Absent);
          }
          std::result::Result::Ok(aph_core::discovery::DiscoveryOutcome::Found(records))
        }
        std::result::Result::Err(error) => negative_answer(classify_resolve_error(&error)),
      }
    })
  }
}

/// The classifier's verdict expressed as the port's own answer.
///
/// The one place this crate's absence/failure vocabulary meets the protocol's
/// (see [`LookupOutcome`]), split out as a pure function so the translation
/// is testable with no network — which matters, because getting it backwards
/// in either direction is a live outage or a silent downgrade, and neither is
/// visible in a unit test of the classifier alone.
fn negative_answer(
  outcome: LookupOutcome,
) -> std::result::Result<
  aph_core::discovery::DiscoveryOutcome<std::vec::Vec<String>>,
  aph_core::errors::AphError,
> {
  match outcome {
    LookupOutcome::Absence => {
      std::result::Result::Ok(aph_core::discovery::DiscoveryOutcome::Absent)
    }
    LookupOutcome::Failure => {
      std::result::Result::Err(aph_core::errors::AphError::NotaryServiceUnreachable)
    }
  }
}

/// Reassembles one TXT record's character-strings into the single value the
/// publisher wrote.
///
/// A TXT record's RDATA is a sequence of length-prefixed strings, each at
/// most 255 bytes, and a record longer than that arrives split. Concatenating
/// them is the same reassembly DKIM (RFC 6376 §3.6.2.2) and SPF perform, and
/// it is NOT the filtering the port forbids: nothing is dropped, and the
/// record count out equals the record count in. Handing the fragments back
/// separately would be the defect — two unparseable halves instead of one
/// valid tag-list.
///
/// Non-UTF-8 bytes are replaced rather than causing the record to be skipped.
/// Skipping would be filtering, and a garbled record must be allowed to fail
/// `select_key` on its own without denying a valid record beside it.
fn join_character_strings<'a>(parts: impl std::iter::Iterator<Item = &'a [u8]>) -> String {
  let mut joined: std::vec::Vec<u8> = std::vec::Vec::new();
  for part in parts {
    joined.extend_from_slice(part);
  }
  String::from_utf8_lossy(&joined).into_owned()
}

/// The absence/failure split, as a pure function of a resolver error.
///
/// Pure so it is testable with no network — which is the point, because this
/// is the rule a live run proved and a live run is exactly what a test suite
/// must not need. hickory 0.26 keeps the two sides apart: a server that
/// answered "there is nothing here" arrives as `NoRecordsFound`, with the DNS
/// response code beside it, and a server that answered with an error arrives
/// as `ResponseCode`. The code inside `NoRecordsFound` is still read rather
/// than trusted by its wrapper, because a code hickory does not recognize can
/// arrive there too.
///
/// The `_` arm is required — `NetError` and `DnsError` are both
/// `#[non_exhaustive]` — and it fails CLOSED: an error this build has never
/// heard of is a failure, not an absence, so a hickory upgrade cannot quietly
/// widen what advances the §8.4.6 sequence. SERVFAIL, REFUSED, a timeout and
/// an unreachable server all land there.
pub(crate) fn classify_resolve_error(error: &hickory_resolver::net::NetError) -> LookupOutcome {
  match error {
    hickory_resolver::net::NetError::Dns(hickory_resolver::net::DnsError::NoRecordsFound(
      no_records,
    )) => classify_response_code(no_records.response_code),
    _ => LookupOutcome::Failure,
  }
}

/// The DNS response-code half of the split.
///
/// Separated from [`classify_resolve_error`] so the rule can be stated —
/// and tested — over the value that actually decides it, independent of how
/// any resolver release chooses to wrap it.
pub(crate) fn classify_response_code(
  response_code: hickory_resolver::proto::op::ResponseCode,
) -> LookupOutcome {
  match response_code {
    // The name does not exist. Live-proven absence: on 2026-08-14 real DNS
    // answered NXDOMAIN for a notary's `_aph._notary` name and the §8.4.6
    // composer correctly advanced to did:web, which then resolved.
    hickory_resolver::proto::op::ResponseCode::NXDomain => LookupOutcome::Absence,
    // The name exists but holds no TXT records — absence just as much as
    // NXDOMAIN, and the more common shape for a domain that publishes A
    // records and nothing else at that label.
    hickory_resolver::proto::op::ResponseCode::NoError => LookupOutcome::Absence,
    // SERVFAIL, REFUSED and the rest: the resolver did not answer the
    // question. Treating these as absence would let anyone who can break or
    // merely block DNS choose which anchor the verifier trusts.
    _ => LookupOutcome::Failure,
  }
}

#[cfg(test)]
mod tests {
  /// Builds the negative answer hickory reports for a given response code.
  ///
  /// `NoRecords` is `#[non_exhaustive]`, which forbids a struct literal
  /// outside the crate, so the real error shape is built through hickory's
  /// own constructor rather than approximated.
  fn no_records_found(
    response_code: hickory_resolver::proto::op::ResponseCode,
  ) -> hickory_resolver::net::NetError {
    std::convert::Into::into(hickory_resolver::net::NoRecords::new(
      hickory_resolver::proto::op::Query::new(),
      response_code,
    ))
  }

  /// Builds the error hickory reports when a server answers with an error
  /// code instead of an answer.
  fn error_response(
    response_code: hickory_resolver::proto::op::ResponseCode,
  ) -> hickory_resolver::net::NetError {
    std::convert::Into::into(hickory_resolver::net::DnsError::ResponseCode(response_code))
  }

  #[test]
  fn nxdomain_and_empty_noerror_are_absence() {
    // THE contract this adapter exists to get right, and the one the shipped
    // port doc got wrong until 2026-08-14: a notary that publishes only a
    // DID Document has no `_aph._notary` name at all, so NXDOMAIN is the
    // NORMAL answer on the §8.4.6 path — proven live, where the composer saw
    // NXDOMAIN, advanced, and resolved the key over did:web. Report either of
    // these as APH_E008 and every did:web-only notary becomes unverifiable.
    std::assert_eq!(
      super::classify_response_code(hickory_resolver::proto::op::ResponseCode::NXDomain),
      super::LookupOutcome::Absence
    );
    std::assert_eq!(
      super::classify_response_code(hickory_resolver::proto::op::ResponseCode::NoError),
      super::LookupOutcome::Absence
    );
  }

  #[test]
  fn servfail_and_refused_are_failure() {
    // The other half, and the security-critical one. SERVFAIL and REFUSED
    // mean the question was never answered — including when an on-path
    // attacker made sure of it. Classifying them as absence would advance
    // the §8.4.6 sequence past the anchor the notary actually publishes to,
    // which is precisely the downgrade that section forbids.
    std::assert_eq!(
      super::classify_response_code(hickory_resolver::proto::op::ResponseCode::ServFail),
      super::LookupOutcome::Failure
    );
    std::assert_eq!(
      super::classify_response_code(hickory_resolver::proto::op::ResponseCode::Refused),
      super::LookupOutcome::Failure
    );
    // A response code with no bearing on APH still stops the sequence:
    // fail-closed is the default, and only the two absence codes escape it.
    std::assert_eq!(
      super::classify_response_code(hickory_resolver::proto::op::ResponseCode::NotImp),
      super::LookupOutcome::Failure
    );
  }

  #[test]
  fn the_split_survives_the_real_resolver_error_shape() {
    // classify_response_code is the rule; classify_resolve_error is what the
    // adapter actually calls. Testing only the former would leave the
    // unwrapping untested, and an unwrapping that matched the wrong kind
    // would send every NXDOMAIN down the failure arm while every unit test
    // above still passed.
    std::assert_eq!(
      super::classify_resolve_error(&no_records_found(
        hickory_resolver::proto::op::ResponseCode::NXDomain
      )),
      super::LookupOutcome::Absence
    );
    std::assert_eq!(
      super::classify_resolve_error(&no_records_found(
        hickory_resolver::proto::op::ResponseCode::ServFail
      )),
      super::LookupOutcome::Failure
    );
  }

  #[test]
  fn a_server_error_response_is_failure_in_the_shape_hickory_gives_it() {
    // hickory 0.26 stopped reporting SERVFAIL and REFUSED as a kind of
    // `NoRecordsFound`; they arrive as `ResponseCode`. That is the shape an
    // attacker who breaks the lookup produces, so it is pinned here: if it
    // ever read as absence, the §8.4.6 sequence would advance past the
    // anchor the notary publishes.
    for response_code in [
      hickory_resolver::proto::op::ResponseCode::ServFail,
      hickory_resolver::proto::op::ResponseCode::Refused,
      hickory_resolver::proto::op::ResponseCode::NotImp,
      hickory_resolver::proto::op::ResponseCode::FormErr,
    ] {
      std::assert_eq!(
        super::classify_resolve_error(&error_response(response_code)),
        super::LookupOutcome::Failure,
        "{response_code} read as absence"
      );
    }
  }

  #[test]
  fn an_unrecognized_response_code_is_failure() {
    // hickory wraps a code it does not know, when no answer came with it, in
    // the same `NoRecordsFound` it uses for NXDOMAIN. The wrapper alone would
    // say absence, which is why the code inside it is read.
    std::assert_eq!(
      super::classify_resolve_error(&no_records_found(
        hickory_resolver::proto::op::ResponseCode::Unknown(3841)
      )),
      super::LookupOutcome::Failure
    );
  }

  #[test]
  fn a_timeout_is_never_absence() {
    // A timeout carries no response code at all, so it reaches the `_` arm.
    // That arm must fail closed: a verifier whose resolver is being starved
    // of answers is not a verifier that has learned a notary publishes
    // nothing, and the difference decides whether an attacker can pick the
    // trust anchor by dropping packets.
    std::assert_eq!(
      super::classify_resolve_error(&std::convert::Into::into(
        hickory_resolver::net::NetError::Timeout
      )),
      super::LookupOutcome::Failure
    );
    std::assert_eq!(
      super::classify_resolve_error(&std::convert::Into::into(
        hickory_resolver::net::NetError::NoConnections
      )),
      super::LookupOutcome::Failure
    );
  }

  #[test]
  fn the_verdict_becomes_a_typed_absent_answer_or_an_opaque_refusal() {
    // The classifier tests above pin which DNS answers are absence; this pins
    // what the PORT then says, which is the half a caller acts on. Both
    // directions are load-bearing and neither is observable from the
    // classifier alone: `Absent` is what lets the §8.4.6 sequence advance to
    // did:web, and `Err(APH_E008)` is what stops it. Swap the two arms and
    // every classifier test still passes while every did:web-only notary
    // becomes unverifiable — or, the other way, whoever can block DNS picks
    // the trust anchor.
    std::assert_eq!(
      super::negative_answer(super::LookupOutcome::Absence).unwrap(),
      aph_core::discovery::DiscoveryOutcome::Absent
    );
    std::assert_eq!(
      super::negative_answer(super::LookupOutcome::Failure).unwrap_err(),
      aph_core::errors::AphError::NotaryServiceUnreachable
    );
  }

  #[test]
  fn a_split_record_is_reassembled_not_returned_in_pieces() {
    // A TXT record longer than 255 bytes arrives as several character-
    // strings, and an APH tag-list with a P-256 key plus a `did` tag can
    // cross that line. Handing the halves back separately would give
    // `select_key` two unparseable fragments where the publisher wrote one
    // valid record — a filtering defect wearing the costume of fidelity.
    std::assert_eq!(
      super::join_character_strings(
        [&b"v=APHv1; alg=ed25519; "[..], &b"k=2Vc3Hpcg1XOoxCBT"[..]].into_iter()
      ),
      "v=APHv1; alg=ed25519; k=2Vc3Hpcg1XOoxCBT"
    );
  }

  #[test]
  fn a_non_utf8_record_survives_as_a_lossy_string() {
    // Dropping an undecodable record would be exactly the pre-filtering the
    // port forbids: one neighbour publishing binary junk at
    // `_aph._notary.<domain>` must not be able to deny the valid APH record
    // beside it. The garbled value reaches `select_key`, fails to parse
    // there, and is skipped by the selection rules that were written for it.
    let lossy = super::join_character_strings([&b"\xff\xfe"[..]].into_iter());
    std::assert!(!lossy.is_empty(), "a record was dropped rather than kept");
  }

  /// The §8.4.5 name as `DidUrl::dns_txt_name` hands it over: no final dot.
  const NAME: &str = "_aph._notary.notary.example.com";

  /// The same name fully qualified, as §8.4.5 writes it.
  const QUALIFIED: &str = "_aph._notary.notary.example.com.";

  /// The same name with the fixture resolver's domain suffix added.
  const SUFFIXED: &str = "_aph._notary.notary.example.com.suffix.test.";

  /// The record the fixture server holds at [`SUFFIXED`].
  const OTHER_RECORD: &str = "v=APHv1; alg=ed25519; k=other";

  /// The names a fixture server was asked for, in order.
  type Asked = std::sync::Arc<std::sync::Mutex<std::vec::Vec<String>>>;

  /// Starts a DNS server on loopback and returns a resolver pointed at it, with a
  /// domain suffix configured the way many networks configure one.
  ///
  /// The server answers [`QUALIFIED`] with `real` (`None` means it never answers)
  /// and [`SUFFIXED`] with [`OTHER_RECORD`]. No test here sends a query off this
  /// machine.
  async fn resolver_with_a_domain_suffix(
    real: std::option::Option<hickory_resolver::proto::op::ResponseCode>,
  ) -> (hickory_resolver::TokioResolver, Asked) {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut udp = hickory_resolver::config::ConnectionConfig::udp();
    udp.port = socket.local_addr().unwrap().port();
    let asked: Asked = std::default::Default::default();
    let seen = std::sync::Arc::clone(&asked);
    tokio::spawn(async move {
      let mut buffer = [0u8; 1500];
      loop {
        let (length, peer) = socket.recv_from(&mut buffer).await.unwrap();
        let query = hickory_resolver::proto::op::Message::from_vec(&buffer[..length]).unwrap();
        let question = query.queries[0].clone();
        seen.lock().unwrap().push(question.name().to_string());
        let mut answer = hickory_resolver::proto::op::Message::response(
          query.metadata.id,
          hickory_resolver::proto::op::OpCode::Query,
        );
        answer.add_query(question.clone());
        if question.name().to_string() == SUFFIXED {
          let text = hickory_resolver::proto::rr::rdata::TXT::try_new(
            [OTHER_RECORD.as_bytes().to_vec()].into_iter(),
          )
          .unwrap();
          answer.add_answer(hickory_resolver::proto::rr::Record::from_rdata(
            question.name().clone(),
            60,
            hickory_resolver::proto::rr::RData::TXT(text),
          ));
        } else if let std::option::Option::Some(code) = real {
          answer.metadata.response_code = code;
        } else {
          continue;
        }
        socket.send_to(&answer.to_vec().unwrap(), peer).await.unwrap();
      }
    });
    let config = hickory_resolver::config::ResolverConfig::from_parts(
      std::option::Option::None,
      std::vec![hickory_resolver::proto::rr::Name::from_utf8("suffix.test.").unwrap()],
      std::vec![hickory_resolver::config::NameServerConfig::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        false,
        std::vec![udp],
      )],
    );
    let mut builder = hickory_resolver::TokioResolver::builder_with_config(
      config,
      std::default::Default::default(),
    );
    builder.options_mut().attempts = 1;
    // Only the server that never answers has to be waited out. The others get
    // a long limit, so a slow machine cannot turn their answer into a timeout.
    builder.options_mut().timeout =
      std::time::Duration::from_millis(if real.is_none() { 100 } else { 5_000 });
    (builder.build().unwrap(), asked)
  }

  /// Runs the adapter over `resolver`, the way an adopter's own resolver
  /// reaches it.
  async fn look_up(
    resolver: hickory_resolver::TokioResolver,
    name: &str,
  ) -> std::result::Result<
    aph_core::discovery::DiscoveryOutcome<std::vec::Vec<String>>,
    aph_core::errors::AphError,
  > {
    let lookup = super::HickoryTxtLookup::with_resolver(resolver);
    aph_core::discovery::ports::TxtRecordLookup::lookup_txt(&lookup, name).await
  }

  #[tokio::test]
  async fn the_notary_name_is_looked_up_fully_qualified() {
    // The server sees one name, the one §8.4.5 writes, and no other. A server
    // that answers with an error, or not at all, is a failure (§8.4.6).
    for real in [
      std::option::Option::Some(hickory_resolver::proto::op::ResponseCode::ServFail),
      std::option::Option::Some(hickory_resolver::proto::op::ResponseCode::Refused),
      std::option::Option::None,
    ] {
      let (resolver, asked) = resolver_with_a_domain_suffix(real).await;
      std::assert_eq!(
        look_up(resolver, NAME).await.unwrap_err(),
        aph_core::errors::AphError::NotaryServiceUnreachable,
        "{real:?} was not reported as a failure"
      );
      let asked = asked.lock().unwrap();
      std::assert!(!asked.is_empty(), "{real:?}: the server was never asked");
      std::assert!(asked.iter().all(|name| name == QUALIFIED), "{real:?}: asked {asked:?}");
    }
  }

  #[tokio::test]
  async fn only_a_record_at_the_notary_name_is_returned() {
    // The record set at the notary's own name is the whole answer. A record the
    // server holds at any other name is not part of it.
    for real in [
      hickory_resolver::proto::op::ResponseCode::NXDomain,
      hickory_resolver::proto::op::ResponseCode::ServFail,
    ] {
      let (resolver, asked) = resolver_with_a_domain_suffix(std::option::Option::Some(real)).await;
      let answer = look_up(resolver, NAME).await;
      std::assert!(
        !std::matches!(
          answer,
          std::result::Result::Ok(aph_core::discovery::DiscoveryOutcome::Found(_))
        ),
        "{real}: returned {answer:?}"
      );
      let asked = asked.lock().unwrap();
      std::assert!(!asked.iter().any(|name| name == SUFFIXED), "{real}: asked {asked:?}");
    }
  }

  #[tokio::test]
  async fn a_notary_name_that_does_not_exist_is_absence() {
    // A notary that publishes only a DID Document has no TXT name at all, and
    // §8.4.6 moves on to did:web for it, whatever suffix the resolver has.
    let (resolver, _) = resolver_with_a_domain_suffix(std::option::Option::Some(
      hickory_resolver::proto::op::ResponseCode::NXDomain,
    ))
    .await;
    std::assert_eq!(
      look_up(resolver, NAME).await.unwrap(),
      aph_core::discovery::DiscoveryOutcome::Absent
    );
  }

  #[tokio::test]
  async fn the_fixture_tells_a_qualified_name_from_an_unqualified_one() {
    // The control for the three tests above. The same resolver, given the same
    // text without the adapter, asks for a second name, so this fixture does
    // show the difference between the two lookups.
    let (resolver, asked) = resolver_with_a_domain_suffix(std::option::Option::Some(
      hickory_resolver::proto::op::ResponseCode::ServFail,
    ))
    .await;
    let answer = resolver.txt_lookup(NAME).await.unwrap();
    std::assert!(std::matches!(
      &answer.answers()[0].data,
      hickory_resolver::proto::rr::RData::TXT(text) if &text.txt_data[0][..] == OTHER_RECORD.as_bytes()
    ));
    std::assert!(asked.lock().unwrap().iter().any(|name| name == SUFFIXED));
  }

  #[tokio::test]
  async fn a_name_that_does_not_parse_is_a_failure_and_asks_nothing() {
    // A DNS label holds at most 63 bytes. Nothing was looked up, so nothing is
    // known about what the notary publishes, and that is not absence.
    let (resolver, asked) = resolver_with_a_domain_suffix(std::option::Option::Some(
      hickory_resolver::proto::op::ResponseCode::NXDomain,
    ))
    .await;
    let name = std::format!("_aph._notary.{}.example.com", "a".repeat(64));
    std::assert_eq!(
      look_up(resolver, &name).await.unwrap_err(),
      aph_core::errors::AphError::NotaryServiceUnreachable
    );
    std::assert!(asked.lock().unwrap().is_empty());
  }
}
