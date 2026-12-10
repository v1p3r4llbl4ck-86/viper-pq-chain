#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Generate the fixtures of the viper-trustlist tests.

A toy list of the lists, the toy trusted list of the territory "XX", the
certificates of a few toy trust services and signers, OCSP answers, a CRL and
CMS-signed documents. Nothing here is a real trust service.

    python3 generate.py            # rewrites every file beside this script
    python3 generate.py pss        # only the RSASSA-PSS certificates

Needs: the `cryptography` package (41 or later), `xmllint` (libxml2) and
`openssl`. The canonical forms that get signed are computed by `xmllint
--exc-c14n`, so that the Rust canonicaliser under test is checked against an
independent implementation. Private keys are not kept: a new run makes new
keys and every fixture changes with them.
"""
import base64
import datetime as dt
import hashlib
import os
import subprocess
import sys
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509 import ocsp
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

HERE = os.path.dirname(os.path.abspath(__file__))
UTC = dt.timezone.utc
NOT_BEFORE = dt.datetime(2024, 1, 1, tzinfo=UTC)
NOT_AFTER = dt.datetime(2044, 1, 1, tzinfo=UTC)
# The moment the OCSP answers and the CRL are dated, and until when they say
# they hold: far away, so that the tests do not expire with them.
ANSWERED = dt.datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC)
HOLDS_UNTIL = dt.datetime(2040, 1, 1, tzinfo=UTC)

NS_TSL = "http://uri.etsi.org/02231/v2#"
NS_DS = "http://www.w3.org/2000/09/xmldsig#"
NS_XADES = "http://uri.etsi.org/01903/v1.3.2#"
NS_ADD = "http://uri.etsi.org/02231/v2/additionaltypes#"
EXC = "http://www.w3.org/2001/10/xml-exc-c14n#"
ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
LOTL_TYPE = "http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUlistofthelists"
GENERIC_TYPE = "http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUgeneric"
STATUS = "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/"
SVC = "http://uri.etsi.org/TrstSvc/Svctype/"


def write(name, data):
    with open(os.path.join(HERE, name), "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode())


def name(cn, country="XX"):
    return x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, country),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Viper test fixtures"),
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
    ])


def make_cert(cn, key, issuer_cn=None, issuer_key=None, ca=False, qualified=False,
              ocsp_url=None, crl_url=None, ocsp_signer=False, serial=None,
              not_before=NOT_BEFORE, not_after=NOT_AFTER):
    issuer_cn = issuer_cn or cn
    issuer_key = issuer_key or key
    b = (x509.CertificateBuilder()
         .subject_name(name(cn))
         .issuer_name(name(issuer_cn))
         .public_key(key.public_key())
         .serial_number(serial or x509.random_serial_number())
         .not_valid_before(not_before)
         .not_valid_after(not_after)
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if qualified:
        # qcStatements ::= SEQUENCE OF QCStatement { statementId 0.4.0.1862.1.1 }
        b = b.add_extension(x509.UnrecognizedExtension(
            x509.ObjectIdentifier("1.3.6.1.5.5.7.1.3"),
            bytes.fromhex("300a3008060604008e460101")), critical=False)
    if ocsp_url:
        b = b.add_extension(x509.AuthorityInformationAccess([x509.AccessDescription(
            x509.oid.AuthorityInformationAccessOID.OCSP,
            x509.UniformResourceIdentifier(ocsp_url))]), critical=False)
    if crl_url:
        b = b.add_extension(x509.CRLDistributionPoints([x509.DistributionPoint(
            full_name=[x509.UniformResourceIdentifier(crl_url)], relative_name=None,
            reasons=None, crl_issuer=None)]), critical=False)
    if ocsp_signer:
        b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.OCSP_SIGNING]),
                            critical=False)
    return b.sign(issuer_key, hashes.SHA256())


def der(cert):
    return cert.public_bytes(serialization.Encoding.DER)


def b64(data):
    return base64.b64encode(data).decode()


def exc_c14n(xml_text):
    with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False) as f:
        f.write(xml_text)
        path = f.name
    try:
        return subprocess.run(["xmllint", "--exc-c14n", path], check=True,
                              capture_output=True).stdout
    finally:
        os.unlink(path)


def sign_xml(body, key, cert, digest="sha256", root_prefix=""):
    """`body` is the whole list with the marker @SIGNATURE@ where the
    signature goes (a child of the document element). Returns the signed
    text."""
    h = {"sha256": hashes.SHA256(), "sha512": hashes.SHA512()}[digest]
    digest_uri = {"sha256": "http://www.w3.org/2001/04/xmlenc#sha256",
                  "sha512": "http://www.w3.org/2001/04/xmlenc#sha512"}[digest]
    if isinstance(key, rsa.RSAPrivateKey):
        method = f"http://www.w3.org/2001/04/xmldsig-more#rsa-{digest}"
    else:
        method = f"http://www.w3.org/2001/04/xmldsig-more#ecdsa-{digest}"

    def dg(data):
        return b64(hashlib.new(digest, data).digest())

    # 1. The document without its signature (enveloped-signature transform).
    doc_digest = dg(exc_c14n(body.replace("@SIGNATURE@", "")))
    # 2. The signed properties, as a subtree. Two prefixes for one namespace,
    #    as the real lists have.
    props_inner = (
        '<xades:SignedProperties Id="xades-id-1"><xades:SignedSignatureProperties>'
        '<xades:SigningTime>2026-12-01T10:00:00Z</xades:SigningTime>'
        '<xades:SigningCertificate><xades:Cert><xades:CertDigest>'
        f'<ds:DigestMethod Algorithm="{digest_uri}"></ds:DigestMethod>'
        f'<ds:DigestValue>{dg(der(cert))}</ds:DigestValue>'
        '</xades:CertDigest></xades:Cert></xades:SigningCertificate>'
        '</xades:SignedSignatureProperties></xades:SignedProperties>')
    props_alone = props_inner.replace(
        "<xades:SignedProperties ",
        f'<xades:SignedProperties xmlns:xades="{NS_XADES}" xmlns:ds="{NS_DS}" ', 1)
    props_digest = dg(exc_c14n(props_alone))
    signed_info = (
        '<ds:SignedInfo>'
        f'<ds:CanonicalizationMethod Algorithm="{EXC}"/>'
        f'<ds:SignatureMethod Algorithm="{method}"/>'
        '<ds:Reference Id="ref-doc" URI=""><ds:Transforms>'
        f'<ds:Transform Algorithm="{ENVELOPED}"/><ds:Transform Algorithm="{EXC}"/>'
        f'</ds:Transforms><ds:DigestMethod Algorithm="{digest_uri}"/>'
        f'<ds:DigestValue>{doc_digest}</ds:DigestValue></ds:Reference>'
        '<ds:Reference Type="http://uri.etsi.org/01903#SignedProperties" URI="#xades-id-1">'
        f'<ds:Transforms><ds:Transform Algorithm="{EXC}"/></ds:Transforms>'
        f'<ds:DigestMethod Algorithm="{digest_uri}"/>'
        f'<ds:DigestValue>{props_digest}</ds:DigestValue></ds:Reference>'
        '</ds:SignedInfo>')
    to_sign = exc_c14n(signed_info.replace("<ds:SignedInfo>",
                                           f'<ds:SignedInfo xmlns:ds="{NS_DS}">', 1))
    if isinstance(key, rsa.RSAPrivateKey):
        value = key.sign(to_sign, padding.PKCS1v15(), h)
    else:
        r, s = decode_dss_signature(key.sign(to_sign, ec.ECDSA(h)))
        size = (key.curve.key_size + 7) // 8
        value = r.to_bytes(size, "big") + s.to_bytes(size, "big")
    signature = (
        f'<ds:Signature xmlns:ds="{NS_DS}" Id="sig-1">{signed_info}'
        f'<ds:SignatureValue>\n{b64(value)}\n</ds:SignatureValue>'
        f'<ds:KeyInfo><ds:X509Data><ds:X509Certificate>{b64(der(cert))}'
        '</ds:X509Certificate></ds:X509Data></ds:KeyInfo>'
        f'<ds:Object><xades:QualifyingProperties xmlns:xades="{NS_XADES}" Target="#sig-1">'
        f'{props_inner}</xades:QualifyingProperties></ds:Object></ds:Signature>')
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + body.replace("@SIGNATURE@", signature)


def pointer(location, territory, tsl_type, certs):
    ids = "".join(
        "<ServiceDigitalIdentity><DigitalId><X509Certificate>"
        f"{b64(der(c))}</X509Certificate></DigitalId></ServiceDigitalIdentity>\n" for c in certs)
    return f"""<OtherTSLPointer>
<ServiceDigitalIdentities>
{ids}</ServiceDigitalIdentities>
<TSLLocation>{location}</TSLLocation>
<AdditionalInformation>
<OtherInformation><TSLType>{tsl_type}</TSLType></OtherInformation>
<OtherInformation><SchemeTerritory>{territory}</SchemeTerritory></OtherInformation>
<OtherInformation><ns3:MimeType xmlns:ns3="{NS_ADD}">application/vnd.etsi.tsl+xml</ns3:MimeType></OtherInformation>
</AdditionalInformation>
</OtherTSLPointer>
"""


def scheme(tsl_type, territory, sequence, issued, pointers):
    return f"""<SchemeInformation>
<TSLVersionIdentifier>5</TSLVersionIdentifier>
<TSLSequenceNumber>{sequence}</TSLSequenceNumber>
<TSLType>{tsl_type}</TSLType>
<SchemeOperatorName><Name xml:lang="it">Gestore di prova &amp; figli</Name><Name xml:lang="en">Test scheme operator &amp; sons</Name></SchemeOperatorName>
<SchemeTerritory>{territory}</SchemeTerritory>
<PointersToOtherTSL>
{pointers}</PointersToOtherTSL>
<ListIssueDateTime>{issued}</ListIssueDateTime>
<NextUpdate><dateTime>2027-06-01T00:00:00Z</dateTime></NextUpdate>
</SchemeInformation>
"""


def state(kind, status, since, name_text=None, cert=None, tag="ServiceInformation"):
    identity = ""
    if cert is not None:
        identity = ("<ServiceDigitalIdentity><DigitalId><X509Certificate>"
                    f"{b64(der(cert))}</X509Certificate></DigitalId>"
                    "<DigitalId><X509SubjectName>CN=ignored</X509SubjectName></DigitalId>"
                    "</ServiceDigitalIdentity>\n")
    else:
        identity = ("<ServiceDigitalIdentity><DigitalId><X509SubjectName>CN=history"
                    "</X509SubjectName></DigitalId></ServiceDigitalIdentity>\n")
    return f"""<{tag}>
<ServiceTypeIdentifier>{SVC}{kind}</ServiceTypeIdentifier>
<ServiceName><Name xml:lang="en">{name_text}</Name></ServiceName>
{identity}<ServiceStatus>{STATUS}{status}</ServiceStatus>
<StatusStartingTime>{since}</StatusStartingTime>
</{tag}>
"""


def service(kind, name_text, cert, states):
    """`states`: [(status, since)], latest first."""
    current, *past = states
    history = "".join(state(kind, s, t, name_text, None, "ServiceHistoryInstance")
                      for s, t in past)
    if history:
        history = f"<ServiceHistory>\n{history}</ServiceHistory>\n"
    return ("<TSPService>\n" + state(kind, current[0], current[1], name_text, cert)
            + history + "</TSPService>\n")


def tsl(scheme_xml, providers=""):
    body = ""
    if providers:
        body = ("<TrustServiceProviderList>\n<TrustServiceProvider>\n<TSPInformation><TSPName>"
                '<Name xml:lang="en">Test provider</Name></TSPName></TSPInformation>\n'
                f"<TSPServices>\n{providers}</TSPServices>\n</TrustServiceProvider>\n"
                "</TrustServiceProviderList>\n")
    return (f'<TrustServiceStatusList xmlns="{NS_TSL}" xmlns:ns2="{NS_DS}" '
            f'xmlns:unused="urn:unused" Id="list-1" TSLTag="http://uri.etsi.org/19612/TSLTag">\n'
            f"{scheme_xml}{body}@SIGNATURE@</TrustServiceStatusList>\n")


def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def pss_fixtures():
    """Certificates signed with RSASSA-PSS: a self-signed one (SHA-256, salt
    32) and one it issued (SHA-384, salt 48)."""
    def signed(cn, key, issuer_cn, issuer_key, digest, salt, ca):
        return (x509.CertificateBuilder()
                .subject_name(name(cn)).issuer_name(name(issuer_cn))
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(NOT_BEFORE).not_valid_after(NOT_AFTER)
                .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
                .sign(issuer_key, digest,
                      rsa_padding=padding.PSS(mgf=padding.MGF1(digest), salt_length=salt)))
    ca_key, leaf_key = rsa_key(), rsa_key()
    write("pss-ca.der", der(signed("Test PSS CA", ca_key, "Test PSS CA", ca_key,
                                   hashes.SHA256(), 32, True)))
    write("pss-leaf.der", der(signed("Test PSS Signer", leaf_key, "Test PSS CA", ca_key,
                                     hashes.SHA384(), 48, False)))


def main():
    # ── Signers of the lists ────────────────────────────────────────────────
    lotl_key, lotl_next_key, tsl_key, stranger_key = rsa_key(), rsa_key(), \
        ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP384R1())
    lotl_cert = make_cert("Test LOTL signer", lotl_key)
    lotl_next_cert = make_cert("Test LOTL signer (next)", lotl_next_key)
    tsl_cert = make_cert("Test TSL signer XX", tsl_key)
    stranger_cert = make_cert("A stranger", stranger_key)
    write("lotl-signer.pem", lotl_cert.public_bytes(serialization.Encoding.PEM))

    # ── Trust services ──────────────────────────────────────────────────────
    qca_key, sub_key, plain_key, gone_key, rogue_key = (rsa_key() for _ in range(5))
    qca = make_cert("Test Qualified CA", qca_key, ca=True)
    sub = make_cert("Test Qualified Sub CA", sub_key, "Test Qualified CA", qca_key, ca=True)
    plain = make_cert("Test Plain CA", plain_key, ca=True)
    gone = make_cert("Test Withdrawn CA", gone_key, ca=True)
    rogue = make_cert("Test Rogue CA", rogue_key, ca=True)
    # A certificate with the name of the qualified CA and another key.
    fake_qca = make_cert("Test Qualified CA", rogue_key, ca=True)

    # ── Signers ─────────────────────────────────────────────────────────────
    keys = {n: rsa_key() for n in
            ["qualified", "direct", "revoked", "plain", "withdrawn", "rogue", "impostor",
             "expired"]}
    keys["ec"] = ec.generate_private_key(ec.SECP384R1())
    ocsp_url, crl_url = "http://ocsp.fixtures.invalid/", "http://crl.fixtures.invalid/qca.crl"
    signers = {
        "qualified": make_cert("Qualified Signer", keys["qualified"], "Test Qualified Sub CA",
                               sub_key, qualified=True, ocsp_url=ocsp_url + "sub"),
        "direct": make_cert("Direct Signer", keys["direct"], "Test Qualified CA", qca_key,
                            ocsp_url=ocsp_url + "qca", crl_url=crl_url),
        "revoked": make_cert("Revoked Signer", keys["revoked"], "Test Qualified CA", qca_key,
                             qualified=True, ocsp_url=ocsp_url + "qca", crl_url=crl_url),
        "ec": make_cert("EC Signer", keys["ec"], "Test Qualified CA", qca_key, qualified=True,
                        crl_url=crl_url),
        "plain": make_cert("Plain Signer", keys["plain"], "Test Plain CA", plain_key,
                           qualified=True),
        "withdrawn": make_cert("Withdrawn Signer", keys["withdrawn"], "Test Withdrawn CA",
                               gone_key, qualified=True),
        "rogue": make_cert("Rogue Signer", keys["rogue"], "Test Rogue CA", rogue_key,
                           qualified=True),
        "impostor": make_cert("Impostor Signer", keys["impostor"], "Test Qualified CA",
                              rogue_key, qualified=True),
        "expired": make_cert("Expired Signer", keys["expired"], "Test Qualified CA", qca_key,
                             qualified=True, not_after=dt.datetime(2025, 1, 1, tzinfo=UTC)),
    }
    for label, cert in signers.items():
        write(f"signer-{label}.der", der(cert))
    for label, cert in [("qca", qca), ("qca-sub", sub), ("plain-ca", plain),
                        ("withdrawn-ca", gone), ("rogue-ca", rogue), ("fake-qca", fake_qca)]:
        write(f"{label}.der", der(cert))

    # ── The lists ───────────────────────────────────────────────────────────
    lotl_pointers = (
        pointer("https://lists.fixtures.invalid/lotl.xml", "EU", LOTL_TYPE,
                [lotl_cert, lotl_next_cert])
        + pointer("https://lists.fixtures.invalid/tsl-xx.xml", "XX", GENERIC_TYPE, [tsl_cert])
        + pointer("https://lists.fixtures.invalid/tsl-yy.xml", "YY", GENERIC_TYPE,
                  [stranger_cert]))
    lotl_body = tsl(scheme(LOTL_TYPE, "EU", 1, "2026-12-01T09:00:00Z", lotl_pointers))
    write("lotl.xml", sign_xml(lotl_body, lotl_key, lotl_cert, "sha512"))
    # The next list of the lists, signed with the certificate the first one
    # announced.
    lotl2_body = tsl(scheme(LOTL_TYPE, "EU", 2, "2027-01-10T09:00:00Z", lotl_pointers))
    write("lotl-next.xml", sign_xml(lotl2_body, lotl_next_key, lotl_next_cert, "sha512"))

    providers = (
        service("CA/QC", "Test qualified certificates", qca,
                [("granted", "2021-01-01T00:00:00Z"), ("withdrawn", "2019-01-01T00:00:00Z"),
                 ("undersupervision", "2015-01-01T00:00:00Z")])
        + service("CA/PKC", "Test plain certificates", plain,
                  [("recognisedatnationallevel", "2016-07-01T00:00:00Z")])
        + service("CA/QC", "Test withdrawn certificates", gone,
                  [("withdrawn", "2025-06-01T00:00:00Z"), ("granted", "2016-07-01T00:00:00Z")]))
    tsl_scheme = scheme(GENERIC_TYPE, "XX", 42, "2026-11-20T08:00:00Z",
                        pointer("https://lists.fixtures.invalid/lotl.xml", "EU", LOTL_TYPE,
                                [lotl_cert]))
    tsl_body = tsl(tsl_scheme, providers)
    write("tsl-xx.xml", sign_xml(tsl_body, tsl_key, tsl_cert, "sha256"))
    # The same list signed by someone the list of the lists does not name.
    write("tsl-xx-stranger.xml", sign_xml(tsl_body, stranger_key, stranger_cert, "sha256"))
    # A list that lists the rogue CA as qualified, signed by the stranger
    # (whom the list of the lists names for YY), but saying it is XX.
    forged = tsl(tsl_scheme, service("CA/QC", "Forged", rogue,
                                     [("granted", "2016-07-01T00:00:00Z")]))
    write("tsl-yy-says-xx.xml", sign_xml(forged, stranger_key, stranger_cert, "sha256"))

    # ── Revocation ──────────────────────────────────────────────────────────
    responder_key = rsa_key()
    responder = make_cert("Test OCSP responder", responder_key, "Test Qualified Sub CA",
                          sub_key, ocsp_signer=True)

    def ocsp_answer(cert, issuer, signer_cert, signer_key, status, include=None,
                    until=HOLDS_UNTIL):
        b = ocsp.OCSPResponseBuilder().add_response(
            cert=cert, issuer=issuer, algorithm=hashes.SHA1(), cert_status=status,
            this_update=ANSWERED.replace(tzinfo=None),
            next_update=until.replace(tzinfo=None),
            revocation_time=(dt.datetime(2026, 6, 1, 8, 0, 0)
                             if status == ocsp.OCSPCertStatus.REVOKED else None),
            revocation_reason=(x509.ReasonFlags.key_compromise
                               if status == ocsp.OCSPCertStatus.REVOKED else None),
        ).responder_id(ocsp.OCSPResponderEncoding.HASH, signer_cert)
        if include:
            b = b.certificates(include)
        return b.sign(signer_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)

    good, revoked_status = ocsp.OCSPCertStatus.GOOD, ocsp.OCSPCertStatus.REVOKED
    # Signed by a responder the issuer authorised.
    write("ocsp-qualified-good.der",
          ocsp_answer(signers["qualified"], sub, responder, responder_key, good, [responder]))
    # Signed by the issuer itself.
    write("ocsp-direct-good.der", ocsp_answer(signers["direct"], qca, qca, qca_key, good))
    # The same, good for one day only.
    write("ocsp-direct-stale.der", ocsp_answer(signers["direct"], qca, qca, qca_key, good,
                                               until=ANSWERED + dt.timedelta(days=1)))
    write("ocsp-revoked.der", ocsp_answer(signers["revoked"], qca, qca, qca_key, revoked_status))
    # "Good", says someone else.
    write("ocsp-revoked-forged-good.der",
          ocsp_answer(signers["revoked"], qca, rogue, rogue_key, good, [rogue]))
    write("ocsp-try-later.der", ocsp.OCSPResponseBuilder.build_unsuccessful(
        ocsp.OCSPResponseStatus.TRY_LATER).public_bytes(serialization.Encoding.DER))
    # What a request for the qualified signer looks like, from another
    # implementation.
    write("ocsp-request-qualified.der", ocsp.OCSPRequestBuilder().add_certificate(
        signers["qualified"], sub, hashes.SHA1()).build().public_bytes(
            serialization.Encoding.DER))

    def crl(issuer_cn, issuer_key, serials):
        b = (x509.CertificateRevocationListBuilder().issuer_name(name(issuer_cn))
             .last_update(ANSWERED.replace(tzinfo=None))
             .next_update(HOLDS_UNTIL.replace(tzinfo=None)))
        for serial in serials:
            b = b.add_revoked_certificate(
                x509.RevokedCertificateBuilder().serial_number(serial)
                .revocation_date(dt.datetime(2026, 6, 1, 8, 0, 0)).build())
        return b.sign(issuer_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)

    write("qca.crl", crl("Test Qualified CA", qca_key, [signers["revoked"].serial_number]))
    write("qca-forged.crl", crl("Test Qualified CA", rogue_key, []))

    # ── Signed documents (CMS, attached) for the tests of `pqcd renew` ──────
    content = b"A document signed for the tests of the trusted lists.\n"
    write("document.txt", content)
    with tempfile.TemporaryDirectory() as tmp:
        def p(n):
            return os.path.join(tmp, n)
        with open(p("doc"), "wb") as f:
            f.write(content)
        with open(p("chain.pem"), "wb") as f:
            f.write(sub.public_bytes(serialization.Encoding.PEM))
        for label in ["qualified", "direct", "revoked", "rogue", "withdrawn", "plain", "ec"]:
            with open(p("key.pem"), "wb") as f:
                f.write(keys[label].private_bytes(
                    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption()))
            with open(p("cert.pem"), "wb") as f:
                f.write(signers[label].public_bytes(serialization.Encoding.PEM))
            subprocess.run(
                ["openssl", "cms", "-sign", "-binary", "-nodetach", "-md", "sha256",
                 "-in", p("doc"), "-signer", p("cert.pem"), "-inkey", p("key.pem"),
                 "-certfile", p("chain.pem"), "-outform", "DER", "-out", p("out.p7m")],
                check=True)
            with open(p("out.p7m"), "rb") as f:
                write(f"signed-{label}.p7m", f.read())


if __name__ == "__main__":
    # `generate.py pss` rewrites only the RSASSA-PSS certificates.
    if sys.argv[1:] == ["pss"]:
        pss_fixtures()
    else:
        main()
        pss_fixtures()
