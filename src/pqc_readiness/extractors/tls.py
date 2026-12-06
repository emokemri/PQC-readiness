"""TLS extractor for Shodan's ``ssl`` banner property (any port: HTTPS, SMTPS, IMAPS, STARTTLS, ...).

Shodan semantics (Datapedia, reviewed 2026-12):
  ssl.cipher      -> suite negotiated in the *crawler's* connection      => NEGOTIATED_BY_SCANNER
  ssl.ciphers     -> suites the server accepted, per version, in the
                     order the server selected them                      => ACCEPTED, first = preferred
  ssl.versions    -> each version explicitly tested; '-' prefix = no      => ACCEPTED
  ssl.kex_groups  -> PQ groups accepted for TLS 1.3; [] = tested, none    => ACCEPTED
  ssl.cert        -> leaf certificate summary (pubkey type/bits, sig_alg) => PRESENTED
  ssl.chain       -> PEM chain (parsed when 'cryptography' is installed)
  ssl.dhparams    -> DH parameters for DHE suites (bits)
  ssl.unstable    -> properties the crawler could not gather reliably
"""

from __future__ import annotations

import logging

from ..models import AlgorithmObservation, CryptoFunction, Evidence, InformationGap, ServiceRecord
from .tls_names import normalise_curve, parse_cipher_suite, parse_group, parse_signature_algorithm, parse_version

log = logging.getLogger(__name__)

try:  # optional dependency for exact certificate details
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
    HAVE_CRYPTOGRAPHY = True
except ImportError:  # pragma: no cover - exercised when the extra is absent
    HAVE_CRYPTOGRAPHY = False


class TLSExtractor:
    protocol = "tls"

    def applies(self, banner: dict) -> bool:
        return isinstance(banner.get("ssl"), dict)

    def extract(self, banner: dict, service: ServiceRecord) -> None:
        ssl = banner["ssl"]
        meta: dict = {"suites": [], "versions_supported": [], "versions_not_supported": []}
        service.metadata["tls"] = meta
        obs = service.observations

        unstable = [str(u) for u in ssl.get("unstable") or []]
        for prop in unstable:
            service.gaps.append(InformationGap(None, f"Shodan could not reliably gather '{prop}' (unstable connection)",
                                               f"ssl.unstable"))

        # ---------------- protocol versions
        versions = ssl.get("versions")
        if isinstance(versions, list) and versions:
            for raw in versions:
                supported, fam, ver = parse_version(str(raw))
                (meta["versions_supported"] if supported else meta["versions_not_supported"]).append(str(raw).lstrip("-"))
                if supported:
                    obs.append(AlgorithmObservation(
                        raw=str(raw), function=CryptoFunction.PROTOCOL, family=fam,
                        params={"version": ver} if ver else {}, evidence=Evidence.ACCEPTED,
                        context="Supported TLS/SSL versions", source_field="ssl.versions"))
        else:
            service.gaps.append(InformationGap(CryptoFunction.PROTOCOL,
                                               "Supported protocol versions not reported", "ssl.versions"))

        # ---------------- certificate (needed first: RSA key transport inherits key size)
        cert_info = self._certificate(ssl, service)
        meta["certificate"] = cert_info

        # ---------------- negotiated suite (Shodan's own handshake)
        cipher = ssl.get("cipher") or {}
        dh_bits = (ssl.get("dhparams") or {}).get("bits")
        if dh_bits:
            meta["dh_bits"] = dh_bits
        if cipher.get("name"):
            meta["negotiated"] = {"suite": cipher.get("name"), "version": cipher.get("version"), "bits": cipher.get("bits")}
            ver = parse_version(str(cipher.get("version") or ""))[2]
            if cipher.get("version"):
                _, fam, v = parse_version(str(cipher["version"]))
                if fam:
                    obs.append(AlgorithmObservation(
                        raw=str(cipher["version"]), function=CryptoFunction.PROTOCOL, family=fam,
                        params={"version": v}, evidence=Evidence.NEGOTIATED_BY_SCANNER,
                        context="Version negotiated by Shodan crawler", source_field="ssl.cipher.version"))
            self._suite(cipher["name"], ver, service, Evidence.NEGOTIATED_BY_SCANNER,
                        "Suite negotiated by Shodan crawler", "ssl.cipher.name", None, cert_info, dh_bits)
        else:
            service.gaps.append(InformationGap(None, "No negotiated cipher suite reported", "ssl.cipher"))

        # ---------------- accepted suites per version (server selection order)
        accepted = ssl.get("ciphers")
        if isinstance(accepted, list) and accepted:
            by_version: dict[str, list[str]] = {}
            for entry in accepted:
                if isinstance(entry, dict) and entry.get("name"):
                    by_version.setdefault(str(entry.get("version") or "unknown"), []).append(str(entry["name"]))
            for version, names in by_version.items():
                ver = parse_version(version)[2]
                for idx, name in enumerate(names):
                    self._suite(name, ver, service, Evidence.ACCEPTED, f"Accepted suites ({version})",
                                "ssl.ciphers", idx, cert_info, dh_bits, version_label=version)
        else:
            service.gaps.append(InformationGap(
                CryptoFunction.SYMMETRIC,
                "Accepted cipher suite list not available; only the crawler-negotiated suite is known",
                "ssl.ciphers"))

        # ---------------- TLS 1.3 key exchange groups
        self._kex_groups(ssl, service, meta)

        # ---------------- misc metadata
        for key in ("jarm", "ja3s", "alpn"):
            if ssl.get(key):
                meta[key] = ssl[key]

    # ------------------------------------------------------------------------------------
    def _suite(self, name: str, version: str | None, service: ServiceRecord, evidence: Evidence, context: str,
               field: str, position: int | None, cert: dict, dh_bits, version_label: str | None = None) -> None:
        comp = parse_cipher_suite(name)
        meta = service.metadata["tls"]
        if evidence == Evidence.ACCEPTED:
            meta["suites"].append({"name": name, "version": version_label, "position": position,
                                   "preferred": position == 0, "parsed": comp.parsed})
        common = dict(evidence=evidence, context=context, source_field=field, position=position,
                      preferred=position == 0, derived_from=name)
        obs = service.observations
        if not comp.parsed:
            service.gaps.append(InformationGap(None, f"Cipher suite '{name}' could not be fully decomposed", field))
        if comp.cipher:
            obs.append(AlgorithmObservation(raw=name, function=CryptoFunction.SYMMETRIC, family=comp.cipher[0],
                                            params=comp.cipher[1], **common))
        if comp.mac:
            obs.append(AlgorithmObservation(raw=name, function=CryptoFunction.MAC, family=comp.mac[0],
                                            params=comp.mac[1], **common))
        if comp.prf_hash:
            obs.append(AlgorithmObservation(raw=name, function=CryptoFunction.HASH, family=comp.prf_hash,
                                            params={}, **common))
        if comp.kex:
            family, params = comp.kex
            params = dict(params)
            kex_common = dict(common, evidence=evidence)
            if family == "RSA-KT" and cert.get("key_family") == "RSA" and cert.get("key_bits"):
                params["bits"] = cert["key_bits"]          # key transport uses the certificate key
            if family == "DH" and dh_bits:
                params["bits"] = dh_bits
            obs.append(AlgorithmObservation(raw=name, function=CryptoFunction.KEY_EXCHANGE, family=family,
                                            params=params, **kex_common))
        if comp.auth == "ANON":
            obs.append(AlgorithmObservation(raw=name, function=CryptoFunction.SIGNATURE, family="ANON",
                                            params={}, **common))

    def _kex_groups(self, ssl: dict, service: ServiceRecord, meta: dict) -> None:
        tls13 = any(v in ("TLSv1.3",) for v in meta.get("versions_supported", [])) or \
            str((ssl.get("cipher") or {}).get("version", "")) == "TLSv1.3"
        meta["tls13_supported"] = tls13
        groups = ssl.get("kex_groups")
        if groups is None:
            meta["pq_groups_tested"] = False
            if tls13:
                service.gaps.append(InformationGap(
                    CryptoFunction.KEY_EXCHANGE,
                    "Post-quantum TLS 1.3 group support not reported by Shodan for this banner", "ssl.kex_groups"))
        else:
            meta["pq_groups_tested"] = True
            meta["kex_groups"] = list(groups)
            for idx, g in enumerate(groups):
                parsed = parse_group(str(g))
                service.observations.append(AlgorithmObservation(
                    raw=str(g), function=CryptoFunction.KEY_EXCHANGE,
                    family=parsed[0] if parsed else None, params=parsed[1] if parsed else {},
                    evidence=Evidence.ACCEPTED, context="TLS 1.3 key exchange groups accepted",
                    source_field="ssl.kex_groups", position=idx, preferred=False))
        if tls13:
            # TLS 1.3 always supports classical (EC)DHE; Shodan does not report which group.
            service.observations.append(AlgorithmObservation(
                raw="TLS 1.3 (EC)DHE", function=CryptoFunction.KEY_EXCHANGE, family="EPHEMERAL-DH", params={},
                evidence=Evidence.INFERRED, context="TLS 1.3 classical key exchange (group not reported)",
                source_field="ssl.versions"))

    def _certificate(self, ssl: dict, service: ServiceRecord) -> dict:
        cert = ssl.get("cert") or {}
        info: dict = {}
        if not cert:
            service.gaps.append(InformationGap(CryptoFunction.PUBLIC_KEY, "No certificate reported", "ssl.cert"))
            return info
        pubkey = cert.get("pubkey") or {}
        info.update({
            "subject_cn": (cert.get("subject") or {}).get("CN"),
            "issuer_cn": (cert.get("issuer") or {}).get("CN"),
            "expires": cert.get("expires"), "expired": cert.get("expired"),
            "sig_alg": cert.get("sig_alg"), "key_type": pubkey.get("type"), "key_bits": pubkey.get("bits"),
            "parsed_from_pem": False,
        })
        key_family = {"rsa": "RSA", "dsa": "DSA", "ec": "EC", "ecdsa": "EC", "ed25519": "EdDSA",
                      "ed448": "EdDSA"}.get(str(pubkey.get("type", "")).lower())
        key_params: dict = {}
        sig = parse_signature_algorithm(str(cert.get("sig_alg") or "")) if cert.get("sig_alg") else None

        chain = ssl.get("chain") or []
        if HAVE_CRYPTOGRAPHY and chain:
            parsed = _parse_chain(chain)
            if parsed.get("leaf"):
                leaf = parsed["leaf"]
                key_family = leaf["family"] or key_family
                key_params = leaf["params"]
                info["parsed_from_pem"] = True
                info["curve"] = key_params.get("curve")
            if sig and parsed.get("issuer"):
                issuer = parsed["issuer"]
                if issuer["params"].get("bits"):
                    sig[1]["key_bits"] = issuer["params"]["bits"]
                if issuer["params"].get("curve"):
                    sig[1]["key_curve"] = issuer["params"]["curve"]
        if not key_params and pubkey.get("bits"):
            key_params = {"bits": int(pubkey["bits"])}
        info["key_family"] = key_family
        if key_family == "RSA" and key_params.get("bits"):
            info["key_bits"] = key_params["bits"]

        if key_family:
            service.observations.append(AlgorithmObservation(
                raw=f"{pubkey.get('type', key_family)} {key_params.get('curve') or key_params.get('bits') or ''}".strip(),
                function=CryptoFunction.PUBLIC_KEY, family=key_family, params=key_params,
                evidence=Evidence.PRESENTED, context="Leaf certificate public key", source_field="ssl.cert.pubkey"))
            if key_family == "EC" and "curve" not in key_params:
                service.gaps.append(InformationGap(CryptoFunction.PUBLIC_KEY,
                                                   "EC certificate curve not confirmed (only key size reported)",
                                                   "ssl.cert.pubkey"))
        else:
            service.gaps.append(InformationGap(CryptoFunction.PUBLIC_KEY, "Certificate key type not reported",
                                               "ssl.cert.pubkey"))
        if sig:
            service.observations.append(AlgorithmObservation(
                raw=str(cert.get("sig_alg")), function=CryptoFunction.SIGNATURE, family=sig[0], params=sig[1],
                evidence=Evidence.PRESENTED, context="Leaf certificate signature (by issuing CA)",
                source_field="ssl.cert.sig_alg"))
        else:
            service.gaps.append(InformationGap(CryptoFunction.SIGNATURE,
                                               "Certificate signature algorithm not reported or not recognised",
                                               "ssl.cert.sig_alg"))
        return info


def _key_details(public_key) -> tuple[str | None, dict]:
    if isinstance(public_key, rsa.RSAPublicKey):
        return "RSA", {"bits": public_key.key_size}
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        return "EC", {"curve": normalise_curve(public_key.curve.name)}
    if isinstance(public_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        return "EdDSA", {"curve": "Ed25519" if isinstance(public_key, ed25519.Ed25519PublicKey) else "Ed448"}
    if isinstance(public_key, dsa.DSAPublicKey):
        return "DSA", {"bits": public_key.key_size}
    return None, {}


def _parse_chain(chain: list[str]) -> dict:
    out: dict = {}
    for role, pem in zip(("leaf", "issuer"), chain[:2]):
        try:
            cert = x509.load_pem_x509_certificate(pem.encode() if isinstance(pem, str) else pem)
            fam, params = _key_details(cert.public_key())
            out[role] = {"family": fam, "params": params}
        except Exception as exc:  # noqa: BLE001 - unknown key types (e.g. ML-DSA in older libs)
            log.debug("Could not parse %s certificate: %s", role, exc)
    return out
