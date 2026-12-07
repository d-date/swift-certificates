//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftCertificates open source project
//
// Copyright (c) 2026 Apple Inc. and the SwiftCertificates project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftCertificates project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

import XCTest
import SwiftASN1
@preconcurrency import Crypto
@testable import X509

#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

final class MLKEMTests: XCTestCase {
    // MARK: - Without the MLKEM trait

    #if !SWIFT_CERTIFICATES_MLKEM
    func testMLKEMKeyIsUnsupportedWithoutTrait() throws {
        XCTAssertThrowsError(try Certificate(derEncoded: Array(try fixtureDER(mlkem768CertificateBase64)))) {
            XCTAssertEqual(($0 as? CertificateError)?.code, .unsupportedPublicKeyAlgorithm)
        }
    }
    #endif

    // MARK: - With the MLKEM trait

    #if SWIFT_CERTIFICATES_MLKEM
    @available(macOS 26.0, iOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *)
    func testParsesAndRoundTripsMLKEM768Certificate() throws {
        let der = try fixtureDER(mlkem768CertificateBase64)
        let cert = try Certificate(derEncoded: Array(der))
        XCTAssertEqual(cert.publicKey.description, "MLKEM768.PublicKey")
        XCTAssertEqual(cert.publicKey.subjectPublicKeyInfoBytes.count, 1184)

        var serializer = DER.Serializer()
        try serializer.serialize(cert)
        XCTAssertEqual(serializer.serializedBytes, Array(der))
    }

    @available(macOS 26.0, iOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *)
    func testParsesAndRoundTripsMLKEM1024Certificate() throws {
        let der = try fixtureDER(mlkem1024CertificateBase64)
        let cert = try Certificate(derEncoded: Array(der))
        XCTAssertEqual(cert.publicKey.description, "MLKEM1024.PublicKey")
        XCTAssertEqual(cert.publicKey.subjectPublicKeyInfoBytes.count, 1568)

        var serializer = DER.Serializer()
        try serializer.serialize(cert)
        XCTAssertEqual(serializer.serializedBytes, Array(der))
    }

    @available(macOS 26.0, iOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *)
    func testExtractsMLKEMPublicKey() throws {
        let cert768 = try Certificate(derEncoded: Array(try fixtureDER(mlkem768CertificateBase64)))
        let key768 = try XCTUnwrap(MLKEM768.PublicKey(cert768.publicKey))
        XCTAssertEqual(Array(key768.rawRepresentation), Array(cert768.publicKey.subjectPublicKeyInfoBytes))
        XCTAssertEqual(Certificate.PublicKey(key768), cert768.publicKey)
        XCTAssertNil(MLKEM1024.PublicKey(cert768.publicKey))
        XCTAssertNil(P256.Signing.PublicKey(cert768.publicKey))

        let cert1024 = try Certificate(derEncoded: Array(try fixtureDER(mlkem1024CertificateBase64)))
        let key1024 = try XCTUnwrap(MLKEM1024.PublicKey(cert1024.publicKey))
        XCTAssertEqual(Array(key1024.rawRepresentation), Array(cert1024.publicKey.subjectPublicKeyInfoBytes))
        XCTAssertEqual(Certificate.PublicKey(key1024), cert1024.publicKey)
        XCTAssertNil(MLKEM768.PublicKey(cert1024.publicKey))
    }

    @available(macOS 26.0, iOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *)
    func testWrapsGeneratedMLKEMKey() throws {
        let generated = try MLKEM768.PrivateKey().publicKey
        let key = Certificate.PublicKey(generated)
        XCTAssertEqual(Array(key.subjectPublicKeyInfoBytes), Array(generated.rawRepresentation))
        XCTAssertEqual(MLKEM768.PublicKey(key)?.rawRepresentation, generated.rawRepresentation)
    }

    @available(macOS 26.0, iOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *)
    func testMLKEMKeyNeverValidatesSignatures() throws {
        let cert = try Certificate(derEncoded: Array(try fixtureDER(mlkem768CertificateBase64)))
        // Even a genuine signature by another key must not validate under the ML-KEM key.
        let signer = P256.Signing.PrivateKey()
        let message = Array("message".utf8)
        let rawSignature = try signer.signature(for: message)
        let signature = try Certificate.Signature(
            signatureAlgorithm: .ecdsaWithSHA256,
            signatureBytes: ASN1BitString(bytes: ArraySlice(rawSignature.derRepresentation))
        )
        XCTAssertFalse(cert.publicKey.isValidSignature(signature, for: message, signatureAlgorithm: .ecdsaWithSHA256))
        XCTAssertFalse(
            cert.publicKey.isValidSignature(
                Array(rawSignature.derRepresentation),
                for: message,
                signatureAlgorithm: .ecdsaWithSHA256
            )
        )
        XCTAssertFalse(cert.publicKey.isValidSignature(signature, for: message, signatureAlgorithm: .ed25519))
    }

    @available(macOS 26.0, iOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *)
    func testRejectsMLKEMKeyOfWrongLength() throws {
        for (algorithm, length) in [(AlgorithmIdentifier.mlkem768, 1184), (.mlkem1024, 1568)] {
            for badLength in [0, 32, length - 1, length + 1] {
                let spki = SubjectPublicKeyInfo(
                    algorithmIdentifier: algorithm,
                    key: ASN1BitString(bytes: ArraySlice(repeating: 0, count: badLength))
                )
                XCTAssertThrowsError(try Certificate.PublicKey(spki: spki), "\(algorithm) length \(badLength)")
            }
        }
    }

    // ML-KEM-512 is defined by RFC 9935 but swift-crypto has no implementation, so it is unsupported.
    @available(macOS 26.0, iOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *)
    func testMLKEM512IsUnsupported() throws {
        let algorithm = AlgorithmIdentifier(
            algorithm: [2, 16, 840, 1, 101, 3, 4, 4, 1],
            parameters: nil
        )
        let spki = SubjectPublicKeyInfo(
            algorithmIdentifier: algorithm,
            key: ASN1BitString(bytes: ArraySlice(repeating: 0, count: 800))
        )
        XCTAssertThrowsError(try Certificate.PublicKey(spki: spki))
    }
    #endif
}

private func fixtureDER(_ base64: String) throws -> Data {
    try XCTUnwrap(Data(base64Encoded: base64, options: .ignoreUnknownCharacters))
}

// Generated with OpenSSL 4.0.3. Both certificates are signed by a throwaway P-256 CA (ecdsa-with-SHA256)
// and carry keyUsage = keyEncipherment (critical):
//   openssl genpkey -algorithm ML-KEM-768 -out k.key && openssl pkey -in k.key -pubout -out k.pub
//   openssl x509 -req -in k.csr -CA ca.pem -CAkey ca.key -force_pubkey k.pub -days 36500 -sha256 \
//     -extfile <(printf "keyUsage=critical,keyEncipherment\nbasicConstraints=CA:FALSE\n") -outform DER
let mlkem768CertificateBase64 = """
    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
    """

let mlkem1024CertificateBase64 = """
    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
    """
