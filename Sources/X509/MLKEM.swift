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

@preconcurrency import Crypto
#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

/// The ML-KEM parameter sets this library can name.
@usableFromInline
enum MLKEMVariant: Hashable, Sendable {
    case mlkem768
    case mlkem1024
}

extension AlgorithmIdentifier {
    @usableFromInline
    init(mlkemVariant: MLKEMVariant) {
        switch mlkemVariant {
        case .mlkem768:
            self = .mlkem768
        case .mlkem1024:
            self = .mlkem1024
        }
    }
}

/// The raw bytes of an ML-KEM public key, plus its parameter set.
///
/// Only the bytes are stored: swift-crypto's `MLKEM768` / `MLKEM1024` need swift-crypto 4.0.0
/// (the `MLKEM` package trait) and have 26.0 platform requirements on Darwin. ML-KEM keys can
/// never verify signatures.
@usableFromInline
struct MLKEMPublicKeyBytes: Hashable, Sendable {
    @usableFromInline
    var variant: MLKEMVariant

    @usableFromInline
    var rawRepresentation: Data

    @usableFromInline
    init(variant: MLKEMVariant, rawRepresentation: Data) {
        self.variant = variant
        self.rawRepresentation = rawRepresentation
    }

    /// Validates and stores SPKI subjectPublicKey bytes for the given parameter set.
    ///
    /// Throws ``CertificateError/unsupportedPublicKeyAlgorithm(reason:file:line:)`` when the
    /// library was built without the `MLKEM` package trait, or at runtime on Darwin platforms
    /// older than macOS 26.
    @usableFromInline
    init(spkiBytes: ArraySlice<UInt8>, variant: MLKEMVariant) throws {
        #if SWIFT_CERTIFICATES_MLKEM
        guard #available(macOS 26.0, iOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *)
        else {
            throw CertificateError.unsupportedPublicKeyAlgorithm(
                reason: "ML-KEM requires macOS 26, iOS 26, watchOS 26, tvOS 26, or visionOS 26"
            )
        }
        // Let swift-crypto validate the encoding; we store the validated raw bytes.
        switch variant {
        case .mlkem768:
            self.rawRepresentation = try MLKEM768.PublicKey(rawRepresentation: spkiBytes).rawRepresentation
        case .mlkem1024:
            self.rawRepresentation = try MLKEM1024.PublicKey(rawRepresentation: spkiBytes).rawRepresentation
        }
        self.variant = variant
        #else
        throw CertificateError.unsupportedPublicKeyAlgorithm(
            reason:
                "ML-KEM support requires the 'MLKEM' package trait on swift-certificates and swift-crypto 4.0.0 or later"
        )
        #endif
    }
}

#if SWIFT_CERTIFICATES_MLKEM
@available(macOS 26.0, iOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *)
extension Certificate.PublicKey {
    /// Construct a public key wrapping an ML-KEM-768 public key.
    ///
    /// ML-KEM keys are key-encapsulation keys: `isValidSignature(_:for:signatureAlgorithm:)`
    /// always returns `false` for them.
    /// - Parameter mlkem768: The ML-KEM-768 public key to wrap.
    @inlinable
    public init(_ mlkem768: MLKEM768.PublicKey) {
        self.init(
            backing: .mlkem(MLKEMPublicKeyBytes(variant: .mlkem768, rawRepresentation: mlkem768.rawRepresentation))
        )
    }

    /// Construct a public key wrapping an ML-KEM-1024 public key.
    ///
    /// ML-KEM keys are key-encapsulation keys: `isValidSignature(_:for:signatureAlgorithm:)`
    /// always returns `false` for them.
    /// - Parameter mlkem1024: The ML-KEM-1024 public key to wrap.
    @inlinable
    public init(_ mlkem1024: MLKEM1024.PublicKey) {
        self.init(
            backing: .mlkem(MLKEMPublicKeyBytes(variant: .mlkem1024, rawRepresentation: mlkem1024.rawRepresentation))
        )
    }
}

@available(macOS 26.0, iOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *)
extension MLKEM768.PublicKey {
    /// Create an ML-KEM-768 public key from a given ``Certificate/PublicKey-swift.struct``.
    ///
    /// Fails if the key is not an ML-KEM-768 key.
    ///
    /// - Parameters:
    ///     - key: The key to unwrap.
    public init?(_ key: Certificate.PublicKey) {
        guard case .mlkem(let backing) = key.backing, backing.variant == .mlkem768,
            let key = try? MLKEM768.PublicKey(rawRepresentation: backing.rawRepresentation)
        else {
            return nil
        }
        self = key
    }
}

@available(macOS 26.0, iOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *)
extension MLKEM1024.PublicKey {
    /// Create an ML-KEM-1024 public key from a given ``Certificate/PublicKey-swift.struct``.
    ///
    /// Fails if the key is not an ML-KEM-1024 key.
    ///
    /// - Parameters:
    ///     - key: The key to unwrap.
    public init?(_ key: Certificate.PublicKey) {
        guard case .mlkem(let backing) = key.backing, backing.variant == .mlkem1024,
            let key = try? MLKEM1024.PublicKey(rawRepresentation: backing.rawRepresentation)
        else {
            return nil
        }
        self = key
    }
}
#endif
