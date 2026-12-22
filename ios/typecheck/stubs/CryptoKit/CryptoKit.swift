import Foundation

// Not encryption: it only checks that the same key and data are given back.

public struct SymmetricKeySize: Sendable { public static let bits256 = SymmetricKeySize() }

public struct SymmetricKey: Sendable {
    let bytes: [UInt8]
    public init(size: SymmetricKeySize) { bytes = (0..<32).map { _ in .random(in: 0...255) } }
    public init(data: Data) { bytes = [UInt8](data) }
    public func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try bytes.withUnsafeBytes(body)
    }
}

public enum CryptoKitError: Error { case authenticationFailure, incorrectParameterSize }

public enum AES {
    public enum GCM {
        public struct Nonce {}
        public struct SealedBox {
            public let combined: Data?
            public init(combined: Data) throws { self.combined = combined }
        }
        private static func tag(_ key: SymmetricKey, _ data: Data) -> Data {
            Data(key.bytes) + withUnsafeBytes(of: UInt64(data.count)) { Data($0) } + data
        }
        public static func seal(
            _ message: Data, using key: SymmetricKey, nonce: Nonce? = nil, authenticating data: Data
        ) throws -> SealedBox {
            try SealedBox(combined: tag(key, data) + message)
        }
        public static func open(_ box: SealedBox, using key: SymmetricKey, authenticating data: Data) throws -> Data {
            let tag = tag(key, data)
            guard let combined = box.combined, combined.starts(with: tag) else {
                throw CryptoKitError.authenticationFailure
            }
            return Data(combined.dropFirst(tag.count))
        }
    }
}
