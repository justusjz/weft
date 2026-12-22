import Foundation

// Core Foundation's types as Swift's own: Linux has no bridging.
public typealias CFString = String
public typealias CFDictionary = [String: Any]
public typealias CFTypeRef = Any
public typealias OSStatus = Int32

public let kSecClass = "class", kSecClassGenericPassword = "genp", kSecAttrService = "svce"
public let kSecAttrAccount = "acct", kSecUseDataProtectionKeychain = "nleg", kSecAttrAccessGroup = "agrp"
public let kSecAttrAccessible = "pdmn", kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly = "cku"
public let kSecValueData = "v_Data", kSecReturnData = "r_Data"
public let errSecSuccess: OSStatus = 0, errSecItemNotFound: OSStatus = -25300
public let errSecDuplicateItem: OSStatus = -25299, errSecInteractionNotAllowed: OSStatus = -25308

private let lock = NSLock()
nonisolated(unsafe) private var item: Data?

public func SecItemAdd(_ attributes: CFDictionary, _ result: UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus {
    lock.withLock {
        if item != nil { return errSecDuplicateItem }
        item = attributes[kSecValueData] as? Data
        return errSecSuccess
    }
}

public func SecItemCopyMatching(_ query: CFDictionary, _ result: UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus {
    lock.withLock {
        guard let item else { return errSecItemNotFound }
        result?.pointee = item
        return errSecSuccess
    }
}

public func SecCopyErrorMessageString(_ status: OSStatus, _ reserved: UnsafeMutableRawPointer?) -> CFString? { nil }
