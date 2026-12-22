import Foundation

// What Apple's Foundation has beyond Linux's: compiled into each target.

typealias CFString = String
typealias CFDictionary = [String: Any]

func autoreleasepool<R>(invoking body: () throws -> R) rethrows -> R { try body() }

final class CFNotificationCenter: Sendable {}
struct CFNotificationName { init(_ name: CFString) {} }
enum CFNotificationSuspensionBehavior { case deliverImmediately }
private let center = CFNotificationCenter()
func CFNotificationCenterGetDarwinNotifyCenter() -> CFNotificationCenter { center }
func CFNotificationCenterPostNotification(
    _ center: CFNotificationCenter, _ name: CFNotificationName, _ object: UnsafeRawPointer?,
    _ userInfo: CFDictionary?, _ deliverImmediately: Bool
) {}
typealias CFNotificationCallback = @convention(c) (
    OpaquePointer?, UnsafeMutableRawPointer?, OpaquePointer?, UnsafeRawPointer?, OpaquePointer?
) -> Void
func CFNotificationCenterAddObserver(
    _ center: CFNotificationCenter, _ observer: UnsafeRawPointer?, _ callBack: CFNotificationCallback,
    _ name: CFString, _ object: UnsafeRawPointer?, _ suspensionBehavior: CFNotificationSuspensionBehavior
) {}

extension URL {
    func startAccessingSecurityScopedResource() -> Bool { true }
    func stopAccessingSecurityScopedResource() {}
}

extension FileManager {
    /// WEFT_TEST_GROUP: the directory the tests give.
    func containerURL(forSecurityApplicationGroupIdentifier group: String) -> URL? {
        ProcessInfo.processInfo.environment["WEFT_TEST_GROUP"].map { URL(filePath: $0) }
    }
}

/// Tunnel/SystemDNS.c, which needs Apple's <resolv.h>.
func weft_system_dns(_ text: UnsafeMutablePointer<CChar>, _ size: Int) -> CInt { 0 }
