import Foundation

public struct UNAuthorizationOptions: OptionSet, Sendable {
    public let rawValue: UInt
    public init(rawValue: UInt) { self.rawValue = rawValue }
    public static let alert = UNAuthorizationOptions(rawValue: 4), sound = UNAuthorizationOptions(rawValue: 2)
}
public class UNNotificationSound { nonisolated(unsafe) public static let `default` = UNNotificationSound() }
public class UNNotificationTrigger {}
public class UNNotificationContent {}
public class UNMutableNotificationContent: UNNotificationContent {
    public var title = "", body = ""
    public var sound: UNNotificationSound?
    public override init() {}
}
public class UNNotificationRequest {
    public init(identifier: String, content: UNNotificationContent, trigger: UNNotificationTrigger?) {}
}
public final class UNUserNotificationCenter: Sendable {
    private static let center = UNUserNotificationCenter()
    public class func current() -> UNUserNotificationCenter { center }
    public func requestAuthorization(options: UNAuthorizationOptions, completionHandler: @escaping @Sendable (Bool, Error?) -> Void) {}
    public func add(_ request: UNNotificationRequest, withCompletionHandler: (@Sendable (Error?) -> Void)? = nil) {}
    public func removeDeliveredNotifications(withIdentifiers: [String]) {}
}
