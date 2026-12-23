import Foundation
import UserNotifications

/// The notifications about enrollments: notices, signing in again, and new
/// routes or DNS zones. Shown only if the user allowed the app to.
enum Notifications {
    static func allow() {
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
    }

    private static func show(_ id: String, title: String, text: String) {
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = text
        content.sound = .default
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: id, content: content, trigger: nil))
    }

    static func notice(_ profile: String, _ notice: Notice) {
        show("notice-\(notice.id)", title: profile, text: notice.text)
    }

    static func reauth(_ profile: String) {
        show("reauth", title: "Sign in again to stay in \(profile)", text: Texts.reauth)
    }

    /// The network offers new routes or DNS zones, which wait for the user
    /// to decide.
    static func offers(_ profile: String) {
        show(
            "routes", title: "New offers in \(profile)",
            text: """
                The network offers new routes, names or segments. Open Weft to accept or reject them; until then, they \
                aren't used.
                """)
    }

    static func signedIn() {
        UNUserNotificationCenter.current().removeDeliveredNotifications(withIdentifiers: ["reauth"])
    }
}

/// What both the app and the extension say.
enum Texts {
    static let reauth = """
        The network wants you to sign in again. Until you do, this device gets no new certificate, \
        and leaves the network when the current one expires.
        """
    static let removed = "The enrollment server removed this device from the network."
    static let busy = "The VPN is busy with another profile: disconnect first."
    static let noProfile = "No profile selected."
    static let notEnrolled = "This profile isn't enrolled."
    static let expired = """
        This device's certificate has expired, and the enrollment server gave no new one. \
        You may have to sign in again, under Details.
        """
}
