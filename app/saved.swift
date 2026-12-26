// BitLocker Mounter. Copyright (C) 2026 avalon-biskup
// SPDX-License-Identifier: GPL-2.0-or-later
import Foundation
import Security
import IOKit

// MARK: - Saved passwords (login keychain) and automatic unlocking

/// A drive's saved password lives in the login keychain. Only the non-secret choices (recovery key or
/// password, writing, automatic unlock, last name) are kept in the app's preferences.
enum Saved {
    static let service = "BitLocker Mounter"
    struct Prefs: Codable, Equatable {
        var recovery: Bool; var write: Bool; var auto: Bool; var name: String; var kind: KeyKind? = nil
        var how: KeyKind { kind ?? (recovery ? .recovery : .password) }
    }

    static func prefs(_ key: String) -> Prefs? {
        guard !key.isEmpty, let d = UserDefaults.standard.data(forKey: "saved." + key) else { return nil }
        return try? JSONDecoder().decode(Prefs.self, from: d)
    }
    static func all() -> [String: Prefs] {
        var r: [String: Prefs] = [:]
        for k in UserDefaults.standard.dictionaryRepresentation().keys where k.hasPrefix("saved.") {
            let key = String(k.dropFirst(6)); if let p = prefs(key) { r[key] = p }
        }
        return r
    }
    static func setPrefs(_ key: String, _ p: Prefs) { UserDefaults.standard.set(try? JSONEncoder().encode(p), forKey: "saved." + key) }

    private static func query(_ key: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: key]
    }
    /// Stores the secret, replacing any older one. Returns an error message, or nil.
    static func save(_ key: String, secret: String, prefs p: Prefs) -> String? {
        guard !key.isEmpty else { return L("This drive can't be recognized reliably, so its password can't be saved.") }
        SecItemDelete(query(key) as CFDictionary)
        var q = query(key)
        q[kSecAttrLabel as String] = "BitLocker Mounter: \(p.name)"
        q[kSecAttrDescription as String] = p.how == .password ? "BitLocker password" : p.how == .recovery ? "BitLocker recovery key" : "BitLocker key"
        q[kSecValueData as String] = Data(secret.utf8)
        let s = SecItemAdd(q as CFDictionary, nil)
        guard s == errSecSuccess else {
            UserDefaults.standard.removeObject(forKey: "saved." + key) // the older one is gone too: don't claim it is still there
            return L("The keychain refused to save it (\(SecCopyErrorMessageString(s, nil) as String? ?? "\(s)")).")
        }
        setPrefs(key, p); return nil
    }
    /// May show a macOS keychain prompt, so never call it on the main thread.
    static func secret(_ key: String) -> String? {
        var q = query(key); q[kSecReturnData as String] = true; q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let d = out as? Data else { return nil }
        return String(data: d, encoding: .utf8)
    }
    static func forget(_ key: String) {
        SecItemDelete(query(key) as CFDictionary)
        UserDefaults.standard.removeObject(forKey: "saved." + key)
    }

    /// A name for the drive that survives unplugging: the GPT partition ID, or for MBR the USB serial number and
    /// partition number. Empty when there is nothing stable to go on.
    static func key(bsd: String) -> String {
        let m = IOServiceGetMatchingService(kIOMainPortDefault, IOBSDNameMatching(kIOMainPortDefault, 0, bsd))
        guard m != 0 else { return "" }
        defer { IOObjectRelease(m) }
        func prop(_ e: io_registry_entry_t, _ k: String) -> Any? { IORegistryEntryCreateCFProperty(e, k as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue() }
        if let u = prop(m, "UUID") as? String, !u.isEmpty { return "part:" + u }
        let part = (prop(m, "Partition ID") as? NSNumber)?.intValue ?? 0
        let usage = IORegistryEntrySearchCFProperty(m, kIOServicePlane, "USB Serial Number" as CFString, kCFAllocatorDefault, IOOptionBits(kIORegistryIterateRecursively | kIORegistryIterateParents))
        if let s = usage as? String, !s.isEmpty { return "usb:\(s):\(part)" }
        return ""
    }
}
