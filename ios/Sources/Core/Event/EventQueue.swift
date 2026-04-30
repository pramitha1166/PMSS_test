// PMSS - PayMedia Mobile Security Suite
// EventQueue.swift - Encrypted file-based event queue
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import CryptoKit

/// A file-based, encrypted event queue with bounded capacity.
///
/// `EventQueue` persists ``ThreatEvent`` instances to disk using AES-256-GCM
/// encryption with iOS Data Protection (`completeFileProtection`). It guarantees
/// at-least-once delivery by keeping events on disk until they are explicitly
/// dequeued after successful transmission.
///
/// ## Capacity
///
/// The queue holds a maximum of 500 events. When the limit is reached, the
/// oldest events are dropped to make room for new ones (FIFO eviction).
///
/// ## Thread Safety
///
/// Implemented as an actor to ensure serialized access to the event store.
///
/// ## File Layout
///
/// Events are stored at:
/// ```
/// <Library>/Application Support/com.paymedia.pmss/event_queue/
///     manifest.json.enc   -- Encrypted array of event file names
///     <uuid>.event.enc    -- Individual encrypted event files
/// ```
public actor EventQueue {

    // MARK: - Constants

    /// Maximum number of events to store in the queue.
    public static let maxCapacity = 500

    /// Directory name for event storage.
    private static let directoryName = "com.paymedia.pmss/event_queue"

    // MARK: - Properties

    /// Queue of event file identifiers (ordered oldest to newest).
    private var manifest: [String] = []

    /// Base directory for event storage.
    private let storageDirectory: URL

    /// Encryption key tag in the keychain.
    private let encryptionKeyTag = "com.paymedia.pmss.event_queue.key"

    /// Whether the queue has been loaded from disk.
    private var isLoaded = false

    // MARK: - Singleton

    /// Shared event queue instance.
    public static let shared = EventQueue()

    // MARK: - Initialization

    private init() {
        let appSupport = FileManager.default.urls(
            for: .applicationSupportDirectory,
            in: .userDomainMask
        ).first!

        self.storageDirectory = appSupport.appendingPathComponent(Self.directoryName)
    }

    /// Initializer for testing with a custom storage directory.
    init(storageDirectory: URL) {
        self.storageDirectory = storageDirectory
    }

    // MARK: - Public API

    /// Enqueues a threat event for later transmission.
    ///
    /// The event is encrypted and written to disk immediately. If the queue
    /// is at capacity, the oldest event is evicted.
    ///
    /// - Parameter event: The threat event to enqueue.
    /// - Throws: If encryption or file writing fails.
    public func enqueue(_ event: ThreatEvent) throws {
        try ensureLoaded()

        let jsonData = try event.toJSONData()
        let encryptedData = try encryptData(jsonData)

        let fileName = "\(event.id.uuidString).event.enc"
        let fileURL = storageDirectory.appendingPathComponent(fileName)

        try encryptedData.write(to: fileURL, options: .completeFileProtection)
        manifest.append(fileName)

        // Evict oldest if over capacity
        while manifest.count > Self.maxCapacity {
            let evictedName = manifest.removeFirst()
            let evictedURL = storageDirectory.appendingPathComponent(evictedName)
            try? FileManager.default.removeItem(at: evictedURL)
            PMSSLogger.shared.debug("Evicted oldest event from queue", module: "EventQueue")
        }

        try saveManifest()
        PMSSLogger.shared.debug(
            "Event enqueued (\(manifest.count)/\(Self.maxCapacity))",
            module: "EventQueue"
        )
    }

    /// Dequeues up to `count` events from the front of the queue.
    ///
    /// Events are decrypted and returned. They remain on disk until
    /// ``removeEvents(ids:)`` is called after successful transmission.
    ///
    /// - Parameter count: Maximum number of events to dequeue. Defaults to 50.
    /// - Returns: An array of decrypted ``ThreatEvent`` instances.
    public func peek(count: Int = 50) throws -> [ThreatEvent] {
        try ensureLoaded()

        var events: [ThreatEvent] = []
        let batchSize = min(count, manifest.count)

        for i in 0..<batchSize {
            let fileName = manifest[i]
            let fileURL = storageDirectory.appendingPathComponent(fileName)

            guard let encryptedData = try? Data(contentsOf: fileURL) else {
                PMSSLogger.shared.warning("Failed to read event file: \(fileName)", module: "EventQueue")
                continue
            }

            do {
                let jsonData = try decryptData(encryptedData)
                let event = try ThreatEvent.from(jsonData: jsonData)
                events.append(event)
            } catch {
                PMSSLogger.shared.warning(
                    "Failed to decrypt/decode event: \(fileName): \(error)",
                    module: "EventQueue"
                )
            }
        }

        return events
    }

    /// Removes successfully transmitted events from the queue.
    ///
    /// Call this after events have been successfully sent to the backend.
    ///
    /// - Parameter ids: The event IDs to remove.
    public func removeEvents(ids: Set<UUID>) throws {
        try ensureLoaded()

        let idsToRemove = ids.map { "\($0.uuidString).event.enc" }
        var updatedManifest: [String] = []

        for fileName in manifest {
            if idsToRemove.contains(fileName) {
                let fileURL = storageDirectory.appendingPathComponent(fileName)
                try? FileManager.default.removeItem(at: fileURL)
            } else {
                updatedManifest.append(fileName)
            }
        }

        manifest = updatedManifest
        try saveManifest()

        PMSSLogger.shared.debug(
            "Removed \(ids.count) events, \(manifest.count) remaining",
            module: "EventQueue"
        )
    }

    /// Returns the current number of events in the queue.
    public func count() throws -> Int {
        try ensureLoaded()
        return manifest.count
    }

    /// Returns whether the queue is empty.
    public func isEmpty() throws -> Bool {
        try ensureLoaded()
        return manifest.isEmpty
    }

    /// Removes all events from the queue.
    public func clear() throws {
        try ensureLoaded()

        for fileName in manifest {
            let fileURL = storageDirectory.appendingPathComponent(fileName)
            try? FileManager.default.removeItem(at: fileURL)
        }

        manifest.removeAll()
        try saveManifest()

        PMSSLogger.shared.info("Event queue cleared", module: "EventQueue")
    }

    // MARK: - Private Helpers

    /// Ensures the storage directory exists and the manifest is loaded.
    private func ensureLoaded() throws {
        guard !isLoaded else { return }

        try FileManager.default.createDirectory(
            at: storageDirectory,
            withIntermediateDirectories: true,
            attributes: [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication]
        )

        try ensureEncryptionKey()
        try loadManifest()
        isLoaded = true
    }

    /// Loads the event manifest from disk.
    private func loadManifest() throws {
        let manifestURL = storageDirectory.appendingPathComponent("manifest.json.enc")

        guard FileManager.default.fileExists(atPath: manifestURL.path) else {
            manifest = []
            return
        }

        let encryptedData = try Data(contentsOf: manifestURL)
        let jsonData = try decryptData(encryptedData)
        manifest = try JSONDecoder().decode([String].self, from: jsonData)
    }

    /// Saves the event manifest to disk.
    private func saveManifest() throws {
        let manifestURL = storageDirectory.appendingPathComponent("manifest.json.enc")
        let jsonData = try JSONEncoder().encode(manifest)
        let encrypted = try encryptData(jsonData)
        try encrypted.write(to: manifestURL, options: .completeFileProtection)
    }

    /// Ensures the encryption key exists in the Keychain.
    private func ensureEncryptionKey() throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.paymedia.pmss.keystore",
            kSecAttrAccount as String: encryptionKeyTag,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)

        if status == errSecItemNotFound {
            // Generate a new 256-bit key
            var keyBytes = [UInt8](repeating: 0, count: 32)
            let genStatus = SecRandomCopyBytes(kSecRandomDefault, keyBytes.count, &keyBytes)
            guard genStatus == errSecSuccess else {
                throw SecureKeyStore.KeyStoreError.cryptoError("Failed to generate queue encryption key")
            }

            let addQuery: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: "com.paymedia.pmss.keystore",
                kSecAttrAccount as String: encryptionKeyTag,
                kSecValueData as String: Data(keyBytes),
                kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            ]

            let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
            guard addStatus == errSecSuccess else {
                throw SecureKeyStore.KeyStoreError.keychainError(status: addStatus)
            }
        } else if status != errSecSuccess {
            throw SecureKeyStore.KeyStoreError.keychainError(status: status)
        }
    }

    /// Retrieves the encryption key from the Keychain.
    private func getEncryptionKey() throws -> SymmetricKey {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.paymedia.pmss.keystore",
            kSecAttrAccount as String: encryptionKeyTag,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)

        guard status == errSecSuccess, let keyData = result as? Data else {
            throw SecureKeyStore.KeyStoreError.keyNotFound(tag: encryptionKeyTag)
        }

        return SymmetricKey(data: keyData)
    }

    /// Encrypts data with AES-256-GCM.
    private func encryptData(_ data: Data) throws -> Data {
        let key = try getEncryptionKey()
        let sealedBox = try AES.GCM.seal(data, using: key)
        guard let combined = sealedBox.combined else {
            throw SecureKeyStore.KeyStoreError.cryptoError("Failed to seal data")
        }
        return combined
    }

    /// Decrypts AES-256-GCM encrypted data.
    private func decryptData(_ data: Data) throws -> Data {
        let key = try getEncryptionKey()
        let sealedBox = try AES.GCM.SealedBox(combined: data)
        return try AES.GCM.open(sealedBox, using: key)
    }
}
