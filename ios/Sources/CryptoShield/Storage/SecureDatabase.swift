// PMSS - PayMedia Mobile Security Suite
// SecureDatabase.swift - Encrypted SQLite database for event queuing
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import Security
import CryptoKit
import Core
#if canImport(SQLite3)
import SQLite3
#endif

/// Encrypted SQLite database for persistent, secure event storage.
///
/// `SecureDatabase` provides a simple CRUD interface over an encrypted SQLite
/// database. All data is encrypted with AES-256-GCM before being written to disk,
/// and the encryption key is stored in the iOS Keychain.
///
/// ## Data Protection
///
/// The database file is created with `NSFileProtectionCompleteUnlessOpen`,
/// meaning:
/// - The file is encrypted when the device is locked.
/// - The file remains accessible for short periods after the device locks
///   (to allow background flush operations).
///
/// ## Database Schema
///
/// The database uses a single `records` table:
/// ```sql
/// CREATE TABLE IF NOT EXISTS records (
///     id TEXT PRIMARY KEY,
///     data BLOB NOT NULL,
///     created_at REAL NOT NULL,
///     type TEXT NOT NULL
/// );
/// ```
///
/// ## Thread Safety
///
/// `SecureDatabase` is implemented as an actor to serialize all database operations.
public actor SecureDatabase {

    // MARK: - Singleton

    /// Shared secure database instance.
    public static let shared = SecureDatabase()

    // MARK: - Types

    /// Errors specific to secure database operations.
    public enum SecureDatabaseError: Error, Sendable {
        /// The database file could not be created or opened.
        case databaseOpenFailed(String)

        /// A SQL statement failed to execute.
        case queryFailed(String)

        /// Encryption of a record failed.
        case encryptionFailed(String)

        /// Decryption of a record failed.
        case decryptionFailed(String)

        /// The requested record was not found.
        case recordNotFound(String)

        /// A Keychain operation for key management failed.
        case keyError(String)
    }

    /// A stored record in the encrypted database.
    public struct Record: Sendable {
        /// Unique record identifier.
        public let id: String

        /// The encrypted-then-decrypted data payload.
        public let data: Data

        /// Timestamp when the record was created.
        public let createdAt: Date

        /// Record type tag for categorization (e.g., "event", "policy").
        public let type: String
    }

    // MARK: - Constants

    /// Database file name.
    private static let databaseFileName = "pmss_secure.db"

    /// Keychain tag for the database encryption key.
    private static let encryptionKeyTag = "com.paymedia.pmss.cryptoshield.db.key"

    /// Database directory under Application Support.
    private static let directoryName = "com.paymedia.pmss/secure_db"

    // MARK: - Properties

    /// The SQLite database handle.
    private var database: OpaquePointer?

    /// Whether the database has been opened.
    private var isOpen = false

    /// The database file URL.
    private let databaseURL: URL

    /// Cached encryption key.
    private var encryptionKey: SymmetricKey?

    /// Logger module name.
    private static let logModule = "CryptoShield.SecureDatabase"

    // MARK: - Initialization

    private init() {
        let appSupport = FileManager.default.urls(
            for: .applicationSupportDirectory,
            in: .userDomainMask
        ).first!

        let directory = appSupport.appendingPathComponent(Self.directoryName)
        self.databaseURL = directory.appendingPathComponent(Self.databaseFileName)
    }

    /// Initializer for testing with a custom database path.
    init(databaseURL: URL) {
        self.databaseURL = databaseURL
    }

    deinit {
        if let db = database {
            sqlite3_close(db)
        }
    }

    // MARK: - Database Lifecycle

    /// Opens the database, creating it if necessary.
    ///
    /// This method is idempotent; calling it multiple times is safe.
    ///
    /// - Throws: ``SecureDatabaseError/databaseOpenFailed(_:)`` if the database cannot be opened.
    public func open() throws {
        guard !isOpen else { return }

        // Ensure directory exists
        let directory = databaseURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(
            at: directory,
            withIntermediateDirectories: true,
            attributes: [.protectionKey: FileProtectionType.completeUnlessOpen]
        )

        // Set file protection
        try FileManager.default.setAttributes(
            [.protectionKey: FileProtectionType.completeUnlessOpen],
            ofItemAtPath: directory.path
        )

        // Open SQLite database
        var db: OpaquePointer?
        let result = sqlite3_open(databaseURL.path, &db)
        guard result == SQLITE_OK, let validDb = db else {
            let errorMessage = db.flatMap { String(cString: sqlite3_errmsg($0)) } ?? "Unknown error"
            throw SecureDatabaseError.databaseOpenFailed(errorMessage)
        }

        self.database = validDb

        // Enable WAL mode for better concurrent performance
        try execute("PRAGMA journal_mode=WAL;")

        // Create tables
        try execute("""
            CREATE TABLE IF NOT EXISTS records (
                id TEXT PRIMARY KEY,
                data BLOB NOT NULL,
                created_at REAL NOT NULL,
                type TEXT NOT NULL
            );
        """)

        // Create index on type for filtered queries
        try execute("CREATE INDEX IF NOT EXISTS idx_records_type ON records(type);")

        // Create index on created_at for ordered queries
        try execute("CREATE INDEX IF NOT EXISTS idx_records_created_at ON records(created_at);")

        // Ensure encryption key exists
        try ensureEncryptionKey()

        isOpen = true

        PMSSLogger.shared.debug(
            "Secure database opened",
            module: Self.logModule
        )
    }

    /// Closes the database connection.
    public func close() {
        guard isOpen, let db = database else { return }
        sqlite3_close(db)
        database = nil
        isOpen = false
        encryptionKey = nil

        PMSSLogger.shared.debug(
            "Secure database closed",
            module: Self.logModule
        )
    }

    // MARK: - CRUD Operations

    /// Inserts a record into the database.
    ///
    /// The data is encrypted with AES-256-GCM before storage.
    ///
    /// - Parameters:
    ///   - id: Unique record identifier.
    ///   - data: The data to store.
    ///   - type: Record type tag for categorization.
    /// - Throws: ``SecureDatabaseError`` if encryption or insertion fails.
    public func insert(id: String, data: Data, type: String) throws {
        try ensureOpen()

        let key = try getEncryptionKey()
        let encryptedData = try encryptData(data, using: key)
        let createdAt = Date().timeIntervalSince1970

        let sql = "INSERT OR REPLACE INTO records (id, data, created_at, type) VALUES (?, ?, ?, ?);"
        guard let db = database else {
            throw SecureDatabaseError.databaseOpenFailed("Database not available")
        }

        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK else {
            throw SecureDatabaseError.queryFailed(String(cString: sqlite3_errmsg(db)))
        }
        defer { sqlite3_finalize(statement) }

        sqlite3_bind_text(statement, 1, (id as NSString).utf8String, -1, nil)
        _ = encryptedData.withUnsafeBytes { bytes in
            sqlite3_bind_blob(statement, 2, bytes.baseAddress, Int32(encryptedData.count), nil)
        }
        sqlite3_bind_double(statement, 3, createdAt)
        sqlite3_bind_text(statement, 4, (type as NSString).utf8String, -1, nil)

        guard sqlite3_step(statement) == SQLITE_DONE else {
            throw SecureDatabaseError.queryFailed(String(cString: sqlite3_errmsg(db)))
        }

        PMSSLogger.shared.debug(
            "Inserted record: \(id) (type: \(type))",
            module: Self.logModule
        )
    }

    /// Retrieves a record by its identifier.
    ///
    /// - Parameter id: The record identifier.
    /// - Returns: The decrypted ``Record``.
    /// - Throws: ``SecureDatabaseError`` if the record is not found or decryption fails.
    public func fetch(id: String) throws -> Record {
        try ensureOpen()

        let sql = "SELECT id, data, created_at, type FROM records WHERE id = ?;"
        guard let db = database else {
            throw SecureDatabaseError.databaseOpenFailed("Database not available")
        }

        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK else {
            throw SecureDatabaseError.queryFailed(String(cString: sqlite3_errmsg(db)))
        }
        defer { sqlite3_finalize(statement) }

        sqlite3_bind_text(statement, 1, (id as NSString).utf8String, -1, nil)

        guard sqlite3_step(statement) == SQLITE_ROW else {
            throw SecureDatabaseError.recordNotFound(id)
        }

        return try extractRecord(from: statement)
    }

    /// Retrieves all records of a given type, ordered by creation date.
    ///
    /// - Parameters:
    ///   - type: The record type to filter by.
    ///   - limit: Maximum number of records to return. Defaults to 100.
    /// - Returns: An array of decrypted ``Record`` instances.
    /// - Throws: ``SecureDatabaseError`` if the query or decryption fails.
    public func fetchAll(type: String, limit: Int = 100) throws -> [Record] {
        try ensureOpen()

        let sql = "SELECT id, data, created_at, type FROM records WHERE type = ? ORDER BY created_at ASC LIMIT ?;"
        guard let db = database else {
            throw SecureDatabaseError.databaseOpenFailed("Database not available")
        }

        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK else {
            throw SecureDatabaseError.queryFailed(String(cString: sqlite3_errmsg(db)))
        }
        defer { sqlite3_finalize(statement) }

        sqlite3_bind_text(statement, 1, (type as NSString).utf8String, -1, nil)
        sqlite3_bind_int(statement, 2, Int32(limit))

        var records: [Record] = []
        while sqlite3_step(statement) == SQLITE_ROW {
            if let record = try? extractRecord(from: statement) {
                records.append(record)
            }
        }

        return records
    }

    /// Deletes a record by its identifier.
    ///
    /// - Parameter id: The record identifier to delete.
    /// - Throws: ``SecureDatabaseError`` if the deletion fails.
    public func delete(id: String) throws {
        try ensureOpen()

        let sql = "DELETE FROM records WHERE id = ?;"
        guard let db = database else {
            throw SecureDatabaseError.databaseOpenFailed("Database not available")
        }

        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK else {
            throw SecureDatabaseError.queryFailed(String(cString: sqlite3_errmsg(db)))
        }
        defer { sqlite3_finalize(statement) }

        sqlite3_bind_text(statement, 1, (id as NSString).utf8String, -1, nil)

        guard sqlite3_step(statement) == SQLITE_DONE else {
            throw SecureDatabaseError.queryFailed(String(cString: sqlite3_errmsg(db)))
        }

        PMSSLogger.shared.debug(
            "Deleted record: \(id)",
            module: Self.logModule
        )
    }

    /// Deletes all records of a given type.
    ///
    /// - Parameter type: The record type to delete.
    /// - Returns: The number of deleted records.
    /// - Throws: ``SecureDatabaseError`` if the deletion fails.
    @discardableResult
    public func deleteAll(type: String) throws -> Int {
        try ensureOpen()

        let sql = "DELETE FROM records WHERE type = ?;"
        guard let db = database else {
            throw SecureDatabaseError.databaseOpenFailed("Database not available")
        }

        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK else {
            throw SecureDatabaseError.queryFailed(String(cString: sqlite3_errmsg(db)))
        }
        defer { sqlite3_finalize(statement) }

        sqlite3_bind_text(statement, 1, (type as NSString).utf8String, -1, nil)

        guard sqlite3_step(statement) == SQLITE_DONE else {
            throw SecureDatabaseError.queryFailed(String(cString: sqlite3_errmsg(db)))
        }

        let changes = Int(sqlite3_changes(db))

        PMSSLogger.shared.debug(
            "Deleted \(changes) records of type: \(type)",
            module: Self.logModule
        )

        return changes
    }

    /// Returns the total number of records in the database.
    ///
    /// - Returns: The record count.
    /// - Throws: ``SecureDatabaseError`` if the query fails.
    public func count() throws -> Int {
        try ensureOpen()

        let sql = "SELECT COUNT(*) FROM records;"
        guard let db = database else {
            throw SecureDatabaseError.databaseOpenFailed("Database not available")
        }

        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK else {
            throw SecureDatabaseError.queryFailed(String(cString: sqlite3_errmsg(db)))
        }
        defer { sqlite3_finalize(statement) }

        guard sqlite3_step(statement) == SQLITE_ROW else {
            throw SecureDatabaseError.queryFailed("Failed to count records")
        }

        return Int(sqlite3_column_int(statement, 0))
    }

    /// Returns the number of records of a given type.
    ///
    /// - Parameter type: The record type to count.
    /// - Returns: The record count for the type.
    /// - Throws: ``SecureDatabaseError`` if the query fails.
    public func count(type: String) throws -> Int {
        try ensureOpen()

        let sql = "SELECT COUNT(*) FROM records WHERE type = ?;"
        guard let db = database else {
            throw SecureDatabaseError.databaseOpenFailed("Database not available")
        }

        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK else {
            throw SecureDatabaseError.queryFailed(String(cString: sqlite3_errmsg(db)))
        }
        defer { sqlite3_finalize(statement) }

        sqlite3_bind_text(statement, 1, (type as NSString).utf8String, -1, nil)

        guard sqlite3_step(statement) == SQLITE_ROW else {
            throw SecureDatabaseError.queryFailed("Failed to count records")
        }

        return Int(sqlite3_column_int(statement, 0))
    }

    /// Deletes all records from the database.
    ///
    /// - Throws: ``SecureDatabaseError`` if the operation fails.
    public func clearAll() throws {
        try ensureOpen()
        try execute("DELETE FROM records;")

        PMSSLogger.shared.info(
            "Secure database cleared",
            module: Self.logModule
        )
    }

    // MARK: - Private Helpers

    /// Ensures the database is open.
    private func ensureOpen() throws {
        if !isOpen {
            try open()
        }
    }

    /// Executes a raw SQL statement.
    private func execute(_ sql: String) throws {
        guard let db = database else {
            throw SecureDatabaseError.databaseOpenFailed("Database not available")
        }

        var errorMessage: UnsafeMutablePointer<CChar>?
        let result = sqlite3_exec(db, sql, nil, nil, &errorMessage)

        if result != SQLITE_OK {
            let message = errorMessage.map { String(cString: $0) } ?? "Unknown error"
            sqlite3_free(errorMessage)
            throw SecureDatabaseError.queryFailed(message)
        }
    }

    /// Extracts a Record from a SQLite statement.
    private func extractRecord(from statement: OpaquePointer?) throws -> Record {
        guard let statement = statement else {
            throw SecureDatabaseError.queryFailed("Nil statement")
        }

        let id = String(cString: sqlite3_column_text(statement, 0))

        let blobPointer = sqlite3_column_blob(statement, 1)
        let blobSize = sqlite3_column_bytes(statement, 1)
        let encryptedData: Data
        if let pointer = blobPointer, blobSize > 0 {
            encryptedData = Data(bytes: pointer, count: Int(blobSize))
        } else {
            throw SecureDatabaseError.decryptionFailed("Empty data for record: \(id)")
        }

        let createdAt = Date(timeIntervalSince1970: sqlite3_column_double(statement, 2))
        let type = String(cString: sqlite3_column_text(statement, 3))

        let key = try getEncryptionKey()
        let data = try decryptData(encryptedData, using: key)

        return Record(id: id, data: data, createdAt: createdAt, type: type)
    }

    /// Ensures the database encryption key exists.
    private func ensureEncryptionKey() throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.paymedia.pmss.keystore",
            kSecAttrAccount as String: Self.encryptionKeyTag,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)

        if status == errSecItemNotFound {
            var keyBytes = [UInt8](repeating: 0, count: 32)
            guard SecRandomCopyBytes(kSecRandomDefault, keyBytes.count, &keyBytes) == errSecSuccess else {
                throw SecureDatabaseError.keyError("Failed to generate encryption key")
            }

            let addQuery: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: "com.paymedia.pmss.keystore",
                kSecAttrAccount as String: Self.encryptionKeyTag,
                kSecValueData as String: Data(keyBytes),
                kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                kSecAttrSynchronizable as String: kCFBooleanFalse as Any
            ]

            let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
            guard addStatus == errSecSuccess else {
                throw SecureDatabaseError.keyError("Failed to store encryption key: \(addStatus)")
            }

            encryptionKey = SymmetricKey(data: Data(keyBytes))
        } else if status == errSecSuccess, let keyData = result as? Data {
            encryptionKey = SymmetricKey(data: keyData)
        } else {
            throw SecureDatabaseError.keyError("Failed to retrieve encryption key: \(status)")
        }
    }

    /// Retrieves the database encryption key.
    private func getEncryptionKey() throws -> SymmetricKey {
        if let cached = encryptionKey {
            return cached
        }

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.paymedia.pmss.keystore",
            kSecAttrAccount as String: Self.encryptionKeyTag,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)

        guard status == errSecSuccess, let keyData = result as? Data else {
            throw SecureDatabaseError.keyError("Encryption key not found")
        }

        let key = SymmetricKey(data: keyData)
        encryptionKey = key
        return key
    }

    /// Encrypts data with AES-256-GCM.
    private func encryptData(_ data: Data, using key: SymmetricKey) throws -> Data {
        do {
            let sealedBox = try AES.GCM.seal(data, using: key)
            guard let combined = sealedBox.combined else {
                throw SecureDatabaseError.encryptionFailed("Failed to combine sealed box")
            }
            return combined
        } catch let error as SecureDatabaseError {
            throw error
        } catch {
            throw SecureDatabaseError.encryptionFailed("AES-GCM encryption failed: \(error)")
        }
    }

    /// Decrypts AES-256-GCM encrypted data.
    private func decryptData(_ data: Data, using key: SymmetricKey) throws -> Data {
        do {
            let sealedBox = try AES.GCM.SealedBox(combined: data)
            return try AES.GCM.open(sealedBox, using: key)
        } catch {
            throw SecureDatabaseError.decryptionFailed("AES-GCM decryption failed: \(error)")
        }
    }
}
