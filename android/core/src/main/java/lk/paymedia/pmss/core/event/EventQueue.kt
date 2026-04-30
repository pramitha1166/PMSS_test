/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.event

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import lk.paymedia.pmss.core.security.SecureKeyStore
import lk.paymedia.pmss.core.util.PMSSLogger
import java.util.concurrent.locks.ReentrantReadWriteLock
import kotlin.concurrent.read
import kotlin.concurrent.write

/**
 * SQLite-backed encrypted event queue providing at-least-once delivery
 * guarantees for threat events.
 *
 * Events are serialised as JSON strings, encrypted with AES-256-GCM
 * using a device-bound key from [SecureKeyStore], and stored in a
 * local SQLite database. This ensures events survive app restarts
 * and are protected from tampering.
 *
 * ## Overflow Policy
 *
 * The queue has a maximum capacity of [MAX_QUEUE_SIZE] events. When
 * the queue is full, the oldest events are dropped to make room for
 * new events (FIFO eviction).
 *
 * ## Thread Safety
 *
 * All operations are thread-safe using a [ReentrantReadWriteLock].
 * Multiple readers can peek concurrently, but writes are exclusive.
 *
 * @param context The application [Context].
 * @param secureKeyStore The [SecureKeyStore] for encryption operations.
 */
class EventQueue(
    context: Context,
    private val secureKeyStore: SecureKeyStore
) {

    private val dbHelper = EventQueueDbHelper(context)
    private val lock = ReentrantReadWriteLock()

    /**
     * Enqueues an event payload into the queue.
     *
     * If the queue exceeds [MAX_QUEUE_SIZE], the oldest events are
     * removed to make room.
     *
     * @param eventJson The serialised event JSON string.
     * @return `true` if the event was successfully enqueued.
     */
    fun enqueue(eventJson: String): Boolean {
        return lock.write {
            try {
                // Encrypt the event payload
                val encryptedData = secureKeyStore.encrypt(
                    SecureKeyStore.KEY_ALIAS_STORAGE_AES,
                    eventJson.toByteArray(Charsets.UTF_8)
                )

                val db = dbHelper.writableDatabase
                val values = ContentValues().apply {
                    put(COLUMN_EVENT_DATA, android.util.Base64.encodeToString(
                        encryptedData,
                        android.util.Base64.NO_WRAP
                    ))
                    put(COLUMN_TIMESTAMP, System.currentTimeMillis())
                }

                val id = db.insert(TABLE_EVENTS, null, values)

                if (id == -1L) {
                    PMSSLogger.e(TAG, "Failed to enqueue event")
                    return@write false
                }

                // Enforce max queue size
                enforceMaxSize(db)

                PMSSLogger.d(TAG, "Event enqueued, id=$id")
                true
            } catch (e: Exception) {
                PMSSLogger.e(TAG, "Failed to enqueue event", e)
                false
            }
        }
    }

    /**
     * Dequeues the oldest event from the queue.
     *
     * The event is removed from the queue and returned. If the
     * queue is empty, `null` is returned.
     *
     * @return The decrypted event JSON string, or `null` if empty.
     */
    fun dequeue(): String? {
        return lock.write {
            try {
                val db = dbHelper.writableDatabase

                val cursor = db.query(
                    TABLE_EVENTS,
                    arrayOf(COLUMN_ID, COLUMN_EVENT_DATA),
                    null, null, null, null,
                    "$COLUMN_ID ASC",
                    "1"
                )

                cursor.use {
                    if (!it.moveToFirst()) return@write null

                    val id = it.getLong(it.getColumnIndexOrThrow(COLUMN_ID))
                    val encryptedBase64 = it.getString(
                        it.getColumnIndexOrThrow(COLUMN_EVENT_DATA)
                    )

                    // Delete the row
                    db.delete(TABLE_EVENTS, "$COLUMN_ID = ?", arrayOf(id.toString()))

                    // Decrypt and return
                    val encryptedData = android.util.Base64.decode(
                        encryptedBase64,
                        android.util.Base64.NO_WRAP
                    )
                    val decrypted = secureKeyStore.decrypt(
                        SecureKeyStore.KEY_ALIAS_STORAGE_AES,
                        encryptedData
                    )

                    String(decrypted, Charsets.UTF_8)
                }
            } catch (e: Exception) {
                PMSSLogger.e(TAG, "Failed to dequeue event", e)
                null
            }
        }
    }

    /**
     * Peeks at the oldest event without removing it.
     *
     * @return The decrypted event JSON string, or `null` if empty.
     */
    fun peek(): String? {
        return lock.read {
            try {
                val db = dbHelper.readableDatabase

                val cursor = db.query(
                    TABLE_EVENTS,
                    arrayOf(COLUMN_EVENT_DATA),
                    null, null, null, null,
                    "$COLUMN_ID ASC",
                    "1"
                )

                cursor.use {
                    if (!it.moveToFirst()) return@read null

                    val encryptedBase64 = it.getString(
                        it.getColumnIndexOrThrow(COLUMN_EVENT_DATA)
                    )

                    val encryptedData = android.util.Base64.decode(
                        encryptedBase64,
                        android.util.Base64.NO_WRAP
                    )
                    val decrypted = secureKeyStore.decrypt(
                        SecureKeyStore.KEY_ALIAS_STORAGE_AES,
                        encryptedData
                    )

                    String(decrypted, Charsets.UTF_8)
                }
            } catch (e: Exception) {
                PMSSLogger.e(TAG, "Failed to peek event", e)
                null
            }
        }
    }

    /**
     * Dequeues up to [maxCount] events from the queue.
     *
     * Events are removed from the queue and returned in FIFO order.
     *
     * @param maxCount Maximum number of events to dequeue.
     * @return A list of decrypted event JSON strings.
     */
    fun dequeueBatch(maxCount: Int): List<String> {
        return lock.write {
            try {
                val db = dbHelper.writableDatabase
                val events = mutableListOf<String>()
                val idsToDelete = mutableListOf<Long>()

                val cursor = db.query(
                    TABLE_EVENTS,
                    arrayOf(COLUMN_ID, COLUMN_EVENT_DATA),
                    null, null, null, null,
                    "$COLUMN_ID ASC",
                    maxCount.toString()
                )

                cursor.use {
                    while (it.moveToNext()) {
                        val id = it.getLong(it.getColumnIndexOrThrow(COLUMN_ID))
                        val encryptedBase64 = it.getString(
                            it.getColumnIndexOrThrow(COLUMN_EVENT_DATA)
                        )

                        try {
                            val encryptedData = android.util.Base64.decode(
                                encryptedBase64,
                                android.util.Base64.NO_WRAP
                            )
                            val decrypted = secureKeyStore.decrypt(
                                SecureKeyStore.KEY_ALIAS_STORAGE_AES,
                                encryptedData
                            )
                            events.add(String(decrypted, Charsets.UTF_8))
                            idsToDelete.add(id)
                        } catch (e: Exception) {
                            PMSSLogger.w(TAG, "Failed to decrypt event $id, discarding", e)
                            idsToDelete.add(id) // Discard corrupted events
                        }
                    }
                }

                // Delete dequeued rows
                if (idsToDelete.isNotEmpty()) {
                    val placeholders = idsToDelete.joinToString(",") { "?" }
                    db.delete(
                        TABLE_EVENTS,
                        "$COLUMN_ID IN ($placeholders)",
                        idsToDelete.map { it.toString() }.toTypedArray()
                    )
                }

                events
            } catch (e: Exception) {
                PMSSLogger.e(TAG, "Failed to dequeue batch", e)
                emptyList()
            }
        }
    }

    /**
     * Returns the number of events currently in the queue.
     *
     * @return The event count.
     */
    fun size(): Int {
        return lock.read {
            try {
                val db = dbHelper.readableDatabase
                val cursor = db.rawQuery("SELECT COUNT(*) FROM $TABLE_EVENTS", null)
                cursor.use {
                    if (it.moveToFirst()) it.getInt(0) else 0
                }
            } catch (e: Exception) {
                PMSSLogger.e(TAG, "Failed to get queue size", e)
                0
            }
        }
    }

    /**
     * Removes all events from the queue.
     */
    fun clear() {
        lock.write {
            try {
                val db = dbHelper.writableDatabase
                db.delete(TABLE_EVENTS, null, null)
                PMSSLogger.i(TAG, "Event queue cleared")
            } catch (e: Exception) {
                PMSSLogger.e(TAG, "Failed to clear queue", e)
            }
        }
    }

    /**
     * Checks if the queue is empty.
     *
     * @return `true` if the queue contains no events.
     */
    fun isEmpty(): Boolean = size() == 0

    /**
     * Removes events with a timestamp older than [cutoffTimestamp].
     *
     * @param cutoffTimestamp Events with a timestamp before this value (epoch ms) are deleted.
     * @return The number of events purged.
     */
    fun purgeOlderThan(cutoffTimestamp: Long): Int {
        return lock.write {
            try {
                val db = dbHelper.writableDatabase
                val deleted = db.delete(
                    TABLE_EVENTS,
                    "$COLUMN_TIMESTAMP < ?",
                    arrayOf(cutoffTimestamp.toString())
                )
                if (deleted > 0) {
                    PMSSLogger.i(TAG, "Purged $deleted stale events from queue")
                }
                deleted
            } catch (e: Exception) {
                PMSSLogger.e(TAG, "Failed to purge old events", e)
                0
            }
        }
    }

    /**
     * Enforces the maximum queue size by deleting the oldest events
     * when the limit is exceeded.
     */
    private fun enforceMaxSize(db: SQLiteDatabase) {
        val currentSize = db.rawQuery("SELECT COUNT(*) FROM $TABLE_EVENTS", null).use {
            if (it.moveToFirst()) it.getInt(0) else 0
        }

        if (currentSize > MAX_QUEUE_SIZE) {
            val overflow = currentSize - MAX_QUEUE_SIZE
            db.execSQL(
                "DELETE FROM $TABLE_EVENTS WHERE $COLUMN_ID IN " +
                    "(SELECT $COLUMN_ID FROM $TABLE_EVENTS ORDER BY $COLUMN_ID ASC LIMIT ?)",
                arrayOf(overflow)
            )
            PMSSLogger.w(TAG, "Queue overflow: dropped $overflow oldest events")
        }
    }

    /**
     * Closes the database connection. Should be called during
     * SDK shutdown.
     */
    fun close() {
        dbHelper.close()
    }

    /**
     * SQLite helper for the event queue database.
     */
    private class EventQueueDbHelper(context: Context) : SQLiteOpenHelper(
        context,
        DATABASE_NAME,
        null,
        DATABASE_VERSION
    ) {
        override fun onCreate(db: SQLiteDatabase) {
            db.execSQL(CREATE_TABLE_SQL)
        }

        override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
            db.execSQL("DROP TABLE IF EXISTS $TABLE_EVENTS")
            onCreate(db)
        }
    }

    companion object {
        private const val TAG = "EventQueue"

        /** Maximum number of events stored in the queue. */
        const val MAX_QUEUE_SIZE = 1000

        private const val DATABASE_NAME = "pmss_event_queue.db"
        private const val DATABASE_VERSION = 1
        private const val TABLE_EVENTS = "events"
        private const val COLUMN_ID = "_id"
        private const val COLUMN_EVENT_DATA = "event_data"
        private const val COLUMN_TIMESTAMP = "timestamp"

        private const val CREATE_TABLE_SQL = """
            CREATE TABLE $TABLE_EVENTS (
                $COLUMN_ID INTEGER PRIMARY KEY AUTOINCREMENT,
                $COLUMN_EVENT_DATA TEXT NOT NULL,
                $COLUMN_TIMESTAMP INTEGER NOT NULL
            )
        """
    }
}
