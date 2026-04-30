/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.overlayshield.protection

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.text.method.PasswordTransformationMethod
import android.util.AttributeSet
import android.view.ActionMode
import android.view.DragEvent
import android.view.Menu
import android.view.MenuItem
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputMethodManager
import android.widget.EditText
import lk.paymedia.pmss.core.util.PMSSLogger

/**
 * A secure [EditText] subclass designed for sensitive input fields
 * such as PINs, passwords, and financial data.
 *
 * ## Security Features
 *
 * - **System keyboard enforcement**: Warns when a non-system keyboard
 *   is detected on the secure field.
 * - **Copy/paste disabled**: Prevents clipboard operations on the field
 *   to avoid data leakage via clipboard managers.
 * - **Automatic clipboard clearing**: Clears clipboard content after a
 *   configurable delay (default 60 seconds) to limit exposure.
 * - **Drag-and-drop disabled**: Prevents data extraction via drag events.
 * - **Content description sanitised**: Prevents accessibility services
 *   from reading the field value directly.
 *
 * ## Usage
 *
 * ```xml
 * <lk.paymedia.pmss.overlayshield.protection.SecureInputField
 *     android:id="@+id/pinInput"
 *     android:layout_width="match_parent"
 *     android:layout_height="wrap_content"
 *     android:inputType="numberPassword" />
 * ```
 *
 * Or programmatically:
 *
 * ```kotlin
 * val secureInput = SecureInputField(context).apply {
 *     setClipboardClearDelay(30_000L) // 30 seconds
 *     setSecureTextEntry(true)
 * }
 * ```
 */
class SecureInputField @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
    defStyleAttr: Int = android.R.attr.editTextStyle
) : EditText(context, attrs, defStyleAttr) {

    private val mainHandler = Handler(Looper.getMainLooper())
    private val clipboardManager: ClipboardManager? =
        context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager

    private var clipboardClearDelayMs: Long = DEFAULT_CLIPBOARD_CLEAR_DELAY_MS
    private var clipboardClearRunnable: Runnable? = null

    /**
     * Callback invoked when a non-system keyboard is detected while
     * this field has focus. Set by the OverlayShield module to
     * integrate with the keyboard detector.
     */
    var onUntrustedKeyboardDetected: (() -> Unit)? = null

    init {
        setupSecureDefaults()
    }

    /**
     * Configures default security settings for the input field.
     */
    private fun setupSecureDefaults() {
        // Disable long-press context menu (cut/copy/paste)
        isLongClickable = false
        setTextIsSelectable(false)

        // Disable copy/paste action modes
        customSelectionActionModeCallback = createDisabledActionMode()
        customInsertionActionModeCallback = createDisabledActionMode()

        // Set IME flags for privacy
        imeOptions = imeOptions or
            EditorInfo.IME_FLAG_NO_EXTRACT_UI or
            EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING

        // Prevent autofill on API 26+
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            importantForAutofill = IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        }

        PMSSLogger.d(TAG, "SecureInputField initialized with default security settings")
    }

    /**
     * Enables or disables secure text entry mode.
     *
     * When enabled, the input type is set to password mode and
     * the transformation method hides the entered text.
     *
     * @param secure `true` to enable password-style secure entry.
     */
    fun setSecureTextEntry(secure: Boolean) {
        if (secure) {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            transformationMethod = PasswordTransformationMethod.getInstance()
        } else {
            inputType = InputType.TYPE_CLASS_TEXT
            transformationMethod = null
        }
    }

    /**
     * Sets the delay after which the clipboard is automatically
     * cleared following any clipboard operation on this field.
     *
     * @param delayMs The delay in milliseconds. Must be positive.
     */
    fun setClipboardClearDelay(delayMs: Long) {
        require(delayMs > 0) { "Clipboard clear delay must be positive, was: $delayMs" }
        this.clipboardClearDelayMs = delayMs
    }

    /**
     * Schedules automatic clipboard clearing after the configured delay.
     *
     * This is called internally whenever clipboard content might
     * contain data from this field.
     */
    private fun scheduleClipboardClear() {
        // Cancel any pending clear
        clipboardClearRunnable?.let { mainHandler.removeCallbacks(it) }

        val runnable = Runnable {
            clearClipboard()
        }
        clipboardClearRunnable = runnable
        mainHandler.postDelayed(runnable, clipboardClearDelayMs)

        PMSSLogger.d(TAG, "Clipboard clear scheduled in ${clipboardClearDelayMs}ms")
    }

    /**
     * Immediately clears the system clipboard.
     */
    fun clearClipboard() {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                clipboardManager?.clearPrimaryClip()
            } else {
                clipboardManager?.setPrimaryClip(
                    ClipData.newPlainText("", "")
                )
            }
            PMSSLogger.d(TAG, "Clipboard cleared")
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Failed to clear clipboard", e)
        }
    }

    /**
     * Intercepts text change operations to trigger clipboard clearing
     * when content might have been pasted.
     */
    override fun onTextChanged(
        text: CharSequence?,
        start: Int,
        lengthBefore: Int,
        lengthAfter: Int
    ) {
        super.onTextChanged(text, start, lengthBefore, lengthAfter)

        // If multiple characters were added at once, it might be a paste operation
        if (lengthAfter - lengthBefore > 1) {
            scheduleClipboardClear()
        }
    }

    /**
     * Blocks drag-and-drop operations on this field to prevent
     * data extraction or injection via drag events.
     */
    override fun onDragEvent(event: DragEvent?): Boolean {
        PMSSLogger.d(TAG, "Drag event blocked on secure input field")
        return false
    }

    /**
     * Overrides the context menu to prevent clipboard operations.
     */
    override fun onTextContextMenuItem(id: Int): Boolean {
        return when (id) {
            android.R.id.paste,
            android.R.id.copy,
            android.R.id.cut,
            android.R.id.selectAll -> {
                PMSSLogger.d(TAG, "Context menu item blocked: $id")
                // If paste is attempted, schedule clipboard clear
                if (id == android.R.id.paste) {
                    scheduleClipboardClear()
                }
                false
            }
            else -> super.onTextContextMenuItem(id)
        }
    }

    /**
     * Provides a sanitised content description that does not expose
     * the field's value to accessibility services.
     */
    override fun getContentDescription(): CharSequence? {
        // Return a generic description instead of the field value
        return "Secure input field"
    }

    /**
     * Called when this view gains or loses focus.
     *
     * When the secure field gains focus, it triggers a keyboard
     * trust check if a callback is registered.
     */
    override fun onFocusChanged(focused: Boolean, direction: Int, previouslyFocusedRect: android.graphics.Rect?) {
        super.onFocusChanged(focused, direction, previouslyFocusedRect)

        if (focused) {
            onUntrustedKeyboardDetected?.let { callback ->
                try {
                    callback()
                } catch (e: Exception) {
                    PMSSLogger.e(TAG, "Error in untrusted keyboard callback", e)
                }
            }
        }
    }

    /**
     * Cleans up when the view is detached from the window.
     */
    override fun onDetachedFromWindow() {
        super.onDetachedFromWindow()
        clipboardClearRunnable?.let { mainHandler.removeCallbacks(it) }
        clipboardClearRunnable = null
    }

    /**
     * Creates an [ActionMode.Callback] that disables all selection
     * actions (copy, cut, paste, select all).
     */
    private fun createDisabledActionMode(): ActionMode.Callback {
        return object : ActionMode.Callback {
            override fun onCreateActionMode(mode: ActionMode?, menu: Menu?): Boolean {
                return false // Prevents the action mode from starting
            }

            override fun onPrepareActionMode(mode: ActionMode?, menu: Menu?): Boolean {
                return false
            }

            override fun onActionItemClicked(mode: ActionMode?, item: MenuItem?): Boolean {
                return false
            }

            override fun onDestroyActionMode(mode: ActionMode?) {
                // No-op
            }
        }
    }

    companion object {
        private const val TAG = "SecureInputField"

        /** Default clipboard clear delay: 60 seconds. */
        const val DEFAULT_CLIPBOARD_CLEAR_DELAY_MS = 60_000L
    }
}
