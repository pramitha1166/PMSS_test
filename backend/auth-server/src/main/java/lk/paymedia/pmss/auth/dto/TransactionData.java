package lk.paymedia.pmss.auth.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;

import java.math.BigDecimal;

/**
 * Immutable representation of a financial transaction to be signed.
 *
 * @param payee     the beneficiary name or account identifier
 * @param amount    the transaction amount
 * @param currency  ISO 4217 currency code (e.g. "USD", "LKR")
 * @param reference a unique transaction reference or description
 */
public record TransactionData(
        @NotBlank(message = "payee is required")
        String payee,

        @NotNull(message = "amount is required")
        @Positive(message = "amount must be positive")
        BigDecimal amount,

        @NotBlank(message = "currency is required")
        String currency,

        String reference
) {
}
