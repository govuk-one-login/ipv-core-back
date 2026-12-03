package uk.gov.di.ipv.core.issueclientaccesstoken.exception;

import uk.gov.di.ipv.core.library.exceptions.JwksRequestTimeoutException;

public class UncheckedJwksRequestTimeoutException extends RuntimeException {
    public UncheckedJwksRequestTimeoutException(JwksRequestTimeoutException cause) {
        super(cause.getMessage(), cause);
    }

    @Override
    public synchronized JwksRequestTimeoutException getCause() {
        return (JwksRequestTimeoutException) super.getCause();
    }
}
