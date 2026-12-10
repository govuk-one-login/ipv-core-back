package uk.gov.di.ipv.core.library.exceptions;

public class JwksRequestTimeoutException extends RuntimeException {
    public JwksRequestTimeoutException(String message, Throwable e) {
        super(message, e);
    }
}
