package uk.gov.di.ipv.core.library.exceptions;

public class JwksRequestTimeoutException extends Exception {
    public JwksRequestTimeoutException(String message, Throwable e) {
        super(message, e);
    }
}
