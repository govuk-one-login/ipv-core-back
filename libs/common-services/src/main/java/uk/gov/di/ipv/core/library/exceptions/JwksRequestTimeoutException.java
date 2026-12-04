package uk.gov.di.ipv.core.library.exceptions;

public class JwksRequestTimeoutException extends Exception {
    public JwksRequestTimeoutException(String message, Exception e) {
        super(message, e);
    }
}
