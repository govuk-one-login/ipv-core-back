package uk.gov.di.ipv.core.library.oauthkeyservice;

import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKMatcher;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import uk.gov.di.ipv.core.library.annotations.ExcludeFromGeneratedCoverageReport;
import uk.gov.di.ipv.core.library.dto.OauthCriConfig;
import uk.gov.di.ipv.core.library.exceptions.ConfigException;
import uk.gov.di.ipv.core.library.exceptions.ConfigParameterNotFoundException;
import uk.gov.di.ipv.core.library.exceptions.ConfigParseException;
import uk.gov.di.ipv.core.library.exceptions.JwksRequestTimeoutException;
import uk.gov.di.ipv.core.library.helpers.LogHelper;
import uk.gov.di.ipv.core.library.oauthkeyservice.domain.CachedJWKSet;
import uk.gov.di.ipv.core.library.service.ConfigService;
import uk.gov.di.ipv.core.library.tracing.TracingHttpClient;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import static com.nimbusds.jose.jwk.KeyUse.ENCRYPTION;
import static com.nimbusds.jose.jwk.KeyUse.SIGNATURE;
import static com.nimbusds.oauth2.sdk.http.HTTPResponse.SC_OK;
import static java.time.temporal.ChronoUnit.MINUTES;
import static uk.gov.di.ipv.core.library.helpers.LogHelper.LogField.LOG_CLIENT_ID;
import static uk.gov.di.ipv.core.library.helpers.LogHelper.LogField.LOG_JWKS_REQUEST_TIMEOUT_SECONDS;
import static uk.gov.di.ipv.core.library.helpers.LogHelper.LogField.LOG_JWKS_URL;
import static uk.gov.di.ipv.core.library.helpers.LogHelper.LogField.LOG_KEY_ID;
import static uk.gov.di.ipv.core.library.helpers.LogHelper.LogField.LOG_STATUS_CODE;

public class OAuthKeyService {
    private static final Logger LOGGER = LogManager.getLogger();
    private static final JWKMatcher SIG_USE_MATCHER =
            new JWKMatcher.Builder().keyUse(SIGNATURE).build();
    private static final JWKMatcher ENC_USE_MATCHER =
            new JWKMatcher.Builder().keyUse(ENCRYPTION).build();

    private final Map<URI, CachedJWKSet> cachedJwkSets = new ConcurrentHashMap<>();
    private final HttpClient httpClient;
    private final ConfigService configService;

    @ExcludeFromGeneratedCoverageReport
    public OAuthKeyService(ConfigService configService) {
        this.configService = configService;
        this.httpClient = TracingHttpClient.newHttpClient();
    }

    @ExcludeFromGeneratedCoverageReport
    public OAuthKeyService(ConfigService configService, HttpClient httpClient) {
        this.configService = configService;
        this.httpClient = httpClient;
    }

    public RSAKey getEncryptionKey(OauthCriConfig criConfig) throws JwksRequestTimeoutException {
        var jwksUrl = criConfig.getJwksUrl();
        if (jwksUrl == null) {
            throw new ConfigParameterNotFoundException("JWKS URL is not set in CRI config");
        }
        return getCachedJWKSet(jwksUrl).filter(ENC_USE_MATCHER).getKeys().stream()
                .findFirst()
                .map(JWK::toRSAKey)
                .orElseThrow();
    }

    public ECKey getClientSigningKey(String clientId, JWSHeader jwsHeader)
            throws JwksRequestTimeoutException {
        var keyId = jwsHeader.getKeyID();
        if (keyId == null) {
            LOGGER.error(
                    LogHelper.buildLogMessage("No key ID found in header")
                            .with(LOG_CLIENT_ID.getFieldName(), clientId));
            throw new ConfigParseException(
                    String.format("No key ID found in header for client: %s", clientId));
        }

        var jwksUrl = getClientJwksUrl(clientId);
        if (jwksUrl == null) {
            LOGGER.error(
                    LogHelper.buildLogMessage("JWKS URL not configured")
                            .with(LOG_CLIENT_ID.getFieldName(), clientId));
            throw new ConfigParameterNotFoundException(
                    String.format("JWKS URL not configured for client: %s", clientId));
        }

        var keyByKeyId = getCachedJWKSet(jwksUrl).filter(SIG_USE_MATCHER).getKeyByKeyId(keyId);
        if (keyByKeyId == null) {
            LOGGER.warn(
                    LogHelper.buildLogMessage("Key not found by key ID in JWKS")
                            .with(LOG_KEY_ID.getFieldName(), keyId)
                            .with(LOG_CLIENT_ID.getFieldName(), clientId)
                            .with(LOG_JWKS_URL.getFieldName(), jwksUrl));
            throw new ConfigParseException(
                    String.format("Key %s not found in JWKS for client %s", keyId, clientId));
        }

        LOGGER.info(
                LogHelper.buildLogMessage("Found signing key by key ID")
                        .with(LOG_KEY_ID.getFieldName(), keyId)
                        .with(LOG_CLIENT_ID.getFieldName(), clientId));
        return keyByKeyId.toECKey();
    }

    private URI getClientJwksUrl(String clientId) {
        try {
            var clientConfig = configService.getConfiguration().getClientConfig(clientId);

            if (clientConfig == null) {
                return null;
            }

            return URI.create(clientConfig.getJwksUrl());

        } catch (ConfigParameterNotFoundException
                | NullPointerException
                | IllegalArgumentException e) {
            LOGGER.error(
                    LogHelper.buildErrorMessage(
                            "Could not retrieve a valid JWKS URI from client config: {}",
                            clientId));

            return null;
        }
    }

    private JWKSet getCachedJWKSet(URI jwksUrl) throws JwksRequestTimeoutException {
        // Lock-free fast path: the common case is a fresh cache hit.
        var cachedJWKSet = cachedJwkSets.get(jwksUrl);
        if (cachedJWKSet != null && !cachedJWKSet.isExpired()) {
            return cachedJWKSet.jwkSet();
        }
        return fetchAndCacheJWKSet(jwksUrl);
    }

    private synchronized JWKSet fetchAndCacheJWKSet(URI jwksUrl)
            throws JwksRequestTimeoutException {
        // Re-check under the lock: another thread may have refreshed this entry while we waited.
        var existingCachedJWKSet = cachedJwkSets.get(jwksUrl);
        if (existingCachedJWKSet != null && !existingCachedJWKSet.isExpired()) {
            return existingCachedJWKSet.jwkSet();
        }

        try {
            var newCachedJWKSet = createCachedJWKSet(jwksUrl);
            cachedJwkSets.put(jwksUrl, newCachedJWKSet);
            return newCachedJWKSet.jwkSet();
        } catch (JwksRequestTimeoutException e) {
            if (existingCachedJWKSet == null) {
                throw e;
            }
            LOGGER.warn(
                    LogHelper.buildErrorMessage(
                                    "JWKS request timed out, using expired cached JWK set", e)
                            .with(LOG_JWKS_URL.getFieldName(), jwksUrl));
        } catch (Exception e) {
            LOGGER.error(
                    LogHelper.buildErrorMessage("Error creating cached JWK set", e)
                            .with(LOG_JWKS_URL.getFieldName(), jwksUrl));
            if (existingCachedJWKSet == null) {
                throw new ConfigParseException(
                        "Cached JWK set cannot be retrieved, nor does it have a cached value.");
            }
        }

        return existingCachedJWKSet.jwkSet();
    }

    private CachedJWKSet createCachedJWKSet(URI jwksEndpoint)
            throws IOException, ParseException, ConfigException, JwksRequestTimeoutException {
        return new CachedJWKSet(
                getJWKSetFromJwksEndpoint(jwksEndpoint),
                Instant.now().plus(configService.getOauthKeyCacheDurationMins(), MINUTES));
    }

    private JWKSet getJWKSetFromJwksEndpoint(URI jwksEndpoint)
            throws IOException, ParseException, ConfigException, JwksRequestTimeoutException {
        var timeoutDuration =
                Duration.ofSeconds(configService.getJwksRequestTimeoutDurationSeconds());
        try {
            LOGGER.info(LogHelper.buildLogMessage("Retrieving JWKSet from well-known endpoint"));
            var request =
                    HttpRequest.newBuilder()
                            .uri(jwksEndpoint)
                            .timeout(timeoutDuration)
                            .GET()
                            .build();
            var httpResponse = sendUnwrappingTimeout(request);
            if (httpResponse.statusCode() != SC_OK) {
                LOGGER.error(
                        LogHelper.buildLogMessage("Error retrieving JWKS")
                                .with(LOG_STATUS_CODE.getFieldName(), httpResponse.statusCode())
                                .with(LOG_JWKS_URL.getFieldName(), jwksEndpoint));
                throw new ConfigException("Error retrieving JWKs");
            }

            return JWKSet.parse(httpResponse.body());
        } catch (HttpTimeoutException e) {
            LOGGER.error(
                    LogHelper.buildErrorMessage("JWKS request timed out", e)
                            .with(LOG_JWKS_URL.getFieldName(), jwksEndpoint)
                            .with(
                                    LOG_JWKS_REQUEST_TIMEOUT_SECONDS.getFieldName(),
                                    timeoutDuration.toSeconds()));
            throw new JwksRequestTimeoutException("Request to fetch JWKSet timed out", e);
        } catch (IOException | java.text.ParseException e) {
            LOGGER.error(
                    LogHelper.buildErrorMessage("Error parsing JWKSet key", e)
                            .with(LOG_JWKS_URL.getFieldName(), jwksEndpoint));
            throw e;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            LOGGER.error(
                    LogHelper.buildErrorMessage("Interrupted while trying to fetch JWKSet.", e)
                            .with(LOG_JWKS_URL.getFieldName(), jwksEndpoint));
            throw new ConfigException("Interrupted while trying to fetch JWKSet");
        }
    }

    // TracingHttpClient wraps IOExceptions from its retry attempt in UncheckedIOException,
    // so a timeout on the retry would otherwise bypass the HttpTimeoutException handling.
    private HttpResponse<String> sendUnwrappingTimeout(HttpRequest request)
            throws IOException, InterruptedException {
        try {
            return httpClient.send(request, HttpResponse.BodyHandlers.ofString());
        } catch (UncheckedIOException e) {
            if (e.getCause() instanceof HttpTimeoutException timeoutException) {
                throw timeoutException;
            }
            throw e;
        }
    }
}
