package uk.gov.di.ipv.core.library.oauthkeyservice;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.RSAKey;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.mockito.Captor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import uk.gov.di.ipv.core.library.config.domain.ClientConfig;
import uk.gov.di.ipv.core.library.config.domain.Config;
import uk.gov.di.ipv.core.library.dto.OauthCriConfig;
import uk.gov.di.ipv.core.library.exceptions.ConfigParameterNotFoundException;
import uk.gov.di.ipv.core.library.exceptions.ConfigParseException;
import uk.gov.di.ipv.core.library.exceptions.JwksRequestTimeoutException;
import uk.gov.di.ipv.core.library.service.ConfigService;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.time.Duration;
import java.util.NoSuchElementException;
import java.util.Optional;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.mockito.quality.Strictness.LENIENT;
import static uk.gov.di.ipv.core.library.fixtures.TestFixtures.EC_PRIVATE_KEY_JWK;
import static uk.gov.di.ipv.core.library.fixtures.TestFixtures.EC_PRIVATE_KEY_JWK_WITH_DIFFERENT_KID;
import static uk.gov.di.ipv.core.library.fixtures.TestFixtures.RSA_ENCRYPTION_PUBLIC_JWK;
import static uk.gov.di.ipv.core.library.fixtures.TestFixtures.RSA_ENCRYPTION_PUBLIC_JWK_NO_KEY_USE;

@ExtendWith(MockitoExtension.class)
class OAuthKeyServiceTest {
    private static final JWSHeader JWS_HEADER_WITH_KID =
            new JWSHeader.Builder(JWSAlgorithm.ES256).keyID("test-fixtures-ec-key").build();
    private static final String TEST_JWKS_ENDPOINT = "https://example.com/jwks";
    private static final String TEST_ISSUER = "https://example.com/issuer";
    private static final String TEST_CLIENT_ID = "test-client-id";
    private static final long TEST_JWKS_REQUEST_TIMEOUT_SECONDS = 5L;
    private static OauthCriConfig oauthCriConfig;

    @Captor private ArgumentCaptor<HttpRequest> httpRequestCaptor;
    @Mock private HttpClient mockHttpClient;
    @Mock private HttpResponse<String> mockHttpResponse;
    @Mock private ConfigService mockConfigService;
    @InjectMocks private OAuthKeyService oAuthKeyService;
    @Mock private Config mockConfig;
    @Mock private ClientConfig mockClientConfig;

    @BeforeEach
    void setUpJwksRequestTimeout() {
        lenient()
                .when(mockConfigService.getJwksRequestTimeoutDurationSeconds())
                .thenReturn(TEST_JWKS_REQUEST_TIMEOUT_SECONDS);
    }

    @Nested
    class GetEncryptionKey {
        @BeforeAll
        static void setUp() throws Exception {
            oauthCriConfig =
                    OauthCriConfig.builder()
                            .tokenUrl(new URI(""))
                            .credentialUrl(new URI(""))
                            .authorizeUrl(new URI(""))
                            .clientId("ipv-core")
                            .signingKey("")
                            .jwksUrl(new URI(TEST_JWKS_ENDPOINT))
                            .componentId(TEST_ISSUER)
                            .clientCallbackUrl(new URI(""))
                            .requiresApiKey(false)
                            .requiresAdditionalEvidence(false)
                            .build();
        }

        @BeforeEach
        void beforeEach() throws Exception {
            when(mockConfigService.getOauthKeyCacheDurationMins()).thenReturn(5L);
            when(mockHttpClient.<String>send(any(), any())).thenReturn(mockHttpResponse);
            when(mockHttpResponse.statusCode()).thenReturn(200);
            when(mockHttpResponse.body())
                    .thenReturn(String.format("{\"keys\":[%s]}", RSA_ENCRYPTION_PUBLIC_JWK));
        }

        @Test
        void getEncryptionKeyShouldReturnKeyGivenASuccessfulRequestToJwksEndpoint()
                throws Exception {
            // Act
            var key = oAuthKeyService.getEncryptionKey(oauthCriConfig);

            // Assert
            verify(mockHttpClient).send(httpRequestCaptor.capture(), any());
            assertEquals(RSAKey.parse(RSA_ENCRYPTION_PUBLIC_JWK), key);
        }

        @Test
        void getEncryptionKeyShouldThrowIfResponseHasNoEncryptionKeysAndNoCache() {
            // Set up
            when(mockHttpResponse.body())
                    .thenReturn(
                            String.format("{\"keys\":[%s]}", RSA_ENCRYPTION_PUBLIC_JWK_NO_KEY_USE));

            // Act & Assert
            assertThrows(
                    NoSuchElementException.class,
                    () -> oAuthKeyService.getEncryptionKey(oauthCriConfig));
        }

        @Test
        void getEncryptionKeyShouldThrowIfResponseReturnsEmptyArrayAndNoCache() {
            // Set up
            when(mockHttpResponse.body()).thenReturn("{\"keys\":[]}");

            // Act & Assert
            assertThrows(
                    NoSuchElementException.class,
                    () -> oAuthKeyService.getEncryptionKey(oauthCriConfig));
        }

        @ParameterizedTest
        @ValueSource(ints = {400, 500})
        @MockitoSettings(strictness = LENIENT)
        void getEncryptionKeyShouldThrowIfRequestErrorsAndNoCache(int errorCode) {
            // Set up
            when(mockHttpResponse.statusCode()).thenReturn(errorCode);

            // Act & Assert
            assertThrows(
                    ConfigParseException.class,
                    () -> oAuthKeyService.getEncryptionKey(oauthCriConfig));
        }

        @Test
        @MockitoSettings(strictness = LENIENT)
        void getEncryptionKeyShouldThrowIfRequestThrowsIoExceptionAndNoCache() throws Exception {
            // Arrange
            when(mockHttpClient.<String>send(any(), any()))
                    .thenThrow(new IOException("connection reset"));

            // Act & Assert
            assertThrows(
                    ConfigParseException.class,
                    () -> oAuthKeyService.getEncryptionKey(oauthCriConfig));
        }

        @Test
        @MockitoSettings(strictness = LENIENT)
        void getEncryptionKeyShouldThrowAndRestoreInterruptFlagIfRequestInterrupted()
                throws Exception {
            // Arrange
            when(mockHttpClient.<String>send(any(), any()))
                    .thenThrow(new InterruptedException("interrupted"));

            // Act & Assert
            try {
                assertThrows(
                        ConfigParseException.class,
                        () -> oAuthKeyService.getEncryptionKey(oauthCriConfig));
                assertTrue(Thread.currentThread().isInterrupted());
            } finally {
                Thread.interrupted(); // Clear flag so other tests are unaffected
            }
        }

        @Test
        @MockitoSettings(strictness = LENIENT)
        void getEncryptionKeyShouldThrowIfNoJwksUrlAndNoCache() throws Exception {
            // Arrange
            var oauthConfigNoJwksUrl =
                    OauthCriConfig.builder()
                            .tokenUrl(new URI(""))
                            .credentialUrl(new URI(""))
                            .authorizeUrl(new URI(""))
                            .clientId("ipv-core")
                            .signingKey("")
                            .componentId(TEST_ISSUER)
                            .clientCallbackUrl(new URI(""))
                            .requiresApiKey(false)
                            .requiresAdditionalEvidence(false)
                            .build();

            // Act & Assert
            var exception =
                    assertThrows(
                            ConfigParameterNotFoundException.class,
                            () -> oAuthKeyService.getEncryptionKey(oauthConfigNoJwksUrl));
            assertTrue(exception.getMessage().contains("JWKS URL is not set in CRI config"));
        }

        @Test
        void getEncryptionKeyShouldReturnCachedKeyIfItExistsAndIsNotExpired() throws Exception {
            // First call populates cache with JWKS key
            oAuthKeyService.getEncryptionKey(oauthCriConfig);

            // Second call returns cached key; HTTP not called again
            var secondKey = oAuthKeyService.getEncryptionKey(oauthCriConfig);

            // Assert
            verify(mockHttpClient, times(1)).send(httpRequestCaptor.capture(), any());
            assertEquals(RSAKey.parse(RSA_ENCRYPTION_PUBLIC_JWK), secondKey);
        }

        @Test
        void getEncryptionKeyShouldCallJwksEndpointIfCachedKeyIsExpired() throws Exception {
            // Set up
            when(mockConfigService.getOauthKeyCacheDurationMins()).thenReturn(0L).thenReturn(5L);

            // Act
            // First call to cache key
            oAuthKeyService.getEncryptionKey(oauthCriConfig);

            // Second call
            var secondKey = oAuthKeyService.getEncryptionKey(oauthCriConfig);

            // Assert
            verify(mockHttpClient, times(2)).send(httpRequestCaptor.capture(), any());
            assertEquals(RSAKey.parse(RSA_ENCRYPTION_PUBLIC_JWK), secondKey);
        }

        @ParameterizedTest
        @ValueSource(ints = {400, 500})
        void getEncryptionKeyShouldReturnExpiredCacheIfResponseErrors(int errorCode)
                throws Exception {
            // Arrange - expired cache
            when(mockConfigService.getOauthKeyCacheDurationMins()).thenReturn(0L);
            oAuthKeyService.getEncryptionKey(oauthCriConfig); // First call to cache key

            // Arrange - failed second call
            when(mockHttpResponse.statusCode()).thenReturn(errorCode);

            // Act
            var secondKey = oAuthKeyService.getEncryptionKey(oauthCriConfig);

            // Assert
            assertEquals(RSAKey.parse(RSA_ENCRYPTION_PUBLIC_JWK), secondKey);
        }
    }

    @Nested
    class JwksRequestTimeout {
        private static final Duration EXPECTED_TIMEOUT =
                Duration.ofSeconds(TEST_JWKS_REQUEST_TIMEOUT_SECONDS);

        private OauthCriConfig buildCriConfig() throws Exception {
            return OauthCriConfig.builder()
                    .tokenUrl(new URI(""))
                    .credentialUrl(new URI(""))
                    .authorizeUrl(new URI(""))
                    .clientId("ipv-core")
                    .signingKey("")
                    .jwksUrl(new URI(TEST_JWKS_ENDPOINT))
                    .componentId(TEST_ISSUER)
                    .clientCallbackUrl(new URI(""))
                    .requiresApiKey(false)
                    .requiresAdditionalEvidence(false)
                    .build();
        }

        @Test
        void getEncryptionKeyShouldSetTimeoutOnJwksRequest() throws Exception {
            // Arrange
            when(mockConfigService.getOauthKeyCacheDurationMins()).thenReturn(5L);
            when(mockHttpClient.<String>send(any(), any())).thenReturn(mockHttpResponse);
            when(mockHttpResponse.statusCode()).thenReturn(200);
            when(mockHttpResponse.body())
                    .thenReturn(String.format("{\"keys\":[%s]}", RSA_ENCRYPTION_PUBLIC_JWK));

            // Act
            oAuthKeyService.getEncryptionKey(buildCriConfig());

            // Assert
            verify(mockHttpClient).send(httpRequestCaptor.capture(), any());
            assertEquals(Optional.of(EXPECTED_TIMEOUT), httpRequestCaptor.getValue().timeout());
        }

        @Test
        void getClientSigningKeyShouldSetTimeoutOnJwksRequest() throws Exception {
            // Arrange
            when(mockConfigService.getConfiguration()).thenReturn(mockConfig);
            when(mockConfig.getClientConfig(TEST_CLIENT_ID)).thenReturn(mockClientConfig);
            when(mockClientConfig.getJwksUrl()).thenReturn(TEST_JWKS_ENDPOINT);
            when(mockConfigService.getOauthKeyCacheDurationMins()).thenReturn(5L);
            when(mockHttpClient.<String>send(any(), any())).thenReturn(mockHttpResponse);
            when(mockHttpResponse.statusCode()).thenReturn(200);
            when(mockHttpResponse.body())
                    .thenReturn(String.format("{\"keys\":[%s]}", EC_PRIVATE_KEY_JWK));

            // Act
            oAuthKeyService.getClientSigningKey(TEST_CLIENT_ID, JWS_HEADER_WITH_KID);

            // Assert
            verify(mockHttpClient).send(httpRequestCaptor.capture(), any());
            assertEquals(Optional.of(EXPECTED_TIMEOUT), httpRequestCaptor.getValue().timeout());
        }

        @Test
        void getEncryptionKeyShouldThrowWhenJwksRequestTimesOutAndNoCache() throws Exception {
            // Arrange
            var criConfig = buildCriConfig();
            when(mockHttpClient.<String>send(any(), any()))
                    .thenThrow(new HttpTimeoutException("request timed out"));

            // Act & Assert
            assertThrows(
                    JwksRequestTimeoutException.class,
                    () -> oAuthKeyService.getEncryptionKey(criConfig));
        }

        @Test
        void getClientSigningKeyShouldThrowWhenJwksRequestTimesOutAndNoCache() throws Exception {
            // Arrange
            when(mockConfigService.getConfiguration()).thenReturn(mockConfig);
            when(mockConfig.getClientConfig(TEST_CLIENT_ID)).thenReturn(mockClientConfig);
            when(mockClientConfig.getJwksUrl()).thenReturn(TEST_JWKS_ENDPOINT);
            when(mockHttpClient.<String>send(any(), any()))
                    .thenThrow(new HttpTimeoutException("request timed out"));

            // Act & Assert
            assertThrows(
                    JwksRequestTimeoutException.class,
                    () -> oAuthKeyService.getClientSigningKey(TEST_CLIENT_ID, JWS_HEADER_WITH_KID));
        }

        @Test
        void getEncryptionKeyShouldReturnExpiredCacheIfJwksRequestTimesOut() throws Exception {
            // Arrange
            var criConfig = buildCriConfig();
            when(mockConfigService.getOauthKeyCacheDurationMins()).thenReturn(0L);
            when(mockHttpResponse.statusCode()).thenReturn(200);
            when(mockHttpResponse.body())
                    .thenReturn(String.format("{\"keys\":[%s]}", RSA_ENCRYPTION_PUBLIC_JWK));
            when(mockHttpClient.<String>send(any(), any()))
                    .thenReturn(mockHttpResponse)
                    .thenThrow(new HttpTimeoutException("request timed out"));
            oAuthKeyService.getEncryptionKey(criConfig); // First call to cache key

            // Act
            var secondKey = oAuthKeyService.getEncryptionKey(criConfig);

            // Assert
            verify(mockHttpClient, times(2)).send(any(), any());
            assertEquals(RSAKey.parse(RSA_ENCRYPTION_PUBLIC_JWK), secondKey);
        }

        @Test
        void getClientSigningKeyShouldReturnExpiredCacheIfJwksRequestTimesOut() throws Exception {
            // Arrange
            when(mockConfigService.getConfiguration()).thenReturn(mockConfig);
            when(mockConfig.getClientConfig(TEST_CLIENT_ID)).thenReturn(mockClientConfig);
            when(mockClientConfig.getJwksUrl()).thenReturn(TEST_JWKS_ENDPOINT);
            when(mockConfigService.getOauthKeyCacheDurationMins()).thenReturn(0L);
            when(mockHttpResponse.statusCode()).thenReturn(200);
            when(mockHttpResponse.body())
                    .thenReturn(String.format("{\"keys\":[%s]}", EC_PRIVATE_KEY_JWK));
            when(mockHttpClient.<String>send(any(), any()))
                    .thenReturn(mockHttpResponse)
                    .thenThrow(new HttpTimeoutException("request timed out"));
            oAuthKeyService.getClientSigningKey(
                    TEST_CLIENT_ID, JWS_HEADER_WITH_KID); // First call to cache key

            // Act
            var secondKey =
                    oAuthKeyService.getClientSigningKey(TEST_CLIENT_ID, JWS_HEADER_WITH_KID);

            // Assert
            verify(mockHttpClient, times(2)).send(any(), any());
            assertEquals(ECKey.parse(EC_PRIVATE_KEY_JWK), secondKey);
        }

        @Test
        void getEncryptionKeyShouldThrowWhenRetriedJwksRequestTimesOutAndNoCache()
                throws Exception {
            // Arrange
            var criConfig = buildCriConfig();
            var timeout = new HttpTimeoutException("request timed out");
            when(mockHttpClient.<String>send(any(), any()))
                    .thenThrow(new UncheckedIOException(timeout));

            // Act
            var exception =
                    assertThrows(
                            JwksRequestTimeoutException.class,
                            () -> oAuthKeyService.getEncryptionKey(criConfig));

            // Assert
            assertEquals(timeout, exception.getCause());
        }

        @Test
        void getClientSigningKeyShouldThrowWhenRetriedJwksRequestTimesOutAndNoCache()
                throws Exception {
            // Arrange
            when(mockConfigService.getConfiguration()).thenReturn(mockConfig);
            when(mockConfig.getClientConfig(TEST_CLIENT_ID)).thenReturn(mockClientConfig);
            when(mockClientConfig.getJwksUrl()).thenReturn(TEST_JWKS_ENDPOINT);
            when(mockHttpClient.<String>send(any(), any()))
                    .thenThrow(
                            new UncheckedIOException(
                                    new HttpTimeoutException("request timed out")));

            // Act & Assert
            assertThrows(
                    JwksRequestTimeoutException.class,
                    () -> oAuthKeyService.getClientSigningKey(TEST_CLIENT_ID, JWS_HEADER_WITH_KID));
        }

        @Test
        void getEncryptionKeyShouldReturnExpiredCacheIfRetriedJwksRequestTimesOut()
                throws Exception {
            // Arrange
            var criConfig = buildCriConfig();
            when(mockConfigService.getOauthKeyCacheDurationMins()).thenReturn(0L);
            when(mockHttpResponse.statusCode()).thenReturn(200);
            when(mockHttpResponse.body())
                    .thenReturn(String.format("{\"keys\":[%s]}", RSA_ENCRYPTION_PUBLIC_JWK));
            when(mockHttpClient.<String>send(any(), any()))
                    .thenReturn(mockHttpResponse)
                    .thenThrow(
                            new UncheckedIOException(
                                    new HttpTimeoutException("request timed out")));
            oAuthKeyService.getEncryptionKey(criConfig); // First call to cache key

            // Act
            var secondKey = oAuthKeyService.getEncryptionKey(criConfig);

            // Assert
            verify(mockHttpClient, times(2)).send(any(), any());
            assertEquals(RSAKey.parse(RSA_ENCRYPTION_PUBLIC_JWK), secondKey);
        }

        @Test
        void getEncryptionKeyShouldThrowConfigParseExceptionIfUncheckedNonTimeoutIoAndNoCache()
                throws Exception {
            // Arrange
            var criConfig = buildCriConfig();
            when(mockHttpClient.<String>send(any(), any()))
                    .thenThrow(new UncheckedIOException(new IOException("Connection reset")));

            // Act & Assert
            assertThrows(
                    ConfigParseException.class, () -> oAuthKeyService.getEncryptionKey(criConfig));
        }

        @Test
        @Timeout(10)
        void concurrentCallerShouldUseJwkSetRefreshedWhileWaitingForLock() throws Exception {
            // Arrange
            var criConfig = buildCriConfig();
            when(mockConfigService.getOauthKeyCacheDurationMins()).thenReturn(0L, 10L);
            when(mockHttpResponse.statusCode()).thenReturn(200);
            when(mockHttpResponse.body())
                    .thenReturn(String.format("{\"keys\":[%s]}", RSA_ENCRYPTION_PUBLIC_JWK));

            var firstRefreshStarted = new CountDownLatch(1);
            var releaseFirstRefresh = new CountDownLatch(1);
            when(mockHttpClient.<String>send(any(), any()))
                    .thenReturn(mockHttpResponse)
                    .thenAnswer(
                            invocation -> {
                                firstRefreshStarted.countDown();
                                releaseFirstRefresh.await();
                                return mockHttpResponse;
                            })
                    .thenReturn(mockHttpResponse);

            oAuthKeyService.getEncryptionKey(criConfig);

            var keyA = new AtomicReference<RSAKey>();
            var keyB = new AtomicReference<RSAKey>();
            var failure = new AtomicReference<Throwable>();
            var threadA =
                    new Thread(
                            () ->
                                    captureKey(
                                            () -> oAuthKeyService.getEncryptionKey(criConfig),
                                            keyA,
                                            failure));
            var threadB =
                    new Thread(
                            () ->
                                    captureKey(
                                            () -> oAuthKeyService.getEncryptionKey(criConfig),
                                            keyB,
                                            failure));

            // Act
            threadA.start();
            firstRefreshStarted.await();
            threadB.start();
            while (threadB.getState() != Thread.State.BLOCKED) {
                Thread.onSpinWait();
            }
            releaseFirstRefresh.countDown();
            threadA.join();
            threadB.join();

            // Assert
            assertNull(failure.get());
            verify(mockHttpClient, times(2)).send(any(), any());
            var expectedKey = RSAKey.parse(RSA_ENCRYPTION_PUBLIC_JWK);
            assertEquals(expectedKey, keyA.get());
            assertEquals(expectedKey, keyB.get());
        }

        private void captureKey(
                Callable<RSAKey> call,
                AtomicReference<RSAKey> result,
                AtomicReference<Throwable> failure) {
            try {
                result.set(call.call());
            } catch (Exception e) {
                failure.compareAndSet(null, e);
            }
        }
    }

    @Nested
    @MockitoSettings(strictness = LENIENT)
    class GetClientSigningKey {
        @BeforeEach
        void beforeEach() throws Exception {
            when(mockHttpClient.<String>send(any(), any())).thenReturn(mockHttpResponse);
            when(mockHttpResponse.statusCode()).thenReturn(200);
        }

        @Test
        void shouldReturnKeyByKeyId() throws Exception {
            // Arrange
            when(mockConfigService.getConfiguration()).thenReturn(mockConfig);
            when(mockConfig.getClientConfig(TEST_CLIENT_ID)).thenReturn(mockClientConfig);
            when(mockClientConfig.getJwksUrl()).thenReturn(TEST_JWKS_ENDPOINT);
            when(mockHttpResponse.body())
                    .thenReturn(
                            String.format(
                                    "{\"keys\":[%s, %s, %s]}",
                                    EC_PRIVATE_KEY_JWK,
                                    EC_PRIVATE_KEY_JWK_WITH_DIFFERENT_KID,
                                    RSA_ENCRYPTION_PUBLIC_JWK));

            // Act
            var signingKey =
                    oAuthKeyService.getClientSigningKey(TEST_CLIENT_ID, JWS_HEADER_WITH_KID);

            // Assert
            assertEquals(ECKey.parse(EC_PRIVATE_KEY_JWK), signingKey);
        }

        @Test
        void shouldThrowWhenNoKeyIdInHeader() {
            // Arrange
            var headerNoKid = new JWSHeader.Builder(JWSAlgorithm.ES256).keyID(null).build();

            // Act & Assert
            assertThrows(
                    ConfigParseException.class,
                    () -> oAuthKeyService.getClientSigningKey(TEST_CLIENT_ID, headerNoKid));
        }

        @Test
        void shouldThrowWhenKeyIdNotFoundInJwkSet() {
            // Arrange
            when(mockConfigService.getConfiguration()).thenReturn(mockConfig);
            when(mockConfig.getClientConfig(TEST_CLIENT_ID)).thenReturn(mockClientConfig);
            when(mockClientConfig.getJwksUrl()).thenReturn(TEST_JWKS_ENDPOINT);
            when(mockHttpResponse.body()).thenReturn("{\"keys\":[]}");

            // Act & Assert
            assertThrows(
                    ConfigParseException.class,
                    () -> oAuthKeyService.getClientSigningKey(TEST_CLIENT_ID, JWS_HEADER_WITH_KID));
        }

        @Test
        void shouldThrowIfClientConfigNotFound() {
            // Arrange
            when(mockConfigService.getConfiguration()).thenReturn(mockConfig);
            when(mockConfig.getClientConfig(TEST_CLIENT_ID)).thenReturn(null);

            // Act & Assert
            assertThrows(
                    ConfigParameterNotFoundException.class,
                    () -> oAuthKeyService.getClientSigningKey(TEST_CLIENT_ID, JWS_HEADER_WITH_KID));
        }

        @Test
        void shouldThrowIfClientJwksUrlIsInvalid() {
            // Arrange
            when(mockConfigService.getConfiguration()).thenReturn(mockConfig);
            when(mockConfig.getClientConfig(TEST_CLIENT_ID)).thenReturn(mockClientConfig);
            when(mockClientConfig.getJwksUrl()).thenReturn("not a valid uri");

            // Act & Assert
            assertThrows(
                    ConfigParameterNotFoundException.class,
                    () -> oAuthKeyService.getClientSigningKey(TEST_CLIENT_ID, JWS_HEADER_WITH_KID));
        }

        @Test
        void shouldReturnExpiredCacheIfJwksFetchFails() throws Exception {
            // Arrange
            when(mockConfigService.getOauthKeyCacheDurationMins()).thenReturn(0L);
            when(mockConfigService.getConfiguration()).thenReturn(mockConfig);
            when(mockConfig.getClientConfig(TEST_CLIENT_ID)).thenReturn(mockClientConfig);
            when(mockClientConfig.getJwksUrl()).thenReturn(TEST_JWKS_ENDPOINT);
            when(mockHttpResponse.body())
                    .thenReturn(String.format("{\"keys\":[%s]}", EC_PRIVATE_KEY_JWK));

            // Act
            oAuthKeyService.getClientSigningKey(
                    TEST_CLIENT_ID, JWS_HEADER_WITH_KID); // First call caches

            when(mockHttpResponse.statusCode()).thenReturn(500);
            var secondKey =
                    oAuthKeyService.getClientSigningKey(TEST_CLIENT_ID, JWS_HEADER_WITH_KID);

            // Assert
            assertEquals(ECKey.parse(EC_PRIVATE_KEY_JWK), secondKey);
        }
    }

    @Nested
    class JwksRequestTimeoutAgainstSlowServer {
        private static final long TIMEOUT_SECONDS = 1L;

        private HttpServer slowServer;
        private HttpClient httpClient;
        private final CountDownLatch releaseServer = new CountDownLatch(1);

        @BeforeEach
        void startSlowServer() throws Exception {
            slowServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            slowServer.createContext(
                    "/jwks",
                    exchange -> {
                        try (exchange) {
                            releaseServer.await();
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                        }
                    });
            slowServer.start();
            httpClient = HttpClient.newHttpClient();
            when(mockConfigService.getJwksRequestTimeoutDurationSeconds())
                    .thenReturn(TIMEOUT_SECONDS);
        }

        @AfterEach
        void stopSlowServer() {
            releaseServer.countDown();
            slowServer.stop(0);
            httpClient.shutdownNow();
        }

        @Test
        @Timeout(value = 10, unit = TimeUnit.SECONDS)
        void getEncryptionKeyShouldTimeOutWhenJwksEndpointDoesNotRespond() throws Exception {
            // Arrange
            var jwksUrl =
                    new URI("http://127.0.0.1:" + slowServer.getAddress().getPort() + "/jwks");
            var criConfig =
                    OauthCriConfig.builder()
                            .tokenUrl(new URI(""))
                            .credentialUrl(new URI(""))
                            .authorizeUrl(new URI(""))
                            .clientId("ipv-core")
                            .signingKey("")
                            .jwksUrl(jwksUrl)
                            .componentId(TEST_ISSUER)
                            .clientCallbackUrl(new URI(""))
                            .requiresApiKey(false)
                            .requiresAdditionalEvidence(false)
                            .build();
            var slowOAuthKeyService = new OAuthKeyService(mockConfigService, httpClient);

            // Act
            var start = System.nanoTime();
            var exception =
                    assertThrows(
                            JwksRequestTimeoutException.class,
                            () -> slowOAuthKeyService.getEncryptionKey(criConfig));
            var elapsed = Duration.ofNanos(System.nanoTime() - start);

            // Assert
            assertInstanceOf(HttpTimeoutException.class, exception.getCause());
            assertTrue(elapsed.compareTo(Duration.ofSeconds(TIMEOUT_SECONDS)) >= 0);
        }
    }
}
