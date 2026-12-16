package uk.gov.di.ipv.core.initialiseipvsession;

import com.amazonaws.services.lambda.runtime.Context;
import com.amazonaws.services.lambda.runtime.events.APIGatewayProxyRequestEvent;
import com.amazonaws.services.lambda.runtime.events.APIGatewayProxyResponseEvent;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWEObject;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.RSAEncrypter;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.ErrorObject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.mockito.Captor;
import org.mockito.InOrder;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.Spy;
import org.mockito.junit.jupiter.MockitoExtension;
import software.amazon.awssdk.http.HttpStatusCode;
import uk.gov.di.ipv.core.initialiseipvsession.domain.Essential;
import uk.gov.di.ipv.core.initialiseipvsession.exception.JarValidationException;
import uk.gov.di.ipv.core.initialiseipvsession.exception.RecoverableJarValidationException;
import uk.gov.di.ipv.core.initialiseipvsession.validation.JarValidator;
import uk.gov.di.ipv.core.library.auditing.AuditEvent;
import uk.gov.di.ipv.core.library.auditing.AuditEventTypes;
import uk.gov.di.ipv.core.library.config.domain.ClientConfig;
import uk.gov.di.ipv.core.library.config.domain.Config;
import uk.gov.di.ipv.core.library.domain.ErrorResponse;
import uk.gov.di.ipv.core.library.exceptions.HttpResponseExceptionWithErrorBody;
import uk.gov.di.ipv.core.library.exceptions.JwksRequestTimeoutException;
import uk.gov.di.ipv.core.library.fixtures.TestFixtures;
import uk.gov.di.ipv.core.library.helpers.SecureTokenHelper;
import uk.gov.di.ipv.core.library.persistence.item.ClientOAuthSessionItem;
import uk.gov.di.ipv.core.library.persistence.item.IpvSessionItem;
import uk.gov.di.ipv.core.library.service.AuditService;
import uk.gov.di.ipv.core.library.service.ClientOAuthSessionDetailsService;
import uk.gov.di.ipv.core.library.service.ConfigService;
import uk.gov.di.ipv.core.library.service.IpvSessionService;
import uk.gov.di.ipv.core.library.testhelpers.unit.LogCollector;

import java.net.http.HttpTimeoutException;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.interfaces.ECPrivateKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.text.ParseException;
import java.time.Instant;
import java.util.Base64;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.core.StringContains.containsString;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static uk.gov.di.ipv.core.library.domain.ScopeConstants.REVERIFICATION;
import static uk.gov.di.ipv.core.library.domain.VocabConstants.ADDRESS_CLAIM_NAME;
import static uk.gov.di.ipv.core.library.domain.VocabConstants.CORE_IDENTITY_JWT_CLAIM_NAME;
import static uk.gov.di.ipv.core.library.domain.VocabConstants.EVCS_ACCESS_TOKEN_CLAIM_NAME;
import static uk.gov.di.ipv.core.library.domain.VocabConstants.PASSPORT_CLAIM_NAME;
import static uk.gov.di.ipv.core.library.fixtures.TestFixtures.EC_PRIVATE_KEY;

@ExtendWith(MockitoExtension.class)
class InitialiseIpvSessionHandlerTest {
    public static final String TEST_USER_ID = "test-user-id";
    public static final String TEST_GOVUK_SIGNIN_JOURNEY_ID = "test-journey-id";
    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();
    private static final String TEST_IP_ADDRESS = "192.168.1.100";
    private static final String CLIENT_OAUTH_SESSION_ID =
            SecureTokenHelper.getInstance().generate();
    private static final String RESPONSE_TYPE = "response_type";
    private static final String REDIRECT_URI = "redirect_uri";
    private static final String STATE = "state";
    private static final String CLIENT_ID = "client_id";
    private static final String VTR = "vtr";
    private static final String CLAIMS = "claims";
    private static final String USER_INFO = "userinfo";
    private static final String UPDATE_IDENTITY = "update_identity";
    private static final String VALUES = "values";
    private static final String SCOPE = "scope";
    private static final String INVALID_EVCS_ACCESS_TOKEN = "invalid_evcs_access_token";
    private static final APIGatewayProxyRequestEvent validEvent = new APIGatewayProxyRequestEvent();
    private static final String TEST_EVCS_ACCESS_TOKEN = "TEST_EVCS_ACCESS_TOKEN";
    private static final String REQUEST_GOV_UK_SIGN_IN_JOURNEY_ID_KEY = "govuk_signin_journey_id";
    private static SignedJWT signedJWT;
    private static JWEObject signedEncryptedJwt;
    private static @Spy IpvSessionItem ipvSessionItem;
    private static ClientOAuthSessionItem clientOAuthSessionItem;

    @Captor private ArgumentCaptor<String> stringArgumentCaptor;
    @Captor private ArgumentCaptor<Boolean> booleanArgumentCaptor;
    @Mock private Context mockContext;
    @Mock private IpvSessionService mockIpvSessionService;
    @Mock private ClientOAuthSessionDetailsService mockClientOAuthSessionDetailsService;
    @Mock private ConfigService mockConfigService;
    @Mock private JarValidator mockJarValidator;
    @Mock private AuditService mockAuditService;
    @Mock private Config mockConfig;
    @Mock private ClientConfig mockClientConfig;

    @InjectMocks private InitialiseIpvSessionHandler initialiseIpvSessionHandler;

    @Captor private ArgumentCaptor<ErrorObject> errorObjectArgumentCaptor;

    @BeforeAll
    static void setUpBeforeAll() throws Exception {
        signedJWT = getSignedJWT(getValidClaimsBuilder());
        signedEncryptedJwt = getJwe(signedJWT);

        validEvent.setBody(
                OBJECT_MAPPER.writeValueAsString(
                        Map.of(
                                "clientId",
                                "test-client",
                                "request",
                                signedEncryptedJwt.serialize())));
        validEvent.setHeaders(Map.of("ip-address", TEST_IP_ADDRESS));
    }

    @BeforeEach
    void setUp() {
        ipvSessionItem.setIpvSessionId(SecureTokenHelper.getInstance().generate());
        ipvSessionItem.setClientOAuthSessionId(CLIENT_OAUTH_SESSION_ID);
        ipvSessionItem.setCreationDateTime(Instant.now().toString());
        ipvSessionItem.setClientOAuthSessionId(SecureTokenHelper.getInstance().generate());

        clientOAuthSessionItem = new ClientOAuthSessionItem();
        clientOAuthSessionItem.setClientOAuthSessionId(CLIENT_OAUTH_SESSION_ID);
        clientOAuthSessionItem.setResponseType("test-type");
        clientOAuthSessionItem.setClientId("test-client");
        clientOAuthSessionItem.setRedirectUri("https://example.com");
        clientOAuthSessionItem.setState("test-state");
        clientOAuthSessionItem.setUserId(TEST_USER_ID);
        clientOAuthSessionItem.setVtr(List.of("Cl.Cm.P2"));
        clientOAuthSessionItem.setEvcsAccessToken(TEST_EVCS_ACCESS_TOKEN);
        clientOAuthSessionItem.setReproveIdentity(false);

        lenient()
                .when(mockConfigService.getComponentId())
                .thenReturn("https://core-component.example");
        lenient().when(mockConfigService.getConfiguration()).thenReturn(mockConfig);
        lenient().when(mockConfig.getClientConfig(anyString())).thenReturn(mockClientConfig);
    }

    @AfterEach
    void checkAuditEventWait() {
        InOrder auditInOrder = inOrder(mockAuditService);
        auditInOrder.verify(mockAuditService).awaitAuditEvents();
        auditInOrder.verifyNoMoreInteractions();
    }

    @Test
    void shouldReturnIpvSessionIdAndJourneyIdGivenValidReverificationRequest() throws Exception {
        // Arrange
        signedJWT = getSignedJWT(getValidClaimsBuilder("reverification"));
        signedEncryptedJwt = getJwe(signedJWT);

        validEvent.setBody(
                OBJECT_MAPPER.writeValueAsString(
                        Map.of(
                                "clientId",
                                "test-client",
                                "request",
                                signedEncryptedJwt.serialize())));
        validEvent.setHeaders(Map.of("ip-address", TEST_IP_ADDRESS));

        when(mockIpvSessionService.generateIpvSession(any(), any(), any(), anyBoolean()))
                .thenReturn(ipvSessionItem);
        when(mockClientOAuthSessionDetailsService.generateClientSessionDetails(
                        any(), any(), any(), any(), anyBoolean()))
                .thenReturn(clientOAuthSessionItem);
        when(mockJarValidator.validateRequestJwt(any(), any()))
                .thenReturn(signedJWT.getJWTClaimsSet());

        // Act
        APIGatewayProxyResponseEvent response =
                initialiseIpvSessionHandler.handleRequest(validEvent, mockContext);

        // Assert
        Map<String, Object> responseBody =
                OBJECT_MAPPER.readValue(response.getBody(), new TypeReference<>() {});

        assertEquals(HttpStatusCode.OK, response.getStatusCode());
        assertEquals(2, responseBody.size());
        assertEquals(TEST_GOVUK_SIGNIN_JOURNEY_ID, responseBody.get("govukSigninJourneyId"));
        assertEquals(ipvSessionItem.getIpvSessionId(), responseBody.get("ipvSessionId"));

        ArgumentCaptor<AuditEvent> auditEventCaptor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(mockAuditService, times(2)).sendAuditEvent(auditEventCaptor.capture());
        var auditEventsCaptured = auditEventCaptor.getAllValues();

        assertEquals(AuditEventTypes.IPV_JOURNEY_START, auditEventsCaptured.get(0).getEventName());
        assertEquals(AuditEventTypes.IPV_REVERIFY_START, auditEventsCaptured.get(1).getEventName());

        verify(mockClientOAuthSessionDetailsService)
                .generateClientSessionDetails(
                        any(), any(), any(), stringArgumentCaptor.capture(), anyBoolean());
        assertEquals(TEST_EVCS_ACCESS_TOKEN, stringArgumentCaptor.getValue());
    }

    @Test
    void shouldReturnIpvSessionIdAndJourneyIdAndSendAuditEventWhenProvidedValidReproveRequest()
            throws JsonProcessingException,
                    JarValidationException,
                    ParseException,
                    JwksRequestTimeoutException {
        // Arrange
        clientOAuthSessionItem.setReproveIdentity(true);
        when(mockIpvSessionService.generateIpvSession(any(), any(), any(), anyBoolean()))
                .thenReturn(ipvSessionItem);
        when(mockClientOAuthSessionDetailsService.generateClientSessionDetails(
                        any(), any(), any(), any(), anyBoolean()))
                .thenReturn(clientOAuthSessionItem);
        when(mockJarValidator.validateRequestJwt(any(), any()))
                .thenReturn(signedJWT.getJWTClaimsSet());

        // Act
        APIGatewayProxyResponseEvent response =
                initialiseIpvSessionHandler.handleRequest(validEvent, mockContext);

        // Assert
        Map<String, Object> responseBody =
                OBJECT_MAPPER.readValue(response.getBody(), new TypeReference<>() {});

        assertEquals(HttpStatusCode.OK, response.getStatusCode());
        assertEquals(2, responseBody.size());
        assertEquals(TEST_GOVUK_SIGNIN_JOURNEY_ID, responseBody.get("govukSigninJourneyId"));
        assertEquals(ipvSessionItem.getIpvSessionId(), responseBody.get("ipvSessionId"));

        ArgumentCaptor<AuditEvent> auditEventCaptor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(mockAuditService, times(1)).sendAuditEvent(auditEventCaptor.capture());
        var capturedValues = auditEventCaptor.getAllValues();
        assertEquals(AuditEventTypes.IPV_JOURNEY_START, capturedValues.getFirst().getEventName());

        verify(mockClientOAuthSessionDetailsService)
                .generateClientSessionDetails(
                        any(), any(), any(), stringArgumentCaptor.capture(), anyBoolean());
        assertEquals(TEST_EVCS_ACCESS_TOKEN, stringArgumentCaptor.getValue());
    }

    @Test
    void shouldRecoverIfMissingEvcsAccessToken() throws Exception {
        // Arrange
        when(mockIpvSessionService.generateIpvSession(any(), any(), any(), anyBoolean()))
                .thenReturn(ipvSessionItem);
        var evcsAccessTokenClaims = Map.of(USER_INFO, Map.of());
        when(mockJarValidator.validateRequestJwt(any(), any()))
                .thenReturn(
                        getValidClaimsBuilder()
                                .claim(CLAIMS, evcsAccessTokenClaims)
                                .claim(
                                        REQUEST_GOV_UK_SIGN_IN_JOURNEY_ID_KEY,
                                        TEST_GOVUK_SIGNIN_JOURNEY_ID)
                                .build());

        // Act
        APIGatewayProxyResponseEvent response =
                initialiseIpvSessionHandler.handleRequest(validEvent, mockContext);

        // Assert
        Map<String, Object> responseBody =
                OBJECT_MAPPER.readValue(response.getBody(), new TypeReference<>() {});

        assertEquals(HttpStatusCode.OK, response.getStatusCode());
        assertEquals(2, responseBody.size());
        assertEquals(TEST_GOVUK_SIGNIN_JOURNEY_ID, responseBody.get("govukSigninJourneyId"));
        assertEquals(ipvSessionItem.getIpvSessionId(), responseBody.get("ipvSessionId"));
        verify(mockClientOAuthSessionDetailsService)
                .generateErrorClientSessionDetails(
                        any(String.class),
                        eq("https://example.com"),
                        eq("test-client"),
                        eq("test-state"),
                        eq(TEST_GOVUK_SIGNIN_JOURNEY_ID));

        verify(mockIpvSessionService)
                .generateIpvSession(
                        anyString(), errorObjectArgumentCaptor.capture(), isNull(), anyBoolean());
        var capturedErrorObject = errorObjectArgumentCaptor.getValue();
        assertEquals(INVALID_EVCS_ACCESS_TOKEN, capturedErrorObject.getCode());
        assertEquals(
                "Evcs access token jwt claim not received", capturedErrorObject.getDescription());
    }

    @Test
    void shouldReturnIpvSessionIdAndJourneyIdWhenProvidedValidRequest_andSaveEvcsAccessToken()
            throws JsonProcessingException,
                    JarValidationException,
                    ParseException,
                    JwksRequestTimeoutException {
        // Arrange
        when(mockIpvSessionService.generateIpvSession(any(), any(), any(), anyBoolean()))
                .thenReturn(ipvSessionItem);
        when(mockClientOAuthSessionDetailsService.generateClientSessionDetails(
                        any(), any(), any(), any(), anyBoolean()))
                .thenReturn(clientOAuthSessionItem);
        when(mockJarValidator.validateRequestJwt(any(), any()))
                .thenReturn(signedJWT.getJWTClaimsSet());

        // Act
        APIGatewayProxyResponseEvent response =
                initialiseIpvSessionHandler.handleRequest(validEvent, mockContext);

        // Assert
        Map<String, Object> responseBody =
                OBJECT_MAPPER.readValue(response.getBody(), new TypeReference<>() {});

        assertEquals(HttpStatusCode.OK, response.getStatusCode());
        assertEquals(2, responseBody.size());
        assertEquals(TEST_GOVUK_SIGNIN_JOURNEY_ID, responseBody.get("govukSigninJourneyId"));
        assertEquals(ipvSessionItem.getIpvSessionId(), responseBody.get("ipvSessionId"));

        ArgumentCaptor<AuditEvent> auditEventCaptor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(mockAuditService).sendAuditEvent(auditEventCaptor.capture());
        assertEquals(AuditEventTypes.IPV_JOURNEY_START, auditEventCaptor.getValue().getEventName());

        verify(mockClientOAuthSessionDetailsService)
                .generateClientSessionDetails(
                        any(), any(), any(), stringArgumentCaptor.capture(), anyBoolean());
        assertEquals(TEST_EVCS_ACCESS_TOKEN, stringArgumentCaptor.getValue());
    }

    @ParameterizedTest(name = "updateIdentity={0}")
    @ValueSource(booleans = {true, false})
    void shouldReturnIpvSessionIdAndJourneyIdWhenProvidedValidUpdateIdentityRequest(
            boolean updateIdentity) throws Exception {
        // Arrange
        signedJWT = getSignedJWT(getValidClaimsBuilder(updateIdentity));

        when(mockIpvSessionService.generateIpvSession(any(), any(), any(), anyBoolean()))
                .thenReturn(ipvSessionItem);
        when(mockClientOAuthSessionDetailsService.generateClientSessionDetails(
                        any(), any(), any(), any(), anyBoolean()))
                .thenReturn(clientOAuthSessionItem);
        when(mockJarValidator.validateRequestJwt(any(), any()))
                .thenReturn(signedJWT.getJWTClaimsSet());

        // Act
        APIGatewayProxyResponseEvent response =
                initialiseIpvSessionHandler.handleRequest(validEvent, mockContext);

        // Assert
        Map<String, Object> responseBody =
                OBJECT_MAPPER.readValue(response.getBody(), new TypeReference<>() {});

        assertEquals(HttpStatusCode.OK, response.getStatusCode());
        assertEquals(2, responseBody.size());
        assertEquals(TEST_GOVUK_SIGNIN_JOURNEY_ID, responseBody.get("govukSigninJourneyId"));
        assertEquals(ipvSessionItem.getIpvSessionId(), responseBody.get("ipvSessionId"));

        ArgumentCaptor<AuditEvent> auditEventCaptor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(mockAuditService).sendAuditEvent(auditEventCaptor.capture());
        assertEquals(AuditEventTypes.IPV_JOURNEY_START, auditEventCaptor.getValue().getEventName());

        verify(mockClientOAuthSessionDetailsService)
                .generateClientSessionDetails(
                        any(), any(), any(), any(), booleanArgumentCaptor.capture());
        assertEquals(updateIdentity, booleanArgumentCaptor.getValue());
    }

    @ParameterizedTest
    @MethodSource("getEvcsAccessTokenClaimValuesAndMsg")
    void shouldRecoverIfEvcsAccessClaimsHasMultipleTokenValues(
            Map<String, Map<String, Map<String, List<String>>>> evcsAccessTokenClaims,
            String expectedMessage)
            throws Exception {
        // Arrange
        when(mockIpvSessionService.generateIpvSession(any(), any(), any(), anyBoolean()))
                .thenReturn(ipvSessionItem);
        when(mockJarValidator.validateRequestJwt(any(), any()))
                .thenReturn(getValidClaimsBuilder().claim(CLAIMS, evcsAccessTokenClaims).build());

        // Act
        APIGatewayProxyResponseEvent response =
                initialiseIpvSessionHandler.handleRequest(validEvent, mockContext);

        // Assert
        Map<String, Object> responseBody =
                OBJECT_MAPPER.readValue(response.getBody(), new TypeReference<>() {});

        assertEquals(HttpStatusCode.OK, response.getStatusCode());
        assertEquals(2, responseBody.size());
        assertEquals(TEST_GOVUK_SIGNIN_JOURNEY_ID, responseBody.get("govukSigninJourneyId"));
        assertEquals(ipvSessionItem.getIpvSessionId(), responseBody.get("ipvSessionId"));
        verify(mockClientOAuthSessionDetailsService)
                .generateErrorClientSessionDetails(
                        any(String.class),
                        eq("https://example.com"),
                        eq("test-client"),
                        eq("test-state"),
                        eq(TEST_GOVUK_SIGNIN_JOURNEY_ID));

        verify(mockIpvSessionService)
                .generateIpvSession(
                        anyString(), errorObjectArgumentCaptor.capture(), isNull(), anyBoolean());
        var capturedErrorObject = errorObjectArgumentCaptor.getValue();
        assertEquals(INVALID_EVCS_ACCESS_TOKEN, capturedErrorObject.getCode());
        assertEquals(expectedMessage, capturedErrorObject.getDescription());
    }

    private static Stream<Arguments> getEvcsAccessTokenClaimValuesAndMsg() {
        Map<String, Map<String, Map<String, List<String>>>> testMultiAccessToken =
                Map.of(
                        USER_INFO,
                        Map.of(
                                EVCS_ACCESS_TOKEN_CLAIM_NAME,
                                Map.of(
                                        VALUES,
                                        List.of(
                                                TEST_EVCS_ACCESS_TOKEN,
                                                "test_multi_access_token"))));
        Map<String, List<String>> values = new HashMap<>();
        values.put(VALUES, null);
        return Stream.of(
                Arguments.of(testMultiAccessToken, "2 EVCS access token received - one expected"),
                Arguments.of(
                        Map.of(USER_INFO, Map.of()), "Evcs access token jwt claim not received"),
                Arguments.of(
                        Map.of(USER_INFO, Map.of(EVCS_ACCESS_TOKEN_CLAIM_NAME, values)),
                        "Evcs access token jwt claim received but value is null"));
    }

    @Test
    void shouldReturn504IfClientJwksRequestTimesOut()
            throws JsonProcessingException,
                    JarValidationException,
                    ParseException,
                    JwksRequestTimeoutException {
        // Arrange
        when(mockJarValidator.validateRequestJwt(any(), any()))
                .thenThrow(
                        new JwksRequestTimeoutException(
                                "Request to fetch JWKSet timed out",
                                new HttpTimeoutException("request timed out")));

        // Act
        var response = initialiseIpvSessionHandler.handleRequest(validEvent, mockContext);

        // Assert
        Map<String, Object> responseBody =
                OBJECT_MAPPER.readValue(response.getBody(), new TypeReference<>() {});

        assertEquals(HttpStatusCode.GATEWAY_TIMEOUT, response.getStatusCode());
        assertEquals(ErrorResponse.JWKS_REQUEST_TIMED_OUT.getCode(), responseBody.get("code"));
        assertEquals(
                ErrorResponse.JWKS_REQUEST_TIMED_OUT.getMessage(), responseBody.get("message"));
        verify(mockIpvSessionService, times(0))
                .generateIpvSession(any(), any(), any(), anyBoolean());
    }

    @ParameterizedTest
    @MethodSource("getVtrTestValues")
    void shouldReturn400IfMissingVtr(List<String> vtrList)
            throws JsonProcessingException,
                    InvalidKeySpecException,
                    NoSuchAlgorithmException,
                    JOSEException,
                    ParseException,
                    JarValidationException,
                    JwksRequestTimeoutException {
        // Arrange
        var missingVtrClaimsBuilder = getValidClaimsBuilder();
        missingVtrClaimsBuilder.claim(VTR, vtrList);
        var missingVtrSignedJwt = getSignedJWT(missingVtrClaimsBuilder);
        when(mockJarValidator.validateRequestJwt(any(), any()))
                .thenReturn(missingVtrSignedJwt.getJWTClaimsSet());

        // Act
        APIGatewayProxyResponseEvent response =
                initialiseIpvSessionHandler.handleRequest(validEvent, mockContext);

        // Assert
        Map<String, Object> responseBody =
                OBJECT_MAPPER.readValue(response.getBody(), new TypeReference<>() {});

        assertEquals(HttpStatusCode.BAD_REQUEST, response.getStatusCode());
        assertEquals(ErrorResponse.MISSING_VTR.getCode(), responseBody.get("code"));
        assertEquals(ErrorResponse.MISSING_VTR.getMessage(), responseBody.get("message"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"Cl.Cm.P2", "c1.cm.P2", "INVALID_VOT", "P99"})
    void shouldReturn400IfInvalidVtrValueProvided(String invalidVtr)
            throws JsonProcessingException,
                    InvalidKeySpecException,
                    NoSuchAlgorithmException,
                    JOSEException,
                    ParseException,
                    JarValidationException,
                    JwksRequestTimeoutException {
        // Arrange
        var invalidVtrClaimsBuilder = getValidClaimsBuilder();
        invalidVtrClaimsBuilder.claim(VTR, List.of(invalidVtr));
        var invalidVtrSignedJwt = getSignedJWT(invalidVtrClaimsBuilder);
        when(mockJarValidator.validateRequestJwt(any(), any()))
                .thenReturn(invalidVtrSignedJwt.getJWTClaimsSet());

        // Act
        APIGatewayProxyResponseEvent response =
                initialiseIpvSessionHandler.handleRequest(validEvent, mockContext);

        // Assert
        Map<String, Object> responseBody =
                OBJECT_MAPPER.readValue(response.getBody(), new TypeReference<>() {});

        assertEquals(HttpStatusCode.BAD_REQUEST, response.getStatusCode());
        assertEquals(ErrorResponse.INVALID_VTR_CLAIM.getCode(), responseBody.get("code"));
        assertEquals(ErrorResponse.INVALID_VTR_CLAIM.getMessage(), responseBody.get("message"));
    }

    @ParameterizedTest
    @MethodSource("getVtrTestValues")
    void shouldReturnIpvSessionIdAndJourneyIdIfMissingVtrOnReverificationJourney(
            List<String> vtrList)
            throws JsonProcessingException,
                    InvalidKeySpecException,
                    NoSuchAlgorithmException,
                    JOSEException,
                    ParseException,
                    JarValidationException,
                    JwksRequestTimeoutException {
        // Arrange
        when(mockIpvSessionService.generateIpvSession(any(), any(), any(), anyBoolean()))
                .thenReturn(ipvSessionItem);
        when(mockClientOAuthSessionDetailsService.generateClientSessionDetails(
                        any(), any(), any(), any(), anyBoolean()))
                .thenReturn(clientOAuthSessionItem);
        when(mockJarValidator.validateRequestJwt(any(), any()))
                .thenReturn(signedJWT.getJWTClaimsSet());

        var missingVtrClaimsBuilder = getValidClaimsBuilder();
        missingVtrClaimsBuilder.claim(VTR, vtrList);
        missingVtrClaimsBuilder.claim(SCOPE, REVERIFICATION);
        var missingVtrSignedJwt = getSignedJWT(missingVtrClaimsBuilder);
        when(mockJarValidator.validateRequestJwt(any(), any()))
                .thenReturn(missingVtrSignedJwt.getJWTClaimsSet());

        // Act
        APIGatewayProxyResponseEvent response =
                initialiseIpvSessionHandler.handleRequest(validEvent, mockContext);

        // Assert
        Map<String, Object> responseBody =
                OBJECT_MAPPER.readValue(response.getBody(), new TypeReference<>() {});

        assertEquals(HttpStatusCode.OK, response.getStatusCode());
        assertEquals(2, responseBody.size());
        assertEquals(TEST_GOVUK_SIGNIN_JOURNEY_ID, responseBody.get("govukSigninJourneyId"));
        assertEquals(ipvSessionItem.getIpvSessionId(), responseBody.get("ipvSessionId"));
    }

    private static Stream<Arguments> getVtrTestValues() {
        return Stream.of(
                Arguments.of((Object) null),
                Arguments.of(Collections.emptyList()),
                Arguments.of(List.of("", "")));
    }

    @Test
    void shouldReturn400IfMissingBody() throws JsonProcessingException {
        // Arrange
        APIGatewayProxyRequestEvent missingBodyEvent = new APIGatewayProxyRequestEvent();
        missingBodyEvent.setHeaders(Map.of("ip-address", TEST_IP_ADDRESS));

        // Act
        APIGatewayProxyResponseEvent response =
                initialiseIpvSessionHandler.handleRequest(missingBodyEvent, mockContext);

        // Assert
        Map<String, Object> responseBody =
                OBJECT_MAPPER.readValue(response.getBody(), new TypeReference<>() {});

        assertEquals(HttpStatusCode.BAD_REQUEST, response.getStatusCode());
        assertEquals(ErrorResponse.INVALID_SESSION_REQUEST.getCode(), responseBody.get("code"));
        assertEquals(
                ErrorResponse.INVALID_SESSION_REQUEST.getMessage(), responseBody.get("message"));
    }

    @Test
    void shouldReturn400IfInvalidBody() throws JsonProcessingException {
        // Arrange
        APIGatewayProxyRequestEvent invalidBodyEvent = new APIGatewayProxyRequestEvent();
        invalidBodyEvent.setBody("invalid-body");
        invalidBodyEvent.setHeaders(Map.of("ip-address", TEST_IP_ADDRESS));

        // Act
        APIGatewayProxyResponseEvent response =
                initialiseIpvSessionHandler.handleRequest(invalidBodyEvent, mockContext);

        // Assert
        Map<String, Object> responseBody =
                OBJECT_MAPPER.readValue(response.getBody(), new TypeReference<>() {});

        assertEquals(HttpStatusCode.BAD_REQUEST, response.getStatusCode());
        assertEquals(ErrorResponse.INVALID_SESSION_REQUEST.getCode(), responseBody.get("code"));
        assertEquals(
                ErrorResponse.INVALID_SESSION_REQUEST.getMessage(), responseBody.get("message"));
    }

    @Test
    void shouldReturn400IfMissingClientIdParameter() throws JsonProcessingException {
        // Arrange
        APIGatewayProxyRequestEvent missingClientIdEvent = new APIGatewayProxyRequestEvent();
        Map<String, Object> sessionParams = Map.of("request", signedEncryptedJwt.serialize());
        missingClientIdEvent.setBody(OBJECT_MAPPER.writeValueAsString(sessionParams));
        missingClientIdEvent.setHeaders(Map.of("ip-address", TEST_IP_ADDRESS));

        // Act
        APIGatewayProxyResponseEvent response =
                initialiseIpvSessionHandler.handleRequest(missingClientIdEvent, mockContext);

        // Assert
        Map<String, Object> responseBody =
                OBJECT_MAPPER.readValue(response.getBody(), new TypeReference<>() {});

        assertEquals(HttpStatusCode.BAD_REQUEST, response.getStatusCode());
        assertEquals(ErrorResponse.INVALID_SESSION_REQUEST.getCode(), responseBody.get("code"));
        assertEquals(
                ErrorResponse.INVALID_SESSION_REQUEST.getMessage(), responseBody.get("message"));
    }

    @Test
    void shouldReturn400IfMissingRequestParameter() throws JsonProcessingException {
        // Arrange
        APIGatewayProxyRequestEvent missingRequestEvent = new APIGatewayProxyRequestEvent();
        Map<String, Object> sessionParams = Map.of("clientId", "test-client");
        missingRequestEvent.setBody(OBJECT_MAPPER.writeValueAsString(sessionParams));
        missingRequestEvent.setHeaders(Map.of("ip-address", TEST_IP_ADDRESS));

        // Act
        APIGatewayProxyResponseEvent response =
                initialiseIpvSessionHandler.handleRequest(missingRequestEvent, mockContext);

        // Assert
        Map<String, Object> responseBody =
                OBJECT_MAPPER.readValue(response.getBody(), new TypeReference<>() {});

        assertEquals(HttpStatusCode.BAD_REQUEST, response.getStatusCode());
        assertEquals(ErrorResponse.INVALID_SESSION_REQUEST.getCode(), responseBody.get("code"));
        assertEquals(
                ErrorResponse.INVALID_SESSION_REQUEST.getMessage(), responseBody.get("message"));
    }

    @Test
    void shouldReturn400IfUnknownClientId() throws JsonProcessingException {
        // Arrange
        when(mockConfig.getClientConfig("unknown-client")).thenReturn(null);

        APIGatewayProxyRequestEvent unknownClientEvent = new APIGatewayProxyRequestEvent();
        Map<String, Object> sessionParams =
                Map.of("clientId", "unknown-client", "request", signedEncryptedJwt.serialize());
        unknownClientEvent.setBody(OBJECT_MAPPER.writeValueAsString(sessionParams));
        unknownClientEvent.setHeaders(Map.of("ip-address", TEST_IP_ADDRESS));

        // Act
        APIGatewayProxyResponseEvent response =
                initialiseIpvSessionHandler.handleRequest(unknownClientEvent, mockContext);

        // Assert
        Map<String, Object> responseBody =
                OBJECT_MAPPER.readValue(response.getBody(), new TypeReference<>() {});

        assertEquals(HttpStatusCode.BAD_REQUEST, response.getStatusCode());
        assertEquals(ErrorResponse.INVALID_SESSION_REQUEST.getCode(), responseBody.get("code"));
        assertEquals(
                ErrorResponse.INVALID_SESSION_REQUEST.getMessage(), responseBody.get("message"));
    }

    @Test
    void shouldReturn400IfRequestObjectNotEncrypted() throws JsonProcessingException {
        // Arrange
        APIGatewayProxyRequestEvent unencryptedRequestEvent = new APIGatewayProxyRequestEvent();
        Map<String, Object> sessionParams =
                Map.of("clientId", "test-client", "request", signedJWT.serialize());
        unencryptedRequestEvent.setBody(OBJECT_MAPPER.writeValueAsString(sessionParams));
        unencryptedRequestEvent.setHeaders(Map.of("ip-address", TEST_IP_ADDRESS));

        // Act
        APIGatewayProxyResponseEvent response =
                initialiseIpvSessionHandler.handleRequest(unencryptedRequestEvent, mockContext);

        // Assert
        Map<String, Object> responseBody =
                OBJECT_MAPPER.readValue(response.getBody(), new TypeReference<>() {});

        assertEquals(HttpStatusCode.BAD_REQUEST, response.getStatusCode());
        assertEquals(ErrorResponse.INVALID_SESSION_REQUEST.getCode(), responseBody.get("code"));
        assertEquals(
                ErrorResponse.INVALID_SESSION_REQUEST.getMessage(), responseBody.get("message"));
    }

    @Test
    void shouldReturnIpvSessionIdAndJourneyIdWhenRecoverableErrorFound()
            throws JsonProcessingException,
                    JarValidationException,
                    ParseException,
                    JwksRequestTimeoutException {
        // Arrange
        when(mockIpvSessionService.generateIpvSession(any(), any(), any(), anyBoolean()))
                .thenReturn(ipvSessionItem);
        when(mockClientOAuthSessionDetailsService.generateErrorClientSessionDetails(
                        any(), any(), any(), any(), any()))
                .thenReturn(clientOAuthSessionItem);
        when(mockJarValidator.validateRequestJwt(any(), any()))
                .thenThrow(
                        new RecoverableJarValidationException(
                                new ErrorObject("server_error", "test error"),
                                "https://example.com",
                                "test-client",
                                "test-state",
                                TEST_GOVUK_SIGNIN_JOURNEY_ID));

        // Act
        APIGatewayProxyResponseEvent response =
                initialiseIpvSessionHandler.handleRequest(validEvent, mockContext);

        // Assert
        Map<String, Object> responseBody =
                OBJECT_MAPPER.readValue(response.getBody(), new TypeReference<>() {});

        assertEquals(HttpStatusCode.OK, response.getStatusCode());
        assertEquals(2, responseBody.size());
        assertEquals(TEST_GOVUK_SIGNIN_JOURNEY_ID, responseBody.get("govukSigninJourneyId"));
        assertEquals(ipvSessionItem.getIpvSessionId(), responseBody.get("ipvSessionId"));
    }

    @Test
    void shouldLogRuntimeExceptionsAndRethrow() {
        // Arrange
        doThrow(new RuntimeException("Test error")).when(mockConfigService).setFeatureSet(any());

        var logCollector = LogCollector.getLogCollectorFor(InitialiseIpvSessionHandler.class);

        // Act
        var thrown =
                assertThrows(
                        Exception.class,
                        () -> initialiseIpvSessionHandler.handleRequest(validEvent, mockContext),
                        "Expected handleRequest() to throw, but it didn't");

        // Assert
        assertEquals("Test error", thrown.getMessage());
        var logMessage = logCollector.getLogMessages().getFirst();
        assertThat(logMessage, containsString("Unhandled lambda exception"));
        assertThat(logMessage, containsString("Test error"));
    }

    private static SignedJWT getSignedJWT(JWTClaimsSet.Builder claimsBuilder)
            throws InvalidKeySpecException, NoSuchAlgorithmException, JOSEException {
        var signedClaimsJwt =
                new SignedJWT(new JWSHeader(JWSAlgorithm.ES256), claimsBuilder.build());
        signedClaimsJwt.sign(new ECDSASigner(getPrivateKey()));
        return signedClaimsJwt;
    }

    private static JWEObject getJwe(SignedJWT signedJwt)
            throws JOSEException, HttpResponseExceptionWithErrorBody, ParseException {
        return TestFixtures.createJweObject(
                new RSAEncrypter(RSAKey.parse(TestFixtures.RSA_ENCRYPTION_PUBLIC_JWK)), signedJwt);
    }

    private static ECPrivateKey getPrivateKey()
            throws InvalidKeySpecException, NoSuchAlgorithmException {
        return (ECPrivateKey)
                KeyFactory.getInstance("EC")
                        .generatePrivate(
                                new PKCS8EncodedKeySpec(
                                        Base64.getDecoder().decode(EC_PRIVATE_KEY)));
    }

    private static JWTClaimsSet.Builder getValidClaimsBuilder() {
        return getValidClaimsBuilder("openid");
    }

    private static JWTClaimsSet.Builder getValidClaimsBuilder(Boolean updateIdentity) {
        return getValidClaimsBuilder("openid", updateIdentity);
    }

    private static JWTClaimsSet.Builder getValidClaimsBuilder(String scope) {
        return getValidClaimsBuilder(scope, null);
    }

    private static JWTClaimsSet.Builder getValidClaimsBuilder(
            String scope, Boolean updateIdentity) {
        Map<String, Object> claims = new HashMap<>();

        claims.put(
                USER_INFO,
                Map.of(
                        ADDRESS_CLAIM_NAME,
                        new Essential(true),
                        CORE_IDENTITY_JWT_CLAIM_NAME,
                        new Essential(true),
                        PASSPORT_CLAIM_NAME,
                        new Essential(true),
                        EVCS_ACCESS_TOKEN_CLAIM_NAME,
                        Map.of(VALUES, List.of(TEST_EVCS_ACCESS_TOKEN))));

        var claimSet =
                new JWTClaimsSet.Builder()
                        .expirationTime(new Date(Instant.now().plusSeconds(1000).getEpochSecond()))
                        .issueTime(new Date())
                        .notBeforeTime(new Date())
                        .subject(TEST_USER_ID)
                        .audience("test-audience")
                        .issuer("test-issuer")
                        .claim(RESPONSE_TYPE, "code")
                        .claim(REDIRECT_URI, "https://example.com")
                        .claim(STATE, "test-state")
                        .claim(CLIENT_ID, "test-client")
                        .claim(VTR, List.of("P2"))
                        .claim(SCOPE, scope)
                        .claim(REQUEST_GOV_UK_SIGN_IN_JOURNEY_ID_KEY, TEST_GOVUK_SIGNIN_JOURNEY_ID)
                        .claim(CLAIMS, claims);

        if (updateIdentity != null) {
            claimSet.claim(UPDATE_IDENTITY, updateIdentity);
        }

        return claimSet;
    }
}
