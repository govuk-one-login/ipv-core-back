package uk.gov.di.ipv.core.validateappconfig;

import com.amazonaws.services.lambda.runtime.Context;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import uk.gov.di.ipv.core.library.exceptions.ConfigParseException;
import uk.gov.di.ipv.core.library.testdata.CommonData;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

@ExtendWith(MockitoExtension.class)
class ValidateAppConfigHandlerTest {
    @Mock private Context context;
    @InjectMocks private ValidateAppConfigHandler validateAppConfigHandler;

    private Map<String, Object> getAppConfigRequest(String dataPath) throws IOException {
        var dataBytes = CommonData.class.getResourceAsStream(dataPath).readAllBytes();
        var content = Base64.getEncoder().encodeToString(dataBytes);
        return Map.of("content", content);
    }

    @Test
    void validateAppConfigHandlerAcceptsGoodConfig() throws IOException {
        var request = getAppConfigRequest("/test-parameters.yaml");
        assertEquals(true, validateAppConfigHandler.handleRequest(request, context));
    }

    @Test
    void validateAppConfigHandlerRejectsBadConfig() throws IOException {
        var request = getAppConfigRequest("/test-invalid-parameters.yaml");
        assertThrows(
                Exception.class, () -> validateAppConfigHandler.handleRequest(request, context));
    }

    @ParameterizedTest
    @ValueSource(longs = {0L, -1L})
    void validateAppConfigHandlerRejectsNonPositiveJwksRequestTimeout(long timeout)
            throws IOException {
        // Arrange
        var yaml =
                new String(
                                CommonData.class
                                        .getResourceAsStream("/test-parameters.yaml")
                                        .readAllBytes(),
                                StandardCharsets.UTF_8)
                        .replace(
                                "jwksRequestTimeoutDurationSeconds: 5",
                                "jwksRequestTimeoutDurationSeconds: " + timeout);
        var request =
                Map.<String, Object>of(
                        "content",
                        Base64.getEncoder().encodeToString(yaml.getBytes(StandardCharsets.UTF_8)));

        // Act
        var exception =
                assertThrows(
                        ConfigParseException.class,
                        () -> validateAppConfigHandler.handleRequest(request, context));

        // Assert
        assertEquals(
                "jwksRequestTimeoutDurationSeconds must be positive but was " + timeout,
                exception.getMessage());
    }
}
