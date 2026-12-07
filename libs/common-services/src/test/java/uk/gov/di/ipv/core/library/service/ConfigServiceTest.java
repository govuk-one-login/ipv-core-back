package uk.gov.di.ipv.core.library.service;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.junit.jupiter.MockitoExtension;
import uk.gov.di.ipv.core.library.testdata.CommonData;

import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

@ExtendWith(MockitoExtension.class)
class ConfigServiceTest {
    @Test
    void generateConfigurationCreatesValidConfig() throws IOException, URISyntaxException {
        // Arrange
        String yamlContent =
                new String(
                        CommonData.class
                                .getResourceAsStream("/test-parameters.yaml")
                                .readAllBytes(),
                        StandardCharsets.UTF_8);

        // Act
        var configuration = ConfigService.generateConfiguration(yamlContent);

        // Assert
        assertEquals(
                new URI("https://identity.local.account.gov.uk"),
                configuration.getSelf().getComponentId());
    }

    @Test
    void generateConfigurationThrowsWhenInvalidConfig() throws IOException {
        // Arrange
        String yamlContent =
                new String(
                        CommonData.class
                                .getResourceAsStream("/test-invalid-parameters.yaml")
                                .readAllBytes(),
                        StandardCharsets.UTF_8);

        // Act & Assert
        var exception =
                assertThrows(
                        IllegalArgumentException.class,
                        () -> ConfigService.generateConfiguration(yamlContent));
        assertEquals("Could not load parameters yaml", exception.getMessage());
    }

    @ParameterizedTest
    @ValueSource(
            strings = {"", "other: value", "Core:\n  self: {}", "- core", "random invalid text"})
    void generateConfigurationThrowsWhenCoreConfigIsMissing(String yaml) {
        var exception =
                assertThrows(
                        IllegalArgumentException.class,
                        () -> ConfigService.generateConfiguration(yaml));
        assertEquals("Missing core config.", exception.getMessage());
    }

    @Test
    void generateConfigurationThrowsWhenCoreConfigIsNull() {
        // "core:" yields a YAML null node, which Jackson maps to a null Config
        var exception =
                assertThrows(
                        IllegalArgumentException.class,
                        () -> ConfigService.generateConfiguration("core:"));
        assertEquals("Could not map parameters yaml", exception.getMessage());
    }

    @Test
    void generateConfigurationThrowsWhenProvidedYamlIsNull() {
        var exception =
                assertThrows(
                        IllegalArgumentException.class,
                        () -> ConfigService.generateConfiguration(null));
        assertEquals("Provided yaml string is null", exception.getMessage());
    }
}
