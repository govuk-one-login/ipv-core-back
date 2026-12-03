package uk.gov.di.ipv.core.validateappconfig;

import com.amazonaws.services.lambda.runtime.Context;
import com.amazonaws.services.lambda.runtime.RequestHandler;
import software.amazon.lambda.powertools.logging.Logging;
import software.amazon.lambda.powertools.metrics.FlushMetrics;
import uk.gov.di.ipv.core.library.config.domain.Config;
import uk.gov.di.ipv.core.library.exceptions.ConfigParseException;
import uk.gov.di.ipv.core.library.service.ConfigService;

import java.util.Base64;
import java.util.Map;

public class ValidateAppConfigHandler implements RequestHandler<Map<String, Object>, Object> {
    @Override
    @Logging(clearState = true)
    @FlushMetrics(captureColdStart = true)
    public Object handleRequest(Map<String, Object> input, Context context) {
        var content = input.get("content").toString();
        var contentDecoded = new String(Base64.getDecoder().decode(content));
        var config = ConfigService.generateConfiguration(contentDecoded);
        validateJwksRequestTimeout(config);
        return true;
    }

    private void validateJwksRequestTimeout(Config config) {
        var seconds = config.getSelf().getJwksRequestTimeoutDurationSeconds();
        if (seconds <= 0) {
            throw new ConfigParseException(
                    "jwksRequestTimeoutDurationSeconds must be positive but was " + seconds);
        }
    }
}
