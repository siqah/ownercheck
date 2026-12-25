package io.ownercheck.testgen;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RegressionTestGeneratorTest {

    @Test
    void generatesOnlyVulnerableFindingsWithEscapedLiterals(@TempDir Path tempDir) throws Exception {
        Path report = tempDir.resolve("ownercheck-report.json");
        Files.writeString(report, """
                {
                  "appName": "shop",
                  "findings": [
                    {
                      "status": "VULNERABLE",
                      "httpMethod": "GET",
                      "pathTemplate": "/api/orders/{id}",
                      "requestSummary": "GET /api/orders/1 as bob",
                      "responseStatus": 200,
                      "evidence": "Owner canary 'CANARY-1' leaked \\"quoted\\""
                    },
                    {
                      "status": "SAFE",
                      "httpMethod": "DELETE",
                      "pathTemplate": "/api/orders/{id}",
                      "requestSummary": "DELETE /api/orders/1 as bob",
                      "responseStatus": 404,
                      "evidence": "blocked"
                    }
                  ]
                }
                """);

        Path out = tempDir.resolve("generated");
        List<Path> written = new RegressionTestGenerator().generate(report, out);

        assertEquals(1, written.size());
        String source = Files.readString(written.get(0));
        assertTrue(written.get(0).getFileName().toString().endsWith("AuthorizationRegressionTest.java"));
        assertTrue(source.contains("GET /api/orders/1 as bob"));
        assertTrue(source.contains("\\\"quoted\\\""));
        assertFalse(source.contains("DELETE /api/orders/1"));
        assertEquals("GETApiOrdersIdAuthorizationRegressionTest",
                RegressionTestGenerator.className("GET", "/api/orders/{id}"));
    }
}
