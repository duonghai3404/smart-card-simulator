package com.smartcard.simulator;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.smartcard.simulator.config.InternalJwtService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.nio.file.Path;
import java.util.Set;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
class SimulatorControllerTest {

    @TempDir
    static Path tempStorageDir;

    @DynamicPropertySource
    static void registerStorageProperties(DynamicPropertyRegistry registry) {
        registry.add("simulator.storage.local-dir", () -> tempStorageDir.toString());
    }

    private static final String TOKEN = "Bearer dev-simulator-secret-token-12345";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private InternalJwtService jwtService;

    private String adminJwt;
    private String userJwt;

    @BeforeEach
    void initTokens() {
        adminJwt = jwtService.createToken("be-admin", "ADMIN", InternalJwtService.ALL_ADMIN_SCOPES, 300);
        userJwt = jwtService.createToken("be-student", "STUDENT", Set.of(InternalJwtService.SCOPE_CARD_USE), 300);
    }

    @Test
    void testAuthAndHealthCheck() throws Exception {
        mockMvc.perform(get("/actuator/health"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"));

        // Missing Service Token -> 401
        mockMvc.perform(post("/api/v1/simulators")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"profile\":\"STUDENT_CARD_V1\"}"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.success").value(false))
                .andExpect(jsonPath("$.error.code").value("UNAUTHORIZED"));

        // Valid Service Token but missing Internal JWT -> 401
        mockMvc.perform(post("/api/v1/simulators")
                        .header("Authorization", TOKEN)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"profile\":\"STUDENT_CARD_V1\"}"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error.code").value("UNAUTHORIZED"));

        // Valid Service Token + student JWT (card:use) calling system:read endpoint -> 403
        mockMvc.perform(get("/api/v1/simulators")
                        .header("Authorization", TOKEN)
                        .header("X-Internal-Token", userJwt))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error.code").value("FORBIDDEN"));
    }

    @Test
    void testFullRestApiFlowAndErrorMappings() throws Exception {
        // 1. Create Session -> 201
        MvcResult createResult = mockMvc.perform(post("/api/v1/simulators")
                        .header("Authorization", TOKEN)
                        .header("X-Internal-Token", adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"cardId\":\"card_123\",\"profile\":\"STUDENT_CARD_V1\"}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.status").value("READY"))
                .andReturn();

        JsonNode createJson = objectMapper.readTree(createResult.getResponse().getContentAsString());
        String sessionId = createJson.get("data").get("sessionId").asText();

        // 2. Install Applet -> APPLET_INSTALLED
        mockMvc.perform(post("/api/v1/simulators/{id}/applet/install", sessionId)
                        .header("Authorization", TOKEN)
                        .header("X-Internal-Token", adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"appletAid\":\"A00000000101\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.status").value("APPLET_INSTALLED"));

        // 3. Select Applet -> 9000 & ACTIVE
        mockMvc.perform(post("/api/v1/simulators/{id}/apdu", sessionId)
                        .header("Authorization", TOKEN)
                        .header("X-Internal-Token", adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"command\":\"00A4040006A00000000101\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.statusWord").value("9000"));

        mockMvc.perform(get("/api/v1/simulators/{id}/status", sessionId)
                        .header("Authorization", TOKEN).header("X-Internal-Token", adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.status").value("ACTIVE"))
                .andExpect(jsonPath("$.data.applet.installed").value(true))
                .andExpect(jsonPath("$.data.applet.selected").value(true));

        // 4. Invalid HEX -> 422 INVALID_APDU
        mockMvc.perform(post("/api/v1/simulators/{id}/apdu", sessionId)
                        .header("Authorization", TOKEN)
                        .header("X-Internal-Token", adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"command\":\"ZZZZ\"}"))
                .andExpect(status().isUnprocessableEntity())
                .andExpect(jsonPath("$.error.code").value("INVALID_APDU"));

        // 5. Initialize & Wrong PIN -> HTTP 200 with statusWord 63C8 (9 max attempts -> 8 remaining)
        mockMvc.perform(post("/api/v1/simulators/{id}/apdu", sessionId)
                        .header("Authorization", TOKEN)
                        .header("X-Internal-Token", adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"command\":\"801000001E010102030405060708090A0B0C0D0E0F1005535630303106313233343536\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.statusWord").value("9000"));

        mockMvc.perform(post("/api/v1/simulators/{id}/apdu", sessionId)
                        .header("Authorization", TOKEN)
                        .header("X-Internal-Token", adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"command\":\"802000000706393939393939\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.statusWord").value("63C8"));

        // 6. Non-existent session -> 404 SESSION_NOT_FOUND
        mockMvc.perform(post("/api/v1/simulators/sim_nonexistent/apdu")
                        .header("Authorization", TOKEN)
                        .header("X-Internal-Token", adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"command\":\"00A4040006A00000000101\"}"))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.error.code").value("SESSION_NOT_FOUND"));

        // 7. Terminate Session
        mockMvc.perform(delete("/api/v1/simulators/{id}", sessionId)
                        .header("Authorization", TOKEN).header("X-Internal-Token", adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.status").value("TERMINATED"));
    }

    @Test
    void testCorsPreflightAllowed() throws Exception {
        mockMvc.perform(options("/api/v1/simulators")
                        .header("Origin", "http://localhost:3000")
                        .header("Access-Control-Request-Method", "POST")
                        .header("Access-Control-Request-Headers", "Authorization, Content-Type"))
                .andExpect(status().isOk())
                .andExpect(header().string("Access-Control-Allow-Origin", "http://localhost:3000"));
    }

    @Test
    void testCustomUiAidInstallSelectAndValidation() throws Exception {
        MvcResult createResult = mockMvc.perform(post("/api/v1/simulators")
                        .header("Authorization", TOKEN)
                        .header("X-Internal-Token", adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"cardId\":\"card_custom\",\"profile\":\"STUDENT_CARD_V2\"}"))
                .andExpect(status().isCreated())
                .andReturn();

        String sessionId = objectMapper.readTree(createResult.getResponse().getContentAsString())
                .get("data").get("sessionId").asText();

        // Invalid AID (too short / bad RID prefix) -> 400 INVALID_REQUEST
        mockMvc.perform(post("/api/v1/simulators/{id}/applet/install", sessionId)
                        .header("Authorization", TOKEN)
                        .header("X-Internal-Token", adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"appletAid\":\"1234567890\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error.code").value("INVALID_REQUEST"));

        mockMvc.perform(post("/api/v1/simulators/{id}/applet/install", sessionId)
                        .header("Authorization", TOKEN)
                        .header("X-Internal-Token", adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"appletAid\":\"F0010203\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error.code").value("INVALID_REQUEST"));

        // Valid custom ISO 7816-5 AID -> 200 OK & normalized uppercase
        mockMvc.perform(post("/api/v1/simulators/{id}/applet/install", sessionId)
                        .header("Authorization", TOKEN)
                        .header("X-Internal-Token", adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"appletAid\":\"f05353430102\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.appletAid").value("F05353430102"))
                .andExpect(jsonPath("$.data.status").value("APPLET_INSTALLED"));

        // SELECT with custom AID succeeds (9000)
        mockMvc.perform(post("/api/v1/simulators/{id}/apdu", sessionId)
                        .header("Authorization", TOKEN)
                        .header("X-Internal-Token", adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"command\":\"00A4040006F05353430102\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.statusWord").value("9000"));

        // Initialize + Verify PIN + SET_PROFILE / GET_PROFILE TLV round-trip via REST APDU
        mockMvc.perform(post("/api/v1/simulators/{id}/apdu", sessionId)
                        .header("Authorization", TOKEN)
                        .header("X-Internal-Token", adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"command\":\"801000001E010102030405060708090A0B0C0D0E0F1005535630303106313233343536\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.statusWord").value("9000"));

        mockMvc.perform(post("/api/v1/simulators/{id}/apdu", sessionId)
                        .header("Authorization", TOKEN)
                        .header("X-Internal-Token", adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"command\":\"802000000706313233343536\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.statusWord").value("9000"));

        // TLV: 01 (ver) + 01 05 5356303031 (studentCode=SV001) + 02 04 54657374 (fullName=Test) -> 12 bytes (0C)
        String tlvHex = "0101055356303031020454657374";
        mockMvc.perform(post("/api/v1/simulators/{id}/apdu", sessionId)
                        .header("Authorization", TOKEN)
                        .header("X-Internal-Token", adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"command\":\"804000000E" + tlvHex + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.statusWord").value("9000"));

        mockMvc.perform(post("/api/v1/simulators/{id}/apdu", sessionId)
                        .header("Authorization", TOKEN)
                        .header("X-Internal-Token", adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"command\":\"8041000000\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.statusWord").value("9000"))
                .andExpect(jsonPath("$.data.data").value(tlvHex));

        // Chunked SET_PROFILE (> 255 bytes across 2 chunks: CLA=90 then CLA=80) & chunked GET_PROFILE
        String longNameHex = "41".repeat(220); // 220 bytes 'A'
        String largeTlvHex = "01" + "01055356303031" + "02DC" + longNameHex; // 1 + 7 + 2 + 220 = 230 bytes; let's add tag 04 (120 bytes) -> 352 bytes
        String longFacultyHex = "42".repeat(120);
        largeTlvHex = largeTlvHex + "0478" + longFacultyHex; // total = 352 bytes (200 + 152)
        String chunk1Hex = largeTlvHex.substring(0, 400);    // 200 bytes (0xC8)
        String chunk2Hex = largeTlvHex.substring(400);       // 152 bytes (0x98)

        mockMvc.perform(post("/api/v1/simulators/{id}/apdu", sessionId)
                        .header("Authorization", TOKEN)
                        .header("X-Internal-Token", adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"command\":\"90400000C8" + chunk1Hex + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.statusWord").value("9000"));

        mockMvc.perform(post("/api/v1/simulators/{id}/apdu", sessionId)
                        .header("Authorization", TOKEN)
                        .header("X-Internal-Token", adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"command\":\"8040000098" + chunk2Hex + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.statusWord").value("9000"));

        mockMvc.perform(post("/api/v1/simulators/{id}/apdu", sessionId)
                        .header("Authorization", TOKEN)
                        .header("X-Internal-Token", adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"command\":\"80410000C8\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.statusWord").value("9000"))
                .andExpect(jsonPath("$.data.data").value(chunk1Hex));

        mockMvc.perform(post("/api/v1/simulators/{id}/apdu", sessionId)
                        .header("Authorization", TOKEN)
                        .header("X-Internal-Token", adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"command\":\"804100C8C8\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.statusWord").value("9000"))
                .andExpect(jsonPath("$.data.data").value(chunk2Hex));

        // List active sessions & savedCardIds
        mockMvc.perform(get("/api/v1/simulators")
                        .header("Authorization", TOKEN).header("X-Internal-Token", adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.sessions[?(@.sessionId=='" + sessionId + "')].cardId").value("card_custom"))
                .andExpect(jsonPath("$.data.savedCardIds[?(@=='card_custom')]").exists());

        // Write a small photo (4 bytes: FFD8FFD9) and inspect card details by sessionId & cardId
        mockMvc.perform(post("/api/v1/simulators/{id}/apdu", sessionId)
                        .header("Authorization", TOKEN)
                        .header("X-Internal-Token", adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"command\":\"8042000004FFD8FFD9\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.statusWord").value("9000"));

        mockMvc.perform(get("/api/v1/simulators/{id}/card", sessionId)
                        .header("Authorization", TOKEN).header("X-Internal-Token", adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.cardId").value("card_custom"))
                .andExpect(jsonPath("$.data.cardState").value("INITIALIZED"))
                .andExpect(jsonPath("$.data.studentId").value("SV001"))
                .andExpect(jsonPath("$.data.pinInitialized").value(true))
                .andExpect(jsonPath("$.data.pinTriesRemaining").value(9))
                .andExpect(jsonPath("$.data.profile.studentCode").value("SV001"))
                .andExpect(jsonPath("$.data.photoBytes").value(4))
                .andExpect(jsonPath("$.data.photoBase64").value("/9j/2Q=="));

        mockMvc.perform(get("/api/v1/simulators/cards/{cardId}", "card_custom")
                        .header("Authorization", TOKEN).header("X-Internal-Token", adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.studentId").value("SV001"))
                .andExpect(jsonPath("$.data.photoBytes").value(4))
                .andExpect(jsonPath("$.data.photoBase64").value("/9j/2Q=="));

        // Verify simulator metrics are registered and exposed via Actuator
        mockMvc.perform(get("/actuator/metrics/simulator.apdu_requests_total")
                        .header("Authorization", TOKEN).header("X-Internal-Token", adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("simulator.apdu_requests_total"));
    }
}


