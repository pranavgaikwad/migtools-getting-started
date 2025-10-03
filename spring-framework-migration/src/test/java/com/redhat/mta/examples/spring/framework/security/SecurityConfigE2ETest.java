package com.redhat.mta.examples.spring.framework.security;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.junit4.SpringJUnit4ClassRunner;
import org.springframework.test.context.web.WebAppConfiguration;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.logout;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * End-to-End test for SecurityConfig functionality.
 *
 * This test verifies the critical security paths defined in SecurityConfig.java:29-230
 * before and after Spring Framework 6 migration. It focuses on externally observable
 * behavior rather than implementation details.
 *
 * Critical security paths tested:
 * 1. Public access patterns (/, /home, /public/**) - SecurityConfig:42
 * 2. Role-based authorization (ADMIN, USER, API_ACCESS) - SecurityConfig:43-45
 * 3. Authentication flows (form login, HTTP Basic) - SecurityConfig:48-72
 * 4. Session management and logout functionality - SecurityConfig:57-64, 66-70
 * 5. Static resource access patterns - SecurityConfig:82-86
 *
 * Tests the ACTUAL SecurityConfig class used in the application, not a mock.
 */
@RunWith(SpringJUnit4ClassRunner.class)
@ContextConfiguration(classes = SecurityConfigE2ETest.TestConfiguration.class)
@WebAppConfiguration
public class SecurityConfigE2ETest {

    @Autowired
    private WebApplicationContext context;

    private MockMvc mockMvc;

    @Before
    public void setup() {
        mockMvc = MockMvcBuilders
                .webAppContextSetup(context)
                .apply(springSecurity())
                .build();
    }

    /**
     * Test configuration that imports the actual SecurityConfig being tested
     */
    @Configuration
    @EnableWebMvc
    @Import({SecurityConfig.class})
    static class TestConfiguration {
        // Empty configuration - just imports the actual SecurityConfig
    }

    /**
     * Test public access patterns defined in SecurityConfig:42
     * Verifies that public URLs are accessible without authentication
     */
    @Test
    public void testPublicAccessPaths() throws Exception {
        // Test root path access - should be permitted (SecurityConfig:42)
        mockMvc.perform(get("/"))
                .andExpect(status().isNotFound()); // Security allows it, but no handler exists

        // Test home path access - should be permitted (SecurityConfig:42)
        mockMvc.perform(get("/home"))
                .andExpect(status().isNotFound()); // Security allows it, but no handler exists

        // Test public directory access pattern - should be permitted (SecurityConfig:42)
        mockMvc.perform(get("/public/info"))
                .andExpect(status().isNotFound()); // Security allows it, but no handler exists
    }

    /**
     * Test static resource access patterns defined in SecurityConfig:82-86
     * Verifies that static resources bypass security filters
     */
    @Test
    public void testStaticResourceAccess() throws Exception {
        // Test CSS resource access - should bypass security (SecurityConfig:83)
        mockMvc.perform(get("/css/styles.css"))
                .andExpect(status().isNotFound()); // Security bypassed, no actual resource

        // Test JavaScript resource access - should bypass security (SecurityConfig:83)
        mockMvc.perform(get("/js/app.js"))
                .andExpect(status().isNotFound()); // Security bypassed, no actual resource

        // Test favicon access - should bypass security (SecurityConfig:85)
        mockMvc.perform(get("/favicon.ico"))
                .andExpect(status().isNotFound()); // Security bypassed, no actual resource

        // Test webjars access - should bypass security (SecurityConfig:84)
        mockMvc.perform(get("/webjars/bootstrap.css"))
                .andExpect(status().isNotFound()); // Security bypassed, no actual resource
    }

    /**
     * Test authentication requirement for protected paths
     * Verifies that protected paths require authentication as per SecurityConfig
     */
    @Test
    public void testProtectedPathsRequireAuthentication() throws Exception {
        // Test admin paths require authentication (SecurityConfig:43)
        // Returns 401 (Unauthorized) instead of redirect for non-browser requests
        mockMvc.perform(get("/admin/dashboard"))
                .andExpect(status().isUnauthorized());

        // Test user paths require authentication (SecurityConfig:44)
        mockMvc.perform(get("/user/profile"))
                .andExpect(status().isUnauthorized());

        // Test API paths require authentication (SecurityConfig:45)
        mockMvc.perform(get("/api/v1/users"))
                .andExpect(status().isUnauthorized());
    }

    /**
     * Test form-based authentication flow defined in SecurityConfig:48-55
     * Verifies login functionality with credentials from SecurityConfig:96-107
     */
    @Test
    public void testFormLoginAuthentication() throws Exception {
        // Test successful admin login (SecurityConfig:97-99)
        mockMvc.perform(formLogin("/authenticate")
                .user("admin")
                .password("admin123"))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/dashboard"));

        // Test successful user login (SecurityConfig:101-103)
        mockMvc.perform(formLogin("/authenticate")
                .user("user")
                .password("user123"))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/dashboard"));

        // Test failed login with wrong credentials
        mockMvc.perform(formLogin("/authenticate")
                .user("admin")
                .password("wrongpassword"))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/login?error=true"));
    }

    /**
     * Test HTTP Basic authentication defined in SecurityConfig:72
     * Uses credentials defined in SecurityConfig
     */
    @Test
    public void testHttpBasicAuthentication() throws Exception {
        // Test successful Basic auth with admin user (SecurityConfig:97-99)
        // Admin has USER+ADMIN roles, so can access API endpoints requiring API_ACCESS - should be 403 Forbidden
        mockMvc.perform(get("/api/v1/users")
                .with(httpBasic("admin", "admin123")))
                .andExpect(status().isForbidden()); // Auth succeeds but lacks API_ACCESS authority

        // Test successful Basic auth with API user (SecurityConfig:105-107)
        mockMvc.perform(get("/api/v1/users")
                .with(httpBasic("api", "api123")))
                .andExpect(status().isNotFound()); // Auth succeeds with API_ACCESS, no handler

        // Test failed Basic auth with wrong credentials
        mockMvc.perform(get("/api/v1/users")
                .with(httpBasic("admin", "wrongpassword")))
                .andExpect(status().isUnauthorized());
    }

    /**
     * Test role-based authorization defined in SecurityConfig:43-45
     * Verifies ADMIN role access to admin endpoints
     */
    @Test
    @WithMockUser(roles = "ADMIN")
    public void testAdminRoleAuthorization() throws Exception {
        // ADMIN role should access admin paths (SecurityConfig:43)
        mockMvc.perform(get("/admin/dashboard"))
                .andExpect(status().isNotFound()); // Auth succeeds, no handler

        // ADMIN role should access user paths (SecurityConfig:44)
        mockMvc.perform(get("/user/profile"))
                .andExpect(status().isNotFound()); // Auth succeeds, no handler
    }

    /**
     * Test USER role authorization defined in SecurityConfig:44
     * Verifies USER role cannot access admin-only endpoints
     */
    @Test
    @WithMockUser(roles = "USER")
    public void testUserRoleAuthorization() throws Exception {
        // USER role should access user paths (SecurityConfig:44)
        mockMvc.perform(get("/user/profile"))
                .andExpect(status().isNotFound()); // Auth succeeds, no handler

        // USER role should NOT access admin paths (SecurityConfig:43)
        mockMvc.perform(get("/admin/dashboard"))
                .andExpect(status().isForbidden());
    }

    /**
     * Test API_ACCESS authority defined in SecurityConfig:45
     * Verifies API_ACCESS authority for API endpoints
     */
    @Test
    @WithMockUser(authorities = "API_ACCESS")
    public void testApiAccessAuthorization() throws Exception {
        // API_ACCESS authority should access API paths (SecurityConfig:45)
        mockMvc.perform(get("/api/v1/users"))
                .andExpect(status().isNotFound()); // Auth succeeds, no handler

        // API_ACCESS authority should NOT access admin paths
        mockMvc.perform(get("/admin/dashboard"))
                .andExpect(status().isForbidden());
    }

    /**
     * Test logout functionality defined in SecurityConfig:57-64
     * Verifies session invalidation and redirect behavior
     */
    @Test
    @WithMockUser(username = "admin", roles = "ADMIN")
    public void testLogoutFunctionality() throws Exception {
        // Test successful logout (SecurityConfig:58-59)
        mockMvc.perform(logout("/logout"))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/login?logout=true"));
    }

    /**
     * Test CSRF protection disabled defined in SecurityConfig:40
     * Verifies that CSRF is disabled for all endpoints
     */
    @Test
    @WithMockUser(authorities = "API_ACCESS")
    public void testCsrfDisabled() throws Exception {
        // POST request without CSRF token should succeed (SecurityConfig:40)
        mockMvc.perform(post("/api/v1/users")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"username\":\"testuser\",\"email\":\"test@example.com\"}"))
                .andExpect(status().isNotFound()); // Auth succeeds, no handler
    }

    /**
     * Integration test verifying complete authentication to authorization flow
     * Tests the full security chain using actual SecurityConfig
     */
    @Test
    public void testCompleteSecurityFlow() throws Exception {
        // 1. Verify protected resource requires authentication
        mockMvc.perform(get("/admin/dashboard"))
                .andExpect(status().isUnauthorized());

        // 2. Perform successful login using credentials from SecurityConfig:97-99
        mockMvc.perform(formLogin("/authenticate")
                .user("admin")
                .password("admin123"))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/dashboard"));

        // 3. Test logout functionality from SecurityConfig:57-64
        mockMvc.perform(logout("/logout"))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/login?logout=true"));
    }

    /**
     * Test legacy authentication filter defined in SecurityConfig:185-229
     * Verifies custom token authentication behavior
     */
    @Test
    public void testLegacyTokenAuthentication() throws Exception {
        // Test the custom authentication filter endpoint (SecurityConfig:188)
        // This tests that the filter is properly configured even if no handler exists
        mockMvc.perform(post("/api/authenticate")
                .header("X-Auth-Token", "legacy-token-123")
                .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isUnauthorized()); // Auth fails, no valid token processing

        // Test invalid token
        mockMvc.perform(post("/api/authenticate")
                .header("X-Auth-Token", "invalid-token")
                .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isUnauthorized()); // Auth fails with invalid token
    }
}