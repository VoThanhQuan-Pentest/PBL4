package com.flarefitness.backend.config;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.password.PasswordEncoder;
import com.flarefitness.backend.security.BcryptSha256PasswordEncoder;

class SecurityConfigTest {

    @Test
    void passwordEncoderUsesBcryptCostTwelve() {
        PasswordEncoder passwordEncoder = new SecurityConfig(null, null, null).passwordEncoder();

        assertThat(passwordEncoder.encode("correct horse battery staple"))
                .startsWith(BcryptSha256PasswordEncoder.PREFIX + "$2a$12$");
    }
    @Test
    void verifiedActorAndTelemetryEncloseCsrfWithoutRemovingIt() throws Exception {
        try (var context = new org.springframework.web.context.support.AnnotationConfigWebApplicationContext()) {
            context.setServletContext(new org.springframework.mock.web.MockServletContext());
            context.register(FilterOrderBeans.class, SecurityConfig.class);
            context.refresh();
            var filters = context.getBean(org.springframework.security.web.SecurityFilterChain.class).getFilters();
            int jwt = -1, events = -1, csrf = -1;
            for (int i = 0; i < filters.size(); i++) {
                if (filters.get(i) instanceof com.flarefitness.backend.security.JwtAuthenticationFilter) jwt = i;
                if (filters.get(i) instanceof SecurityEventFilter) events = i;
                if (filters.get(i) instanceof org.springframework.security.web.csrf.CsrfFilter) csrf = i;
            }
            assertThat(jwt).isGreaterThanOrEqualTo(0);
            assertThat(events).isGreaterThan(jwt);
            assertThat(csrf).isGreaterThan(events);
            var jwtFilter=context.getBean(com.flarefitness.backend.security.JwtAuthenticationFilter.class);
            var eventService=context.getBean(com.flarefitness.backend.service.siem.SecurityEventService.class);
            org.mockito.Mockito.when(eventService.isEnabled()).thenReturn(true);
            org.mockito.Mockito.doAnswer(invocation->{
                var user=new com.flarefitness.backend.entity.User();user.setId("verified-customer");user.setRole("CUSTOMER");
                var principal=new com.flarefitness.backend.security.CurrentUserPrincipal(user);
                org.springframework.security.core.context.SecurityContextHolder.getContext().setAuthentication(
                        new org.springframework.security.authentication.UsernamePasswordAuthenticationToken(principal,null,principal.getAuthorities()));
                ((jakarta.servlet.FilterChain)invocation.getArgument(2)).doFilter(invocation.getArgument(0),invocation.getArgument(1));
                return null;
            }).when(jwtFilter).doFilter(org.mockito.ArgumentMatchers.any(),org.mockito.ArgumentMatchers.any(),org.mockito.ArgumentMatchers.any());
            var request=new org.springframework.mock.web.MockHttpServletRequest("PUT","/api/sync/me/search-history");
            request.setServletPath("/api/sync/me/search-history");request.setRemoteAddr("127.0.0.1");
            request.addHeader("X-Flare-Scan-Eligible","true");
            var response=new org.springframework.mock.web.MockHttpServletResponse();
            var reached=new java.util.concurrent.atomic.AtomicBoolean();
            new org.springframework.security.web.FilterChainProxy(context.getBean(org.springframework.security.web.SecurityFilterChain.class))
                    .doFilter(request,response,(req,res)->reached.set(true));
            assertThat(response.getStatus()).isEqualTo(403);
            assertThat(response.getContentAsString()).contains("CSRF_INVALID");
            assertThat(response.getHeader("X-Flare-Scan-Eligible")).isEqualTo("false");
            assertThat(reached).isFalse();
            assertThat(org.springframework.security.core.context.SecurityContextHolder.getContext().getAuthentication()).isNull();
            org.mockito.Mockito.verify(eventService).recordCustomerRequest(
                    org.mockito.ArgumentMatchers.eq("verified-customer"),org.mockito.ArgumentMatchers.eq("127.0.0.1"),
                    org.mockito.ArgumentMatchers.eq("PUT"),org.mockito.ArgumentMatchers.eq("/api/sync/me/search-history"),
                    org.mockito.ArgumentMatchers.eq(403),org.mockito.ArgumentMatchers.isNull(),
                    org.mockito.ArgumentMatchers.eq(com.flarefitness.backend.service.siem.EndpointCategory.UNRESOLVED),org.mockito.ArgumentMatchers.isNull());
        }
    }

    @org.springframework.context.annotation.Configuration
    @org.springframework.security.config.annotation.web.configuration.EnableWebSecurity
    @org.springframework.web.servlet.config.annotation.EnableWebMvc
    static class FilterOrderBeans {
        @org.springframework.context.annotation.Bean
        static org.springframework.context.support.PropertySourcesPlaceholderConfigurer properties() {
            var config = new org.springframework.context.support.PropertySourcesPlaceholderConfigurer();
            var properties = new java.util.Properties();properties.setProperty("app.security.auth-cookie-secure","true");
            config.setProperties(properties);return config;
        }
        @org.springframework.context.annotation.Bean
        com.flarefitness.backend.security.JwtAuthenticationFilter jwt() {
            return org.mockito.Mockito.mock(com.flarefitness.backend.security.JwtAuthenticationFilter.class);
        }
        @org.springframework.context.annotation.Bean
        org.springframework.security.core.userdetails.UserDetailsService users() {
            return org.mockito.Mockito.mock(org.springframework.security.core.userdetails.UserDetailsService.class);
        }
        @org.springframework.context.annotation.Bean
        com.flarefitness.backend.repository.UserRepository actorUsers() {
            return org.mockito.Mockito.mock(com.flarefitness.backend.repository.UserRepository.class);
        }
        @org.springframework.context.annotation.Bean
        SecurityErrorResponseWriter errors() {return new SecurityErrorResponseWriter(new com.fasterxml.jackson.databind.ObjectMapper().findAndRegisterModules());}
        @org.springframework.context.annotation.Bean
        com.flarefitness.backend.service.siem.SecurityEventService events() {
            return org.mockito.Mockito.mock(com.flarefitness.backend.service.siem.SecurityEventService.class);
        }
        @org.springframework.context.annotation.Bean
        com.flarefitness.backend.security.IpAddressResolver ip() {return new com.flarefitness.backend.security.IpAddressResolver("");}
    }

}
