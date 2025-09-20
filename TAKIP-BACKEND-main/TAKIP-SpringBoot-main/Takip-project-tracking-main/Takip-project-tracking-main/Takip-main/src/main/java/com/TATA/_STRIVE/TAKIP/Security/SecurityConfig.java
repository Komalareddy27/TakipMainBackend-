package com.TATA._STRIVE.TAKIP.Security;

import com.TATA._STRIVE.TAKIP.Repository.AppUserRepository;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.NoOpPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
@EnableMethodSecurity
public class SecurityConfig {

    // Configure HTTP security
    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
                .csrf(csrf -> csrf.disable()) // Disable CSRF for testing
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/public/**", "/auth/**").permitAll() // Allow public and auth endpoints
                        .anyRequest().authenticated() // All other requests need authentication
                )
                .httpBasic(); // Use basic authentication
        return http.build();
    }

    // Password encoder (plain text for now)
    @Bean
    public PasswordEncoder passwordEncoder() {
        return NoOpPasswordEncoder.getInstance(); // Only for testing! Use BCrypt in production
    }

    // Load users from database
    @Bean
    public org.springframework.security.core.userdetails.UserDetailsService userDetailsService(AppUserRepository repo) {
        return username -> repo.findByUsername(username)
                .map(user -> org.springframework.security.core.userdetails.User.builder()
                        .username(user.getUsername())
                        .password(user.getPassword()) // plain text from DB
                        .roles(user.getRole())       // automatically adds ROLE_ prefix
                        .build())
                .orElseThrow(() -> new UsernameNotFoundException("User not found: " + username));
    }
}

