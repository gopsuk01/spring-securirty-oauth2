package com.gp.spirng_security_oauth2.util;

import ch.qos.logback.core.util.StringUtil;
import com.gp.spirng_security_oauth2.dto.AuthProviderType;
import com.gp.spirng_security_oauth2.entities.User;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.stereotype.Component;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.util.Date;

@Component
@Slf4j
public class AuthUtil {
    @Value("${jwt.secret}")
    private String jwtSecret;

    private SecretKey getSecretKey(){
        return Keys.hmacShaKeyFor(jwtSecret.getBytes(StandardCharsets.UTF_8));
    }

    public String generateToken(User user){
        return Jwts.builder()
                .subject(user.getUsername())
                .claim("userId",user.getId().toString())
                .issuedAt(new Date())
                .expiration(new Date(System.currentTimeMillis() + 1000 * 60 * 10))
                .signWith(getSecretKey())
                .compact();

    }

    public String getUsernameFromToken(String token) {
        Claims claims = Jwts.parser()
                .verifyWith(getSecretKey())
                .build()
                .parseSignedClaims(token)
                .getPayload();
        return claims.getSubject();
    }

    public AuthProviderType getProviderTypeFromRegistrationId(String registrationId){
        return switch (registrationId.toLowerCase()) {
            case "google" -> AuthProviderType.GOOGLE;
            case "github" -> AuthProviderType.GITHUB;
            default -> throw new IllegalArgumentException("Unsupported AuthProvideType :" + registrationId);
        };
    }

    public String determineProvideIdFromOAuth2User(OAuth2User oAuth2User, String registrationId){
        String providerId = switch (registrationId.toLowerCase()) {
            case "google" -> oAuth2User.getAttribute("sub");
            case "github" -> {
                // GitHub returns "id" as Integer, must convert to String
                Object id = oAuth2User.getAttribute("id");
                yield id != null ? String.valueOf(id) : null;
            }
            default -> {
                log.info("Unsupported OAuth2 provider : {}", registrationId);
                throw new IllegalArgumentException("Unsupported OAuth2 provider :" + registrationId);
            }
        };
        if(StringUtil.isNullOrEmpty(providerId)){
            log.info("Unable to determine providerId for provider : {}", registrationId);
            throw new IllegalArgumentException("Unable to determine providerId for provider : " + registrationId);
        }
        return providerId;
    }

    public String determineUsernameFromOAuth2User(
            OAuth2User oAuth2User, String registrationId, String providerId) {

        return switch (registrationId.toLowerCase()) {
            case "google" -> oAuth2User.getAttribute("email");      // always present
            case "github" -> {
                String email = oAuth2User.getAttribute("email");    // may be null
                String login = oAuth2User.getAttribute("login");    // always present
                // fallback: use login@github if no public email
                yield (email != null && !email.isBlank()) ? email : login + "@github";
            }
            default -> providerId; // last resort fallback
        };
    }
}
