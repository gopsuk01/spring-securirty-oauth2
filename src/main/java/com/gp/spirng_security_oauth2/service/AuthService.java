package com.gp.spirng_security_oauth2.service;

import com.gp.spirng_security_oauth2.dto.AuthProviderType;
import com.gp.spirng_security_oauth2.dto.LoginRequestDto;
import com.gp.spirng_security_oauth2.dto.LoginResponseDto;
import com.gp.spirng_security_oauth2.dto.SignupResponseDto;
import com.gp.spirng_security_oauth2.entities.User;
import com.gp.spirng_security_oauth2.repository.UserRepository;
import com.gp.spirng_security_oauth2.util.AuthUtil;
import lombok.RequiredArgsConstructor;
import org.jspecify.annotations.Nullable;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class AuthService {
    private final AuthenticationManager authenticationManager;
    private final AuthUtil authUtil;
    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    public @Nullable LoginResponseDto login(LoginRequestDto requestDto) {
        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(requestDto.getUsername(), requestDto.getPassword())
        );
        User user = (User) authentication.getPrincipal();
        String token = authUtil.generateToken(user);
        return new LoginResponseDto(token, user.getId());
    }

    public @Nullable SignupResponseDto signup(LoginRequestDto signupRequestDto) {
        User user = signupInternal(signupRequestDto, AuthProviderType.EMAIL, null);
        return new SignupResponseDto(user.getId(), user.getUsername());
    }

    private User signupInternal(LoginRequestDto signupRequestDto, AuthProviderType providerType, String providerId) {
        User user = userRepository.findByUsername(signupRequestDto.getUsername()).orElse(null);
        if (user != null) throw new UsernameNotFoundException("User already exists !!");
        user = User.builder()
                .username(signupRequestDto.getUsername())
                .providerId(providerId)
                .providerType(providerType)
                .build();
        if (providerType.equals(AuthProviderType.EMAIL)) {
            user.setPassword(passwordEncoder.encode(signupRequestDto.getPassword()));
        }
        return userRepository.save(user);
    }

    public ResponseEntity<LoginResponseDto> handleOAuth2LoginRequest(
            OAuth2User oAuth2User, String registrationId) {

        AuthProviderType providerType = authUtil.getProviderTypeFromRegistrationId(registrationId);
        String providerId = authUtil.determineProvideIdFromOAuth2User(oAuth2User, registrationId);
        String email = oAuth2User.getAttribute("email");

        // 1. Always look up by providerId + providerType first (most reliable)
        User user = userRepository.findByProviderIdAndProviderType(providerId, providerType)
                .orElse(null);

        if (user == null) {
            // 2. New user — check if email already registered under different provider
            if (email != null && !email.isBlank()) {
                User emailUser = userRepository.findByUsername(email).orElse(null);
                if (emailUser != null) {
                    // Email already exists with a different provider
                    throw new BadCredentialsException(
                            "This email is already registered with provider: " + emailUser.getProviderType()
                    );
                }
            }

            // 3. Safe to register
            String username = authUtil.determineUsernameFromOAuth2User(
                    oAuth2User, registrationId, providerId);
            user = signupInternal(new LoginRequestDto(username, null), providerType, providerId);

        } else {
            // 4. Existing user — update email if available and changed
            if (email != null && !email.isBlank() && !email.equals(user.getUsername())) {
                user.setUsername(email);
                userRepository.save(user);
            }
        }

        LoginResponseDto response = new LoginResponseDto(
                authUtil.generateToken(user), user.getId()
        );
        return ResponseEntity.ok(response);
    }
}
