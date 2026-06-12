package com.gp.spirng_security_oauth2.repository;

import com.gp.spirng_security_oauth2.dto.AuthProviderType;
import com.gp.spirng_security_oauth2.entities.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface UserRepository extends JpaRepository<User, Long> {
    Optional<User> findByUsername(String username);

    Optional<User> findByProviderIdAndProviderType(String providerId, AuthProviderType providerType);
}
