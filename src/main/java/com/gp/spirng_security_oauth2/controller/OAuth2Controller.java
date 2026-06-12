package com.gp.spirng_security_oauth2.controller;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;

@Controller
@RequestMapping("/api/v1")
public class OAuth2Controller {

    @GetMapping("/login")
    public String loginPage() {
        return "login"; // resolves to src/main/resources/templates/login.html
    }

}
