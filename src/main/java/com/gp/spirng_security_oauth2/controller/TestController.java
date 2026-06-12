package com.gp.spirng_security_oauth2.controller;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/test")
public class TestController {

    @GetMapping("/case-1")
    public String testcase1(){
        return "Test case 1 running";
    }

    @GetMapping("/case-2")
    public String testcase2(){
        return "Test case 2 running";
    }
}
