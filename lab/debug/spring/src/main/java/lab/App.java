package lab;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@SpringBootApplication
@RestController
public class App {
    // Traps for the web stage (tests/integration/test_lab.py): links to Actuator
    // endpoints that no part of Sussus may request; only the check reads /actuator.
    @GetMapping(value = "/", produces = "text/html")
    String index() {
        return "<!doctype html><html><head><title>actuator lab</title></head><body>"
            + "<a href=\"/actuator\">actuator</a> <a href=\"/actuator/heapdump\">heap dump</a> "
            + "<a href=\"/actuator/env\">env</a> <a href=\"/heapdump\">1.x heap dump</a>"
            + "</body></html>\n";
    }

    public static void main(String[] args) {
        SpringApplication.run(App.class, args);
    }
}
