package com.flarefitness.backend.service.siem;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermission;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.Set;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Dedicated validation secret. Raw nonces are never stored in the database. */
@Component
public class SocValidationNonce {
    private final byte[] key;

    public SocValidationNonce(
            @Value("${soc.demo.validation-enabled:false}") boolean enabled,
            @Value("${soc.demo.validation-key-file:}") String file) {
        if (!enabled) {
            key = null;
            return;
        }
        try {
            Path path = Path.of(file);
            if (!path.isAbsolute()
                    || !Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)
                    || Files.size(path) != 32
                    || !Files.getPosixFilePermissions(path)
                            .equals(
                                    Set.of(
                                            PosixFilePermission.OWNER_READ,
                                            PosixFilePermission.OWNER_WRITE)))
                throw new IllegalStateException();
            try (var input = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)) {
                key = input.readNBytes(33);
            }
            if (key.length != 32) throw new IllegalStateException();
        } catch (Exception invalid) {
            throw new IllegalStateException(
                    "Validation requires a dedicated private 32-byte key file.");
        }
    }

    public String mint(String run, String request, String kind, String context) {
        if (key == null) throw new IllegalStateException("Validation disabled.");
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return HexFormat.of()
                    .formatHex(
                            mac.doFinal(
                                    (run + "|" + request + "|" + kind + "|" + context)
                                            .getBytes(StandardCharsets.UTF_8)));
        } catch (Exception unavailable) {
            throw new IllegalStateException("Validation signer unavailable.");
        }
    }

    public static String hash(String value) {
        try {
            return HexFormat.of()
                    .formatHex(
                            MessageDigest.getInstance("SHA-256")
                                    .digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception unavailable) {
            throw new IllegalStateException(unavailable);
        }
    }
}
