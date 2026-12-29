package com.example.util;

import java.security.MessageDigest;

/** The bundled helper jar of the demo SDK. */
public final class Checksums {
    private Checksums() {
    }

    public static byte[] md5(byte[] data) throws Exception {
        return MessageDigest.getInstance("MD5").digest(data);
    }
}
