package com.example.scab.web;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.example.legacy.LegacyCodec;
import org.junit.jupiter.api.Test;

class LegacyCodecTest {
    @Test
    void roundTrip() {
        assertEquals("abc", LegacyCodec.encode(LegacyCodec.encode("abc")));
    }
}
