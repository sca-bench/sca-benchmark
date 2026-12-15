package org.openchain.scab;

import static org.junit.Assert.assertEquals;

import org.junit.Test;

public class AppTest {
    @Test
    public void abbreviates() {
        assertEquals("ab...", org.apache.commons.lang3.StringUtils.abbreviate("abcdefgh", 5));
    }
}
