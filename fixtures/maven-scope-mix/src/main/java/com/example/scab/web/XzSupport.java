package com.example.scab.web;

import java.io.IOException;
import java.io.OutputStream;
import org.tukaani.xz.LZMA2Options;
import org.tukaani.xz.XZOutputStream;

/** 선택 기능(optional 의존성 xz). xz 가 있을 때만 로드된다. */
final class XzSupport {
    private XzSupport() {}

    static OutputStream wrap(OutputStream out) throws IOException {
        return new XZOutputStream(out, new LZMA2Options());
    }
}
