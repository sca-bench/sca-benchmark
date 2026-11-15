package com.example.scab.web;

import com.example.legacy.LegacyCodec;
import com.google.gson.Gson;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.zip.GZIPOutputStream;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** JSON 을 압축해 돌려준다. xz 가 클래스패스에 있으면 xz, 없으면 gzip 을 쓴다. */
@WebServlet("/archive")
public class ArchiveServlet extends HttpServlet {
    private static final Logger log = LoggerFactory.getLogger(ArchiveServlet.class);
    private static final boolean XZ_AVAILABLE = isPresent("org.tukaani.xz.XZOutputStream");
    private final Gson gson = new Gson();

    private static boolean isPresent(String className) {
        try {
            Class.forName(className, false, ArchiveServlet.class.getClassLoader());
            return true;
        } catch (ClassNotFoundException e) {
            return false;
        }
    }

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String name = req.getParameter("name") == null ? "world" : req.getParameter("name");
        byte[] payload = gson.toJson(Map.of("name", LegacyCodec.encode(name))).getBytes(StandardCharsets.UTF_8);
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        try (OutputStream out = XZ_AVAILABLE ? XzSupport.wrap(buf) : new GZIPOutputStream(buf)) {
            out.write(payload);
        }
        log.info("archived {} bytes into {} bytes (xz={})", payload.length, buf.size(), XZ_AVAILABLE);
        resp.setContentType(XZ_AVAILABLE ? "application/x-xz" : "application/gzip");
        resp.getOutputStream().write(buf.toByteArray());
    }
}
