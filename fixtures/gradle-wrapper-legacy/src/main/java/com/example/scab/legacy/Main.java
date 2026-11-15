package com.example.scab.legacy;

import java.io.IOException;
import java.io.StringReader;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;
import org.apache.commons.csv.CSVFormat;
import org.apache.commons.csv.CSVRecord;

public final class Main {
    public static void main(String[] args) throws IOException {
        String url = args.length > 0 ? args[0] : "https://example.com/data.csv";
        OkHttpClient client = new OkHttpClient();
        try (Response response = client.newCall(new Request.Builder().url(url).build()).execute()) {
            String body = response.body() == null ? "" : response.body().string();
            for (CSVRecord record : CSVFormat.DEFAULT.parse(new StringReader(body))) {
                System.out.println(record.get(0));
            }
        }
    }
}
