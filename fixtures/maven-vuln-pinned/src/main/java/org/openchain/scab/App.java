package org.openchain.scab;

import org.apache.commons.fileupload.disk.DiskFileItemFactory;
import org.apache.http.client.methods.HttpGet;
import org.apache.http.impl.client.CloseableHttpClient;
import org.apache.http.impl.client.HttpClients;

public class App {
    public static void main(String[] args) throws Exception {
        try (CloseableHttpClient client = HttpClients.createDefault()) {
            HttpGet get = new HttpGet(args.length > 0 ? args[0] : "https://example.org/");
            System.out.println(get.getRequestLine());
        }
        System.out.println(DiskFileItemFactory.class.getName());
    }
}
